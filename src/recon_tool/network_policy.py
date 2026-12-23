"""Startup-selected DNS authority for lower-trust collection contexts.

The policy is immutable data. A task-local scope binds its resolver to both
DNS collectors and HTTP destination admission without mutating host DNS.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import ipaddress
import json
import os
import re
import ssl
import threading
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator, Mapping
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field
from typing import Any, Protocol, cast

import certifi
import dns.asyncbackend
import dns.asyncquery
import dns.asyncresolver
import dns.flags
import dns.message
import dns.nameserver
import dns.resolver
import httpx2

_POLICY_VERSION = 1
_TLS_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", re.ASCII)
# Reuse an explicitly configured public service, never substitute a provider
# for an enterprise/stub resolver whose disclosure authority is unknown.
_PUBLIC_SERVICES = (
    (frozenset({"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}), "cloudflare-dns.com"),
    (frozenset({"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"}), "dns.google"),
)
# Maintainer-approved encrypted default for hosts on any other resolver
# (ADR-0019 amendment). IPv4 bootstraps avoid stalls on IPv4-only networks.
DEFAULT_CALLER_SAFE_SERVERS = ("1.1.1.1", "1.0.0.1")
DEFAULT_CALLER_SAFE_TLS_NAME = "cloudflare-dns.com"


class DnsPolicyUnavailable(RuntimeError):
    """The caller-safe DNS view is disabled or its saved settings are invalid."""


@dataclass(frozen=True, slots=True)
class CollectionPolicy:
    """One process's operator-selected DNS disclosure authority."""

    mode: str
    servers: tuple[str, ...] = ()
    tls_name: str = ""
    available: bool = True
    transport: str = "https"

    @classmethod
    def from_environment(cls, environment: Mapping[str, str], system_servers: tuple[str, ...] = ()) -> CollectionPolicy:
        """Bind saved authority, reuse a configured public service, or use the encrypted default.

        ``RECON_DNS_VIEW=none`` disables DNS collection explicitly. Partial or
        invalid saved settings stay unavailable rather than becoming the default.
        """
        mode = environment.get("RECON_DNS_VIEW", "caller-safe")
        transport = environment.get("RECON_DNS_TRANSPORT", "https")
        if mode == "operator":
            return cls(mode)
        if mode != "caller-safe" or transport not in {"https", "tls"}:
            return cls("unavailable", available=False)
        if "RECON_DNS_SERVERS" not in environment and "RECON_DNS_TLS_NAME" not in environment:
            configured = frozenset(system_servers)
            reused = next(
                ((system_servers, name) for servers, name in _PUBLIC_SERVICES if configured and configured <= servers),
                (DEFAULT_CALLER_SAFE_SERVERS, DEFAULT_CALLER_SAFE_TLS_NAME),
            )
            return cls(mode, *reused, transport=transport)
        raw_servers = environment.get("RECON_DNS_SERVERS", "").split(",")
        tls_name = environment.get("RECON_DNS_TLS_NAME", "").lower()
        try:
            servers = tuple(str(ipaddress.ip_address(value.strip())) for value in raw_servers)
        except ValueError:
            return cls(mode, available=False)
        if not 1 <= len(servers) <= 4 or _TLS_NAME.fullmatch(tls_name) is None or "." not in tls_name:
            return cls(mode, available=False)
        return cls(mode, servers, tls_name, transport=transport)

    @property
    def identity(self) -> str:
        """Bind caches to policy/version without publishing resolver endpoints."""
        encoded = json.dumps(
            [_POLICY_VERSION, self.mode, self.servers, self.tls_name, self.available, self.transport],
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(encoded).hexdigest()


# Read once, before any client request. Reloading catalogs and changing tool
# arguments or the process environment cannot change collection authority.
def _load_host_resolver() -> dns.asyncresolver.Resolver:
    """Keep offline startup available when host DNS configuration is absent."""
    try:
        return dns.asyncresolver.Resolver()
    except (dns.resolver.NoResolverConfiguration, OSError):
        return dns.asyncresolver.Resolver(configure=False)


HOST_RESOLVER = _load_host_resolver()
_HOST_SERVERS = tuple(server for server in HOST_RESOLVER.nameservers if isinstance(server, str))
MCP_COLLECTION_POLICY = CollectionPolicy.from_environment(os.environ, _HOST_SERVERS)
OPERATOR_POLICY = CollectionPolicy("operator")


def cli_collection_policy(environment: Mapping[str, str] = os.environ) -> CollectionPolicy | None:
    """Return the CLI's opt-in encrypted view, or None to keep trusted host DNS.

    Only an explicit ``RECON_DNS_VIEW=caller-safe`` opts the CLI in; the other
    ``RECON_DNS_*`` settings then apply exactly as they do for MCP. Invalid
    settings or unrecognized view values yield an unavailable policy so collection refuses instead of
    silently returning to host DNS.
    """
    if "RECON_DNS_VIEW" not in environment:
        return None
    view = environment["RECON_DNS_VIEW"]
    if view in {"", "operator"}:
        return None
    if view == "caller-safe":
        return CollectionPolicy.from_environment(environment, _HOST_SERVERS)
    return CollectionPolicy("unavailable", available=False)


_TLS_STATE = threading.local()
_DOH_RECONNECT_ERRORS = (httpx2.RemoteProtocolError, httpx2.ReadError, httpx2.WriteError, httpx2.PoolTimeout)


def _doh_ssl_context() -> ssl.SSLContext:
    """Return a thread-local certifi SSLContext for DoH clients.

    httpcore2 updates ALPN protocols on the supplied context during TLS setup,
    so keeping one context per thread avoids repeated CA bundle loads on the
    event loop while remaining safe under free-threaded Python.
    """
    ctx = getattr(_TLS_STATE, "doh_ctx", None)
    if not isinstance(ctx, ssl.SSLContext):
        ctx = ssl.create_default_context(cafile=certifi.where())
        _TLS_STATE.doh_ctx = ctx
    return ctx


def _dot_ssl_context() -> ssl.SSLContext:
    """Return a thread-local certifi SSLContext configured for DoT ALPN."""
    ctx = getattr(_TLS_STATE, "dot_ctx", None)
    if not isinstance(ctx, ssl.SSLContext):
        ctx = ssl.create_default_context(cafile=certifi.where())
        ctx.check_hostname = True
        ctx.set_alpn_protocols(["dot"])
        _TLS_STATE.dot_ctx = ctx
    return ctx


class _TransportFactory(Protocol):
    def __call__(
        self,
        *,
        http1: bool = True,
        http2: bool = False,
        verify: ssl.SSLContext | str | bool = True,
        bootstrap_address: str | None = None,
    ) -> httpx2.AsyncBaseTransport: ...


def _build_doh_client(bootstrap_address: str | None) -> httpx2.AsyncClient:
    """Build one HTTP/2-enabled httpx2 AsyncClient pinned to ``bootstrap_address``."""
    backend = dns.asyncbackend.get_default_backend()
    get_transport = cast("Any", backend).get_transport_class
    transport_cls = cast("_TransportFactory", get_transport())
    ssl_ctx = _doh_ssl_context()
    transport = transport_cls(
        http1=True,
        http2=True,
        verify=ssl_ctx,
        bootstrap_address=bootstrap_address,
    )
    return httpx2.AsyncClient(http1=True, http2=True, verify=ssl_ctx, transport=transport)


@dataclass(slots=True)
class _DoHClientPool:
    """Lookup-scoped DoH HTTP/2 client pool bound to one collection policy."""

    policy_identity: str
    _clients: dict[tuple[str, str | None], httpx2.AsyncClient] = field(
        default_factory=dict[tuple[str, str | None], httpx2.AsyncClient]
    )
    _retired: list[httpx2.AsyncClient] = field(default_factory=list[httpx2.AsyncClient])
    _closed: bool = False

    def get_client(self, url: str, bootstrap_address: str | None) -> httpx2.AsyncClient:
        key = (url, bootstrap_address)
        client = self._clients.get(key)
        if client is None:
            client = _build_doh_client(bootstrap_address)
            self._clients[key] = client
        return client

    async def replace_client(
        self,
        url: str,
        bootstrap_address: str | None,
        *,
        failed: httpx2.AsyncClient,
    ) -> httpx2.AsyncClient:
        key = (url, bootstrap_address)
        current = self._clients.get(key)
        if self._closed:
            with suppress(Exception):
                await failed.aclose()
            return current if current is not None else failed
        if current is not None and current is not failed:
            return current
        fresh = _build_doh_client(bootstrap_address)
        self._clients[key] = fresh
        # Retire the failed client until pool close so concurrent sibling queries
        # still referencing it finish cleanly instead of hitting a closed client.
        if failed not in self._retired:
            self._retired.append(failed)
        return fresh

    async def aclose(self) -> None:
        self._closed = True
        clients = [*self._clients.values(), *self._retired]
        self._clients.clear()
        self._retired.clear()
        for client in clients:
            with suppress(Exception):
                await client.aclose()


_DOH_POOL: contextvars.ContextVar[_DoHClientPool | None] = contextvars.ContextVar("recon_doh_client_pool", default=None)


def _unpack_query_args(
    *args: Any, **kwargs: Any
) -> tuple[dns.message.QueryMessage, float, str | None, int, bool, bool]:
    request = cast("dns.message.QueryMessage", args[0] if len(args) > 0 else kwargs["request"])
    timeout = float(args[1] if len(args) > 1 else kwargs["timeout"])
    source = cast("str | None", args[2] if len(args) > 2 else kwargs.get("source"))
    source_port = int(args[3] if len(args) > 3 else kwargs.get("source_port", 0))
    one_rr = bool(args[6] if len(args) > 6 else kwargs.get("one_rr_per_rrset", False))
    ignore_trailing = bool(args[7] if len(args) > 7 else kwargs.get("ignore_trailing", False))
    return request, timeout, source, source_port, one_rr, ignore_trailing


class _PooledDoHNameserver(dns.nameserver.DoHNameserver):
    """DoH nameserver that reuses a lookup-scoped HTTP/2 client when active."""

    def __init__(
        self,
        url: str,
        *,
        bootstrap_address: str,
        verify: str,
        policy_identity: str,
    ) -> None:
        cast("Any", dns.nameserver.DoHNameserver).__init__(
            self, url, bootstrap_address=bootstrap_address, verify=verify
        )
        self._verify = verify
        self._policy_identity = policy_identity

    async def _send_with_client(self, client: httpx2.AsyncClient, *args: Any, **kwargs: Any) -> dns.message.Message:
        request, timeout, source, source_port, one_rr, ignore_trailing = _unpack_query_args(*args, **kwargs)
        https_query = cast("Callable[..., Awaitable[dns.message.Message]]", cast("Any", dns.asyncquery).https)
        return await https_query(
            request,
            self.url,
            timeout=timeout,
            source=source,
            source_port=source_port,
            bootstrap_address=self.bootstrap_address,
            one_rr_per_rrset=one_rr,
            ignore_trailing=ignore_trailing,
            verify=self._verify,
            post=(not self.want_get),
            http_version=self.http_version,
            client=client,
        )

    async def async_query(self, *args: Any, **kwargs: Any) -> dns.message.Message:
        pool = _DOH_POOL.get()
        if pool is None or pool.policy_identity != self._policy_identity:
            return await super().async_query(*args, **kwargs)
        client = pool.get_client(self.url, self.bootstrap_address)
        try:
            return await self._send_with_client(client, *args, **kwargs)
        except RuntimeError:
            if not client.is_closed:
                raise
            fresh = pool.get_client(self.url, self.bootstrap_address)
            if fresh is client:
                fresh = await pool.replace_client(self.url, self.bootstrap_address, failed=client)
            return await self._send_with_client(fresh, *args, **kwargs)
        except _DOH_RECONNECT_ERRORS:
            fresh = await pool.replace_client(self.url, self.bootstrap_address, failed=client)
            return await self._send_with_client(fresh, *args, **kwargs)


class _PooledDoTNameserver(dns.nameserver.DoTNameserver):
    """DoT nameserver that reuses the cached certifi SSLContext."""

    async def async_query(self, *args: Any, **kwargs: Any) -> dns.message.Message:
        request, timeout, source, source_port, one_rr, ignore_trailing = _unpack_query_args(*args, **kwargs)
        tls_query = cast("Callable[..., Awaitable[dns.message.Message]]", cast("Any", dns.asyncquery).tls)
        return await tls_query(
            request,
            self.address,
            port=self.port,
            timeout=timeout,
            source=source,
            source_port=source_port,
            one_rr_per_rrset=one_rr,
            ignore_trailing=ignore_trailing,
            ssl_context=_dot_ssl_context(),
            server_hostname=self.hostname,
            verify=cast("Any", self).verify,
        )


@asynccontextmanager
async def shared_dns_transport() -> AsyncGenerator[_DoHClientPool | None]:
    """Reuse one HTTP/2 DoH client per configured server for this lookup."""
    policy = current_policy()
    if policy.mode != "caller-safe" or not policy.available or policy.transport != "https":
        yield None
        return
    existing = _DOH_POOL.get()
    if existing is not None and existing.policy_identity == policy.identity:
        yield existing
        return
    pool = _DoHClientPool(policy.identity)
    token = _DOH_POOL.set(pool)
    try:
        yield pool
    finally:
        _DOH_POOL.reset(token)
        await asyncio.shield(asyncio.gather(pool.aclose(), return_exceptions=True))


@dataclass(frozen=True, slots=True)
class _CollectionScope:
    policy: CollectionPolicy
    resolver: dns.asyncresolver.Resolver | None


_ACTIVE_SCOPE: contextvars.ContextVar[_CollectionScope | None] = contextvars.ContextVar(
    "recon_collection_scope", default=None
)


def current_policy() -> CollectionPolicy:
    """Return the active authority; trusted CLI/library calls retain host DNS."""
    scope = _ACTIVE_SCOPE.get()
    return scope.policy if scope is not None else OPERATOR_POLICY


@contextmanager
def collection_scope(policy: CollectionPolicy) -> Generator[None]:
    """Bind a fixed DNS view to this task tree and restore it on every exit."""
    resolver = None
    if policy.mode == "caller-safe" and policy.available:
        resolver = dns.asyncresolver.Resolver(configure=False)
        # Request EDNS0 (without DO) and set RD|AD on the TLS-authenticated
        # caller-safe view so validating resolvers can return EDE codes and AD.
        resolver.use_edns(edns=0, ednsflags=0, payload=1232)
        resolver.flags = int(dns.flags.RD | dns.flags.AD)
        resolver.nameservers = [
            _PooledDoHNameserver(
                f"https://{policy.tls_name}/dns-query",
                bootstrap_address=address,
                verify=certifi.where(),
                policy_identity=policy.identity,
            )
            if policy.transport == "https"
            else _PooledDoTNameserver(address, hostname=policy.tls_name, verify=certifi.where())
            for address in policy.servers
        ]
    token = _ACTIVE_SCOPE.set(_CollectionScope(policy, resolver))
    try:
        yield
    finally:
        _ACTIVE_SCOPE.reset(token)


def selected_resolver(default: dns.asyncresolver.Resolver) -> dns.asyncresolver.Resolver:
    """Select the configured view, refusing missing policy without fallback."""
    scope = _ACTIVE_SCOPE.get()
    if scope is None or scope.policy.mode == "operator":
        return default
    if scope.resolver is None:
        raise DnsPolicyUnavailable("Caller-safe DNS view is unavailable; configure it at trusted startup")
    return scope.resolver


async def selected_addresses(host: str) -> tuple[str, ...] | None:
    """Resolve HTTP names in the same view; None permits trusted OS resolution.

    Failure of either address family refuses the destination. A complete empty
    response is distinct from unavailable evidence. Public-address admission
    and numeric socket pinning still belong to the existing HTTP transport.
    """
    scope = _ACTIVE_SCOPE.get()
    if scope is None or scope.policy.mode == "operator":
        return None
    selected = scope.resolver
    if selected is None:
        return ()
    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        literal = None
    if literal is not None:
        return (literal,)

    async def addresses(rdtype: str) -> tuple[str, ...]:
        try:
            answer = await selected.resolve(host, rdtype, lifetime=5.0)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return ()
        return tuple(str(record) for record in answer)

    try:
        ipv4, ipv6 = await asyncio.gather(addresses("A"), addresses("AAAA"))
    except Exception:
        return ()
    return tuple(dict.fromkeys((*ipv4, *ipv6)))


def detach_shared_dns_transport() -> None:
    """Clear any inherited shared DoH pool in the current asyncio task context."""
    _DOH_POOL.set(None)
