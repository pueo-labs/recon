"""Tests for lookup-scoped encrypted DNS (DoH/DoT) connection and SSLContext reuse (#511)."""

from __future__ import annotations

import asyncio
import inspect
import ssl
import threading
from dataclasses import replace
from typing import Any, cast
from unittest.mock import AsyncMock

import dns.asyncbackend
import dns.asyncquery
import dns.message
import dns.rdatatype
import dns.rrset
import httpx
import httpx2
import pytest

from recon_tool import network_policy, resolver
from recon_tool.formatter.serialize import format_tenant_dict
from recon_tool.merger import merge_results
from recon_tool.network_policy import CollectionPolicy, collection_scope, shared_dns_transport
from recon_tool.sources import dns_base
from recon_tool.sources.dns import DNSSource

_POLICY_A = CollectionPolicy("caller-safe", ("192.0.2.1", "192.0.2.2"), "dns-a.example.test")
_POLICY_B = CollectionPolicy("caller-safe", ("198.51.100.1",), "dns-b.example.test")
_DOT_POLICY = CollectionPolicy("caller-safe", ("192.0.2.1",), "dot.example.test", transport="tls")


def _synthetic_response(request: dns.message.Message) -> dns.message.Message:
    question = request.question[0]
    name = question.name.to_text().rstrip(".")
    rdtype = dns.rdatatype.to_text(question.rdtype)
    response = dns.message.make_response(request)
    if name == "alpha.test" and rdtype == "TXT":
        response.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "TXT", '"v=spf1 -all"'))
    elif name == "_dmarc.alpha.test" and rdtype == "TXT":
        response.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "TXT", '"v=DMARC1; p=reject"'))
    elif name == "www.alpha.test" and rdtype == "CNAME":
        response.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "CNAME", "edge.cdn.test."))
    return dns.message.from_wire(response.to_wire())


@pytest.mark.asyncio
async def test_dnspython_http_transport_constructor_pin() -> None:
    """Pin dnspython's async HTTP transport kwargs against upstream regressions (#1406)."""
    backend = dns.asyncbackend.get_default_backend()
    get_transport = cast("Any", backend).get_transport_class
    transport_cls = get_transport()
    sig = inspect.signature(transport_cls.__init__)
    assert "bootstrap_address" in sig.parameters
    ctx = ssl.create_default_context()
    transport = transport_cls(http1=True, http2=True, verify=ctx, bootstrap_address="192.0.2.1")
    assert isinstance(transport, httpx2.AsyncBaseTransport)
    await transport.aclose()


@pytest.mark.asyncio
async def test_single_lookup_reuses_one_doh_client_without_ssl_rebuilds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_clients: list[int] = []
    https_calls = 0
    ssl_builds = 0
    real_create_ctx = ssl.create_default_context

    def counting_create_ctx(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        nonlocal ssl_builds
        ssl_builds += 1
        return real_create_ctx(*args, **kwargs)

    async def fake_https(request: dns.message.Message, address: str, **kwargs: Any) -> dns.message.Message:
        nonlocal https_calls
        https_calls += 1
        assert address == "https://dns-a.example.test/dns-query"
        assert kwargs["bootstrap_address"] in _POLICY_A.servers
        client = kwargs.get("client")
        assert isinstance(client, httpx2.AsyncClient)
        seen_clients.append(id(client))
        return _synthetic_response(request)

    async with httpx.AsyncClient() as injected_http:
        monkeypatch.setattr(network_policy, "_TLS_STATE", threading.local())
        monkeypatch.setattr(ssl, "create_default_context", counting_create_ctx)
        monkeypatch.setattr(dns.asyncquery, "https", fake_https)
        with collection_scope(_POLICY_A):
            await resolver.resolve_tenant(
                "alpha.test",
                pool=resolver.SourcePool([DNSSource()]),
                client=injected_http,
                skip_ct=True,
            )
            await resolver.resolve_tenant(
                "alpha.test",
                pool=resolver.SourcePool([DNSSource()]),
                client=injected_http,
                skip_ct=True,
            )

    assert https_calls >= 200
    assert ssl_builds == 1
    assert len(set(seen_clients)) <= len(_POLICY_A.servers) * 2


@pytest.mark.asyncio
async def test_pooled_lookup_matches_unpooled_ledger_and_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_https(request: dns.message.Message, _address: str, **_kwargs: Any) -> dns.message.Message:
        return _synthetic_response(request)

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(_POLICY_A):
        with dns_base.dns_query_ledger() as pooled_ledger:
            pooled_info, _ = await resolver.resolve_tenant(
                "alpha.test",
                pool=resolver.SourcePool([DNSSource()]),
                skip_ct=True,
            )

        with dns_base.dns_query_ledger() as unpooled_ledger:
            unpooled_result = await DNSSource().lookup("alpha.test", skip_ct=True)

    assert pooled_ledger.outcomes == unpooled_ledger.outcomes
    unpooled_info = replace(
        merge_results([unpooled_result], "alpha.test"),
        resolved_at=pooled_info.resolved_at,
        resolution_vantage=pooled_info.resolution_vantage,
        resolution_policy_id=pooled_info.resolution_policy_id,
    )
    assert format_tenant_dict(pooled_info) == format_tenant_dict(unpooled_info)


@pytest.mark.asyncio
async def test_doh_goaway_replaces_stale_client_and_retries_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed_clients: list[int] = []
    built_clients: list[httpx2.AsyncClient] = []
    real_async_client = httpx2.AsyncClient

    def tracked_client(*args: Any, **kwargs: Any) -> httpx2.AsyncClient:
        client = real_async_client(*args, **kwargs)
        real_aclose = client.aclose

        async def wrapped_aclose() -> None:
            closed_clients.append(id(client))
            await real_aclose()

        monkeypatch.setattr(client, "aclose", wrapped_aclose)
        built_clients.append(client)
        return client

    calls = 0

    async def goaway_once(request: dns.message.Message, _address: str, **kwargs: Any) -> dns.message.Message:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx2.RemoteProtocolError("GOAWAY received")
        assert kwargs.get("client") is built_clients[-1]
        return _synthetic_response(request)

    monkeypatch.setattr(httpx2, "AsyncClient", tracked_client)
    monkeypatch.setattr(dns.asyncquery, "https", goaway_once)

    with collection_scope(_POLICY_A):
        async with shared_dns_transport():
            with dns_base.dns_query_ledger() as ledger:
                records = await dns_base.safe_resolve("alpha.test", "TXT")

    assert records == ["v=spf1 -all"]
    assert ledger.outcomes == [("alpha.test", "TXT", "answer")]
    assert len(built_clients) == 2
    assert id(built_clients[0]) in closed_clients
    assert id(built_clients[1]) in closed_clients


@pytest.mark.asyncio
async def test_cross_scope_policies_never_share_doh_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clients_by_url: dict[str, set[int]] = {}

    async def fake_https(request: dns.message.Message, address: str, **kwargs: Any) -> dns.message.Message:
        client = kwargs.get("client")
        assert isinstance(client, httpx2.AsyncClient)
        clients_by_url.setdefault(address, set()).add(id(client))
        return _synthetic_response(request)

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    async def run_one(policy: CollectionPolicy) -> None:
        with collection_scope(policy):
            async with shared_dns_transport():
                await asyncio.sleep(0)
                await dns_base.safe_resolve("alpha.test", "TXT")

    await asyncio.gather(run_one(_POLICY_A), run_one(_POLICY_B))
    a_ids = clients_by_url["https://dns-a.example.test/dns-query"]
    b_ids = clients_by_url["https://dns-b.example.test/dns-query"]
    assert a_ids
    assert b_ids
    assert a_ids.isdisjoint(b_ids)


@pytest.mark.asyncio
async def test_cancellation_closes_pooled_doh_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed = 0
    started = asyncio.Event()
    real_async_client = httpx2.AsyncClient

    def tracked_client(*args: Any, **kwargs: Any) -> httpx2.AsyncClient:
        client = real_async_client(*args, **kwargs)
        real_aclose = client.aclose

        async def wrapped_aclose() -> None:
            nonlocal closed
            closed += 1
            await real_aclose()

        monkeypatch.setattr(client, "aclose", wrapped_aclose)
        return client

    async def slow_https(_request: dns.message.Message, _address: str, **_kwargs: Any) -> dns.message.Message:
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    monkeypatch.setattr(httpx2, "AsyncClient", tracked_client)
    monkeypatch.setattr(dns.asyncquery, "https", slow_https)

    async def run_lookup() -> None:
        with collection_scope(_POLICY_A):
            async with shared_dns_transport():
                await dns_base.safe_resolve("alpha.test", "TXT")

    task = asyncio.create_task(run_lookup())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert closed == 1


@pytest.mark.asyncio
async def test_dot_nameserver_reuses_cached_dot_ssl_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_contexts: list[int] = []
    tls_mock = AsyncMock()

    async def fake_tls(request: dns.message.Message, where: str, **kwargs: Any) -> dns.message.Message:
        assert where in _DOT_POLICY.servers
        ctx = kwargs.get("ssl_context")
        assert isinstance(ctx, ssl.SSLContext)
        seen_contexts.append(id(ctx))
        return _synthetic_response(request)

    tls_mock.side_effect = fake_tls
    monkeypatch.setattr(dns.asyncquery, "tls", tls_mock)

    with collection_scope(_DOT_POLICY):
        await dns_base.safe_resolve("alpha.test", "TXT")
        await dns_base.safe_resolve("_dmarc.alpha.test", "TXT")

    assert len(seen_contexts) == 2
    assert len(set(seen_contexts)) == 1
