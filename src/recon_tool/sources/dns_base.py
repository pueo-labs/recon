"""DNS resolution primitives and the detection-context accumulator.

Extracted from ``sources/dns.py`` (docs/roadmap.md god-file track). Holds the
shared async resolver, the leak-guarded ``safe_resolve``, and the mutable
``DetectionCtx`` every sub-detector threads through. A leaf below the detectors:
it imports the static helpers from ``dns_tables`` and is imported by ``dns.py``
and the per-channel detector modules, never the reverse. ``safe_resolve`` /
``get_resolver`` are the seams tests monkeypatch (on this module).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
from collections.abc import Callable, Coroutine, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Literal, cast

import dns.asyncresolver
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rdtypes.ANY.SOA
import dns.resolver
from dns.rdtypes.txtbase import TXTBase

from recon_tool.fingerprints import get_m365_slugs as _get_m365_slugs
from recon_tool.fingerprints import load_fingerprints
from recon_tool.models import (
    CertSummary,
    ChainMotifObservation,
    DnsCatalogSummary,
    EvidenceRecord,
    InfrastructureClusterReport,
    SurfaceAttribution,
    UnclassifiedCnameChain,
    UnclassifiedDnsObservation,
)
from recon_tool.network_policy import HOST_RESOLVER, current_policy, selected_resolver
from recon_tool.sources.dns_tables import (
    is_public_dns_name,
    is_public_ptr_canonical_name,
    parse_rdata,
)
from recon_tool.validator import strip_control_chars

logger = logging.getLogger("recon")


# Per-query timeout in seconds. Prevents a single slow/hanging DNS server
# from stalling the entire detection chain. Each safe_resolve call gets
# this as the `lifetime` parameter - total wall-clock time for the query
# including retries across all configured nameservers.
DNS_QUERY_TIMEOUT = 5.0

# Opt-in diagnostics remain bounded even with a hostile custom resolver.
_MAX_CATALOG_OBSERVATIONS_PER_TYPE = 512
_MAX_CATALOG_VALUE_LENGTH = 4096


def get_resolver() -> dns.asyncresolver.Resolver:
    """Return the async resolver instance. Overridable for testing."""
    return selected_resolver(_default_resolver)


# Default async resolver instance - reused across queries within a lookup
# and across concurrent lookups. This is safe to share: the resolver is
# constructed with no answer cache (dnspython defaults cache=None), so
# concurrent resolve() calls from many asyncio tasks share no mutable
# answer state. The only shared mutable field is the nameserver-rotation
# index, whose races are benign (they only affect which configured
# nameserver a query picks). A per-lookup resolver would add construction
# cost on the hot path without a correctness benefit.
_default_resolver = HOST_RESOLVER

# Response class of one DNS query as the resolver adapter observed it.
# ``answer`` and ``no_answer`` are NOERROR responses (with and without records
# of the queried type), ``nxdomain`` is a clean name-error response, and
# ``unavailable`` is a timeout, no usable nameserver, or other transport or
# resolver failure that produced no observation at all.
DnsQueryOutcome = Literal["answer", "no_answer", "nxdomain", "unavailable"]
_CLEAN_OUTCOMES: frozenset[str] = frozenset({"answer", "no_answer", "nxdomain"})

DnsUnavailableReason = Literal[
    "no_reachable_authority",
    "network_error",
    "dnssec_bogus",
    "dnssec_indeterminate",
    "signature_expired",
    "stale_answer",
    "servfail",
    "refused",
    "timeout",
]
DNS_UNAVAILABLE_REASONS: frozenset[str] = frozenset(
    {
        "no_reachable_authority",
        "network_error",
        "dnssec_bogus",
        "dnssec_indeterminate",
        "signature_expired",
        "stale_answer",
        "servfail",
        "refused",
        "timeout",
    }
)

_EDE_UNAVAILABLE_REASON: dict[int, DnsUnavailableReason] = {
    5: "dnssec_indeterminate",
    6: "dnssec_bogus",
    7: "signature_expired",
    22: "no_reachable_authority",
    23: "network_error",
}
_STALE_EDE_CODES = frozenset({3, 19})
_RCODE_UNAVAILABLE_REASON: dict[int, DnsUnavailableReason] = {
    int(dns.rcode.SERVFAIL): "servfail",
    int(dns.rcode.REFUSED): "refused",
}


@dataclass(frozen=True, slots=True)
class DnsQueryMetadata:
    """Bounded protocol metadata for one DNS query (never record values or EDE text)."""

    rcode: int | None = None
    ede_codes: tuple[int, ...] = ()
    ad: bool | None = None
    stale: bool = False
    minimum_ttl: int | None = None
    unavailable_reason: DnsUnavailableReason | None = None


def _caller_safe_ad_trusted() -> bool:
    """Return True only when the active view is a TLS-authenticated caller-safe resolver."""
    policy = current_policy()
    return policy.mode == "caller-safe" and policy.available


def _extract_ede_codes(messages: Sequence[dns.message.Message]) -> tuple[int, ...]:
    codes: list[int] = []
    for msg in messages:
        for opt in cast("Sequence[object]", cast("Any", msg).options):
            if isinstance(opt, dns.edns.EDEOption):
                codes.append(int(opt.code))
            elif (
                isinstance(opt, dns.edns.GenericOption) and opt.otype == dns.edns.OptionType.EDE and len(opt.data) >= 2
            ):
                codes.append(int.from_bytes(opt.data[:2], "big"))
    return tuple(dict.fromkeys(codes))


def _soa_minimum_ttl(messages: Sequence[dns.message.Message]) -> int | None:
    soa_ttls: list[int] = []
    cname_ttls: list[int] = []
    for msg in messages:
        for rrset in msg.authority:
            if rrset.rdtype == dns.rdatatype.SOA:
                for rdata in cast("Sequence[object]", rrset):
                    if isinstance(rdata, dns.rdtypes.ANY.SOA.SOA):
                        soa_ttls.append(min(int(rrset.ttl), int(rdata.minimum)))
        for rrset in msg.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                cname_ttls.append(int(rrset.ttl))
    if not soa_ttls:
        return None
    return min(soa_ttls + cname_ttls)


def _message_ad(messages: Sequence[dns.message.Message], *, trusted_ad: bool) -> bool | None:
    if not trusted_ad or not messages:
        return None
    return all(bool(int(msg.flags) & int(dns.flags.AD)) for msg in messages)


def _map_unavailable_reason(
    ede_codes: tuple[int, ...], rcode: int | None, *, is_timeout: bool
) -> DnsUnavailableReason | None:
    for code in ede_codes:
        mapped = _EDE_UNAVAILABLE_REASON.get(code)
        if mapped is not None:
            return mapped
    if any(code in _STALE_EDE_CODES for code in ede_codes):
        return "stale_answer"
    if rcode is not None:
        mapped_rcode = _RCODE_UNAVAILABLE_REASON.get(rcode)
        if mapped_rcode is not None:
            return mapped_rcode
    if is_timeout:
        return "timeout"
    return None


def _metadata_from_answer(answers: object) -> DnsQueryMetadata:
    if not isinstance(answers, dns.resolver.Answer):
        return DnsQueryMetadata()
    trusted_ad = _caller_safe_ad_trusted()
    msg_obj = cast("object", answers.response)
    messages: tuple[dns.message.Message, ...] = (msg_obj,) if isinstance(msg_obj, dns.message.Message) else ()
    chaining = cast("object", answers.chaining_result)
    minimum_ttl = int(chaining.minimum_ttl) if isinstance(chaining, dns.message.ChainingResult) else None
    ede_codes = _extract_ede_codes(messages)
    rcode = int(messages[0].rcode()) if messages else None
    return DnsQueryMetadata(
        rcode=rcode,
        ede_codes=ede_codes,
        ad=_message_ad(messages, trusted_ad=trusted_ad),
        stale=any(code in _STALE_EDE_CODES for code in ede_codes),
        minimum_ttl=minimum_ttl,
    )


def _extract_negative_messages(exc: dns.exception.DNSException) -> tuple[dns.message.Message, ...]:
    kwargs = cast("Mapping[str, object]", cast("Any", exc).kwargs)
    if isinstance(exc, dns.resolver.NoAnswer):
        resp = kwargs.get("response")
        return (resp,) if isinstance(resp, dns.message.Message) else ()
    raw_responses = kwargs.get("responses")
    if isinstance(raw_responses, Mapping):
        typed_map = cast("Mapping[object, object]", raw_responses)
        return tuple(msg for msg in typed_map.values() if isinstance(msg, dns.message.Message))
    return ()


def _metadata_from_negative(exc: dns.exception.DNSException) -> DnsQueryMetadata:
    messages = _extract_negative_messages(exc)
    if not messages:
        return DnsQueryMetadata()
    trusted_ad = _caller_safe_ad_trusted()
    ede_codes = _extract_ede_codes(messages)
    return DnsQueryMetadata(
        rcode=int(messages[-1].rcode()),
        ede_codes=ede_codes,
        ad=_message_ad(messages, trusted_ad=trusted_ad),
        stale=any(code in _STALE_EDE_CODES for code in ede_codes),
        minimum_ttl=_soa_minimum_ttl(messages),
    )


def _extract_error_messages(exc: dns.resolver.NoNameservers) -> tuple[dns.message.Message, ...]:
    kwargs = cast("Mapping[str, object]", cast("Any", exc).kwargs)
    raw_errors = kwargs.get("errors")
    if not isinstance(raw_errors, Sequence) or isinstance(raw_errors, (str, bytes)):
        return ()
    found: list[dns.message.Message] = []
    for entry in cast("Sequence[object]", raw_errors):
        if isinstance(entry, Sequence) and not isinstance(entry, (str, bytes)):
            for elem in cast("Sequence[object]", entry):
                if isinstance(elem, dns.message.Message):
                    found.append(elem)
    return tuple(found)


def _metadata_from_unavailable(exc: BaseException, *, is_timeout: bool = False) -> DnsQueryMetadata:
    messages: tuple[dns.message.Message, ...] = (
        _extract_error_messages(exc) if isinstance(exc, dns.resolver.NoNameservers) else ()
    )
    ede_codes = _extract_ede_codes(messages)
    rcode = int(messages[-1].rcode()) if messages else None
    reason = _map_unavailable_reason(ede_codes, rcode, is_timeout=is_timeout)
    return DnsQueryMetadata(
        rcode=rcode,
        ede_codes=ede_codes,
        ad=_message_ad(messages, trusted_ad=_caller_safe_ad_trusted()),
        stale=any(code in _STALE_EDE_CODES for code in ede_codes),
        unavailable_reason=reason,
    )


@dataclass(frozen=True, slots=True)
class BoundedGatherSpec:
    """Parameters for deadline-bounded DNS detector orchestration."""

    domain: str
    ctx: DetectionCtx
    soft_deadline_at: float
    isolate_fn: Callable[..., Coroutine[Any, Any, None]]
    ct_detector: Callable[[DetectionCtx, str], Any] | None = None


async def gather_detectors_bounded(detectors: list[tuple[str, Any]], spec: BoundedGatherSpec) -> None:
    """Run non-CT detectors alongside an isolated CT task within a soft deadline."""
    import time

    cut_event = asyncio.Event()
    named_tasks = [
        (name, asyncio.create_task(spec.isolate_fn(name, coro, spec.ctx, spec.domain))) for name, coro in detectors
    ]
    ct_ctx: DetectionCtx | None = None
    ct_task: asyncio.Task[None] | None = None
    if spec.ct_detector is not None:
        ct_ctx = DetectionCtx()
        ct_ctx.active_probes = spec.ctx.active_probes
        ct_coro = spec.ct_detector(ct_ctx, spec.domain)

        async def _run_isolated_ct() -> None:
            from recon_tool.http import detach_shared_http_transport
            from recon_tool.network_policy import detach_shared_dns_transport

            detach_shared_http_transport()
            detach_shared_dns_transport()
            await asyncio.wait_for(
                spec.isolate_fn("cert_intel", ct_coro, ct_ctx, spec.domain, cut_event),
                timeout=120.0,
            )

        ct_task = asyncio.create_task(_run_isolated_ct())

    wait_list = [task for _, task in named_tasks] + ([ct_task] if ct_task is not None else [])
    # Leave headroom before the caller's outer soft_deadline_at so DNSSource can
    # finish cleanup/surface steps and return finished non-CT channels cleanly.
    budget = max(0.05, spec.soft_deadline_at - time.monotonic() - 0.35)
    try:
        done, pending = await asyncio.wait(wait_list, timeout=budget)
    except BaseException:
        cut_event.set()
        unfinished = [task for task in wait_list if not task.done()]
        for task in unfinished:
            task.cancel()
        if unfinished:
            await asyncio.gather(*unfinished, return_exceptions=True)
        raise
    if pending:
        cut_event.set()
        for name, task in named_tasks:
            if task in pending:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                spec.ctx.degraded_sources.add(f"detector:{name}")
    if ct_task is not None and ct_ctx is not None:
        if ct_task in done and not ct_task.cancelled() and ct_task.exception() is None:
            spec.ctx.merge_ct_context(ct_ctx)
        else:
            if not ct_task.done():
                track_detached_ct_task(ct_task)
            spec.ctx.degraded_sources.update(("detector:cert_intel", "crt.sh"))
            spec.ctx.ct_attempt_outcome = "live_other_failure"


def _normalize_dns_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


@dataclass
class DnsQueryLedger:
    """Typed, query-scoped response classes retained for one DNS source lookup.

    ``safe_resolve`` returns an empty list for NXDOMAIN, NoAnswer, and
    transport failure alike, which is the right shape for detectors but loses
    the distinction the collection status needs. The ledger keeps that
    distinction per ``(name, rdtype)`` so the DNS source can tell "the resolver
    answered and the records were empty" from "no query received a usable
    response", and can report an NXDOMAIN observed for the queried name
    itself. It records response classes only, never record data.
    """

    outcomes: list[tuple[str, str, DnsQueryOutcome]] = field(default_factory=list[tuple[str, str, DnsQueryOutcome]])
    metadata: list[tuple[str, str, DnsQueryOutcome, DnsQueryMetadata]] = field(
        default_factory=list[tuple[str, str, DnsQueryOutcome, DnsQueryMetadata]]
    )

    def record(
        self,
        name: str,
        rdtype: str,
        outcome: DnsQueryOutcome,
        *,
        metadata: DnsQueryMetadata | None = None,
    ) -> None:
        """Append one query outcome and its protocol metadata."""
        norm_name = _normalize_dns_name(name)
        norm_type = rdtype.upper()
        meta = metadata if metadata is not None else DnsQueryMetadata()
        self.outcomes.append((norm_name, norm_type, outcome))
        self.metadata.append((norm_name, norm_type, outcome, meta))

    @property
    def attempted(self) -> int:
        """Number of recorded queries."""
        return len(self.outcomes)

    @property
    def clean_responses(self) -> int:
        """Number of queries that received a usable resolver response."""
        return sum(1 for _, _, outcome in self.outcomes if outcome in _CLEAN_OUTCOMES)

    @property
    def all_unavailable(self) -> bool:
        """True when at least one query ran and none received a usable response."""
        return self.attempted > 0 and self.clean_responses == 0

    def unavailable_reasons(self) -> tuple[DnsUnavailableReason, ...]:
        """Return deduplicated, sorted typed unavailable reasons observed in this lookup."""
        reasons: set[DnsUnavailableReason] = set()
        for _, _, outcome, meta in self.metadata:
            if outcome == "unavailable" and meta.unavailable_reason is not None:
                reasons.add(meta.unavailable_reason)
        return tuple(sorted(reasons))

    def has_stale_answers(self) -> bool:
        """Return True if any recorded response carried an EDE stale marker (3 or 19)."""
        return any(meta.stale for _, _, _, meta in self.metadata)

    def record_type_min_ttls(self, domain: str) -> tuple[tuple[str, int], ...]:
        """Return sorted minimum TTLs by normalized channel key across clean queries."""
        target = _normalize_dns_name(domain)
        dmarc_owner = f"_dmarc.{target}"
        mta_sts_owner = f"_mta-sts.{target}"
        ttls: dict[str, int] = {}
        for owner, rdtype, outcome, meta in self.metadata:
            if outcome not in _CLEAN_OUTCOMES or meta.minimum_ttl is None or meta.minimum_ttl < 0:
                continue
            channel: str | None = None
            if owner == target and rdtype in {"TXT", "MX", "NS", "CNAME", "A"}:
                channel = rdtype
            elif owner == dmarc_owner and rdtype == "TXT":
                channel = "DMARC"
            elif owner == mta_sts_owner and rdtype == "TXT":
                channel = "MTA_STS"
            if channel is None:
                continue
            prev = ttls.get(channel)
            ttls[channel] = meta.minimum_ttl if prev is None else min(prev, meta.minimum_ttl)
        return tuple(sorted(ttls.items()))

    def name_status(self, name: str) -> Literal["nxdomain"] | None:
        """Return ``"nxdomain"`` when every clean response for ``name`` was NXDOMAIN.

        A NOERROR response (with or without records) for the same name wins:
        the name exists at that resolver, so mixed results are not reported as
        nonexistence. Transport failures for the name neither establish nor
        contradict the observation.
        """
        target = _normalize_dns_name(name)
        clean = [outcome for owner, _, outcome in self.outcomes if owner == target and outcome in _CLEAN_OUTCOMES]
        if clean and all(outcome == "nxdomain" for outcome in clean):
            return "nxdomain"
        return None

    def authenticated_empty(self, name: str) -> Literal["nxdomain", "no_answer"] | None:
        """Return authenticated empty class for ``name`` when caller-safe AD backs every probe.

        Stays fail-closed (`None`) when any query for ``name`` returned an
        answer, failed as unavailable, mixed NXDOMAIN with NOERROR, or lacked a
        caller-safe ``AD=True`` bit.
        """
        target = _normalize_dns_name(name)
        entries = [(outcome, meta) for owner, _, outcome, meta in self.metadata if owner == target]
        if not entries or any(outcome in {"answer", "unavailable"} for outcome, _ in entries):
            return None
        if not all(meta.ad is True for _, meta in entries):
            return None
        classes = {outcome for outcome, _ in entries}
        if classes == {"nxdomain"}:
            return "nxdomain"
        if classes == {"no_answer"}:
            return "no_answer"
        return None


_ACTIVE_LEDGER: contextvars.ContextVar[DnsQueryLedger | None] = contextvars.ContextVar(
    "recon_dns_query_ledger", default=None
)


@contextmanager
def dns_query_ledger() -> Generator[DnsQueryLedger]:
    """Record every ``safe_resolve`` outcome in the current task tree.

    Tasks created inside the block (``asyncio.gather``) inherit the context and
    therefore share the same ledger object. The previous ledger is restored on
    exit so nested or sequential lookups do not mix their observations.
    """
    ledger = DnsQueryLedger()
    token = _ACTIVE_LEDGER.set(ledger)
    try:
        yield ledger
    finally:
        _ACTIVE_LEDGER.reset(token)


def _record_outcome(
    domain: str,
    rdtype: str,
    outcome: DnsQueryOutcome,
    *,
    metadata: DnsQueryMetadata | None = None,
) -> None:
    ledger = _ACTIVE_LEDGER.get()
    if ledger is not None:
        ledger.record(domain, rdtype, outcome, metadata=metadata)


# Query types that are exempt from the canonical-name leak guard below.
# A CNAME query returns the immediate record without the recursive
# resolver chasing further (the CNAME walker validates that target itself).
_CANONICAL_GUARD_SKIP_RDTYPES = frozenset({"CNAME"})


async def safe_resolve(
    domain: str,
    rdtype: str,
    timeout: float = DNS_QUERY_TIMEOUT,
    *,
    degraded_sources: set[str] | None = None,
    degraded_name: str | None = None,
) -> list[str]:
    """Resolve DNS records asynchronously, returning empty list on any error.

    Uses dns.asyncresolver for non-blocking DNS queries, allowing multiple
    queries to run concurrently via asyncio.gather.

    **Canonical-suffix guard.** For every query type other than CNAME
    and PTR, the answer is discarded when the recursive resolver chased
    a CNAME to a non-public canonical name (a ``.corp`` / ``.internal``
    / ``.local`` / IP-literal / other private-suffix target). recon
    queries many subdomains of a domain whose DNS the looked-up party
    controls (DKIM selectors, SRV records, IdP and Exchange probe
    prefixes), and any non-CNAME query on such a name makes the
    operator's resolver chase a CNAME server-side before recon sees
    anything. The guard discards those known private-suffix canonical
    answers, but cannot identify a public-looking name's split-horizon
    content or prevent a server-side query. Lower-trust MCP collection
    therefore also binds a caller-safe resolver view through get_resolver.
    Trusted operator collection keeps its existing resolver semantics.
    See docs/security-audit-resolutions.md.

    Inside ``dns_query_ledger()`` every call also records its response class
    (answer, NoAnswer, NXDOMAIN, or unavailable), so callers can separate an
    observed empty answer from a failed query after the fact.

    Args:
        domain: The domain name to query.
        rdtype: DNS record type (TXT, MX, CNAME, etc.).
        timeout: Max wall-clock seconds for this query (default: DNS_QUERY_TIMEOUT).
        degraded_sources: Optional collection-status accumulator. When supplied
            with ``degraded_name``, transient resolver failures add that name so
            callers can distinguish an unobserved record set from an observed
            empty one.
        degraded_name: Stable observation-channel name recorded on a transient
            resolver failure. Ignored when ``degraded_sources`` is ``None``.
    """
    from recon_tool.collection_limits import admit_dns_query

    admit_dns_query()
    try:
        resolver = get_resolver()
        answers = await resolver.resolve(domain, rdtype, lifetime=timeout)
        if rdtype not in _CANONICAL_GUARD_SKIP_RDTYPES:
            queried = domain.strip().rstrip(".").lower()
            canonical = str(answers.canonical_name).rstrip(".").lower()  # pyright: ignore[reportGeneralTypeIssues]
            if canonical != queried:
                guard_ok = is_public_ptr_canonical_name(canonical) if rdtype == "PTR" else is_public_dns_name(canonical)
                if not guard_ok:
                    logger.debug(
                        "DNS %s answer for %s discarded: resolver chased CNAME to non-public canonical %s",
                        rdtype,
                        domain,
                        canonical,
                    )
                    # Still a NOERROR response: the name resolved, and only
                    # its private canonical target is withheld.
                    _record_outcome(domain, rdtype, "answer", metadata=_metadata_from_answer(answers))
                    return []
        records = [
            b"".join(rdata.strings).decode("utf-8", errors="replace")
            if isinstance(rdata, TXTBase)
            else parse_rdata(rdata.to_text())
            for rdata in answers  # pyright: ignore[reportGeneralTypeIssues]
        ]
        _record_outcome(domain, rdtype, "answer", metadata=_metadata_from_answer(answers))
        return records
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        _record_outcome(
            domain,
            rdtype,
            "nxdomain" if isinstance(exc, dns.resolver.NXDOMAIN) else "no_answer",
            metadata=_metadata_from_negative(exc),
        )
        return []
    except dns.resolver.NoNameservers as exc:
        _record_outcome(domain, rdtype, "unavailable", metadata=_metadata_from_unavailable(exc))
        if degraded_sources is not None and degraded_name is not None:
            degraded_sources.add(degraded_name)
        logger.debug("DNS %s lookup had no usable nameserver for %s", rdtype, domain)
        return []
    except dns.exception.Timeout as exc:
        _record_outcome(domain, rdtype, "unavailable", metadata=_metadata_from_unavailable(exc, is_timeout=True))
        if degraded_sources is not None and degraded_name is not None:
            degraded_sources.add(degraded_name)
        logger.debug("DNS %s lookup timed out for %s (%.1fs)", rdtype, domain, timeout)
        return []
    except Exception as exc:
        _record_outcome(domain, rdtype, "unavailable", metadata=_metadata_from_unavailable(exc))
        if degraded_sources is not None and degraded_name is not None:
            degraded_sources.add(degraded_name)
        logger.debug("DNS %s lookup failed for %s: %s", rdtype, domain, exc)
        return []


_DETACHED_CT_TASKS: set[asyncio.Task[None]] = set()


def track_detached_ct_task(task: asyncio.Task[None]) -> None:
    """Retain a background CT task after a soft deadline without leaking exceptions."""
    _DETACHED_CT_TASKS.add(task)

    def _cleanup(finished: asyncio.Task[None]) -> None:
        _DETACHED_CT_TASKS.discard(finished)
        if not finished.cancelled():
            with contextlib.suppress(Exception):
                finished.exception()

    task.add_done_callback(_cleanup)


class DetectionCtx:
    """Mutable accumulator for service detection results.

    Uses __slots__ for minor memory/speed benefit since we create one per lookup.
    Not a dataclass because we need the custom add() method with the m365 side-effect,
    and the fields are mutated freely by the sub-detectors (frozen=False would work
    but __slots__ is simpler for a private internal class).

    THREAD SAFETY: This class is NOT thread-safe. All sub-detectors MUST run on
    the same event loop (asyncio.gather), not in separate threads. Do NOT wrap
    sub-detectors in asyncio.to_thread() or use thread-based executors - the
    shared mutable state will race. If threading is ever needed, replace this
    with a lock-protected accumulator or per-detector return values.
    """

    __slots__ = (
        "_catalog_observations",
        "_catalog_opportunities",
        "_catalog_truncated",
        "_m365_slugs",
        "_matched_fp_detections",
        "active_probes",
        "bimi_identity",
        "cert_summary",
        "chain_motifs",
        "ct_attempt_outcome",
        "ct_cache_age_days",
        "ct_provider_used",
        "ct_related_domains",
        "ct_subdomain_count",
        "degraded_sources",
        "dmarc_np",
        "dmarc_pct",
        "dmarc_policy",
        "dmarc_testing",
        "evidence",
        "infrastructure_clusters",
        "m365",
        "mta_sts_mode",
        "raw_dns_records",
        "related_domains",
        "services",
        "site_verification_tokens",
        "slugs",
        "spf_include_count",
        "surface_attributions",
        "unclassified_cname_chains",
    )

    def __init__(self) -> None:
        self.services: set[str] = set()
        self.slugs: set[str] = set()
        self.m365: bool = False
        # Opt-in direct probes to target-controlled hosts (here: the BIMI VMC
        # fetch). False keeps the DNS source passive; set by DNSSource.lookup
        # from the active_probes kwarg.
        self.active_probes: bool = False
        self.dmarc_policy: str | None = None
        self.dmarc_testing: bool = False
        self.dmarc_np: str | None = None
        self.spf_include_count: int = 0
        self._m365_slugs: frozenset[str] = _get_m365_slugs()
        self.related_domains: set[str] = set()
        self.degraded_sources: set[str] = set()
        self.cert_summary: CertSummary | None = None
        self.evidence: list[EvidenceRecord] = []
        self.bimi_identity: Any = None  # BIMIIdentity | None
        self.site_verification_tokens: set[str] = set()
        self.mta_sts_mode: str | None = None
        # Tracks (slug, detection_type, pattern) for each matched fingerprint
        # detection rule. Used by enforce_match_mode_all() to verify that
        # fingerprints with match_mode: all had ALL their detections match.
        self._matched_fp_detections: set[tuple[str, str, str]] = set()
        # Unique (type, owner, value) observations with an OR-ed classified
        # state. Several rules may query the same owner, so a later match must
        # remove an earlier false gap for the same value.
        self._catalog_observations: dict[tuple[str, str, str], bool] = {}
        self._catalog_opportunities: dict[str, int] = {}
        self._catalog_truncated: set[str] = set()
        self.dmarc_pct: int | None = None
        self.raw_dns_records: dict[str, list[str]] = {}
        # R4: which CT provider actually contributed subdomains,
        # and how many came back. Surfaced in the panel bottom Note so
        # users can distinguish "crt.sh unavailable" from "certspotter
        # pagination returned 87 entries". None until a provider succeeds.
        self.ct_provider_used: str | None = None
        self.ct_subdomain_count: int = 0
        # Preserve exact CT ownership separately from the mixed-source related
        # inventory. A later CNAME failure must not erase successful CT names.
        self.ct_related_domains: set[str] = set()
        # CT cache age in days when cached data used as fallback
        self.ct_cache_age_days: int | None = None
        # Per-record CT attempt outcome. See ``TenantInfo.ct_attempt_outcome``
        # for the enum values. None when CT enumeration was not attempted
        # for this lookup (e.g. ``--no-ct``); set by ``_detect_cert_intel``.
        self.ct_attempt_outcome: str | None = None
        # Per-subdomain attributions from CNAME-chain classification.
        # Populated after the main detector gather, since classification
        # depends on related_domains being collected first.
        self.surface_attributions: list[SurfaceAttribution] = []
        # CNAME chains resolved during surface classification that
        # didn't match any cname_target rule. Always captured; surfaced
        # only when --include-unclassified is set. Feeds fingerprint-
        # discovery tooling. Wildcard echoes are filtered before this list
        # is populated.
        self.unclassified_cname_chains: list[UnclassifiedCnameChain] = []
        # Motif observations from data/motifs.yaml. Each entry
        # records a CDN/origin shape that fired on a related subdomain's
        # CNAME chain - never an ownership claim.
        self.chain_motifs: list[ChainMotifObservation] = []
        # CT co-occurrence community detection report. Built from
        # the same cert entries that produce cert_summary; surfaced as
        # the top-level ``infrastructure_clusters`` JSON field. None
        # until a CT provider returns data.
        self.infrastructure_clusters: InfrastructureClusterReport | None = None

    def record_catalog_query(self, record_type: str, count: int = 1) -> None:
        """Record bounded query opportunities for one catalog path."""
        self._catalog_opportunities.setdefault(record_type, 0)
        if count > 0:
            self._catalog_opportunities[record_type] = self._catalog_opportunities.get(record_type, 0) + count

    def record_catalog_observation(
        self,
        record_type: str,
        owner: str,
        value: str,
        *,
        classified: bool,
    ) -> None:
        """Record one unique observed value without affecting detection output."""
        normalized_owner = strip_control_chars(owner).strip()[:253] or "@"
        normalized_value = strip_control_chars(value).strip()[:_MAX_CATALOG_VALUE_LENGTH]
        if not normalized_value:
            return
        key = (record_type, normalized_owner, normalized_value)
        existing = self._catalog_observations.get(key)
        if existing is not None:
            self._catalog_observations[key] = existing or classified
            return
        type_count = sum(1 for observed_type, _, _ in self._catalog_observations if observed_type == record_type)
        if type_count >= _MAX_CATALOG_OBSERVATIONS_PER_TYPE:
            self._catalog_truncated.add(record_type)
            return
        self._catalog_observations[key] = classified

    def catalog_summaries(self) -> tuple[DnsCatalogSummary, ...]:
        """Materialize deterministic count-only summaries for serialization."""
        record_types = set(self._catalog_opportunities)
        record_types.update(record_type for record_type, _, _ in self._catalog_observations)
        summaries: list[DnsCatalogSummary] = []
        for record_type in sorted(record_types):
            states = [
                classified
                for (observed_type, _, _), classified in self._catalog_observations.items()
                if observed_type == record_type
            ]
            summaries.append(
                DnsCatalogSummary(
                    record_type=record_type,
                    opportunity_count=self._catalog_opportunities.get(record_type, 0),
                    observed_count=len(states),
                    classified_count=sum(states),
                    truncated=record_type in self._catalog_truncated,
                )
            )
        return tuple(summaries)

    def unclassified_dns_observations(self) -> tuple[UnclassifiedDnsObservation, ...]:
        """Materialize deterministic unmatched values for the private gap loop."""
        return tuple(
            UnclassifiedDnsObservation(record_type=record_type, owner=owner, value=value)
            for (record_type, owner, value), classified in sorted(self._catalog_observations.items())
            if not classified
        )

    def add(self, svc_name: str, slug: str | None = None, source_type: str = "", raw_value: str = "") -> None:
        """Register a detected service, optionally with its slug and evidence.

        M365 detection is based on the slug (stable identifier) rather than
        the display name, so renaming a fingerprint won't break detection.
        When source_type and raw_value are provided, an EvidenceRecord is
        created and appended to self.evidence for traceability.
        """
        self.services.add(svc_name)
        if slug:
            self.slugs.add(slug)
            if slug in self._m365_slugs:
                self.m365 = True
            if source_type and raw_value:
                self.evidence.append(
                    EvidenceRecord(
                        source_type=source_type,
                        raw_value=raw_value,
                        rule_name=svc_name,
                        slug=slug,
                    )
                )

    def record_fp_match(self, slug: str, det_type: str, pattern: str) -> None:
        """Record that a specific fingerprint detection rule matched.

        Used by enforce_match_mode_all() to verify that fingerprints with
        match_mode: all had every detection rule produce a match.
        """
        self._matched_fp_detections.add((slug, det_type, pattern))

    def enforce_match_mode_all(self) -> None:
        """Post-process detections: remove partial matches for match_mode: all fingerprints.

        For fingerprints with match_mode: all, every detection rule must have
        produced a match. If any detection rule within such a fingerprint did
        NOT match, we remove the fingerprint's slug and service name from the
        accumulated results.

        Fingerprints with match_mode: any (the default) are unaffected.
        """
        all_fps = [fp for fp in load_fingerprints() if fp.match_mode == "all"]
        if not all_fps:
            return

        for fp in all_fps:
            # Check if ALL detection rules for this fingerprint matched
            all_matched = all((fp.slug, det.type, det.pattern) in self._matched_fp_detections for det in fp.detections)
            if all_matched:
                # All detections matched - keep the fingerprint's results
                continue

            # Partial match - remove this fingerprint's contributions.
            slug = fp.slug
            name = fp.name

            # Remove service name
            self.services.discard(name)

            # Check if another fingerprint shares this slug and was fully matched
            other_has_slug = False
            for other_fp in load_fingerprints():
                if other_fp is fp or other_fp.slug != slug:
                    continue
                if other_fp.match_mode == "any":
                    # match_mode: any - any single detection match is enough
                    if any(
                        (other_fp.slug, det.type, det.pattern) in self._matched_fp_detections
                        for det in other_fp.detections
                    ):
                        other_has_slug = True
                        break
                else:
                    # match_mode: all - all detections must match
                    if all(
                        (other_fp.slug, det.type, det.pattern) in self._matched_fp_detections
                        for det in other_fp.detections
                    ):
                        other_has_slug = True
                        break

            if not other_has_slug:
                self.slugs.discard(slug)
                # Also remove evidence records for this slug
                self.evidence = [e for e in self.evidence if e.slug != slug]
                # Re-check m365 flag if this slug was an m365 slug
                if slug in self._m365_slugs:
                    self.m365 = any(s in self._m365_slugs for s in self.slugs)

    def merge_ct_context(self, ct_ctx: DetectionCtx) -> None:
        """Merge CT sub-detector results isolated from the main lookup context."""
        self.cert_summary = ct_ctx.cert_summary
        self.ct_provider_used = ct_ctx.ct_provider_used
        self.ct_subdomain_count = ct_ctx.ct_subdomain_count
        self.ct_cache_age_days = ct_ctx.ct_cache_age_days
        self.ct_attempt_outcome = ct_ctx.ct_attempt_outcome
        self.infrastructure_clusters = ct_ctx.infrastructure_clusters
        self.ct_related_domains.update(ct_ctx.ct_related_domains)
        self.related_domains.update(ct_ctx.related_domains)
        self.services.update(ct_ctx.services)
        self.slugs.update(ct_ctx.slugs)
        self.evidence.extend(ct_ctx.evidence)
        self.degraded_sources.update(ct_ctx.degraded_sources)
        self._matched_fp_detections.update(ct_ctx._matched_fp_detections)
        if ct_ctx.m365:
            self.m365 = True
