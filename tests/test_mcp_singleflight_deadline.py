"""Tests for MCP single-flight sharing and bounded soft deadlines (#510, #509)."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Generator
from typing import Any, cast

import dns.asyncquery
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from recon_tool import collection_progress, resolver
from recon_tool.mcp_client.sdk_compat import ToolContext, ToolError
from recon_tool.models import ConfidenceLevel, EvidenceRecord, ReconLookupError, SourceResult, TenantInfo
from recon_tool.network_policy import CollectionPolicy
from recon_tool.server import app, graph, lookup, posture, review, runtime
from recon_tool.sources import dns as dns_module
from recon_tool.sources import dns_infra
from recon_tool.sources.cert_providers import CertSpotterProvider, CrtshProvider
from recon_tool.sources.dns import DNSSource

_SAFE_POLICY = CollectionPolicy("caller-safe", ("1.1.1.1", "1.0.0.1"), "cloudflare-dns.com")


def _sample_info(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
    info = TenantInfo(
        tenant_id=None,
        queried_domain=domain,
        default_domain=domain,
        display_name="Synthetic Test Ltd",
        confidence=ConfidenceLevel.MEDIUM,
        services=("SPF strict (-all)",),
        slugs=("spf-strict",),
        evidence=(
            EvidenceRecord(source_type="TXT", raw_value="v=spf1 -all", rule_name="SPF strict", slug="spf-strict"),
        ),
    )
    results = [
        SourceResult(
            source_name="dns_records",
            detected_services=("SPF strict (-all)",),
            detected_slugs=("spf-strict",),
            evidence=info.evidence,
        )
    ]
    return info, results


class _FakeProgressSink:
    """Record raw notifications/progress tuples emitted to a ToolContext."""

    def __init__(self) -> None:
        self.events: list[tuple[float, float | None, str | None]] = []

    async def report_progress(
        self,
        progress: float,
        total: float | None = None,
        message: str | None = None,
    ) -> None:
        self.events.append((progress, total, message))


class _HangingSource:
    """LookupSource stub that blocks until released by the test."""

    def __init__(self, source_name: str, stop_event: asyncio.Event) -> None:
        self._name = source_name
        self._stop_event = stop_event

    @property
    def name(self) -> str:
        return self._name

    async def lookup(self, domain: str, **kwargs: Any) -> SourceResult:
        _ = domain, kwargs
        await self._stop_event.wait()
        return SourceResult(source_name=self._name)


@pytest.fixture(autouse=True)
def _clean_mcp_runtime(monkeypatch: pytest.MonkeyPatch) -> Generator[None]:
    for module in (app, graph, runtime):
        monkeypatch.setattr(module, "MCP_COLLECTION_POLICY", _SAFE_POLICY)
    runtime.cache_clear()
    runtime.rate_limit_clear()
    runtime.in_flight_clear()
    yield
    runtime.cache_clear()
    runtime.rate_limit_clear()
    runtime.in_flight_clear()


@pytest.mark.asyncio
async def test_five_parallel_lookups_share_single_upstream_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Five concurrent callers receive identical JSON from one upstream resolve."""
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fake_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return _sample_info(domain)

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)

    tasks = [asyncio.create_task(lookup.lookup_tenant("parallel.invalid", format="json")) for _ in range(5)]
    await started.wait()
    await asyncio.sleep(0)
    release.set()
    outputs = await asyncio.gather(*tasks)

    assert calls == 1
    assert len(set(outputs)) == 1
    parsed = json.loads(outputs[0])
    assert parsed["display_name"] == "Synthetic Test Ltd"


@pytest.mark.asyncio
async def test_cancel_and_retry_joins_in_flight_or_hits_cache_without_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancelled caller lets shared work finish so immediate retries avoid Rate limited."""
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fake_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return _sample_info(domain)

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)

    first = asyncio.create_task(lookup.lookup_tenant("canceljoin.invalid"))
    await started.wait()
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first

    retry = asyncio.create_task(lookup.lookup_tenant("canceljoin.invalid"))
    await asyncio.sleep(0)
    release.set()
    retry_text = await retry

    assert calls == 1
    assert "Display name: Synthetic Test Ltd" in retry_text

    # Sequential call after background completion hits cache instead of rate limit.
    cached_text = await lookup.lookup_tenant("canceljoin.invalid")
    assert cached_text == retry_text
    assert calls == 1


@pytest.mark.asyncio
async def test_cancel_completing_into_cache_serves_immediate_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even after sole caller cancels, shielded single-flight caches completion for retries."""
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fake_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return _sample_info(domain)

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)

    first = asyncio.create_task(lookup.lookup_tenant("cancelfinish.invalid"))
    await started.wait()
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first

    release.set()
    await asyncio.sleep(0.05)

    retry_text = await lookup.lookup_tenant("cancelfinish.invalid")
    assert calls == 1
    assert "Display name: Synthetic Test Ltd" in retry_text


@pytest.mark.asyncio
async def test_concurrent_posture_calls_share_single_flight(monkeypatch: pytest.MonkeyPatch) -> None:
    """Posture analysis callers reuse the shared admission path without duplicate upstream runs."""
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fake_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return _sample_info(domain)

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)

    first = asyncio.create_task(posture.analyze_posture("posture-join.invalid"))
    await started.wait()
    second = asyncio.create_task(posture.analyze_posture("posture-join.invalid"))
    await asyncio.sleep(0)
    release.set()
    res_a, res_b = await asyncio.gather(first, second)

    assert calls == 1
    assert res_a == res_b


@pytest.mark.asyncio
async def test_sequential_retry_after_failure_preserves_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Upstream failures pop single-flight without caching and enforce the 5s cooldown."""
    calls = 0

    async def failing_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        raise ReconLookupError(domain=domain, message="All sources failed", error_type="all_sources_failed")

    monkeypatch.setattr(app, "resolve_tenant", failing_resolve)

    with pytest.raises(ToolError, match=r"Lookup failed for fail\.invalid"):
        await lookup.lookup_tenant("fail.invalid")
    with pytest.raises(ToolError, match="Rate limited:"):
        await lookup.lookup_tenant("fail.invalid")
    assert calls == 1


@pytest.mark.asyncio
async def test_soft_deadline_returns_partial_without_caching(monkeypatch: pytest.MonkeyPatch) -> None:
    """Soft deadline settles finished DNS channels, labels CT and slow source unavailable, and skips cache."""
    stop_event = asyncio.Event()

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        question = request.question[0]
        name = question.name.to_text().rstrip(".").lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        response = dns.message.make_response(request)
        if name == "cut.test" and rdtype == "TXT":
            response.answer.append(dns.rrset.from_text("cut.test.", 60, "IN", "TXT", '"v=spf1 -all"'))
        elif name == "cut.test" and rdtype == "MX":
            response.answer.append(dns.rrset.from_text("cut.test.", 60, "IN", "MX", "10 mx.cut.test."))
        else:
            response.set_rcode(dns.rcode.NXDOMAIN)
        return dns.message.from_wire(response.to_wire())

    async def hanging_ct_query(*_args: Any, **_kwargs: Any) -> tuple[list[str], Any]:
        await stop_event.wait()
        return [], None

    monkeypatch.setattr(dns_module, "_detect_cert_intel", dns_infra.detect_cert_intel)
    monkeypatch.setattr(dns.asyncquery, "https", fake_https)
    monkeypatch.setattr(CrtshProvider, "query", hanging_ct_query)
    monkeypatch.setattr(CertSpotterProvider, "query", hanging_ct_query)
    monkeypatch.setattr(
        resolver,
        "default_pool",
        lambda: resolver.SourcePool([DNSSource(), _HangingSource("oidc_discovery", stop_event)]),
    )

    started_at = time.monotonic()
    try:
        raw_json = await lookup.lookup_tenant("cut.test", format="json", deadline_seconds=1.8)
    finally:
        stop_event.set()
        await asyncio.sleep(0)
    elapsed = time.monotonic() - started_at

    assert elapsed < 3.0
    payload = json.loads(raw_json)
    assert payload["partial"] is True
    assert payload["ct_attempt_outcome"] == "live_other_failure"
    assert "source:oidc_discovery" in payload["degraded_sources"]
    assert "detector:cert_intel" in payload["degraded_sources"]
    assert "crt.sh" in payload["degraded_sources"]
    assert "SPF: strict (-all)" in payload["services"]
    assert runtime.cache_get("cut.test") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_deadline", [0.5, 0.0, -2.0, 120.1, float("nan"), float("inf"), True])
async def test_out_of_range_deadline_rejected_on_lookup_and_posture(bad_deadline: Any) -> None:
    """Both lookup_tenant and analyze_posture reject out-of-range or non-finite deadline_seconds."""
    with pytest.raises(ToolError, match="deadline_seconds"):
        await lookup.lookup_tenant("alpha.invalid", deadline_seconds=bad_deadline)
    with pytest.raises(ToolError, match="deadline_seconds"):
        await posture.analyze_posture("alpha.invalid", deadline_seconds=bad_deadline)


@pytest.mark.asyncio
async def test_build_review_bundle_is_excluded_from_single_flight(monkeypatch: pytest.MonkeyPatch) -> None:
    """build_review_bundle never publishes into or joins shared single-flight entries."""
    lookup_started = asyncio.Event()
    lookup_release = asyncio.Event()
    calls = 0

    async def fake_resolve(domain: str, **_kwargs: Any) -> tuple[TenantInfo, list[SourceResult]]:
        nonlocal calls
        calls += 1
        if calls == 1:
            lookup_started.set()
            await lookup_release.wait()
        return _sample_info(domain)

    def _allow_rate(_domain: str) -> bool:
        return True

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)
    monkeypatch.setattr(review, "rate_limit_try_acquire", _allow_rate)

    lookup_task = asyncio.create_task(lookup.lookup_tenant("bundle.invalid"))
    await lookup_started.wait()

    bundle_result = await review.build_review_bundle("bundle.invalid")
    lookup_release.set()
    await lookup_task

    assert calls == 2
    assert bundle_result["record_type"] == "review_bundle"
    assert bundle_result["scope"]["queried_domain"] == "bundle.invalid"


@pytest.mark.asyncio
async def test_progress_goes_only_to_still_waiting_callers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cancelled caller receives zero notifications after cancelling while sibling keeps receiving events."""
    entered_first = asyncio.Event()
    release_first = asyncio.Event()
    second_event_ready = asyncio.Event()

    async def fake_resolve(domain: str) -> tuple[TenantInfo, list[SourceResult]]:
        collection_progress.emit("dns_records", "done", result=SourceResult(source_name="dns_records"))
        entered_first.set()
        await release_first.wait()
        collection_progress.emit(
            "oidc_discovery",
            "done",
            result=SourceResult(source_name="oidc_discovery", tenant_id="t-1"),
        )
        second_event_ready.set()
        await asyncio.sleep(0)
        return _sample_info(domain)

    monkeypatch.setattr(app, "resolve_tenant", fake_resolve)

    sink_first = _FakeProgressSink()
    sink_second = _FakeProgressSink()

    first_task = asyncio.create_task(lookup.lookup_tenant("progress.invalid", ctx=cast("ToolContext", sink_first)))
    second_task = asyncio.create_task(lookup.lookup_tenant("progress.invalid", ctx=cast("ToolContext", sink_second)))

    await entered_first.wait()
    await asyncio.sleep(0.05)
    events_before_cancel = len(sink_first.events)
    first_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_task

    # Exceed ToolProgress's 0.5s notification cooldown so the sibling's second
    # progress update is not rate-suppressed before asserting delivery.
    await asyncio.sleep(0.55)
    release_first.set()
    await second_event_ready.wait()
    await second_task
    await asyncio.sleep(0.05)

    assert len(sink_first.events) == events_before_cancel
    assert any(msg == "oidc discovery: done" for _, _, msg in sink_second.events)
