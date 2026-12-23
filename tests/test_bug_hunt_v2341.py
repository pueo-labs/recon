"""Regression suite covering the v2.34.1 bug-hunt fixes."""

from __future__ import annotations

import asyncio
import gc
import json
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import dns.asyncquery
import dns.message
import dns.rrset
import httpx2
import pytest
from typer.testing import CliRunner

from recon_tool import network_policy
from recon_tool.cache import tenant_info_from_dict
from recon_tool.capsule import CollectionContext, build_capsule, compare_capsules, content_digest
from recon_tool.cli import app as cli_app
from recon_tool.collection_view import collection_observable_result
from recon_tool.delta import compute_delta
from recon_tool.history import (
    HistoryConfig,
    HistoryListQuery,
    compare_runs,
    get_run,
    import_capsule,
    list_runs,
    prune_history,
    record_lookup_run,
)
from recon_tool.mcp_client.sdk_compat import call_tool_parts
from recon_tool.models import ConfidenceLevel, EvidenceRecord, SourceResult, TenantInfo
from recon_tool.network_policy import CollectionPolicy, collection_scope, selected_resolver, shared_dns_transport
from recon_tool.resolver import ResolveOptions, SourcePool, resolve_tenant, resolve_tenant_with_deadline
from recon_tool.server import app as server_app
from recon_tool.server import runtime as server_runtime
from recon_tool.server.app import mcp
from recon_tool.sources import dns as dns_mod
from recon_tool.sources.dns import DNSSource
from recon_tool.sources.dns_base import BoundedGatherSpec, DetectionCtx, gather_detectors_bounded


@pytest.mark.asyncio
async def test_mcp_call_tool_build_review_bundle_succeeds_under_output_schema(
    approved_mcp_dns: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A1: build_review_bundle passes FastMCP output-schema validation with schema 1.1."""
    del approved_mcp_dns
    evidence = EvidenceRecord("DMARC", "v=DMARC1; p=reject", "DMARC", "dmarc")
    source = SourceResult(
        source_name="dns_records",
        dmarc_policy="reject",
        raw_dns_records=(("DMARC", evidence.raw_value),),
        dns_record_ttls=(("DMARC", 300),),
        evidence=(evidence,),
        ct_attempt_outcome="skipped",
    )
    info = TenantInfo(
        tenant_id=None,
        display_name="Alpha Synthetic",
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        confidence=ConfidenceLevel.HIGH,
        sources=("dns_records",),
        services=("DMARC",),
        slugs=("dmarc",),
        dmarc_policy="reject",
        evidence=(evidence,),
        ct_attempt_outcome="skipped",
    )

    async def fake_resolve(_domain: str, **_kwargs: Any) -> tuple[TenantInfo, list[SourceResult]]:
        return info, [source]

    monkeypatch.setattr(server_app, "resolve_tenant", fake_resolve)
    _content, structured = call_tool_parts(
        await mcp.call_tool("build_review_bundle", {"domain": "alpha.invalid", "no_ct": True})
    )
    assert structured is not None
    assert structured["record_type"] == "review_bundle"
    assert structured["schema_version"] == "1.1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sub_scope", "graph_host"),
    [
        ("DODCON", "dod-graph.microsoft.us"),
        ("Gallatin", "microsoftgraph.chinacloudapi.cn"),
    ],
)
async def test_mcp_call_tool_reevaluate_domain_allows_sovereign_metadata(
    approved_mcp_dns: None,
    sub_scope: str,
    graph_host: str,
) -> None:
    """A1 sibling: reevaluate_domain output schema accepts sovereign tenant metadata."""
    del approved_mcp_dns
    source = SourceResult(
        source_name="oidc_discovery",
        tenant_id="11111111-2222-3333-4444-555555555555",
        m365_detected=True,
        cloud_instance="microsoftonline.us",
        tenant_region_sub_scope=sub_scope,
        msgraph_host=graph_host,
    )
    info = TenantInfo(
        tenant_id="11111111-2222-3333-4444-555555555555",
        display_name="Sovereign Synthetic",
        default_domain="sov.invalid",
        queried_domain="sov.invalid",
        confidence=ConfidenceLevel.HIGH,
        sources=("oidc_discovery",),
        services=("Microsoft 365",),
        slugs=("microsoft365",),
        cloud_instance="microsoftonline.us",
        tenant_region_sub_scope=sub_scope,
        msgraph_host=graph_host,
    )
    server_runtime.cache_set("sov.invalid", info, [source])
    _content, structured = call_tool_parts(await mcp.call_tool("reevaluate_domain", {"domain": "sov.invalid"}))
    assert structured is not None
    assert structured["tenant_region_sub_scope"] == sub_scope
    assert structured["msgraph_host"] == graph_host


@pytest.mark.asyncio
async def test_non_ct_soft_deadline_cut_and_surface_classifier_skip_mark_deadline_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A2: Non-CT soft-deadline cuts and surface_classifier skips signal deadline_cut=True."""

    async def fake_mx(ctx: DetectionCtx, _domain: str) -> None:
        await asyncio.sleep(5.0)
        ctx.services.add("Custom")

    monkeypatch.setattr(dns_mod, "_detect_mx", fake_mx)
    for detector_name in (
        "_detect_txt",
        "_detect_m365_cnames",
        "_detect_gws_cnames",
        "_detect_dkim",
        "_detect_email_security",
        "_detect_ns",
        "_detect_cname_infra",
        "_detect_domain_connect",
        "_detect_subdomain_txt",
        "_detect_caa",
        "_detect_srv",
        "_detect_common_subdomains",
        "_detect_hosting_from_a_record",
        "_detect_idp_hub",
        "_detect_exchange_endpoints",
    ):

        async def _noop(_ctx: DetectionCtx, _domain: str) -> None:
            return None

        monkeypatch.setattr(dns_mod, detector_name, _noop)

    info, results, deadline_cut = await resolve_tenant_with_deadline(
        "deadline-mx.invalid",
        pool=SourcePool([DNSSource()]),
        options=ResolveOptions(soft_deadline=0.55, skip_ct=True),
    )
    assert deadline_cut is True
    assert "detector:mx" in results[0].degraded_sources
    assert "detector:mx" in info.degraded_sources

    async def _fast_noop(_ctx: DetectionCtx, _domain: str) -> None:
        return None

    async def _seed_related(ctx: DetectionCtx, _domain: str) -> None:
        ctx.related_domains.add("sub.surface-cut.invalid")

    monkeypatch.setattr(dns_mod, "_detect_mx", _fast_noop)
    monkeypatch.setattr(dns_mod, "_detect_txt", _seed_related)
    dns_source = DNSSource()
    skipped_res = await dns_source.lookup(
        "surface-cut.invalid",
        skip_ct=True,
        soft_deadline_at=time.monotonic() + 0.1,
    )
    assert "detector:surface_classifier" in skipped_res.degraded_sources


def test_cached_history_compare_avoids_false_removals_and_bogus_subchannel_roles(tmp_path: Path) -> None:
    """A3: Live vs cached lookup comparison suppresses un-cached raw DNS facts instead of reporting removals."""
    store = tmp_path / "cache-hist"
    now = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    cfg = HistoryConfig(enabled=True, scope=("alpha.invalid",), store_dir=store)
    ctx = CollectionContext(started_at=now, ended_at=now, ct_enabled=True, direct_probes=False, timeout_seconds=30.0)
    live_info = TenantInfo(
        tenant_id=None,
        display_name="Alpha Synthetic",
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        dmarc_policy="reject",
        mta_sts_mode="enforce",
        spf_include_count=1,
        related_domains=("mail.alpha.invalid",),
        site_verification_tokens=("token=abc",),
        sources=("dns_records",),
        degraded_sources=("dns:dmarc", "crt.sh"),
        confidence=ConfidenceLevel.MEDIUM,
        resolved_at=now.isoformat(),
    )
    live_results = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="reject",
            mta_sts_mode="enforce",
            spf_include_count=1,
            related_domains=("mail.alpha.invalid",),
            site_verification_tokens=("token=abc",),
            raw_dns_records=(("MX", "10 mx.alpha.invalid"),),
        )
    ]
    live_out = record_lookup_run(live_info, live_results, context=ctx, collected=True, config=cfg)
    cached_info = replace(live_info, cached_at=(now + timedelta(seconds=10)).isoformat())
    cached_ctx = CollectionContext(
        started_at=now + timedelta(seconds=10),
        ended_at=now + timedelta(seconds=10),
        ct_enabled=True,
        direct_probes=False,
        timeout_seconds=30.0,
    )
    cached_out = record_lookup_run(cached_info, [], context=cached_ctx, collected=False, config=cfg)
    assert live_out.run_id is not None
    assert cached_out.run_id is not None

    detail = get_run(store, cached_out.run_id)
    assert "dns:dmarc" not in detail.summary.source_states
    assert "crt.sh" not in detail.summary.source_states
    assert detail.summary.source_states["dns_records"] == "partial"

    compared = compare_runs(store, live_out.run_id, cached_out.run_id)
    assert compared.delta["observation"]["removed"] == []
    assert "dns_records" in compared.delta["observation"]["suppressed_source_roles"]


@pytest.mark.asyncio
async def test_related_domain_inventory_drops_unavailable_reasons_ttls_and_partial_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A4: Related domain failures and TTLs must not leak into apex SourceResults."""
    apex_res = SourceResult(
        source_name="dns_records",
        related_domains=("rel.invalid",),
        dns_record_ttls=(("MX", 3600),),
        detected_services=("Proofpoint",),
        detected_slugs=("proofpoint",),
        evidence=(EvidenceRecord("MX", "10 mx.alpha.invalid", "Proofpoint", "proofpoint"),),
    )
    rel_res = SourceResult(
        source_name="dns_records",
        detected_services=("Slack",),
        detected_slugs=("slack",),
        dns_unavailable_reasons=("timeout",),
        dns_record_ttls=(("DMARC", 60),),
        partial_failure="timeout on related lookup",
    )

    async def fake_dns_lookup(_self: DNSSource, domain: str, **_kwargs: Any) -> SourceResult:
        return apex_res if domain == "alpha.invalid" else rel_res

    monkeypatch.setattr(DNSSource, "lookup", fake_dns_lookup)
    pool = SourcePool([DNSSource()])
    _info, results = await resolve_tenant("alpha.invalid", pool=pool)
    inventory_results = [r for r in results if "slack" in r.detected_slugs]
    assert len(inventory_results) == 1
    assert inventory_results[0].dns_unavailable_reasons == ()
    assert inventory_results[0].dns_record_ttls == ()
    assert inventory_results[0].partial_failure is None


def test_compare_capsules_detects_rendered_result_change_across_schema_11_expires_at() -> None:
    """A5: Different expires_at metadata on identical facts must not mask rendered_result changes."""
    t1 = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 20, 11, 0, tzinfo=UTC)
    ev = EvidenceRecord("DMARC", "v=DMARC1; p=reject", "DMARC", "dmarc")
    res = SourceResult(
        source_name="dns_records",
        dmarc_policy="reject",
        raw_dns_records=(("DMARC", "v=DMARC1; p=reject"),),
        dns_record_ttls=(("DMARC", 300),),
        evidence=(ev,),
    )
    info = TenantInfo(
        tenant_id=None,
        display_name="Alpha One",
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        dmarc_policy="reject",
        sources=("dns_records",),
        confidence=ConfidenceLevel.HIGH,
        resolved_at=t1.isoformat(),
    )
    c1 = build_capsule(
        info, [res], CollectionContext(t1, t1, ct_enabled=True, direct_probes=False, timeout_seconds=30.0)
    )
    c2_raw = build_capsule(
        info, [res], CollectionContext(t2, t2, ct_enabled=True, direct_probes=False, timeout_seconds=30.0)
    )
    # Mutate rendered_result only in c2 while leaving observations intact (differing only in expires_at).
    c2 = json.loads(json.dumps(c2_raw))
    c2["interpretation"]["rendered_result"]["display_name"] = "Alpha Rendered Change"
    rendered = c2["interpretation"]["rendered_result"]
    c2["interpretation"]["rendered_result_digest"] = content_digest(rendered)
    c2.pop("content_digest", None)
    c2["content_digest"] = content_digest(c2)

    assert c1["observations"][0]["expires_at"] != c2["observations"][0]["expires_at"]
    delta = compare_capsules(c1, c2)
    assert any(item["field"] == "rendered_result" for item in delta["interpretation"]["changes"])


def test_import_capsule_normalizes_mixed_offset_timestamps_in_sqlite(tmp_path: Path) -> None:
    """A6: import_capsule normalizes Z and non-UTC offsets to UTC in SQLite columns for ordering and pruning."""
    store = tmp_path / "tz-hist"
    dt1 = datetime(2026, 12, 20, 23, 30, tzinfo=UTC)
    dt2 = datetime(2026, 12, 21, 0, 15, tzinfo=UTC)
    info = TenantInfo(None, "TZ Synthetic", "tz.invalid", "tz.invalid", sources=("dns_records",))
    res = [SourceResult(source_name="dns_records", dmarc_policy="none")]
    c1 = build_capsule(
        info, res, CollectionContext(dt1, dt1, ct_enabled=False, direct_probes=False, timeout_seconds=30.0)
    )
    c2 = build_capsule(
        info, res, CollectionContext(dt2, dt2, ct_enabled=False, direct_probes=False, timeout_seconds=30.0)
    )

    # Rewrite c1 collection timestamps to +02:00 (2026-12-21T01:30:00+02:00 == 23:30 UTC on Dec 20)
    # and c2 to -05:00 (2026-12-20T19:15:00-05:00 == 00:15 UTC on Dec 21).
    for capsule, ts_text in (
        (c1, "2026-12-21T01:30:00+02:00"),
        (c2, "2026-12-20T19:15:00-05:00"),
    ):
        capsule["collection"]["started_at"] = ts_text
        capsule["collection"]["ended_at"] = ts_text
        capsule["collection"]["as_of"] = ts_text
        for opp in capsule["source_opportunities"]:
            opp["observation_window"] = {"started_at": ts_text, "ended_at": ts_text}
        capsule.pop("content_digest", None)
        capsule["content_digest"] = content_digest(capsule)

    r1 = import_capsule(c1, store_dir=store)
    r2 = import_capsule(c2, store_dir=store)

    runs, total = list_runs(store, query=HistoryListQuery(domain="tz.invalid"))
    assert total == 2
    assert [run.run_id for run in runs] == [r1.run_id, r2.run_id]
    assert runs[0].started_at == "2026-12-20T23:30:00+00:00"
    assert runs[1].started_at == "2026-12-21T00:15:00+00:00"

    pruned = prune_history(store, max_runs=1)
    assert pruned.deleted_runs == 1
    surviving, _ = list_runs(store)
    assert [run.run_id for run in surviving] == [r2.run_id]


@pytest.mark.asyncio
async def test_gather_detectors_bounded_cancels_children_on_external_cancel_and_reports_live_other_failure() -> None:
    """A7: External cancellation tears down spawned tasks cleanly; CT timeout sets live_other_failure."""
    cancelled_flags: list[str] = []

    async def slow_detector(_ctx: DetectionCtx, _domain: str) -> None:
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            cancelled_flags.append("detector")
            raise

    async def slow_ct(_ctx: DetectionCtx, _domain: str) -> None:
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            cancelled_flags.append("ct")
            raise

    async def isolate(_name: str, coro: Any, _ctx: DetectionCtx, _domain: str, *_args: Any) -> None:
        await coro

    ctx_cancel = DetectionCtx()
    task = asyncio.create_task(
        gather_detectors_bounded(
            [("slow", slow_detector(ctx_cancel, "alpha.invalid"))],
            BoundedGatherSpec(
                domain="alpha.invalid",
                ctx=ctx_cancel,
                soft_deadline_at=time.monotonic() + 10.0,
                isolate_fn=isolate,
                ct_detector=slow_ct,
            ),
        )
    )
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert "detector" in cancelled_flags
    assert "ct" in cancelled_flags

    ctx_ct = DetectionCtx()
    ct_started = asyncio.Event()

    async def quick_detector(_ctx: DetectionCtx, _domain: str) -> None:
        return None

    async def stalled_ct(_ctx: DetectionCtx, _domain: str) -> None:
        ct_started.set()
        await asyncio.sleep(0.5)

    await gather_detectors_bounded(
        [("quick", quick_detector(ctx_ct, "alpha.invalid"))],
        BoundedGatherSpec(
            domain="alpha.invalid",
            ctx=ctx_ct,
            soft_deadline_at=time.monotonic() + 0.05,
            isolate_fn=isolate,
            ct_detector=stalled_ct,
        ),
    )
    assert ctx_ct.ct_attempt_outcome == "live_other_failure"
    await asyncio.sleep(0.6)


@pytest.mark.asyncio
async def test_shared_resolution_waiter_cancellation_does_not_leak_unretrieved_exception(
    approved_mcp_dns: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A8: Cancelling all waiters on a failing shared resolution retrieves the task exception cleanly."""
    del approved_mcp_dns
    started = asyncio.Event()
    unblock = asyncio.Event()
    loop_errors: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    previous_handler = loop.get_exception_handler()

    def _capture_error(_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        loop_errors.append(context)

    loop.set_exception_handler(_capture_error)
    try:

        async def failing_resolve(_domain: str, **_kwargs: Any) -> tuple[TenantInfo, list[SourceResult]]:
            started.set()
            await unblock.wait()
            raise RuntimeError("boom during shared resolution")

        monkeypatch.setattr(server_app, "resolve_tenant", failing_resolve)
        waiter = asyncio.create_task(server_app.resolve_or_cache("unretrieved.invalid"))
        await started.wait()
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter

        unblock.set()
        await asyncio.sleep(0.05)
        gc.collect()
        await asyncio.sleep(0)
        assert not [err for err in loop_errors if "never retrieved" in str(err.get("message", ""))]
    finally:
        loop.set_exception_handler(previous_handler)


@pytest.mark.asyncio
async def test_doh_pool_concurrent_replace_retires_client_instead_of_closing_inflight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A9: Replacing a failed DoH client keeps sibling in-flight queries running until shared_dns_transport exits."""
    policy = CollectionPolicy("caller-safe", ("192.0.2.53",), "dns.example.org", transport="https")
    seen_clients: list[httpx2.AsyncClient] = []
    first_entered = asyncio.Event()
    second_entered = asyncio.Event()
    allow_second_finish = asyncio.Event()
    attempt = 0

    async def fake_https(request: dns.message.Message, _url: str, **kwargs: Any) -> dns.message.Message:
        nonlocal attempt
        client = cast("httpx2.AsyncClient", kwargs["client"])
        seen_clients.append(client)
        qname = request.question[0].name.to_text().rstrip(".").lower()
        if qname == "first.invalid" and attempt == 0:
            attempt += 1
            first_entered.set()
            await second_entered.wait()
            raise httpx2.RemoteProtocolError("simulated stream reset")
        if qname == "second.invalid":
            second_entered.set()
            await allow_second_finish.wait()
        assert not client.is_closed
        response = dns.message.make_response(request)
        response.answer.append(dns.rrset.from_text(f"{qname}.", 60, "IN", "TXT", '"ok"'))
        return dns.message.from_wire(response.to_wire())

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(policy):
        async with shared_dns_transport():
            res = selected_resolver(network_policy.HOST_RESOLVER)
            t1 = asyncio.create_task(res.resolve("first.invalid", "TXT"))
            await first_entered.wait()
            t2 = asyncio.create_task(res.resolve("second.invalid", "TXT"))
            await second_entered.wait()
            await asyncio.sleep(0.02)
            allow_second_finish.set()
            a1, a2 = await asyncio.gather(t1, t2)
            assert len(a1) == 1
            assert len(a2) == 1

    assert len(seen_clients) >= 2
    assert all(client.is_closed for client in seen_clients)


def test_delta_withholds_email_score_change_on_minimal_prior_snapshot() -> None:
    """A10: Minimal snapshots lacking evidence/services withhold changed_email_security_score."""
    ev = (
        EvidenceRecord("DMARC", "v=DMARC1; p=reject", "DMARC", "dmarc"),
        EvidenceRecord("SPF", "v=spf1 -all", "SPF: strict (-all)", "spf-strict"),
    )
    current = TenantInfo(
        tenant_id=None,
        display_name="Score Synthetic",
        default_domain="score.invalid",
        queried_domain="score.invalid",
        dmarc_policy="reject",
        services=("DMARC", "SPF: strict (-all)"),
        slugs=("dmarc", "spf-strict"),
        evidence=ev,
    )
    minimal_prev = {"queried_domain": "score.invalid"}
    delta = compute_delta(minimal_prev, current)
    assert delta.changed_email_security_score is None
    assert delta.incomplete_comparison is not None
    assert "changed_email_security_score" in delta.incomplete_comparison.suppressed_fields


def test_collection_observable_result_masks_dmarc_np_when_dmarc_unavailable() -> None:
    """A11 part 1: dmarc_np is masked alongside dmarc_policy when the dmarc channel is degraded."""
    raw = SourceResult(
        source_name="dns_records",
        dmarc_policy="reject",
        dmarc_np="reject",
        degraded_sources=("dns:dmarc",),
    )
    masked = collection_observable_result(raw)
    assert masked.dmarc_policy is None
    assert masked.dmarc_np is None


def test_cli_no_fusion_resets_slug_confidences_to_hashable_tuple(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A11 part 2: --no-fusion clears slug_confidences to () rather than {} so TenantInfo remains hashable."""
    monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
    cached = TenantInfo(
        tenant_id=None,
        display_name="Hash Synthetic",
        default_domain="hash.invalid",
        queried_domain="hash.invalid",
        sources=("dns_records",),
        slugs=("dmarc",),
        services=("DMARC",),
        slug_confidences=(("dmarc", 0.9),),
    )

    def _fake_cache_get(*_args: object, **_kwargs: object) -> TenantInfo:
        return cached

    monkeypatch.setattr("recon_tool.cache.cache_get", _fake_cache_get)
    runner = CliRunner()
    res = runner.invoke(cli_app, ["hash.invalid", "--no-fusion", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["queried_domain"] == "hash.invalid"
    restored = tenant_info_from_dict(payload)
    assert restored.slug_confidences == ()
    assert isinstance(hash(restored), int)
