"""Regression tests for security hardening, logic bug fixes, and Python 3.15 performance wins."""

from __future__ import annotations

import contextlib
import importlib
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from recon_tool import fingerprints as fingerprints_mod
from recon_tool import fusion_apply
from recon_tool import history as history_mod
from recon_tool import resolver as resolver_mod
from recon_tool import signals as signals_mod
from recon_tool.bayesian_loader import clear_network_cache, load_network
from recon_tool.bayesian_observations import signals_from_tenant_info
from recon_tool.cli import shared as cli_shared
from recon_tool.exposure_gaps import detect_missing_controls, mta_sts_txt_evidence
from recon_tool.exposure_hardening import compute_hardening_status
from recon_tool.exposure_scoring import compute_exposure_index
from recon_tool.fingerprints import (
    Detection,
    DetectionRule,
    Fingerprint,
    get_cname_target_rules,
    get_txt_patterns,
    load_fingerprints,
    match_txt,
)
from recon_tool.insight_pipeline import build_insights_with_signals
from recon_tool.mcp_client.sdk_compat import ToolError
from recon_tool.merger_tables import GATEWAY_SLUGS
from recon_tool.models import EvidenceRecord, SourceResult, TenantInfo
from recon_tool.motifs import load_motifs
from recon_tool.regex_safety import validate_regex
from recon_tool.server import ephemeral as srv_ephemeral
from recon_tool.server import history as srv_history
from recon_tool.server import introspection as srv_introspection
from recon_tool.server import runtime as srv_runtime
from recon_tool.signals import Signal, SignalContext, evaluate_signals, matched_signal_slugs
from recon_tool.sources import dns as dns_mod
from recon_tool.sources import dns_base, dns_infra, dns_replay, dns_tables
from recon_tool.yaml_loader import yaml_safe_load

cli_batch: Any = importlib.import_module("recon_tool.cli.batch")
cli_doctor: Any = importlib.import_module("recon_tool.cli.doctor")


def _attr(obj: object, name: str) -> Any:
    return getattr(obj, name)


def _make_tenant(
    domain: str = "example.com",
    **kwargs: Any,
) -> TenantInfo:
    return TenantInfo(
        tenant_id=kwargs.pop("tenant_id", None),
        display_name=kwargs.pop("display_name", domain),
        default_domain=kwargs.pop("default_domain", domain),
        queried_domain=domain,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# A1. Regex safety hardening (ReDoS bypasses, backreferences, lookarounds)
# ---------------------------------------------------------------------------


class TestRegexSafetyHardening:
    @pytest.mark.parametrize(
        "pattern",
        [
            "(a|aa)" * 22 + "$",
            "(a|aa)?",
            "(foo|foobar)?",
            "a+a+",
            r"\w+\w+",
            r"\S+\S+",
            ".*.*",
            r"[a-z]+\w+",
            r"(a)\1",
            r"(?P<x>a)(?P=x)",
            "(?=abc)abc",
            "(?!abc)def",
            "(?<=a)b",
            "(?<!a)b",
        ],
    )
    def test_validate_regex_rejects_bypass_instantaneously(self, pattern: str) -> None:
        t0 = time.perf_counter()
        accepted = validate_regex(pattern, "test")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert accepted is False
        assert elapsed_ms < 10.0

    def test_disjoint_adjacent_quantifiers_remain_allowed(self) -> None:
        assert validate_regex(r"[A-Za-z0-9+/]+=*$", "test") is True

    def test_ephemeral_mode_caps_alternations_and_requires_disjoint_literals(self) -> None:
        assert validate_regex("(foo|bar)", "ephemeral:test") is True
        assert validate_regex("(a|ab)", "ephemeral:test") is False
        assert validate_regex("(a|b)(c|d)", "ephemeral:test") is False
        assert validate_regex("(a|aa)?", "ephemeral:test") is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "pattern",
        [
            "(a|aa)" * 22 + "$",
            "(a|aa)?",
            r"\w+\w+",
            r"(a)\1",
            "(?=abc)abc",
            "(a|b)(c|d)",
        ],
    )
    async def test_inject_ephemeral_fingerprint_rejects_redos_instantaneously(self, pattern: str) -> None:
        t0 = time.perf_counter()
        with pytest.raises(ToolError):
            await srv_ephemeral.inject_ephemeral_fingerprint(
                name="ReDoS Test",
                slug="redos-test",
                category="Security",
                confidence="high",
                detections=[{"type": "txt", "pattern": pattern}],
            )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 10.0

    def test_azure_vm_ptr_regex_extracts_label_without_lookahead(self) -> None:
        azure_entry = next(row for row in dns_tables.HOSTING_PTR_PATTERNS if row[0] == "cloudapp.azure.com")
        region_re = azure_entry[3]
        assert region_re is not None
        assert "(?=" not in region_re
        assert validate_regex(region_re, "test") is True
        match = re.search(region_re, "eastus2.cloudapp.azure.com")
        assert match is not None
        extracted = match.group(1) if match.lastindex else match.group(0)
        assert extracted == "eastus2"


# ---------------------------------------------------------------------------
# A2. Control-character validation on fingerprint fields and ephemeral errors
# ---------------------------------------------------------------------------


class TestControlCharValidation:
    @pytest.mark.parametrize(
        "bad_field",
        [
            {"slug": "bad\x1bslug"},
            {"category": "Bad\nCategory"},
            {"provider_group": "grp\x07"},
            {"display_group": "disp\r\n"},
            {"product_family": "fam\x00"},
            {"parent_vendor": "vend\x1b[31m"},
            {"bimi_org": "org\x08"},
        ],
    )
    def test_validate_fingerprint_rejects_control_chars(self, bad_field: dict[str, str]) -> None:
        validate_fp: Any = _attr(fingerprints_mod, "_validate_fingerprint")
        raw: dict[str, Any] = {
            "name": "Clean Name",
            "slug": "clean-slug",
            "category": "Security",
            "confidence": "high",
            "detections": [{"type": "txt", "pattern": "^clean-verify="}],
        }
        raw.update(bad_field)
        assert validate_fp(raw, "test") is None

    @pytest.mark.asyncio
    async def test_inject_ephemeral_sanitizes_name_in_tool_error(self) -> None:
        with pytest.raises(ToolError) as exc_info:
            await srv_ephemeral.inject_ephemeral_fingerprint(
                name="Evil\x1b[31mName\nInjected",
                slug="bad-slug",
                category="Security",
                confidence="high",
                detections=[],
            )
        msg = str(exc_info.value)
        assert "\x1b" not in msg
        assert "\n" not in msg


# ---------------------------------------------------------------------------
# A3. Atomic file write in cli/batch.py discover --output
# ---------------------------------------------------------------------------


class TestBatchAtomicOutput:
    def test_write_text_atomic_writes_and_rejects_symlink(self, tmp_path: Path) -> None:
        target = tmp_path / "out.txt"
        cli_batch._write_text_atomic(target, "a.example\nb.example\n")
        assert target.read_text(encoding="utf-8") == "a.example\nb.example\n"

        real_file = tmp_path / "real.txt"
        real_file.write_text("keep", encoding="utf-8")
        link_file = tmp_path / "link.txt"
        link_file.symlink_to(real_file)
        with pytest.raises(OSError, match="symbolic link"):
            cli_batch._write_text_atomic(link_file, "overwrite")
        assert real_file.read_text(encoding="utf-8") == "keep"


# ---------------------------------------------------------------------------
# A4. Uniform ToolError for missing vs out-of-scope history runs
# ---------------------------------------------------------------------------


class TestServerHistoryUniformErrors:
    @pytest.mark.asyncio
    async def test_get_and_compare_history_runs_return_uniform_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        expected_msg = "Requested run not found or outside the configured RECON_HISTORY_AGENT_SCOPE."
        cfg = MagicMock(store_dir=tmp_path, agent_scope=("allowed.example",))
        monkeypatch.setattr(srv_history, "_require_local_agent_scope", lambda: cfg)

        def fake_get_run(_store_dir: Path, run_id: str, **_kwargs: Any) -> Any:
            if run_id == "missing-id":
                raise KeyError("not found")
            return MagicMock(summary=MagicMock(queried_domain="forbidden.example"))

        monkeypatch.setattr(srv_history, "get_run", fake_get_run)

        with pytest.raises(ToolError) as missing_exc:
            await srv_history.get_history_run("missing-id")
        with pytest.raises(ToolError) as scope_exc:
            await srv_history.get_history_run("out-of-scope-id")
        assert str(missing_exc.value) == str(scope_exc.value)
        assert str(missing_exc.value) == expected_msg

        with pytest.raises(ToolError) as cmp_missing:
            await srv_history.compare_history_runs("missing-id", "out-of-scope-id")
        with pytest.raises(ToolError) as cmp_scope:
            await srv_history.compare_history_runs("out-of-scope-id", "out-of-scope-id")
        assert str(cmp_missing.value) == str(cmp_scope.value)
        assert str(cmp_missing.value) == expected_msg


# ---------------------------------------------------------------------------
# A5. Doctor CT checks use hardened http_client
# ---------------------------------------------------------------------------


class TestDoctorHardenedHttpClient:
    @pytest.mark.asyncio
    async def test_doctor_ct_checks_uses_http_client(self, monkeypatch: pytest.MonkeyPatch) -> None:
        used_http_client = False

        class _FakeResp:
            status_code = 200

        class _FakeClient:
            async def __aenter__(self) -> _FakeClient:
                return self

            async def __aexit__(self, *args: object) -> None:
                return None

            async def head(self, url: str) -> _FakeResp:
                return _FakeResp()

            async def get(self, url: str, **_kwargs: Any) -> _FakeResp:
                return _FakeResp()

        def fake_http_client(*, timeout: float = 8.0, retry_transient: bool = True) -> _FakeClient:
            nonlocal used_http_client
            used_http_client = True
            assert timeout == 8.0
            assert retry_transient is False
            return _FakeClient()

        monkeypatch.setattr("recon_tool.http.http_client", fake_http_client)
        checks = await cli_doctor._doctor_ct_checks()
        assert used_http_client is True
        assert checks


# ---------------------------------------------------------------------------
# B1 & B2. MTA-STS invalid-policy handling and live-lookup hardening evidence
# ---------------------------------------------------------------------------


class TestExposureMtaStsAndHardening:
    def _make_mta_sts_invalid_info(self) -> TenantInfo:
        return _make_tenant(
            services=("MX", "MTA-STS", "BIMI"),
            slugs=("mta-sts-invalid",),
            mta_sts_mode=None,
            dmarc_policy="reject",
            evidence=(
                EvidenceRecord(
                    source_type="MTA_STS",
                    raw_value="v=STSv1; id=20261231",
                    rule_name="MTA-STS",
                    slug="mta-sts-invalid",
                ),
                EvidenceRecord(
                    source_type="MTA_STS_POLICY",
                    raw_value="version: STSv1\nmode: broken",
                    rule_name="MTA-STS",
                    slug="mta-sts-invalid",
                ),
                EvidenceRecord(
                    source_type="DMARC",
                    raw_value="v=DMARC1; p=reject",
                    rule_name="DMARC",
                    slug="dmarc",
                ),
                EvidenceRecord(
                    source_type="BIMI",
                    raw_value="v=BIMI1; l=https://example.com/logo.svg",
                    rule_name="BIMI",
                    slug="bimi",
                ),
            ),
            sources=("dns",),
        )

    def test_mta_sts_invalid_gaps_scoring_and_hardening(self) -> None:
        info = self._make_mta_sts_invalid_info()

        txt_refs = mta_sts_txt_evidence(info)
        assert len(txt_refs) == 1

        gaps = detect_missing_controls(info)
        gap_ids = {gap.generator_rule_id for gap in gaps}
        assert "guidance.email.mta-sts.policy-not-observed.v1" in gap_ids
        assert "guidance.email.mta-sts.missing.v1" not in gap_ids
        mta_gap = next(gap for gap in gaps if gap.generator_rule_id == "guidance.email.mta-sts.policy-not-observed.v1")
        assert len(mta_gap.evidence) == 2

        index = compute_exposure_index(info)
        mta_comp = next(c for c in index.components if c.control == "MTA-STS")
        assert mta_comp.state == "unresolved"
        assert mta_comp.observation_scope == ("dns:mta_sts", "http:mta_sts_policy")
        assert len(mta_comp.evidence) == 2

        hardening = compute_hardening_status(info)
        by_name = {c.name: c for c in hardening.controls}
        assert by_name["MTA-STS"].detail == "TXT observed without valid policy"
        assert len(by_name["MTA-STS"].evidence) == 2
        # B2: DMARC and BIMI evidence must not be dropped when slugs omit "dmarc"/"bimi"
        assert len(by_name["DMARC"].evidence) == 1
        assert len(by_name["BIMI"].evidence) == 1


# ---------------------------------------------------------------------------
# B3, B4, B5. DNS attribution, match_mode=all, subdomain_txt dedup, replay
# ---------------------------------------------------------------------------


class TestDnsBugFixes:
    def test_enforce_match_mode_all_keeps_service_when_other_fp_matches(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fp_all = Fingerprint(
            name="Shared Vendor",
            slug="shared-vendor",
            category="Security",
            confidence="high",
            m365=False,
            match_mode="all",
            detections=(
                DetectionRule(type="txt", pattern="^shared-a="),
                DetectionRule(type="txt", pattern="^shared-b="),
            ),
        )
        fp_any = Fingerprint(
            name="Shared Vendor",
            slug="shared-vendor",
            category="Security",
            confidence="high",
            m365=False,
            match_mode="any",
            detections=(DetectionRule(type="cname_target", pattern="shared.example.net"),),
        )
        monkeypatch.setattr(dns_base, "load_fingerprints", lambda: [fp_all, fp_any])

        ctx = dns_base.DetectionCtx()
        ctx.add("Shared Vendor", "shared-vendor", source_type="TXT", raw_value="shared-a=1")
        ctx.record_fp_match("shared-vendor", "txt", "^shared-a=")
        ctx.add("Shared Vendor", "shared-vendor", source_type="CNAME", raw_value="app.shared.example.net")
        ctx.record_fp_match("shared-vendor", "cname_target", "shared.example.net")

        ctx.enforce_match_mode_all()
        assert "shared-vendor" in ctx.slugs
        assert "Shared Vendor" in ctx.services

    def test_record_surface_attribution_records_cname_target_fp_match(self) -> None:
        ctx = dns_base.DetectionCtx()
        rules = get_cname_target_rules()
        app, infra = dns_tables.classify_chain(["campus.instructure.com"], rules)
        assert app is not None
        record_attr: Any = _attr(dns_mod, "_record_surface_attribution")
        record_attr(ctx, "learn.example.edu", ["campus.instructure.com"], app, infra)
        matched_fp_detections: set[tuple[str, str, str]] = _attr(ctx, "_matched_fp_detections")
        assert ("canvas-lms", "cname_target", "instructure.com") in matched_fp_detections

    @pytest.mark.asyncio
    async def test_detect_subdomain_txt_deduplicates_queries_by_label(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_patterns = (
            Detection(pattern="_dup:^token-a=", name="Vendor A", slug="vendor-a", category="Misc", confidence="high"),
            Detection(pattern="_DUP:^token-b=", name="Vendor B", slug="vendor-b", category="Misc", confidence="high"),
            Detection(pattern="_dup:^token-c=", name="Vendor C", slug="vendor-c", category="Misc", confidence="high"),
        )
        monkeypatch.setattr(dns_infra, "get_subdomain_txt_patterns", lambda: fake_patterns)

        queries: list[str] = []

        async def fake_resolve(host: str, rtype: str, **_kwargs: Any) -> list[str]:
            queries.append(host)
            return ["token-a=1", "token-b=2", "token-c=3"]

        monkeypatch.setattr(dns_base, "safe_resolve", fake_resolve)

        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_subdomain_txt(ctx, "example.com")
        assert queries == ["_dup.example.com"]
        assert {"vendor-a", "vendor-b", "vendor-c"} <= ctx.slugs

    def test_dns_replay_mx_and_ns_parity(self) -> None:
        record_match: Any = _attr(dns_replay, "_record_match")
        mx_det = (
            Detection(
                pattern="google.com",
                name="Google",
                slug="google-workspace",
                category="Email",
                confidence="high",
            ),
        )
        ctx_mx = dns_base.DetectionCtx()
        record_match(ctx_mx, "MX", "aspmx.l.google.com.", mx_det)
        assert "google-workspace" in ctx_mx.slugs

        ctx_mx_bad = dns_base.DetectionCtx()
        record_match(ctx_mx_bad, "MX", "aspmx.evil-google.com.", mx_det)
        assert "google-workspace" not in ctx_mx_bad.slugs

        ns_label = (
            Detection(
                pattern="cloudflare",
                name="Cloudflare",
                slug="cloudflare",
                category="Infra",
                confidence="high",
            ),
        )
        ctx_ns_ok = dns_base.DetectionCtx()
        record_match(ctx_ns_ok, "NS", "ns1.cloudflare-dns.net.", ns_label)
        assert "cloudflare" in ctx_ns_ok.slugs

        ctx_ns_bad = dns_base.DetectionCtx()
        record_match(ctx_ns_bad, "NS", "ns1.notcloudflare.net.", ns_label)
        assert "cloudflare" not in ctx_ns_bad.slugs

        ns_suffix = (
            Detection(
                pattern="ultradns.com",
                name="UltraDNS",
                slug="ultradns",
                category="Infra",
                confidence="high",
            ),
        )
        ctx_ns_s_ok = dns_base.DetectionCtx()
        record_match(ctx_ns_s_ok, "NS", "pdns1.ultradns.com.", ns_suffix)
        assert "ultradns" in ctx_ns_s_ok.slugs

        ctx_ns_s_bad = dns_base.DetectionCtx()
        record_match(ctx_ns_s_bad, "NS", "pdns1.evilultradns.com.", ns_suffix)
        assert "ultradns" not in ctx_ns_s_bad.slugs


# ---------------------------------------------------------------------------
# B6, B7, B8, B9, B10, B11. Signals, Bayesian, Resolver, Ephemeral, History
# ---------------------------------------------------------------------------


class TestPipelineAndServerBugFixes:
    def test_insight_pipeline_wires_unavailable_metadata_fields(self) -> None:
        insights = build_insights_with_signals(
            services={"Microsoft 365"},
            slugs={"microsoft-365"},
            auth_type=None,
            dmarc_policy=None,
            domain_count=1,
            has_mx_records=True,
            degraded_sources=("dns:dmarc",),
        )
        assert not any("no dmarc" in line.lower() for line in insights)

    @pytest.mark.asyncio
    async def test_exclude_matches_in_primary_ignores_empty_display_and_matches_explain_signal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sig = Signal(
            name="Test Signal",
            category="Security",
            confidence="medium",
            description="Observed {matched}",
            candidates=("vendor-x",),
            min_matches=1,
            exclude_matches_in_primary=True,
        )
        # Unmapped slug (empty display name) must NOT be excluded via "" in primary
        ctx_empty_display = SignalContext(
            detected_slugs=frozenset({"vendor-x"}),
            primary_email_provider="Microsoft 365",
        )
        assert matched_signal_slugs(sig, ctx_empty_display) == ["vendor-x"]

        display_names: dict[str, str] = _attr(signals_mod, "_PROVIDER_SLUG_DISPLAY_NAMES")
        monkeypatch.setitem(display_names, "vendor-x", "Microsoft")
        ctx_excluded = SignalContext(
            detected_slugs=frozenset({"vendor-x"}),
            primary_email_provider="Microsoft 365",
        )
        monkeypatch.setattr(signals_mod, "load_signals", lambda: (sig,))
        assert matched_signal_slugs(sig, ctx_excluded) == []
        assert evaluate_signals(ctx_excluded) == []

        def fake_cache_get(_domain: str) -> tuple[TenantInfo, tuple[SourceResult, ...]]:
            return (
                _make_tenant(
                    slugs=("vendor-x",),
                    services=("Microsoft",),
                    primary_email_provider="Microsoft 365",
                ),
                (),
            )

        monkeypatch.setattr(srv_introspection, "cache_get", fake_cache_get)
        explained: dict[str, Any] = dict(await srv_introspection.explain_signal("Test Signal", domain="example.com"))
        assert explained["fired"] is False
        assert explained["matched_slugs"] == []

    def test_bayesian_observations_uses_full_gateway_slugs(self) -> None:
        assert "mimecast" in GATEWAY_SLUGS
        assert "cisco-email" in GATEWAY_SLUGS
        info = _make_tenant(
            slugs=("cisco-email",),
            services=("Cisco Email Security",),
            email_gateway="Cisco Email Security",
            evidence=(
                EvidenceRecord(
                    source_type="MX",
                    raw_value="mx1.iphmx.com",
                    rule_name="Cisco Email Security",
                    slug="cisco-email",
                ),
            ),
        )
        obs = signals_from_tenant_info(info)
        assert "email_gateway_mx_observed" in obs

    @pytest.mark.asyncio
    async def test_resolver_enrich_from_related_preserves_conflict_and_lexical_insights(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        conflict_msg = "Conflicting tenant IDs detected: aaa vs bbb"
        lexical_msg = "Lexical hint: brand-like subdomain observed"
        info = _make_tenant(
            services=("Microsoft 365",),
            slugs=("microsoft-365",),
            related_domains=("related.example.com",),
            insights=(conflict_msg, lexical_msg),
            lexical_observations=(lexical_msg,),
        )
        related_res = SourceResult(
            source_name="dns",
            detected_services=("Okta",),
            detected_slugs=("okta",),
        )

        def fake_collect(*_args: Any, **_kwargs: Any) -> tuple[list[SourceResult], list[str]]:
            return [related_res], []

        monkeypatch.setattr("recon_tool.resolver._collect_related_inventory", fake_collect)
        enrich_fn: Any = _attr(resolver_mod, "_enrich_from_related")
        enriched: TenantInfo
        enriched, _all = await enrich_fn(info, [], skip_ct=True)
        assert enriched.insights[0] == conflict_msg
        assert lexical_msg in enriched.insights

    @pytest.mark.asyncio
    async def test_ephemeral_reevaluate_and_remerge_preserve_metadata_and_run_fusion(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy_id = srv_runtime.MCP_COLLECTION_POLICY.identity
        base_info = _make_tenant(
            services=("Microsoft 365",),
            slugs=("microsoft-365",),
            resolved_at="2026-12-31T00:00:00+00:00",
            resolution_vantage="default",
            resolution_policy_id=policy_id,
        )
        src = SourceResult(
            source_name="dns",
            detected_services=("Microsoft 365",),
            detected_slugs=("microsoft-365",),
        )

        fusion_calls: list[str] = []
        real_apply_fusion = fusion_apply.apply_fusion

        def spy_apply_fusion(info: TenantInfo) -> TenantInfo:
            fusion_calls.append(info.queried_domain)
            return real_apply_fusion(info)

        monkeypatch.setattr(fusion_apply, "apply_fusion", spy_apply_fusion)

        srv_runtime.cache_clear()
        try:
            srv_runtime.cache_set("example.com", base_info, [src])
            await srv_ephemeral.reevaluate_domain("example.com")
            updated = srv_runtime.cache_get("example.com")
            assert updated is not None
            info_after, _ = updated
            assert info_after.resolved_at == "2026-12-31T00:00:00+00:00"
            assert info_after.resolution_vantage == "default"
            assert info_after.resolution_policy_id == policy_id
            assert len(fusion_calls) >= 1

            srv_runtime.remerge_cached_infos()
            updated2 = srv_runtime.cache_get("example.com")
            assert updated2 is not None
            info_after2, _ = updated2
            assert info_after2.resolved_at == "2026-12-31T00:00:00+00:00"
            assert info_after2.resolution_vantage == "default"
            assert info_after2.resolution_policy_id == policy_id
            assert len(fusion_calls) >= 2
        finally:
            srv_runtime.cache_clear()

    def test_history_reconstruct_source_prefix_degraded(self) -> None:
        info = _make_tenant(degraded_sources=("source:oidc_discovery",))
        reconstruct_fn: Any = _attr(history_mod, "_reconstruct_cached_source_results")
        reconstructed: list[SourceResult] = reconstruct_fn(info)
        roles = {item.source_name for item in reconstructed}
        assert "oidc_discovery" in roles
        assert "source:oidc_discovery" not in roles


# ---------------------------------------------------------------------------
# B12. Catalog bug fixes (cosign, crowdstrike, cato, canvas-lms, blackbaud)
# ---------------------------------------------------------------------------


class TestCatalogBugFixes:
    def test_cosign_attestation_anchored_both_branches(self) -> None:
        patterns = get_txt_patterns()
        assert match_txt("cosign.pub=abc123", patterns) is not None
        assert match_txt("cosign-verification=abc123", patterns) is not None
        assert match_txt("note=cosign-verification=abc123", patterns) is None

    def test_crowdstrike_single_anchored_rule(self) -> None:
        fps = [fp for fp in load_fingerprints() if fp.slug == "crowdstrike"]
        assert len(fps) == 1
        assert fps[0].match_mode == "any"
        assert [d.pattern for d in fps[0].detections] == ["^crowdstrike-falcon-site-verification="]
        patterns = get_txt_patterns()
        assert match_txt("crowdstrike-falcon-site-verification=abc123", patterns) is not None
        assert match_txt("evaluated crowdstrike in 2026", patterns) is None

    def test_cato_slug_unified_and_vertical_cname_targets(self) -> None:
        fps = load_fingerprints()
        assert all(fp.slug != "cato-networks" for fp in fps)
        rules = get_cname_target_rules()

        _app_cato, infra_cato = dns_tables.classify_chain(["pop.cato-networks.com"], rules)
        assert infra_cato is not None
        assert infra_cato.slug == "cato"

        app_canvas, _ = dns_tables.classify_chain(["school-vanity.instructure.com"], rules)
        assert app_canvas is not None
        assert app_canvas.slug == "canvas-lms"

        app_bb, _ = dns_tables.classify_chain(["org.blackbaud.com"], rules)
        assert app_bb is not None
        assert app_bb.slug == "blackbaud"


# ---------------------------------------------------------------------------
# C1-C4. Performance caching, YAML CSafeLoader, 3.15t lock, startup fast-path
# ---------------------------------------------------------------------------


class TestPerformanceAndThreadSafety:
    def test_bayesian_network_cache_and_invalidation(self, tmp_path: Path) -> None:
        clear_network_cache()
        net1 = load_network()
        net2 = load_network()
        assert net1 is net2

        src_yaml = Path("src/recon_tool/data/bayesian_network.yaml")
        copy_path = tmp_path / "net.yaml"
        copy_path.write_text(src_yaml.read_text(encoding="utf-8"), encoding="utf-8")
        c1 = load_network(copy_path)
        c2 = load_network(copy_path)
        assert c1 is c2

        # Bump mtime and size to trigger invalidation
        copy_path.write_text(copy_path.read_text(encoding="utf-8") + "\n# comment\n", encoding="utf-8")
        st = copy_path.stat()
        os.utime(copy_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        c3 = load_network(copy_path)
        assert c3 is not c1

        clear_network_cache()
        net3 = load_network()
        assert net3 is not net1

    def test_yaml_safe_load_roundtrip(self) -> None:
        data = yaml_safe_load("alpha: 1\nbeta:\n  - x\n  - y\n")
        assert data == {"alpha": 1, "beta": ["x", "y"]}

    def test_load_motifs_concurrent_thread_safe(self) -> None:
        results: list[int] = []
        lock = threading.Lock()

        def _worker() -> None:
            motifs = load_motifs()
            with lock:
                results.append(len(motifs))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_worker) for _ in range(16)]
            for fut in futs:
                fut.result()
        assert len(results) == 16
        assert len(set(results)) == 1

    def test_cli_collection_context_fast_path_without_dns_view(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("RECON_DNS_VIEW", raising=False)
        monkeypatch.delitem(sys.modules, "recon_tool.network_policy", raising=False)
        ctx = cli_shared.cli_collection_context()
        assert isinstance(ctx, contextlib.nullcontext)
        assert "recon_tool.network_policy" not in sys.modules
        # Re-import so subsequent tests have normal state if needed
        importlib.import_module("recon_tool.network_policy")
