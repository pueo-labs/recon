# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportPrivateUsage=none
"""Tests for v1.9.1 conflict provenance on NodePosterior.

The v1.7 conflict-aware merger captures which sources disagreed on
which fields. Pre-v1.9.1, only the count of conflict-fields fed the
n_eff penalty; the source-pair detail was dropped before reaching the
posterior. v1.9.1 carries the structured detail through to
``NodePosterior.conflict_provenance`` so ``--explain-dag`` and the
``--json`` output can name the disagreeing sources.
"""

from __future__ import annotations

from dataclasses import replace

from recon_tool.bayesian import (
    ConflictProvenance,
    infer,
    infer_from_tenant_info,
    load_network,
)
from recon_tool.bayesian_dag import render_dag_dot, render_dag_text
from recon_tool.cache import _parse_posterior_observations, tenant_info_from_dict, tenant_info_to_dict
from recon_tool.formatter import format_tenant_dict
from recon_tool.models import (
    CandidateValue,
    MergeConflicts,
    NodeConflict,
    PosteriorObservation,
    TenantInfo,
)


def _bare_tenant_info(**overrides: object) -> TenantInfo:
    base = TenantInfo(
        tenant_id=None,
        display_name="Synthetic Alpha",
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        services=(),
        slugs=("microsoft365",),
        auth_type="Federated",
        dmarc_policy="reject",
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


class TestConflictProvenanceExtraction:
    def test_no_merge_conflicts_yields_empty_tuple(self) -> None:
        info = _bare_tenant_info()
        result = infer_from_tenant_info(info)
        for p in result.posteriors:
            assert p.conflict_provenance == ()

    def test_populated_when_merge_conflicts_present(self) -> None:
        conflicts = MergeConflicts(
            auth_type=(
                CandidateValue(value="Federated", source="graph", confidence="high"),
                CandidateValue(value="Managed", source="openid_config", confidence="medium"),
            ),
            dmarc_policy=(
                CandidateValue(value="reject", source="dns_txt", confidence="high"),
                CandidateValue(value="quarantine", source="report_uri", confidence="low"),
            ),
        )
        info = _bare_tenant_info(merge_conflicts=conflicts)
        result = infer_from_tenant_info(info)
        by_name = {p.name: p for p in result.posteriors}
        assert result.conflict_count == 2
        # auth_type conflicts apply to M365/identity nodes, not DMARC or CDN/AWS.
        for name in ("m365_tenant", "federated_identity", "okta_idp", "email_security_modern_provider"):
            assert [c.field for c in by_name[name].conflict_provenance] == ["auth_type"]
            assert by_name[name].conflict_provenance[0].sources == ("graph", "openid_config")
            assert by_name[name].conflict_provenance[0].magnitude > 0
        # dmarc_policy conflicts apply only to email_security_policy_enforcing.
        policy_cp = by_name["email_security_policy_enforcing"].conflict_provenance
        assert [c.field for c in policy_cp] == ["dmarc_policy"]
        assert policy_cp[0].sources == ("dns_txt", "report_uri")
        # Unrelated infrastructure nodes are never penalized or marked sparse by
        # identity or DMARC conflicts.
        for name in ("cdn_fronting", "aws_hosting", "email_gateway_present", "google_workspace_tenant"):
            assert by_name[name].conflict_provenance == ()

    def test_display_name_conflict_does_not_mark_cdn_sparse(self) -> None:
        net = load_network()
        cp = (ConflictProvenance(field="display_name", sources=("graph", "openid_config"), magnitude=1.5),)
        result = infer(net, [], ["cdn_cname_observed", "m365_tenant_observed"], conflicts=cp, priors_override={})
        by_name = {p.name: p for p in result.posteriors}
        assert by_name["cdn_fronting"].n_eff == 5.0
        assert not by_name["cdn_fronting"].sparse
        assert by_name["cdn_fronting"].conflict_provenance == ()
        assert by_name["m365_tenant"].n_eff == 4.0
        assert by_name["m365_tenant"].sparse
        assert by_name["m365_tenant"].conflict_provenance == cp

    def test_dedupes_repeated_sources(self) -> None:
        conflicts = MergeConflicts(
            tenant_id=(
                CandidateValue(value="aaa-bbb", source="graph", confidence="high"),
                CandidateValue(value="ccc-ddd", source="graph", confidence="medium"),
                CandidateValue(value="eee-fff", source="openid_config", confidence="low"),
            ),
        )
        info = _bare_tenant_info(merge_conflicts=conflicts)
        result = infer_from_tenant_info(info)
        first = result.posteriors[0]
        assert len(first.conflict_provenance) == 1
        record = first.conflict_provenance[0]
        assert record.field == "tenant_id"
        assert record.sources == ("graph", "openid_config")


class TestConflictProvenanceInfer:
    def test_explicit_conflicts_overrides_count(self) -> None:
        net = load_network()
        cp = (ConflictProvenance(field="auth_type", sources=("a", "b"), magnitude=1.5),)
        result = infer(
            net,
            observed_slugs={"microsoft365"},
            observed_signals=set(),
            conflict_field_count=99,  # ignored when conflicts is non-empty
            conflicts=cp,
        )
        assert result.conflict_count == 1
        by_name = {p.name: p for p in result.posteriors}
        for name in ("m365_tenant", "federated_identity", "okta_idp", "email_security_modern_provider"):
            assert by_name[name].conflict_provenance == cp
        for name in ("cdn_fronting", "aws_hosting", "email_security_policy_enforcing"):
            assert by_name[name].conflict_provenance == ()

    def test_count_path_yields_empty_provenance(self) -> None:
        net = load_network()
        result = infer(
            net,
            observed_slugs={"microsoft365"},
            observed_signals=set(),
            conflict_field_count=2,
        )
        assert result.conflict_count == 2
        for p in result.posteriors:
            assert p.conflict_provenance == ()


class TestSerialization:
    def _info_with_one_posterior(self) -> TenantInfo:
        node = load_network().get("m365_tenant")
        po = PosteriorObservation(
            name="m365_tenant",
            description=node.description,
            posterior=0.7,
            interval_low=0.4,
            interval_high=0.9,
            evidence_used=("signal:m365_tenant_observed",),
            n_eff=5.0,
            sparse=False,
            conflict_provenance=(
                NodeConflict(
                    field="auth_type",
                    sources=("graph", "openid_config"),
                    magnitude=1.5,
                ),
            ),
        )
        return _bare_tenant_info(posterior_observations=(po,))

    def test_json_shape(self) -> None:
        info = self._info_with_one_posterior()
        d = format_tenant_dict(info)
        po = d["posterior_observations"]
        assert len(po) == 1
        entry = po[0]
        assert "conflict_provenance" in entry
        cp = entry["conflict_provenance"]
        assert cp == [{"field": "auth_type", "sources": ["graph", "openid_config"], "magnitude": 1.5}]

    def test_json_empty_array_when_no_conflicts(self) -> None:
        node = load_network().get("m365_tenant")
        po = PosteriorObservation(
            name="m365_tenant",
            description=node.description,
            posterior=0.7,
            interval_low=0.4,
            interval_high=0.9,
            evidence_used=("signal:m365_tenant_observed",),
            n_eff=5.0,
            sparse=False,
        )
        info = _bare_tenant_info(posterior_observations=(po,))
        d = format_tenant_dict(info)
        assert d["posterior_observations"][0]["conflict_provenance"] == []

    def test_cache_round_trip(self) -> None:
        info = self._info_with_one_posterior()
        d = format_tenant_dict(info)
        parsed = _parse_posterior_observations(d)
        assert len(parsed) == 1
        assert parsed[0].conflict_provenance == (
            NodeConflict(field="auth_type", sources=("graph", "openid_config"), magnitude=1.5),
        )

    def test_cache_serializer_preserves_conflict_provenance(self) -> None:
        info = self._info_with_one_posterior()
        d = tenant_info_to_dict(info)
        assert d["posterior_observations"][0]["conflict_provenance"] == [
            {"field": "auth_type", "sources": ["graph", "openid_config"], "magnitude": 1.5}
        ]

        restored = tenant_info_from_dict(d)
        assert restored.posterior_observations[0].conflict_provenance == (
            NodeConflict(field="auth_type", sources=("graph", "openid_config"), magnitude=1.5),
        )

    def test_cache_round_trip_pre_v191_payload(self) -> None:
        """Old cache entries lack conflict_provenance; parse to empty tuple."""
        legacy = {
            "posterior_observations": [
                {
                    "name": "m365_tenant",
                    "description": "Microsoft 365 tenant.",
                    "posterior": 0.7,
                    "interval_low": 0.4,
                    "interval_high": 0.9,
                    "evidence_used": ["slug:microsoft365"],
                    "n_eff": 5.0,
                    "sparse": False,
                }
            ]
        }
        parsed = _parse_posterior_observations(legacy)
        assert len(parsed) == 1
        assert parsed[0].conflict_provenance == ()


class TestDagRendering:
    def _result_with_conflicts(self):
        net = load_network()
        cp = (ConflictProvenance(field="auth_type", sources=("graph", "openid_config"), magnitude=1.5),)
        result = infer(
            net,
            observed_slugs={"microsoft365"},
            observed_signals=set(),
            conflicts=cp,
        )
        return net, result

    def test_text_renderer_surfaces_conflicts(self) -> None:
        net, result = self._result_with_conflicts()
        out = render_dag_text(net, result, domain="alpha.invalid")
        assert "**Conflicts:**" in out
        assert "auth_type" in out
        assert "graph vs openid_config" in out

    def test_text_renderer_omits_conflict_line_when_clean(self) -> None:
        net = load_network()
        result = infer(
            net,
            observed_slugs={"microsoft365"},
            observed_signals=set(),
        )
        out = render_dag_text(net, result, domain="alpha.invalid")
        assert "**Conflicts:**" not in out

    def test_dot_renderer_annotates_conflicts(self) -> None:
        net, result = self._result_with_conflicts()
        out = render_dag_dot(net, result, domain="alpha.invalid")
        assert "conflicts: auth_type" in out
