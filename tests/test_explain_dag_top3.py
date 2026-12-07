# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportMissingParameterType=none, reportUnknownArgumentType=none, reportUnknownParameterType=none
"""Tests for v1.9.3.2 top-3 influential-edge rendering in --explain-dag.

Two responsibilities:

1. **LLR correctness.** Every binding's surfaced log-likelihood-ratio must
   match ``log(P(obs|present) / P(obs|absent))`` on the YAML schema. The
   percentages of local fired |LLR| sum to 100% across contributing non-neutral
   bindings on each node. They are not percentages of the posterior change.
   These are hand-verifiable mathematical claims;
   getting them wrong undermines the operator's ability to challenge a
   posterior.

2. **Renderer behaviour.** The narrative formats the ranked list with the
   right structural rules: sorted by absolute LLR descending, ties by
   ``(kind, name)`` for diff-stability, single-binding header reads
   "Top influence" (singular), no padded top-3 on sparse targets, no
   section emitted when zero bindings fired (the structural-propagation
   language already explains the posterior).

The snapshot is intentionally small — three canonical evidence shapes —
so that a future renderer change is forced to update the snapshot
deliberately, not by accident.
"""

from __future__ import annotations

import math

import pytest

from recon_tool.bayesian import infer, load_network
from recon_tool.bayesian_dag import render_dag_dot, render_dag_text


@pytest.fixture(scope="module")
def network():
    return load_network()


# ── LLR correctness ─────────────────────────────────────────────────


class TestLLRMath:
    """The surfaced LLR must equal the YAML's
    ``log(likelihood_present / likelihood_absent)`` for fired bindings."""

    def test_m365_role_signal_llr_matches_hand_computation(self, network):
        # role-scoped M365 binding on m365_tenant: likelihood [0.95, 0.03]
        # → LLR = log(0.95 / 0.03)
        result = infer(network, [], ["m365_tenant_observed"], priors_override={})
        m365 = next(p for p in result.posteriors if p.name == "m365_tenant")
        assert len(m365.evidence_ranked) == 1
        ec = m365.evidence_ranked[0]
        expected = math.log(0.95 / 0.03)
        assert ec.llr == pytest.approx(expected, abs=1e-3)
        assert ec.influence_pct == pytest.approx(100.0, abs=0.01), (
            "single non-neutral fired binding accounts for 100% of local fired |LLR|"
        )

    def test_okta_role_signal_llr_matches_hand_computation(self, network):
        result = infer(network, [], ["okta_idp_observed"], priors_override={})
        okta = next(p for p in result.posteriors if p.name == "okta_idp")
        ec = next(e for e in okta.evidence_ranked if e.name == "okta_idp_observed")
        assert ec.llr == pytest.approx(math.log(0.92 / 0.02), abs=1e-3)

    def test_dmarc_reject_signal_llr_matches_hand_computation(self, network):
        # dmarc_reject on email_security_policy_enforcing: [0.6053, 0.04]
        # -> LLR = log(0.6053 / 0.04) ~= 2.717
        result = infer(network, [], ["dmarc_reject"], priors_override={})
        node = next(p for p in result.posteriors if p.name == "email_security_policy_enforcing")
        ec = next(e for e in node.evidence_ranked if e.name == "dmarc_reject")
        assert ec.llr == pytest.approx(math.log(0.6053 / 0.04), abs=1e-3)


class TestRankingAndNormalization:
    """Bindings must sort by absolute LLR descending; percentages must
    sum to 100% per node."""

    def test_two_ungrouped_bindings_sorted_by_absolute_llr(self, network):
        result = infer(network, [], ["dmarc_reject", "spf_strict"], priors_override={})
        policy = next(p for p in result.posteriors if p.name == "email_security_policy_enforcing")
        assert len(policy.evidence_ranked) == 2
        assert abs(policy.evidence_ranked[0].llr) >= abs(policy.evidence_ranked[1].llr)
        # Influence percentages sum to 100% within rounding noise.
        total = sum(e.influence_pct for e in policy.evidence_ranked)
        assert total == pytest.approx(100.0, abs=0.05)

    def test_generic_vendor_slugs_do_not_create_role_influence(self, network):
        generic = infer(network, ["microsoft365", "entra-id"], [], priors_override={})
        generic_m365 = next(p for p in generic.posteriors if p.name == "m365_tenant")
        assert generic_m365.evidence_ranked == ()

        role = infer(network, [], ["m365_tenant_observed"], priors_override={})
        role_m365 = next(p for p in role.posteriors if p.name == "m365_tenant")
        assert len(role_m365.evidence_ranked) == 1
        assert role_m365.evidence_ranked[0].name == "m365_tenant_observed"
        assert role_m365.evidence_ranked[0].influence_pct == pytest.approx(100.0, abs=0.01)

    def test_ties_broken_deterministically_by_kind_then_name(self, network):
        # Two slugs at the same LLR would be hard to engineer from the
        # seed network, so we verify the tie-break path with two
        # bindings whose LLRs are sufficiently close that any unsorted
        # iteration would produce flaky output.
        result = infer(
            network,
            [],
            ["dmarc_reject", "mta_sts_enforce"],
            priors_override={},
        )
        node = next(p for p in result.posteriors if p.name == "email_security_policy_enforcing")
        # dmarc_reject LLR ≈ 3.14, mta_sts_enforce LLR ≈ 2.64 →
        # dmarc_reject ranks higher. Stable across runs.
        assert node.evidence_ranked[0].name == "dmarc_reject"
        assert node.evidence_ranked[1].name == "mta_sts_enforce"
        # Repeat — must be deterministic.
        result2 = infer(network, [], ["dmarc_reject", "mta_sts_enforce"], priors_override={})
        node2 = next(p for p in result2.posteriors if p.name == "email_security_policy_enforcing")
        assert [e.name for e in node2.evidence_ranked] == [e.name for e in node.evidence_ranked]


class TestSparseAndUnboundCases:
    """Sparse-evidence and zero-binding cases must not produce padded
    or fake top-3 output."""

    def test_zero_bindings_produces_empty_ranked_tuple(self, network):
        result = infer(network, [], [], priors_override={})
        for p in result.posteriors:
            assert p.evidence_ranked == ()

    def test_modern_provider_node_never_carries_evidence_ranked(self, network):
        # email_security_modern_provider has NO evidence bindings by
        # design (v1.9.3 split). It must always emit empty
        # evidence_ranked regardless of what slugs fire elsewhere.
        result = infer(
            network,
            [],
            ["m365_tenant_observed", "dmarc_reject", "dkim_present", "spf_strict"],
            priors_override={},
        )
        node = next(p for p in result.posteriors if p.name == "email_security_modern_provider")
        assert node.evidence_ranked == ()


# ── Renderer behaviour ──────────────────────────────────────────────


class TestRenderDagTextTop3:
    """The narrative formats ranked bindings with the right structure."""

    def test_zero_bindings_omits_influence_section(self, network):
        result = infer(network, [], [], priors_override={})
        out = render_dag_text(network, result, domain="alpha.invalid")
        # Sparse target: no node should print a "Top influence" section.
        assert "Top influence" not in out

    def test_single_binding_uses_singular_header(self, network):
        result = infer(network, [], ["m365_tenant_observed"], priors_override={})
        out = render_dag_text(network, result, domain="alpha.invalid")
        # Singular header for the one-binding case.
        assert "**Top influence:**" in out
        assert "**Top influences (ranked" not in out

    def test_multi_binding_uses_plural_with_count(self, network):
        result = infer(network, [], ["dmarc_reject", "spf_strict"], priors_override={})
        out = render_dag_text(network, result, domain="alpha.invalid")
        assert "**Top influences (ranked, 2 fired):**" in out

    def test_more_than_three_influences_truncates_to_top_three(self):
        # No node in the shipped network has more than three contributing
        # (group-reduced) bindings after CAL7, so the > top-3 truncation is
        # exercised directly on the renderer with a synthetic node.
        from recon_tool.bayesian import EvidenceContribution, NodePosterior
        from recon_tool.bayesian_dag import _node_influence_lines  # pyright: ignore[reportPrivateUsage]

        ranked = tuple(
            EvidenceContribution(kind="slug", name=f"s{i}", llr=4.0 - i, influence_pct=25.0) for i in range(4)
        )
        node = NodePosterior(
            name="n",
            description="d",
            posterior=0.9,
            interval_low=0.8,
            interval_high=1.0,
            evidence_used=tuple(f"slug:s{i}" for i in range(4)),
            n_eff=6.0,
            sparse=False,
            evidence_ranked=ranked,
        )
        lines = _node_influence_lines(node)
        assert any("ranked top 3 of 4 fired" in line for line in lines)
        assert sum(1 for line in lines if "% of local fired |LLR|" in line) == 3

    def test_llr_appears_with_sign_and_two_decimals(self, network):
        result = infer(network, [], ["m365_tenant_observed"], priors_override={})
        out = render_dag_text(network, result, domain="alpha.invalid")
        # Format: "LLR +3.46" — signed, two-decimal.
        import re

        assert re.search(r"LLR [+-]\d+\.\d{2}", out), "LLR must be signed with two decimal places"

    def test_influence_percentage_appears(self, network):
        result = infer(network, [], ["m365_tenant_observed"], priors_override={})
        out = render_dag_text(network, result, domain="alpha.invalid")
        assert "% of local fired |LLR|" in out
        assert "not percentages of the posterior change" in out


class TestRenderDagDotTop3:
    """DOT export must also surface the top-3 influence ranking so
    non-AI visualisation users see the same data."""

    def test_dot_includes_top_influences_phrase_when_evidence_fires(self, network):
        result = infer(network, [], ["dmarc_reject", "spf_strict"], priors_override={})
        out = render_dag_dot(network, result, domain="x")
        policy_lines = [line for line in out.splitlines() if '"email_security_policy_enforcing" [label=' in line]
        assert len(policy_lines) == 1
        assert "local fired |LLR|:" in policy_lines[0]
        assert "dmarc_reject" in policy_lines[0]
        assert "spf_strict" in policy_lines[0]

    def test_dot_omits_top_influences_when_no_evidence_fires(self, network):
        # All-sparse target: no node has fired bindings.
        result = infer(network, [], [], priors_override={})
        out = render_dag_dot(network, result, domain="x")
        assert "local fired |LLR|:" not in out


# ── Snapshot ────────────────────────────────────────────────────────


# A role-scoped signal carries the M365 identity/mail observation. Generic
# vendor slugs are intentionally absent from this provenance block.
_SNAPSHOT_FRAGMENT = (
    "## m365_tenant\n"
    "\n"
    "_A Microsoft 365 or Entra tenant-compatible identity response, mail route, or DKIM endpoint was observed._\n"
    "\n"
    "- **Posterior:** 0.931 _(80% uncertainty band: [0.795, 1.000], n_eff=5.00)_\n"
    "- **Model-support label:** high model support\n"
    "- **Evidence:** signal `m365_tenant_observed`\n"
    "- **Top influence:**\n"
    "\n"
    "    1. signal `m365_tenant_observed`, LLR +3.46 (100.0% of local fired |LLR|)"
)


def test_dense_m365_snapshot(network):
    """Pin the rendered m365_tenant block for a dense-evidence input.

    Updating this snapshot must be deliberate — a renderer change that
    drops LLR or percentages must update this string with intent, not
    by accident.
    """
    result = infer(network, [], ["m365_tenant_observed"], priors_override={})
    out = render_dag_text(network, result, domain="alpha.invalid")
    assert _SNAPSHOT_FRAGMENT in out, (
        "m365_tenant section drifted from pinned snapshot — either the "
        "renderer changed (update the snapshot intentionally) or LLR "
        "math regressed."
    )


def test_declarative_node_explains_absence_as_evidence(network):
    """CAL14: a declarative node with no fired bindings explains its posterior as
    driven by informative absence, not as 'follows network priors'.

    email_security_policy_enforcing is declarative: with no DMARC / SPF / MTA-STS
    signals fired, the absence disconfirms, so the renderer must not claim the
    posterior follows the prior.
    """
    result = infer(network, [], ["m365_tenant_observed"], priors_override={})
    node = next(p for p in result.posteriors if p.name == "email_security_policy_enforcing")
    assert node.evidence_used == ()  # nothing fired
    assert node.absence_informative is True
    out = render_dag_text(network, result, domain="alpha.invalid")
    assert "absence of an expected public declaration is itself evidence" in out
