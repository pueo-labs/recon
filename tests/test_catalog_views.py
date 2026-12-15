"""Tests for immutable identity-keyed catalog views and formatter caching."""

from __future__ import annotations

from types import MappingProxyType

import pytest

from recon_tool.catalog_views import (
    clear_catalog_views_cache,
    first_sentence,
    get_catalog_views,
)
from recon_tool.collection_view import collection_observable_info
from recon_tool.ecosystem import build_ecosystem_report
from recon_tool.fingerprints import (
    DetectionRule,
    Fingerprint,
    clear_ephemeral,
    inject_ephemeral,
    load_fingerprints,
    reload_fingerprints,
)
from recon_tool.formatter.classify import (
    categorize_services,
    provider_line,
    slug_to_relationship_metadata,
)
from recon_tool.formatter.classify_tables import SLUG_DISPLAY_OVERRIDES
from recon_tool.formatter.connection_map import (
    build_connection_map,
    name_to_slug,
    summaries_by_slug,
    summary_for_role,
)
from recon_tool.formatter.markdown import format_tenant_markdown
from recon_tool.formatter.roles import identity_role_vendors
from recon_tool.formatter.serialize import format_tenant_dict
from recon_tool.models import CertSummary, EvidenceRecord, TenantInfo


@pytest.fixture(autouse=True)
def _reset_catalog_caches() -> None:
    clear_ephemeral()
    clear_catalog_views_cache()
    reload_fingerprints()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ""),
        ("   \n\t  ", ""),
        ("Single clause without period", "Single clause without period"),
        ("First sentence. Second sentence.", "First sentence."),
        ("  Extra   spaces\nhere.  Next line. ", "Extra spaces here."),
        ("Domain foo.example.com without space after dot.", "Domain foo.example.com without space after dot."),
    ],
)
def test_first_sentence_boundaries(raw: str, expected: str) -> None:
    assert first_sentence(raw) == expected


def test_catalog_views_match_fresh_reference_and_reuse_by_tuple_identity() -> None:
    fps = load_fingerprints()
    views1 = get_catalog_views(fps)
    views2 = get_catalog_views(fps)
    assert views1 is views2
    assert isinstance(views1.slug_to_name, MappingProxyType)
    assert isinstance(views1.summaries_by_slug, MappingProxyType)

    # Verify exact parity with uncached reference construction.
    assert dict(views1.slug_to_name) == {fp.slug: fp.name for fp in fps}
    assert dict(views1.name_to_slug) == {fp.name: fp.slug for fp in fps}
    expected_display = {fp.name: fp.slug for fp in fps}
    for slug, name in SLUG_DISPLAY_OVERRIDES.items():
        expected_display.setdefault(name, slug)
    assert dict(views1.display_name_to_slug) == expected_display
    assert dict(views1.slug_to_provider_group) == {
        fp.slug: fp.provider_group for fp in fps if fp.provider_group is not None
    }
    assert dict(views1.slug_to_parent_vendor) == {
        fp.slug: fp.parent_vendor for fp in fps if fp.parent_vendor is not None
    }

    expected_summaries: dict[str, list[tuple[str, str]]] = {}
    for fp in fps:
        rows = expected_summaries.setdefault(fp.slug, [])
        seen = {item[0] for item in rows}
        for det in fp.detections:
            sentence = first_sentence(det.description)
            if not sentence or det.type in seen:
                continue
            rows.append((det.type, sentence))
            seen.add(det.type)
    assert summaries_by_slug() == expected_summaries


def test_catalog_views_invalidate_on_ephemeral_reload_and_monkeypatch(monkeypatch: pytest.MonkeyPatch) -> None:
    base_views = get_catalog_views(load_fingerprints())
    assert "synthetic-cache-probe" not in base_views.slug_to_name

    ephemeral = Fingerprint(
        name="Synthetic Cache Probe",
        slug="synthetic-cache-probe",
        category="Infrastructure",
        confidence="high",
        m365=False,
        detections=(DetectionRule(type="txt", pattern="^synthetic-cache-probe=", description="Probe first. Second."),),
        parent_vendor="Synthetic Parent",
        product_family="Synthetic Family",
    )
    inject_ephemeral(ephemeral)
    try:
        updated_views = get_catalog_views(load_fingerprints())
        assert updated_views is not base_views
        assert updated_views.slug_to_name["synthetic-cache-probe"] == "Synthetic Cache Probe"
        assert updated_views.slug_to_parent_vendor["synthetic-cache-probe"] == "Synthetic Parent"
        assert updated_views.summaries_by_slug["synthetic-cache-probe"] == (("txt", "Probe first."),)
        assert (
            summary_for_role(
                "synthetic-cache-probe",
                "verification",
                updated_views.summaries_by_slug,
                by_type_catalog=updated_views.summary_by_slug_and_type,
            )
            == "Probe first."
        )
    finally:
        clear_ephemeral()

    cleared_views = get_catalog_views(load_fingerprints())
    assert "synthetic-cache-probe" not in cleared_views.slug_to_name

    # Mutable list input (e.g. test monkeypatch) must never poison the tuple cache.
    custom_list = [ephemeral]
    list_views = get_catalog_views(custom_list)
    assert list_views.slug_to_name == {"synthetic-cache-probe": "Synthetic Cache Probe"}
    assert get_catalog_views(load_fingerprints()) is cleared_views

    # Monkeypatching load_fingerprints inside connection_map is observed immediately.
    monkeypatch.setattr("recon_tool.formatter.connection_map.load_fingerprints", lambda: (ephemeral,))
    assert name_to_slug()["Synthetic Cache Probe"] == "synthetic-cache-probe"
    assert summaries_by_slug() == {"synthetic-cache-probe": [("txt", "Probe first.")]}


def test_public_dict_accessors_isolate_caller_mutations() -> None:
    summaries = summaries_by_slug()
    first_key = next(iter(summaries))
    summaries[first_key].append(("txt", "MUTATED"))
    summaries["injected"] = [("txt", "BAD")]

    fresh_summaries = summaries_by_slug()
    assert "injected" not in fresh_summaries
    assert ("txt", "MUTATED") not in fresh_summaries[first_key]

    names = name_to_slug()
    names["Injected Name"] = "injected"
    assert "Injected Name" not in name_to_slug()

    meta = slug_to_relationship_metadata()
    first_meta_key = next(iter(meta))
    meta[first_meta_key]["parent_vendor"] = "MUTATED"
    assert slug_to_relationship_metadata()[first_meta_key]["parent_vendor"] != "MUTATED"


def test_observable_fast_path_preserves_degraded_channel_masking_and_format_parity() -> None:
    degraded = TenantInfo(
        queried_domain="alpha.invalid",
        display_name="Synthetic Alpha",
        default_domain="alpha.onmicrosoft.com",
        tenant_id="00000000-0000-4000-8000-000000000001",
        slugs=("microsoft365", "cloudflare", "proofpoint", "dmarc"),
        services=("Microsoft 365", "Cloudflare", "Proofpoint", "DMARC"),
        evidence=(
            EvidenceRecord("OIDC", "tenant-id", "OIDC Discovery", "microsoft365"),
            EvidenceRecord("MX", "alpha.mail.protection.outlook.com", "Microsoft 365", "microsoft365"),
            EvidenceRecord("MX", "mx1.pphosted.com", "Proofpoint", "proofpoint"),
            EvidenceRecord("NS", "ns1.cloudflare.com", "Cloudflare", "cloudflare"),
        ),
        degraded_sources=("dns:mx",),
        cert_summary=CertSummary(
            cert_count=3,
            issuer_diversity=1,
            issuance_velocity=1,
            newest_cert_age_days=5,
            oldest_cert_age_days=90,
            top_issuers=("Synthetic CA",),
        ),
        sources=("dns", "oidc"),
    )

    observable = collection_observable_info(degraded)
    assert provider_line(degraded) == provider_line(observable, _observable=True)
    assert categorize_services(degraded) == categorize_services(observable, _observable=True)
    assert identity_role_vendors(degraded) == identity_role_vendors(observable, _observable=True)
    assert build_connection_map(degraded) == build_connection_map(observable, _observable=True)

    payload = format_tenant_dict(degraded)
    # MX channel is unavailable, so Proofpoint MX gateway must stay masked.
    assert payload["email_gateway"] is None
    assert payload["connection_map"] == build_connection_map(degraded)
    assert "Microsoft 365" in payload["fingerprint_metadata"] or "microsoft365" in payload["fingerprint_metadata"]

    full_md = format_tenant_markdown(degraded, full=True)
    assert "Identity" in full_md
    assert "Cloud" in full_md

    eco = build_ecosystem_report({"a.invalid": degraded, "b.invalid": degraded}, input_count=2)
    assert any(edge.edge_type == "top_issuer" for edge in eco.hyperedges)
