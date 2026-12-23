"""Tests for Stage 2 (#512 / ADR-0020) provenance envelope retention across 1.0 and 1.1."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, cast

import dns.asyncquery
import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from jsonschema import Draft202012Validator, FormatChecker

from recon_tool.capsule import (
    CAPSULE_SCHEMA_VERSION,
    SUPPORTED_CAPSULE_SCHEMA_VERSIONS,
    CollectionContext,
    build_capsule,
    compare_capsules,
    content_digest,
    replay_capsule,
    validate_capsule,
)
from recon_tool.collection_view import collection_observable_result
from recon_tool.history import HistoryConfig, get_run, import_capsule
from recon_tool.models import ConfidenceLevel, EvidenceRecord, SourceResult, TenantInfo
from recon_tool.network_policy import CollectionPolicy, collection_scope
from recon_tool.review_bundle import (
    REVIEW_BUNDLE_SCHEMA_VERSION,
    SUPPORTED_REVIEW_BUNDLE_SCHEMA_VERSIONS,
    ReviewCollectionContext,
    build_review_bundle,
    validate_review_bundle,
)
from recon_tool.sources.dns import DNSSource

_ROOT = Path(__file__).resolve().parents[1]
_START = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
_END = _START + timedelta(seconds=2)
_SAFE_POLICY = CollectionPolicy("caller-safe", ("1.1.1.1", "1.0.0.1"), "cloudflare-dns.com")
_SOA_RDATA = "ns1.alpha.invalid. hostmaster.alpha.invalid. 2026122201 3600 900 1209600 120"


def _capsule_validator() -> Draft202012Validator:
    raw: object = json.loads((_ROOT / "docs" / "observation-capsule-schema.json").read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    schema = cast("dict[str, Any]", raw)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _review_validator() -> Draft202012Validator:
    raw: object = json.loads((_ROOT / "docs" / "review-bundle-schema.json").read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    schema = cast("dict[str, Any]", raw)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _without_digest(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "content_digest"}


def _re_sign_capsule(capsule: dict[str, Any]) -> dict[str, Any]:
    capsule["content_digest"] = content_digest(_without_digest(capsule))
    return capsule


def _re_sign_review_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    bundle["content_digest"] = content_digest(_without_digest(bundle))
    return bundle


class _SchemaValidator(Protocol):
    def iter_errors(self, instance: object) -> Iterable[object]: ...


def _schema_errors(validator: Draft202012Validator, doc: dict[str, Any]) -> list[object]:
    typed_validator = cast("_SchemaValidator", cast("object", validator))
    return list(typed_validator.iter_errors(doc))


def _wire_response(
    request: dns.message.Message,
    *,
    rcode: int = int(dns.rcode.NOERROR),
    answers: list[tuple[str, int, str, list[str]]] | None = None,
    authority_soa: tuple[str, int, str] | None = None,
    ede_options: tuple[tuple[int, str], ...] = (),
) -> dns.message.Message:
    response = dns.message.make_response(request)
    response.set_rcode(dns.rcode.Rcode(rcode))
    response.flags |= int(dns.flags.AD)
    if ede_options:
        options: list[dns.edns.Option] = [
            dns.edns.EDEOption(dns.edns.EDECode(code), text) for code, text in ede_options
        ]
        response.use_edns(edns=0, payload=1232, options=options)
    for owner, ttl, rdtype, records in answers or []:
        response.answer.append(dns.rrset.from_text(owner, ttl, "IN", rdtype, *records))
    if authority_soa is not None:
        soa_owner, soa_ttl, soa_rdata = authority_soa
        response.authority.append(dns.rrset.from_text(soa_owner, soa_ttl, "IN", "SOA", soa_rdata))
    return dns.message.from_wire(response.to_wire())


@pytest.mark.asyncio
async def test_dns_source_retains_unavailable_reasons_and_record_ttls_without_ede_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain = "alpha.invalid"
    ede_extra_text = "internal-resolver-node-99.private"

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        question = request.question[0]
        qname = str(question.name).rstrip(".").lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        if qname == domain and rdtype == "MX":
            return _wire_response(
                request,
                answers=[(f"{domain}.", 300, "MX", ["10 mx.alpha.invalid."])],
            )
        if qname == f"_dmarc.{domain}" and rdtype == "TXT":
            return _wire_response(
                request,
                rcode=int(dns.rcode.SERVFAIL),
                ede_options=((22, ede_extra_text),),
            )
        if qname == domain and rdtype == "TXT":
            return _wire_response(
                request,
                authority_soa=(f"{domain}.", 180, _SOA_RDATA),
            )
        return _wire_response(
            request,
            authority_soa=(f"{qname}.", 60, _SOA_RDATA),
        )

    async def fake_mta_sts(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)
    monkeypatch.setattr("recon_tool.sources.dns_email._fetch_mta_sts_policy", fake_mta_sts)

    with collection_scope(_SAFE_POLICY):
        result = await DNSSource().lookup(domain, skip_ct=True)

    assert result.dns_unavailable_reasons == ("no_reachable_authority",)
    ttls = dict(result.dns_record_ttls)
    assert ttls["MX"] == 300
    assert ttls["TXT"] == 120
    assert ede_extra_text not in repr(result)

    all_failed = replace(
        result,
        source_unavailable=True,
        error="DNS resolution unavailable",
        degraded_sources=("dns_records",),
        dns_record_ttls=(("TXT", 120),),
        dns_unavailable_reasons=("no_reachable_authority",),
    )
    projected = collection_observable_result(all_failed)
    assert projected.dns_record_ttls == ()
    assert projected.dns_unavailable_reasons == ("no_reachable_authority",)


def _sample_inputs() -> tuple[TenantInfo, SourceResult, CollectionContext]:
    evidence = (
        EvidenceRecord("TXT", "google-site-verification=token1", "Google Site Verification", "google"),
        EvidenceRecord("DMARC", "v=DMARC1; p=reject", "DMARC", "dmarc"),
    )
    info = TenantInfo(
        tenant_id=None,
        display_name="Alpha Invalid",
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        confidence=ConfidenceLevel.MEDIUM,
        sources=("dns_records",),
        services=("DMARC",),
        slugs=("dmarc",),
        dmarc_policy="reject",
        spf_include_count=1,
        mta_sts_mode="enforce",
        evidence=evidence,
        resolved_at=_END.isoformat(),
        ct_attempt_outcome="skipped",
    )
    source = SourceResult(
        source_name="dns_records",
        dmarc_policy="reject",
        spf_include_count=1,
        mta_sts_mode="enforce",
        raw_dns_records=(("TXT", "v=spf1 -all"), ("SPF", "v=spf1 -all"), ("DMARC", "v=DMARC1; p=reject")),
        evidence=evidence,
        ct_attempt_outcome="skipped",
        dns_unavailable_reasons=("timeout",),
        dns_record_ttls=(("DMARC", 600), ("MTA_STS", 900), ("TXT", 300)),
    )
    context = CollectionContext(
        started_at=_START,
        ended_at=_END,
        ct_enabled=False,
        direct_probes=False,
        timeout_seconds=30.0,
        vantage="caller-safe",
    )
    return info, source, context


def test_capsule_1_1_envelope_and_fact_id_invariance() -> None:
    assert CAPSULE_SCHEMA_VERSION == "1.1"
    assert set(SUPPORTED_CAPSULE_SCHEMA_VERSIONS) == {"1.0", "1.1"}
    info, source, context = _sample_inputs()
    validator = _capsule_validator()
    capsule_v11 = build_capsule(info, (source,), context)
    assert not _schema_errors(validator, capsule_v11)

    dns_opp = capsule_v11["source_opportunities"][0]
    assert dns_opp["unavailable_reasons"] == ["timeout"]

    by_key = {(fact["kind"], fact["key"]): fact for fact in capsule_v11["observations"]}
    assert by_key[("retained_dns_record", "TXT")]["expires_at"] == (_END + timedelta(seconds=300)).isoformat()
    assert by_key[("retained_dns_record", "SPF")]["expires_at"] == (_END + timedelta(seconds=300)).isoformat()
    assert by_key[("retained_dns_record", "DMARC")]["expires_at"] == (_END + timedelta(seconds=600)).isoformat()
    assert by_key[("normalized_scalar", "dmarc_policy")]["expires_at"] == (_END + timedelta(seconds=600)).isoformat()
    assert (
        by_key[("normalized_scalar", "spf_include_count")]["expires_at"] == (_END + timedelta(seconds=300)).isoformat()
    )
    assert by_key[("normalized_scalar", "mta_sts_mode")]["expires_at"] == (_END + timedelta(seconds=900)).isoformat()

    capsule_v10 = copy.deepcopy(capsule_v11)
    capsule_v10["capsule_schema_version"] = "1.0"
    capsule_v10["source_opportunities"][0].pop("unavailable_reasons", None)
    for fact in capsule_v10["observations"]:
        fact.pop("expires_at", None)
    _re_sign_capsule(capsule_v10)

    validate_capsule(capsule_v10)
    assert not _schema_errors(validator, capsule_v10)
    assert [f["fact_id"] for f in capsule_v11["observations"]] == [f["fact_id"] for f in capsule_v10["observations"]]

    assert replay_capsule(capsule_v10)["capsule_schema_version"] == "1.1"

    delta_with_reason = compare_capsules(capsule_v10, capsule_v11)
    assert delta_with_reason["observation"]["changed"] is False
    assert delta_with_reason["collection_regime"]["changed"] is True

    source_no_reason = replace(source, dns_unavailable_reasons=())
    capsule_v11_clean = build_capsule(info, (source_no_reason,), context)
    assert compare_capsules(capsule_v10, capsule_v11_clean)["has_changes"] is False


def test_capsule_version_guards_reject_misplaced_or_invalid_envelope_fields() -> None:
    info, source, context = _sample_inputs()
    capsule_v11 = build_capsule(info, (source,), context)
    validator = _capsule_validator()

    bad_v10_opp = copy.deepcopy(capsule_v11)
    bad_v10_opp["capsule_schema_version"] = "1.0"
    for fact in bad_v10_opp["observations"]:
        fact.pop("expires_at", None)
    _re_sign_capsule(bad_v10_opp)
    with pytest.raises(ValueError, match="unknown or missing"):
        validate_capsule(bad_v10_opp)
    assert _schema_errors(validator, bad_v10_opp)

    bad_v10_fact = copy.deepcopy(capsule_v11)
    bad_v10_fact["capsule_schema_version"] = "1.0"
    bad_v10_fact["source_opportunities"][0].pop("unavailable_reasons", None)
    _re_sign_capsule(bad_v10_fact)
    with pytest.raises(ValueError, match="unknown or missing"):
        validate_capsule(bad_v10_fact)
    assert _schema_errors(validator, bad_v10_fact)

    bad_empty_reason = copy.deepcopy(capsule_v11)
    bad_empty_reason["source_opportunities"][0]["unavailable_reasons"] = []
    _re_sign_capsule(bad_empty_reason)
    with pytest.raises(ValueError, match="non-empty"):
        validate_capsule(bad_empty_reason)

    bad_unknown_reason = copy.deepcopy(capsule_v11)
    bad_unknown_reason["source_opportunities"][0]["unavailable_reasons"] = ["arbitrary_ede_free_text"]
    _re_sign_capsule(bad_unknown_reason)
    with pytest.raises(ValueError, match="unsupported value"):
        validate_capsule(bad_unknown_reason)
    assert _schema_errors(validator, bad_unknown_reason)

    bad_expiry = copy.deepcopy(capsule_v11)
    for fact in bad_expiry["observations"]:
        if "expires_at" in fact:
            fact["expires_at"] = _START.isoformat()
            break
    _re_sign_capsule(bad_expiry)
    with pytest.raises(ValueError, match=r"must not precede collection\.ended_at"):
        validate_capsule(bad_expiry)


def test_review_bundle_1_1_and_1_0_backward_compatibility() -> None:
    assert REVIEW_BUNDLE_SCHEMA_VERSION == "1.1"
    assert set(SUPPORTED_REVIEW_BUNDLE_SCHEMA_VERSIONS) == {"1.0", "1.1"}
    info, source, _ = _sample_inputs()
    validator = _review_validator()
    review_ctx = ReviewCollectionContext(
        started_at=_START,
        ended_at=_END,
        ct_enabled=False,
        timeout_seconds=30.0,
        vantage="caller-safe",
    )
    bundle_v11 = build_review_bundle(info, (source,), "alpha.invalid", review_ctx, generated_at=_END)
    validate_review_bundle(bundle_v11)
    assert not _schema_errors(validator, bundle_v11)
    assert bundle_v11["source_opportunities"][0]["unavailable_reasons"] == ["timeout"]

    bundle_v10 = copy.deepcopy(bundle_v11)
    bundle_v10["schema_version"] = "1.0"
    bundle_v10["source_opportunities"][0].pop("unavailable_reasons", None)
    _re_sign_review_bundle(bundle_v10)
    validate_review_bundle(bundle_v10)
    assert not _schema_errors(validator, bundle_v10)

    bad_v10 = copy.deepcopy(bundle_v10)
    bad_v10["source_opportunities"][0]["unavailable_reasons"] = ["timeout"]
    _re_sign_review_bundle(bad_v10)
    with pytest.raises(ValueError, match="unknown or missing"):
        validate_review_bundle(bad_v10)
    assert _schema_errors(validator, bad_v10)


def test_history_round_trip_preserves_capsule_1_1_envelope(tmp_path: Path) -> None:
    info, source, context = _sample_inputs()
    capsule_v11 = build_capsule(info, (source,), context)
    cfg = HistoryConfig(enabled=True, store_dir=tmp_path, scope=("alpha.invalid",))
    imported = import_capsule(capsule_v11, store_dir=cfg.store_dir)
    assert imported.status == "imported"
    detail = get_run(cfg.store_dir, imported.run_id)
    assert detail.receipt["capsule_schema_version"] == "1.1"
    assert detail.receipt["source_opportunities"][0]["unavailable_reasons"] == ["timeout"]
