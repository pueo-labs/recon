"""Tests for Stage 1 DNS response metadata capture and caller-safe EDNS0/AD (#512)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import dns.asyncquery
import dns.asyncresolver
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.nameserver
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx
import pytest

from recon_tool import resolver
from recon_tool.formatter.serialize import format_tenant_dict
from recon_tool.network_policy import OPERATOR_POLICY, CollectionPolicy, collection_scope
from recon_tool.sources import dns_base
from recon_tool.sources.dns import DNSSource

_SAFE_POLICY = CollectionPolicy("caller-safe", ("1.1.1.1", "1.0.0.1"), "cloudflare-dns.com")
_SOA_RDATA = "ns1.alpha.test. hostmaster.alpha.test. 2026122201 3600 900 1209600 180"


@dataclass(frozen=True, slots=True)
class _WireFlags:
    ad: bool = False
    ede_options: tuple[tuple[int, str], ...] = ()


def _build_wire_response(
    request: dns.message.Message,
    *,
    rcode: int = int(dns.rcode.NOERROR),
    answers: list[tuple[str, int, str, list[str]]] | None = None,
    authority_soa: tuple[str, int, str] | None = None,
    flags: _WireFlags | None = None,
) -> dns.message.Message:
    wire_flags = flags if flags is not None else _WireFlags()
    response = dns.message.make_response(request)
    response.set_rcode(dns.rcode.Rcode(rcode))
    if wire_flags.ad:
        response.flags |= int(dns.flags.AD)
    else:
        response.flags &= ~int(dns.flags.AD)
    if wire_flags.ede_options:
        options: list[dns.edns.Option] = []
        for code, text in wire_flags.ede_options:
            options.append(dns.edns.EDEOption(dns.edns.EDECode(code), text))
        response.use_edns(edns=0, payload=1232, options=options)
    for owner, ttl, rdtype, records in answers or []:
        response.answer.append(dns.rrset.from_text(owner, ttl, "IN", rdtype, *records))
    if authority_soa is not None:
        soa_owner, soa_ttl, soa_rdata = authority_soa
        response.authority.append(dns.rrset.from_text(soa_owner, soa_ttl, "IN", "SOA", soa_rdata))
    return dns.message.from_wire(response.to_wire())


@pytest.mark.asyncio
async def test_caller_safe_resolver_sets_edns0_and_ad_without_do(monkeypatch: pytest.MonkeyPatch) -> None:
    """Caller-safe scope asks for EDNS0 + RD|AD (DO off) while host resolver stays untouched."""
    host_resolver = dns_base.get_resolver()
    assert host_resolver is dns_base.HOST_RESOLVER
    host_edns_before = host_resolver.edns
    host_flags_before = host_resolver.flags

    observed_requests: list[dns.message.Message] = []

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        observed_requests.append(request)
        return _build_wire_response(
            request,
            answers=[("alpha.test.", 120, "TXT", ['"v=spf1 -all"'])],
            flags=_WireFlags(ad=True),
        )

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(_SAFE_POLICY), dns_base.dns_query_ledger() as ledger:
        safe_resolver = dns_base.get_resolver()
        assert safe_resolver.edns == 0
        assert safe_resolver.payload == 1232
        assert safe_resolver.flags == int(dns.flags.RD | dns.flags.AD)
        assert not (safe_resolver.ednsflags & int(dns.flags.DO))
        records = await dns_base.safe_resolve("alpha.test", "TXT")

    assert records == ["v=spf1 -all"]
    assert len(observed_requests) == 1
    req = observed_requests[0]
    assert req.edns == 0
    assert bool(int(req.flags) & int(dns.flags.AD))
    assert bool(int(req.flags) & int(dns.flags.RD))
    assert not (int(req.ednsflags) & int(dns.flags.DO))
    assert ledger.metadata[-1][3].ad is True
    assert ledger.metadata[-1][3].minimum_ttl == 120
    assert host_resolver.edns == host_edns_before
    assert host_resolver.flags == host_flags_before


@pytest.mark.asyncio
async def test_edns0_and_ad_metamorphic_invariance(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enabling EDNS0 and AD changes zero claims, confidence, ledger attempts, or JSON output."""

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        question = request.question[0]
        name = question.name.to_text().rstrip(".").lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        table: dict[tuple[str, str], list[str]] = {
            ("alpha.test", "TXT"): ['"v=spf1 include:_spf.google.com -all"'],
            ("alpha.test", "MX"): ["1 aspmx.l.google.com."],
            ("_dmarc.alpha.test", "TXT"): ['"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"'],
        }
        recs = table.get((name, rdtype))
        if recs:
            return _build_wire_response(
                request,
                answers=[(name + ".", 300, rdtype, recs)],
                flags=_WireFlags(ad=True),
            )
        return _build_wire_response(
            request,
            rcode=int(dns.rcode.NXDOMAIN),
            authority_soa=("alpha.test.", 180, _SOA_RDATA),
            flags=_WireFlags(ad=True),
        )

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    async def _run(*, strip_edns_and_ad: bool) -> tuple[str, int]:
        orig_get = dns_base.get_resolver

        def _override_resolver() -> dns.asyncresolver.Resolver:
            res = orig_get()
            if strip_edns_and_ad:
                res.use_edns(edns=-1)
                res.flags = None
            return res

        monkeypatch.setattr(dns_base, "get_resolver", _override_resolver)
        async with httpx.AsyncClient() as client:
            with collection_scope(_SAFE_POLICY), dns_base.dns_query_ledger() as ledger:
                info, _ = await resolver.resolve_tenant(
                    "alpha.test",
                    pool=resolver.SourcePool([DNSSource()]),
                    client=client,
                    skip_ct=True,
                )
        payload = format_tenant_dict(info)
        payload.pop("resolved_at", None)
        return json.dumps(payload, sort_keys=True), ledger.attempted

    baseline_json, baseline_attempts = await _run(strip_edns_and_ad=True)
    stage1_json, stage1_attempts = await _run(strip_edns_and_ad=False)
    assert stage1_json == baseline_json
    assert stage1_attempts == baseline_attempts


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("rcode", "ede_options", "expected_reason", "expect_stale"),
    [
        (int(dns.rcode.SERVFAIL), [(22, "upstream 203.0.113.5 timeout")], "no_reachable_authority", False),
        (int(dns.rcode.SERVFAIL), [(23, "connect error 198.51.100.7")], "network_error", False),
        (int(dns.rcode.SERVFAIL), [(6, "bad RRSIG at 192.0.2.9")], "dnssec_bogus", False),
        (int(dns.rcode.SERVFAIL), [(5, "unknown alg at 192.0.2.9")], "dnssec_indeterminate", False),
        (int(dns.rcode.SERVFAIL), [(7, "expired sig 192.0.2.9")], "signature_expired", False),
        (int(dns.rcode.SERVFAIL), [(3, "served stale from 192.0.2.9")], "stale_answer", True),
        (int(dns.rcode.SERVFAIL), None, "servfail", False),
        (int(dns.rcode.REFUSED), None, "refused", False),
    ],
)
async def test_unavailable_fault_injection_maps_typed_reasons_and_drops_extra_text(
    monkeypatch: pytest.MonkeyPatch,
    rcode: int,
    ede_options: list[tuple[int, str]] | None,
    expected_reason: str,
    expect_stale: bool,
) -> None:
    """Fault injection captures typed unavailable reasons and drops upstream EDE extra_text."""

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        return _build_wire_response(
            request,
            rcode=rcode,
            flags=_WireFlags(ede_options=tuple(ede_options or ())),
        )

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(_SAFE_POLICY), dns_base.dns_query_ledger() as ledger:
        records = await dns_base.safe_resolve("broken.test", "TXT")

    assert records == []
    assert ledger.unavailable_reasons() == (expected_reason,)
    assert ledger.has_stale_answers() is expect_stale
    meta = ledger.metadata[-1][3]
    assert meta.rcode == rcode
    assert meta.unavailable_reason == expected_reason
    if ede_options:
        sent_text = ede_options[0][1]
        assert sent_text not in repr(meta)
        assert sent_text not in repr(ledger)


@pytest.mark.asyncio
async def test_dns_source_all_unavailable_reports_typed_reasons_without_extra_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All-unavailable DNS lookup surfaces typed reasons and omits EDE extra text."""
    leaked_ip = "203.0.113.44"

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        return _build_wire_response(
            request,
            rcode=int(dns.rcode.SERVFAIL),
            flags=_WireFlags(ede_options=((6, f"DNSSEC validation failed at {leaked_ip}"),)),
        )

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(_SAFE_POLICY):
        result = await DNSSource().lookup("alpha.test", skip_ct=True)

    assert result.source_unavailable is True
    assert result.error is not None
    assert "DNS resolution unavailable" in result.error
    assert "reasons: dnssec_bogus" in result.error
    assert leaked_ip not in result.error


@pytest.mark.asyncio
async def test_timeout_records_typed_timeout_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolver Timeout maps to typed 'timeout' unavailable_reason."""

    async def timeout_resolve(*_args: Any, **_kwargs: Any) -> dns.resolver.Answer:
        raise dns.exception.Timeout()

    with collection_scope(_SAFE_POLICY):
        res = dns_base.get_resolver()
        monkeypatch.setattr(res, "resolve", timeout_resolve)
        with dns_base.dns_query_ledger() as ledger:
            assert await dns_base.safe_resolve("slow.test", "TXT") == []

    assert ledger.unavailable_reasons() == ("timeout",)
    assert ledger.metadata[-1][3].unavailable_reason == "timeout"


@pytest.mark.asyncio
async def test_stale_answers_and_minimum_ttl_on_positive_and_negative_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retains minimum_ttl on positive and SOA negative responses and marks EDE 3/19 stale."""

    async def fake_https(request: dns.message.Message, _url: str, **_kwargs: Any) -> dns.message.Message:
        question = request.question[0]
        name = question.name.to_text().rstrip(".").lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        if name == "stale.test" and rdtype == "TXT":
            return _build_wire_response(
                request,
                answers=[("stale.test.", 45, "TXT", ['"v=spf1 -all"'])],
                flags=_WireFlags(ad=True, ede_options=((3, "stale cache"),)),
            )
        if name == "neg-soa.test" and rdtype == "TXT":
            return _build_wire_response(
                request,
                rcode=int(dns.rcode.NXDOMAIN),
                authority_soa=("alpha.test.", 600, _SOA_RDATA),
                flags=_WireFlags(ad=True, ede_options=((19, "stale nxdomain"),)),
            )
        if name == "nodata-soa.test" and rdtype == "MX":
            return _build_wire_response(
                request,
                rcode=int(dns.rcode.NOERROR),
                authority_soa=("alpha.test.", 90, _SOA_RDATA),
                flags=_WireFlags(ad=True),
            )
        return _build_wire_response(request, rcode=int(dns.rcode.NOERROR), flags=_WireFlags(ad=False))

    monkeypatch.setattr(dns.asyncquery, "https", fake_https)

    with collection_scope(_SAFE_POLICY), dns_base.dns_query_ledger() as ledger:
        assert await dns_base.safe_resolve("stale.test", "TXT") == ["v=spf1 -all"]
        assert await dns_base.safe_resolve("neg-soa.test", "TXT") == []
        assert await dns_base.safe_resolve("nodata-soa.test", "MX") == []
        assert await dns_base.safe_resolve("nodata-nosoa.test", "MX") == []

    meta_answer = ledger.metadata[0][3]
    assert meta_answer.stale is True
    assert meta_answer.minimum_ttl == 45
    assert meta_answer.ad is True
    assert ledger.has_stale_answers() is True

    meta_nx = ledger.metadata[1][3]
    assert meta_nx.stale is True
    assert meta_nx.minimum_ttl == 180
    assert meta_nx.ad is True
    assert ledger.authenticated_empty("neg-soa.test") == "nxdomain"

    meta_nodata = ledger.metadata[2][3]
    assert meta_nodata.stale is False
    assert meta_nodata.minimum_ttl == 90
    assert meta_nodata.ad is True
    assert ledger.authenticated_empty("nodata-soa.test") == "no_answer"

    meta_nosoa = ledger.metadata[3][3]
    assert meta_nosoa.minimum_ttl is None
    assert meta_nosoa.ad is False
    assert ledger.authenticated_empty("nodata-nosoa.test") is None


@pytest.mark.asyncio
async def test_host_resolver_never_trusts_ad_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """AD bit from the host resolver path is always ignored (None), even when AD=1."""

    async def fake_do53(
        _self: dns.nameserver.Do53Nameserver, request: dns.message.Message, *_args: Any, **_kwargs: Any
    ) -> dns.message.Message:
        return _build_wire_response(
            request,
            rcode=int(dns.rcode.NXDOMAIN),
            authority_soa=("alpha.test.", 300, _SOA_RDATA),
            flags=_WireFlags(ad=True),
        )

    monkeypatch.setattr(dns_base.HOST_RESOLVER, "nameservers", [dns.nameserver.Do53Nameserver("192.0.2.53")])
    monkeypatch.setattr(dns.nameserver.Do53Nameserver, "async_query", fake_do53)

    with collection_scope(OPERATOR_POLICY), dns_base.dns_query_ledger() as ledger:
        assert await dns_base.safe_resolve("untrusted.test", "TXT") == []

    meta = ledger.metadata[-1][3]
    assert meta.ad is None
    assert meta.minimum_ttl == 180
    assert ledger.authenticated_empty("untrusted.test") is None


def test_ledger_authenticated_empty_fails_closed_on_mixed_or_incomplete_probes() -> None:
    """authenticated_empty stays None when outcomes mix empty/answer/unavailable or unauthenticated."""
    ledger = dns_base.DnsQueryLedger()
    ledger.record("mixed.test", "TXT", "nxdomain", metadata=dns_base.DnsQueryMetadata(ad=True))
    ledger.record("mixed.test", "MX", "no_answer", metadata=dns_base.DnsQueryMetadata(ad=True))
    assert ledger.authenticated_empty("mixed.test") is None

    ledger.record("partial.test", "TXT", "no_answer", metadata=dns_base.DnsQueryMetadata(ad=True))
    ledger.record("partial.test", "MX", "unavailable", metadata=dns_base.DnsQueryMetadata(unavailable_reason="timeout"))
    assert ledger.authenticated_empty("partial.test") is None

    ledger.record("signed-only.test", "TXT", "no_answer", metadata=dns_base.DnsQueryMetadata(ad=True))
    ledger.record("signed-only.test", "MX", "no_answer", metadata=dns_base.DnsQueryMetadata(ad=False))
    assert ledger.authenticated_empty("signed-only.test") is None
