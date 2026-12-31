"""Infrastructure, hosting, and certificate-transparency DNS detectors.

Extracted from ``sources/dns.py`` (docs/roadmap.md god-file track): the M365 /
Google-Workspace CNAME probes, NS / CNAME-infra / Domain-Connect / A-record
hosting / subdomain-TXT / CAA / SRV detectors, and the CT fallback chain. The
public ``detect_*`` entry points are orchestrated by ``DNSSource`` and the
surface classifier in ``dns.py`` (re-exported there under their underscore
names). Imports the resolver/context from ``dns_base`` and catalogs/helpers
from ``dns_tables``; never imported by either.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Iterable, Sequence
from itertools import chain
from typing import TYPE_CHECKING

from recon_tool.collection_progress import ct_has_observations
from recon_tool.constants import (
    SVC_EXCHANGE_AUTODISCOVER,
    SVC_INTUNE_MDM,
    SVC_MICROSOFT_TEAMS,
    SVC_OFFICE_PROPLUS,
)
from recon_tool.fingerprints import (
    get_caa_patterns,
    get_cname_patterns,
    get_ns_patterns,
    get_srv_patterns,
    get_subdomain_txt_patterns,
)
from recon_tool.models import EvidenceRecord
from recon_tool.psl import to_apex
from recon_tool.regex_safety import compile_regex
from recon_tool.sources import dns_base
from recon_tool.sources.cert_providers import CertIntelProvider, CertSpotterProvider, CrtshProvider
from recon_tool.sources.dns_tables import (
    HOSTING_PTR_PATTERNS,
    classify_ct_failure,
    ct_failure_outcome,
    is_public_dns_name,
)
from recon_tool.sources.dns_tables import (
    cname_pattern_matches as _cname_pattern_matches,
)
from recon_tool.sources.dns_tables import (
    ns_pattern_matches as _ns_pattern_matches,
)
from recon_tool.validator import caa_issuer_host, host_has_suffix

if TYPE_CHECKING:
    from recon_tool.ct_cache import CTCacheEntry

logger = logging.getLogger("recon")


# Max length of an attacker-controlled TXT value we will run a user-supplied
# regex against (subdomain_txt detections). Mirrors fingerprints._MAX_TXT_MATCH_LENGTH;
# bounds backtracking amplification from a crafted multi-KB TXT record.
_MAX_SUBDOMAIN_TXT_MATCH_LEN = 4096


# A DNS name is at most 253 characters; a longer CNAME value is malformed.
# Bounds backtracking amplification when a custom / injected cname pattern is
# matched against an attacker-controlled CNAME target. 255 leaves a small margin.
_MAX_CNAME_MATCH_LEN = 255


def _dns_target_host(record: str) -> str:
    """Return the hostname from a DNS target-like record.

    CNAME records are just the host. SRV records include priority, weight,
    port, and target; the target is the final field.
    """
    return record.strip().split()[-1].lower().rstrip(".") if record.strip() else ""


def _add_m365_matches(
    ctx: dns_base.DetectionCtx,
    records: Iterable[str],
    *,
    suffixes: tuple[str, ...],
    service: str,
    source_type: str,
) -> None:
    """Record M365 evidence whose normalized DNS target matches a known suffix."""
    for record in records:
        host = _dns_target_host(record)
        if any(host_has_suffix(host, suffix) for suffix in suffixes):
            ctx.add(service, "microsoft365", source_type=source_type, raw_value=record)
            ctx.m365 = True


def _add_autodiscover_matches(ctx: dns_base.DetectionCtx, domain: str, records: Iterable[str]) -> None:
    """Record Exchange autodiscover evidence and validated redirect domains."""
    domain_lower = domain.lower()
    domain_apex = to_apex(domain_lower)
    for record in records:
        host = _dns_target_host(record)
        if host_has_suffix(host, "outlook.com"):
            ctx.add(SVC_EXCHANGE_AUTODISCOVER, "microsoft365", source_type="CNAME", raw_value=record)
            ctx.m365 = True
            continue
        if not host or not is_public_dns_name(host):
            continue
        redirect_domain = to_apex(host)
        # A redirect must identify a public registrable domain distinct from
        # the query apex, so attacker-controlled CNAME data cannot plant
        # internal names or arbitrary sub-hosts into correlation output.
        if "." in redirect_domain and redirect_domain != domain_apex:
            ctx.related_domains.add(redirect_domain)


async def detect_m365_cnames(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Check M365-specific CNAME and SRV records (autodiscover, teams, intune, msoid).

    Also checks _sipfederationtls._tcp SRV for Teams/Skype federation - a strong
    M365 signal that persists even when CNAME records have been cleaned up.

    Sub-queries within this detector are gathered concurrently since they
    are independent of each other.
    """
    # Fire all CNAME/SRV queries concurrently
    autodiscover_task = dns_base.safe_resolve(
        f"autodiscover.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )
    lyncdiscover_task = dns_base.safe_resolve(
        f"lyncdiscover.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )
    sip_task = dns_base.safe_resolve(
        f"sip.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )
    srv_task = dns_base.safe_resolve(
        f"_sipfederationtls._tcp.{domain}",
        "SRV",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:srv",
    )
    enterprise_task = dns_base.safe_resolve(
        f"enterpriseregistration.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )
    msoid_task = dns_base.safe_resolve(
        f"msoid.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )

    (
        autodiscover_results,
        lyncdiscover_results,
        sip_results,
        srv_results,
        enterprise_results,
        msoid_results,
    ) = await asyncio.gather(
        autodiscover_task,
        lyncdiscover_task,
        sip_task,
        srv_task,
        enterprise_task,
        msoid_task,
    )

    teams_suffixes = ("lync.com", "teams.microsoft.com")
    _add_autodiscover_matches(ctx, domain, autodiscover_results)
    _add_m365_matches(
        ctx,
        chain(lyncdiscover_results, sip_results),
        suffixes=teams_suffixes,
        service=SVC_MICROSOFT_TEAMS,
        source_type="CNAME",
    )
    _add_m365_matches(
        ctx,
        srv_results,
        suffixes=teams_suffixes,
        service=SVC_MICROSOFT_TEAMS,
        source_type="SRV",
    )
    _add_m365_matches(
        ctx,
        enterprise_results,
        suffixes=("manage.microsoft.com", "enterpriseregistration.windows.net"),
        service=SVC_INTUNE_MDM,
        source_type="CNAME",
    )
    _add_m365_matches(
        ctx,
        msoid_results,
        suffixes=("microsoftonline.com",),
        service=SVC_OFFICE_PROPLUS,
        source_type="CNAME",
    )


_GWS_MODULE_PREFIXES = ("mail", "calendar", "docs", "drive", "sites", "groups")


_GWS_CNAME_TARGET = "ghs.googlehosted.com"


async def detect_gws_cnames(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Check Google Workspace module CNAMEs concurrently.

    Administrators frequently create custom CNAMEs for GWS apps that
    resolve to ghs.googlehosted.com. Detecting these reveals which
    specific Workspace modules are actively deployed and branded.
    """
    tasks = [
        dns_base.safe_resolve(
            f"{prefix}.{domain}",
            "CNAME",
            degraded_sources=ctx.degraded_sources,
            degraded_name="dns:cname",
        )
        for prefix in _GWS_MODULE_PREFIXES
    ]
    results = await asyncio.gather(*tasks)

    active_modules: list[str] = []
    for prefix, cname_results in zip(_GWS_MODULE_PREFIXES, results, strict=True):
        for cname in cname_results:
            host = _dns_target_host(cname)
            if host_has_suffix(host, _GWS_CNAME_TARGET):
                module_name = prefix.capitalize()
                ctx.add(
                    f"Google Workspace: {module_name}",
                    "google-workspace",
                    source_type="CNAME",
                    raw_value=f"{prefix}.{domain} → {cname}",
                )
                active_modules.append(module_name)
                break

    if active_modules:
        ctx.slugs.add("google-workspace-modules")


async def detect_ns(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Scan NS records for DNS provider / infrastructure detection."""
    ctx.record_catalog_query("ns")
    ns_records = await dns_base.safe_resolve(
        domain,
        "NS",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:ns",
    )
    ctx.raw_dns_records.setdefault("NS", []).extend(ns_records)

    # Sort longest-first so the most specific pattern wins (consistent with
    # MX matcher and cname_target classifier , see filter_shadowed_matches).
    ns_patterns_sorted = sorted(get_ns_patterns(), key=lambda d: -len(d.pattern))

    for ns in ns_records:
        ns_lower = ns.lower().rstrip(".")
        matched = False
        for det in ns_patterns_sorted:
            if _ns_pattern_matches(ns_lower, det.pattern):
                ctx.add(det.name, det.slug, source_type="NS", raw_value=ns)
                ctx.record_fp_match(det.slug, "ns", det.pattern)
                matched = True
                break
        ctx.record_catalog_observation("ns", "@", ns_lower, classified=matched)


async def detect_cname_infra(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Check www/root CNAME for CDN, hosting, and SaaS infrastructure."""
    ctx.record_catalog_query("cname", 2)
    www_task = dns_base.safe_resolve(
        f"www.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )
    root_task = dns_base.safe_resolve(
        domain,
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    )

    www_results, root_results = await asyncio.gather(www_task, root_task)

    all_cnames = www_results + root_results
    if all_cnames:
        ctx.raw_dns_records.setdefault("CNAME", []).extend(all_cnames)

    # Sort longest-first so the most specific pattern wins per CNAME
    # (consistent with MX / NS / CAA / dmarc_rua / cname_target , see
    # filter_shadowed_matches).
    #
    # CNAME patterns are regex-validated at load time (the loader compiles
    # them to catch ReDoS-shaped expressions), and
    # some catalog entries carry real regex syntax (escaped dots,
    # anchors and alternation). Regex search supports those rules. Plain whole-domain
    # patterns use DNS-label suffix matching so a target such as
    # ``vendor.com.evil.example`` cannot match ``vendor.com``. Cached replay
    # uses the same boundary.
    cname_patterns_sorted = sorted(get_cname_patterns(), key=lambda d: -len(d.pattern))
    for owner, cname_list in (("www", www_results), ("@", root_results)):
        for cname in cname_list:
            # Bound adversarial input before the regex match. A DNS name is at
            # most 253 characters, so anything longer is malformed and only
            # amplifies backtracking work for a pathological custom / injected
            # pattern. The validator (fingerprints._validate_regex) rejects the
            # known ReDoS shapes; this length cap is the second layer. The full
            # cname is still used as raw_value below, only the match is bounded.
            cl = cname.lower()[:_MAX_CNAME_MATCH_LEN]
            matched = False
            for det in cname_patterns_sorted:
                if _cname_pattern_matches(cl, det.pattern):
                    ctx.add(det.name, det.slug, source_type="CNAME", raw_value=cname)
                    ctx.record_fp_match(det.slug, "cname", det.pattern)
                    matched = True
                    break
            ctx.record_catalog_observation("cname", owner, cname.lower().rstrip("."), classified=matched)


async def detect_domain_connect(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Check _domainconnect CNAME for domain management provider."""
    for cname in await dns_base.safe_resolve(
        f"_domainconnect.{domain}",
        "CNAME",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:cname",
    ):
        cl = cname.lower()
        if "azure" in cl:
            ctx.services.add("Domain Connect (Azure)")
        elif "godaddy" in cl or "domaincontrol" in cl:
            ctx.services.add("Domain Connect (GoDaddy)")


async def detect_hosting_from_a_record(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Reverse-resolve the apex A record and match the PTR hostname
    against known cloud-provider patterns.

    On web-only domains this is the primary detection signal - the
    domain may have no MX, no DMARC, no TXT verification tokens,
    but the A record still points somewhere and the hosting
    provider's PTR tells us where. All work is passive DNS:
    resolve A, reverse-lookup the IP, pattern-match the PTR.
    No active probing of the hosting infrastructure.

    The function tolerates every failure mode (no A record,
    PTR missing, PTR matches no known pattern) and simply exits
    without adding a service. Never raises.
    """
    import ipaddress

    a_records = await dns_base.safe_resolve(
        domain,
        "A",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:a",
    )
    if not a_records:
        return
    ctx.raw_dns_records.setdefault("A", []).extend(a_records)

    # Use the first IP only - multi-A domains are usually
    # load-balanced within the same provider, so one PTR is enough.
    try:
        ip = ipaddress.ip_address(a_records[0])
    except (ValueError, TypeError):
        return

    # Only issue PTR lookups for globally-routable unicast addresses.
    # A domain whose A record points to an internal or special-use IP
    # (10.x, 192.168.x, 127.x, 169.254.x, 100.64.x, 0.0.0.0, etc.)
    # would otherwise cause the operator's resolver to answer with
    # internal PTR names that end up in evidence output. When recon is
    # exposed via MCP to an untrusted caller, that's an internal-DNS
    # information-disclosure path.
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return

    # Build PTR query: reverse octets + .in-addr.arpa (IPv4) or
    # reverse nibbles + .ip6.arpa (IPv6). dns.reversename handles
    # both, but import locally to keep the hot path clean.
    try:
        import dns.reversename  # pyright: ignore[reportMissingTypeStubs]

        ptr_name = dns.reversename.from_address(str(ip))
        ptr_results = await dns_base.safe_resolve(
            str(ptr_name),
            "PTR",
            degraded_sources=ctx.degraded_sources,
            degraded_name="dns:a",
        )
    except Exception:
        return
    if not ptr_results:
        return

    ptr_lower = ptr_results[0].rstrip(".").lower()
    if not is_public_dns_name(ptr_lower):
        return
    for suffix, name, slug, region_regex in HOSTING_PTR_PATTERNS:
        if not host_has_suffix(ptr_lower, suffix):
            continue
        # The display name is always the bare provider. The region
        # (when extractable) goes into the raw_value of the
        # evidence record so --explain and --json still carry it,
        # but the default panel stays compact - it'd get noisy if
        # every Cloud row grew a free-form region parenthetical.
        region_note = ""
        if region_regex:
            compiled = compile_regex(region_regex)
            match = compiled.search(ptr_lower) if compiled is not None else None
            if match:
                region_token = match.group(1) if match.lastindex else match.group(0)
                region_note = f" ({region_token})"
        ctx.add(
            name,
            slug,
            source_type="A",
            raw_value=f"{ip} -> {ptr_lower}{region_note}",
        )
        ctx.record_fp_match(slug, "a_ptr", suffix)
        break


def _wildcard_txt_answers(results: Sequence[Sequence[str]]) -> frozenset[frozenset[str]]:
    """Return the TXT answer sets that two or more distinct probe labels share.

    The probe asks several unrelated owners (`_slack-challenge`,
    `_github-challenge`, `_mcp`, ...) in one pass. A zone that returns the same
    non-empty answer for more than one of them is answering by wildcard rather
    than per owner, so none of those answers is evidence about any single
    vendor. A domain genuinely holding two of these tokens would publish
    different values at each owner, so an identical set is the discriminator.
    """
    seen: dict[frozenset[str], int] = {}
    for txt_records in results:
        if not txt_records:
            continue
        seen[frozenset(txt_records)] = seen.get(frozenset(txt_records), 0) + 1
    return frozenset(answer for answer, count in seen.items() if count > 1)


async def detect_subdomain_txt(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Query TXT records at specific subdomains for vendor-specific verification.

    Some vendors (Slack, GitLab) place their verification
    tokens at a designated subdomain rather than the zone apex. The pattern
    field in fingerprints.yaml uses 'subdomain:regex' format, e.g.
    '_slack-challenge:.' means query _slack-challenge.domain.com for any TXT value.

    All subdomain queries are fired concurrently for throughput.
    """
    patterns = get_subdomain_txt_patterns()
    if not patterns:
        return

    # Parse patterns and build query tasks
    parsed: list[tuple[str, str, str, str, str]] = []  # (subdomain, regex, name, slug, original_pattern)
    for det in patterns:
        if ":" not in det.pattern:
            continue
        subdomain, regex = det.pattern.split(":", 1)
        parsed.append((subdomain, regex, det.name, det.slug, det.pattern))

    if not parsed:
        return

    # Deduplicate DNS queries and wildcard-answer tallies by distinct lowercase
    # owner label so two rules targeting the same subdomain neither issue
    # duplicate queries nor falsely trip wildcard detection.
    unique_subdomains = list(dict.fromkeys(subdomain.lower() for subdomain, _, _, _, _ in parsed))

    tasks = [
        dns_base.safe_resolve(
            f"{subdomain}.{domain}",
            "TXT",
            degraded_sources=ctx.degraded_sources,
            degraded_name="dns:subdomain_txt",
        )
        for subdomain in unique_subdomains
    ]
    ctx.record_catalog_query("subdomain_txt", len(tasks))
    results = await asyncio.gather(*tasks)

    wildcard_answers = _wildcard_txt_answers(results)
    results_by_subdomain = dict(zip(unique_subdomains, results, strict=True))

    for subdomain, regex, name, slug, original_pattern in parsed:
        owner = subdomain
        txt_records = results_by_subdomain[subdomain.lower()]
        detected = False
        if txt_records and frozenset(txt_records) in wildcard_answers:
            # A zone answering unrelated probe labels with one identical value
            # set is publishing a wildcard, so the response carries nothing
            # specific to this owner. Attributing it would credit whichever
            # vendors have permissive patterns: a bare `.` matches any TXT, so
            # one wildcard zone claimed three unrelated vendors at once.
            for txt in txt_records:
                ctx.record_catalog_observation("subdomain_txt", owner, txt, classified=False)
            continue
        for txt in txt_records:
            # Bound the attacker-controlled TXT value before running a
            # user-supplied regex against it, mirroring match_txt. Without
            # this cap a crafted multi-KB TXT plus a greedy / catastrophic
            # operator regex would amplify backtracking. This is the only
            # user-regex DNS path that previously lacked the length bound.
            if len(txt) > _MAX_SUBDOMAIN_TXT_MATCH_LEN:
                ctx.record_catalog_observation("subdomain_txt", owner, txt, classified=False)
                continue
            compiled = compile_regex(regex, re.IGNORECASE)
            matched = compiled is not None and compiled.search(txt) is not None
            ctx.record_catalog_observation("subdomain_txt", owner, txt, classified=matched)
            if matched and not detected:
                ctx.add(name, slug, source_type="SUBDOMAIN_TXT", raw_value=txt)
                ctx.record_fp_match(slug, "subdomain_txt", original_pattern)
                detected = True


async def detect_caa(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Query CAA records to identify certificate authority and PKI strategy."""
    # Sort longest-first so the most specific pattern wins (consistent
    # with MX / NS / cname_target , see filter_shadowed_matches).
    caa_patterns_sorted = sorted(get_caa_patterns(), key=lambda d: -len(d.pattern))
    ctx.record_catalog_query("caa")
    caa_records = await dns_base.safe_resolve(
        domain,
        "CAA",
        degraded_sources=ctx.degraded_sources,
        degraded_name="dns:caa",
    )
    for caa in caa_records:
        ctx.evidence.append(
            EvidenceRecord(
                source_type="CAA",
                raw_value=caa,
                rule_name="CAA record",
                slug="caa",
            )
        )
        caa_lower = caa.lower()
        issuer = caa_issuer_host(caa_lower)
        matched = False
        for det in caa_patterns_sorted:
            if issuer is not None and host_has_suffix(issuer, det.pattern.lower()):
                ctx.add(det.name, det.slug, source_type="CAA", raw_value=caa)
                ctx.record_fp_match(det.slug, "caa", det.pattern)
                matched = True
                break
        ctx.record_catalog_observation("caa", "@", caa_lower, classified=matched)


async def detect_srv(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Check common SRV records for collaboration and identity services.

    SRV records reveal services that don't leave TXT/SPF/MX footprints.
    Only checks a focused set of high-signal SRV names - not brute-forcing.
    """
    # (srv_name, target_hint, service_name, slug)
    # NOTE: _sip._tls and _sipfederationtls._tcp SRV records pointing to
    # lync.com are legacy Skype for Business DNS entries. Microsoft retired
    # Skype for Business Online (July 2021) but recommends keeping these
    # records for Teams interop. We label them as Microsoft Teams since
    # that's what they serve in 2024+. The display name matches the CNAME-
    # based detection in detect_m365_cnames so they deduplicate naturally.
    _SRV_CHECKS: list[tuple[str, str | None, str, str]] = [
        ("_sip._tls", "lync.com", SVC_MICROSOFT_TEAMS, "microsoft365"),
        ("_sipfederationtls._tcp", "lync.com", SVC_MICROSOFT_TEAMS, "microsoft365"),
        ("_xmpp-server._tcp", None, "XMPP (Jabber)", ""),
        ("_caldavs._tcp", None, "CalDAV", ""),
        ("_carddavs._tcp", None, "CardDAV", ""),
    ]

    srv_patterns_sorted = sorted(get_srv_patterns(), key=lambda det: -len(det.pattern))
    tasks = [
        dns_base.safe_resolve(
            f"{srv}.{domain}",
            "SRV",
            degraded_sources=ctx.degraded_sources,
            degraded_name="dns:srv",
        )
        for srv, _, _, _ in _SRV_CHECKS
    ]
    ctx.record_catalog_query("srv", len(tasks))
    results = await asyncio.gather(*tasks)

    for (srv_owner, hint, svc_name, slug), srv_records in zip(_SRV_CHECKS, results, strict=True):
        for record in srv_records:
            # SRV records with target "." mean "service not available" - skip
            target = _dns_target_host(record)
            if not target:
                continue
            target_lower = target.lower().rstrip(".")
            if not target_lower:
                continue
            catalog_matched = False
            for det in srv_patterns_sorted:
                pattern = det.pattern.lower().strip().lstrip(".").rstrip(".")
                if not pattern:
                    continue
                matched = host_has_suffix(target_lower, pattern) if "." in pattern else pattern in target_lower
                if matched:
                    ctx.add(det.name, det.slug, source_type="SRV", raw_value=record)
                    ctx.record_fp_match(det.slug, "srv", det.pattern)
                    catalog_matched = True
                    break
            hint_matched = hint is not None and host_has_suffix(target, hint)
            ctx.record_catalog_observation(
                "srv",
                srv_owner,
                target_lower,
                classified=catalog_matched or hint_matched,
            )
            if hint is None or hint_matched:
                ctx.add(
                    svc_name,
                    slug if slug else None,
                    source_type="SRV" if slug else "",
                    raw_value=record if slug else "",
                )
                break


def _apply_cached_cert_intel(ctx: dns_base.DetectionCtx, cached: CTCacheEntry, attribution: str) -> None:
    """Apply a CT cache entry to the context (shared by cache-first and fallback)."""
    ctx.related_domains.update(cached.subdomains)
    ctx.ct_related_domains.update(cached.subdomains)
    if cached.cert_summary is not None:
        ctx.cert_summary = cached.cert_summary
    if cached.infrastructure_clusters is not None:
        ctx.infrastructure_clusters = cached.infrastructure_clusters
    ctx.ct_provider_used = attribution
    ctx.ct_subdomain_count = len(cached.subdomains)
    ctx.ct_cache_age_days = cached.age_days
    ctx.ct_attempt_outcome = "cache_hit"


async def _query_cert_providers(ctx: dns_base.DetectionCtx, domain: str) -> tuple[bool, str | None, dict[str, int]]:
    """Try each live CT provider in turn. Apply the first real success to ctx.

    Returns (success, soft_provider, failure-tallies). An empty-but-not-error
    response (``([], None, None)``, e.g. a CertSpotter rate-limit) is a soft
    failure: the first such provider name is remembered so the cache fallback
    can still attribute the panel correctly.
    """
    from recon_tool.ct_cache import CTCacheRecord, ct_cache_store
    from recon_tool.sources.cert_providers import CertProviderPartialRateLimit

    providers: list[CertIntelProvider] = [CrtshProvider(), CertSpotterProvider()]
    failures = {"breaker": 0, "rate_limit": 0, "other": 0}
    soft_provider: str | None = None
    for provider in providers:
        try:
            subdomains, cert_summary, infrastructure_clusters = await provider.query(domain)
        except CertProviderPartialRateLimit as partial:
            # Keep partial CT names/summary while recording that paging was cut short.
            failures["rate_limit"] += 1
            ctx.degraded_sources.add(provider.name)
            if not ct_has_observations(partial.subdomains, partial.cert_summary, partial.infrastructure_clusters):
                continue
            ctx.related_domains.update(partial.subdomains)
            ctx.ct_related_domains.update(partial.subdomains)
            if partial.cert_summary is not None:
                ctx.cert_summary = partial.cert_summary
            if partial.infrastructure_clusters is not None:
                ctx.infrastructure_clusters = partial.infrastructure_clusters
            ctx.ct_provider_used = provider.name
            ctx.ct_subdomain_count = len(partial.subdomains)
            ctx.ct_attempt_outcome = "live_success"
            logger.debug(
                "cert intel from %s for %s: partial %d subdomains after rate limit",
                provider.name,
                domain,
                len(partial.subdomains),
            )
            ct_cache_store(
                CTCacheRecord(
                    domain=domain,
                    subdomains=partial.subdomains,
                    cert_summary=partial.cert_summary,
                    provider_used=provider.name,
                    infrastructure_clusters=partial.infrastructure_clusters,
                    complete=False,
                )
            )
            return True, None, failures
        except Exception as exc:
            failures[classify_ct_failure(exc)] += 1
            exc_detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            logger.debug("cert intel provider %s failed for %s: %s", provider.name, domain, exc_detail)
            ctx.degraded_sources.add(provider.name)
            continue

        if not ct_has_observations(subdomains, cert_summary, infrastructure_clusters):
            # Soft-empty is not observed-empty: mark the channel unavailable so
            # consumers cannot treat it as "no CT names published."
            logger.debug(
                "cert intel provider %s returned empty for %s - treating as soft failure",
                provider.name,
                domain,
            )
            ctx.degraded_sources.add(provider.name)
            if soft_provider is None:
                soft_provider = provider.name
            continue

        ctx.related_domains.update(subdomains)
        ctx.ct_related_domains.update(subdomains)
        if cert_summary is not None:
            ctx.cert_summary = cert_summary
        if infrastructure_clusters is not None:
            ctx.infrastructure_clusters = infrastructure_clusters
        ctx.ct_provider_used = provider.name
        ctx.ct_subdomain_count = len(subdomains)
        ctx.ct_attempt_outcome = "live_success"
        logger.debug("cert intel from %s for %s: %d subdomains", provider.name, domain, len(subdomains))
        provider_complete = bool(getattr(provider, "last_query_complete", provider.name == "crt.sh"))
        ct_cache_store(
            CTCacheRecord(
                domain=domain,
                subdomains=subdomains,
                cert_summary=cert_summary,
                provider_used=provider.name,
                infrastructure_clusters=infrastructure_clusters,
                complete=provider_complete,
            )
        )
        return True, None, failures

    return False, soft_provider, failures


async def detect_cert_intel(ctx: dns_base.DetectionCtx, domain: str) -> None:
    """Try CrtshProvider, fall back to CertSpotterProvider, fall back to CT cache.

    On the first successful provider, record the provider name and subdomain
    count on the context so the panel can surface which provider actually ran
    ("crt.sh (142 subdomains)" vs "certspotter (8 subdomains)"), making
    enrichment asymmetry between runs visible instead of silent.

    A fresh CT cache entry short-circuits the live providers entirely.
    When all live providers fail (hard error or empty-but-not-error),
    the per-domain CT cache is the final fallback, annotated with its
    age so the panel can show "from local cache, N days old". With no cache and
    no success, the attempt outcome reflects the most precise failure observed.
    """
    from recon_tool.ct_cache import ct_cache_get

    cached_first = ct_cache_get(domain)
    if cached_first is not None and ct_has_observations(
        cached_first.subdomains, cached_first.cert_summary, cached_first.infrastructure_clusters
    ):
        _apply_cached_cert_intel(ctx, cached_first, f"{cached_first.provider_used} (cached)")
        logger.debug(
            "cert intel cache-first hit for %s: %d subdomains, %d days old",
            domain,
            len(cached_first.subdomains),
            cached_first.age_days,
        )
        return

    success, soft_provider, failures = await _query_cert_providers(ctx, domain)
    if success:
        return

    cached = ct_cache_get(domain)
    if cached is not None and ct_has_observations(
        cached.subdomains, cached.cert_summary, cached.infrastructure_clusters
    ):
        # Attribution: if a live provider returned empty (soft failure), name
        # it explicitly so the panel reflects what actually ran.
        _apply_cached_cert_intel(ctx, cached, f"{soft_provider or cached.provider_used} (cached)")
        logger.debug(
            "cert intel from CT cache for %s: %d subdomains, %d days old",
            domain,
            len(cached.subdomains),
            cached.age_days,
        )
    elif soft_provider is not None:
        # No cache, but a provider returned empty - do not record it as used
        # since no CT observations were recovered.
        ctx.ct_attempt_outcome = "cache_miss"
        ctx.ct_subdomain_count = 0
    else:
        ctx.ct_attempt_outcome = ct_failure_outcome(failures)
        ctx.ct_subdomain_count = 0
