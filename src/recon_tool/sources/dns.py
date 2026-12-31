"""DNS record lookup source for domain intelligence and tech stack fingerprinting.

Loads patterns from data/fingerprints.yaml - add new services there, no code changes needed.

Detection is split into focused async functions (_detect_txt, _detect_mx, etc.) to keep
each concern isolated and testable. The top-level _detect_services orchestrates them
concurrently via asyncio.gather for maximum throughput.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from recon_tool import collection_progress
from recon_tool.fingerprints import (
    get_cname_target_rules,
)
from recon_tool.models import (
    ChainMotifObservation,
    EvidenceRecord,
    SourceResult,
    SurfaceAttribution,
    UnclassifiedCnameChain,
)
from recon_tool.motifs import load_motifs, match_chain_motifs
from recon_tool.sources import dns_base
from recon_tool.sources.dns_base import (  # re-exported: stable import path after the split
    DetectionCtx as _DetectionCtx,
)
from recon_tool.sources.dns_email import (
    detect_dkim as _detect_dkim,
)
from recon_tool.sources.dns_email import (
    detect_email_security as _detect_email_security,
)
from recon_tool.sources.dns_email import (
    detect_mx as _detect_mx,
)
from recon_tool.sources.dns_email import (  # re-exported: stable import path after the split
    detect_txt as _detect_txt,
)
from recon_tool.sources.dns_infra import (
    detect_caa as _detect_caa,
)
from recon_tool.sources.dns_infra import (
    detect_cert_intel as _detect_cert_intel,
)
from recon_tool.sources.dns_infra import (
    detect_cname_infra as _detect_cname_infra,
)
from recon_tool.sources.dns_infra import (
    detect_domain_connect as _detect_domain_connect,
)
from recon_tool.sources.dns_infra import (
    detect_gws_cnames as _detect_gws_cnames,
)
from recon_tool.sources.dns_infra import (
    detect_hosting_from_a_record as _detect_hosting_from_a_record,
)
from recon_tool.sources.dns_infra import (  # re-exported: stable import path after the split
    detect_m365_cnames as _detect_m365_cnames,
)
from recon_tool.sources.dns_infra import (
    detect_ns as _detect_ns,
)
from recon_tool.sources.dns_infra import (
    detect_srv as _detect_srv,
)
from recon_tool.sources.dns_infra import (
    detect_subdomain_txt as _detect_subdomain_txt,
)
from recon_tool.sources.dns_tables import (
    COMMON_SUBDOMAIN_PREFIXES as _COMMON_SUBDOMAIN_PREFIXES,
)
from recon_tool.sources.dns_tables import (
    IDP_SUBDOMAIN_PREFIXES as _IDP_SUBDOMAIN_PREFIXES,
)
from recon_tool.sources.dns_tables import (
    classify_chain as _classify_chain,
)
from recon_tool.sources.dns_tables import (
    is_public_dns_name as _is_public_dns_name,
)

logger = logging.getLogger("recon")

# Detectors that settle a progress unit of their own (see collection_progress).
_PROGRESS_UNITS = {"email_security": collection_progress.MTA_STS_UNIT, "cert_intel": collection_progress.CT_UNIT}


def _unit_outcome(unit: str, ctx: _DetectionCtx) -> collection_progress.UnitOutcome:
    """Classify a DNS-internal progress unit from the shared context."""
    if unit == collection_progress.CT_UNIT:
        ct_cached = ctx.ct_cache_age_days is not None or ctx.ct_attempt_outcome == "cache_hit"
        has_summary = (
            False
            if ct_cached and ctx.ct_subdomain_count == 0
            else collection_progress.ct_has_observations((), ctx.cert_summary, ctx.infrastructure_clusters)
        )
        return collection_progress.ct_outcome(
            subdomain_count=ctx.ct_subdomain_count,
            has_summary=has_summary,
            degraded=ctx.degraded_sources,
            attempt_outcome=ctx.ct_attempt_outcome,
        )
    return collection_progress.mta_sts_outcome(
        mode=ctx.mta_sts_mode,
        record_observed=any(record.source_type == "MTA_STS" for record in ctx.evidence),
        degraded=ctx.degraded_sources,
    )


# ── Detection context ───────────────────────────────────────────────────
# Mutable accumulator passed through all _detect_* functions to avoid
# returning and merging multiple tuples from each sub-detector.
# Thread-safe is NOT required - all sub-detectors run on the event loop,
# not in separate threads.


# ── Sub-detectors ───────────────────────────────────────────────────────
# Each function handles one DNS record type. All are async and operate
# on the shared _DetectionCtx. They are gathered concurrently in
# _detect_services for maximum throughput.


# --- Google Workspace CNAME module probing ---


# ── Certificate Transparency (fallback chain) ──────────────────────────


# ── Common subdomain probing ───────────────────────────────────────────


async def _detect_common_subdomains(ctx: _DetectionCtx, domain: str) -> None:
    """Probe common subdomain prefixes for CNAME targets that reveal SaaS usage.

    This is the fallback/complement to crt.sh - works even when crt.sh is
    down, and catches high-signal subdomains that may not appear in CT logs
    (e.g., internal auth endpoints with private certs).

    Only checks CNAME records (not A/AAAA) - we want to discover what service
    the subdomain points to, not just that it exists. Subdomains that resolve
    to a CNAME are added to ctx.related_domains for enrichment.
    """

    async def _probe(prefix: str) -> str | None:
        fqdn = f"{prefix}.{domain}"
        results = await dns_base.safe_resolve(
            fqdn,
            "CNAME",
            degraded_sources=ctx.degraded_sources,
            degraded_name="dns:cname",
        )
        if results:
            return fqdn
        return None

    probes = await asyncio.gather(*(_probe(p) for p in _COMMON_SUBDOMAIN_PREFIXES))

    found = [fqdn for fqdn in probes if fqdn is not None]
    if found:
        logger.debug("Common subdomain probing found %d for %s: %s", len(found), domain, ", ".join(found))
        ctx.related_domains.update(found)


async def _detect_exchange_endpoints(ctx: _DetectionCtx, domain: str) -> None:
    """Observe public endpoints whose names follow Exchange conventions.

    Resolving ``owa``, ``outlook``, ``exchange``, ``mail-ex``, or a
    non-Microsoft ``autodiscover`` endpoint is name-level evidence only. It
    does not establish the server software, deployment model, or whether the
    endpoint currently handles mail. Microsoft-hosted autodiscover targets and
    wildcard DNS are suppressed to keep the indicator bounded.
    """
    # Only these prefixes are specifically Exchange-related. We
    # deliberately exclude generic "mail" since many orgs point
    # mail. at a CDN, a web frontend, or a third-party mail
    # provider. The prefixes here only mean Exchange.
    exchange_prefixes = (
        "owa",  # Outlook Web Access
        "outlook",  # Outlook anywhere
        "exchange",  # Named Exchange endpoint
        "mail-ex",  # Less common but unambiguous
        "webmail",  # Often Exchange but could be Horde / Roundcube
        "autodiscover",  # Exchange autodiscover - standard Exchange
        # protocol, returned as CNAME for M365
        # (already detected) or as a direct A record.
    )

    # Probe strategy:
    # - For `autodiscover`: query CNAME first. If the immediate CNAME
    #   target points to the M365 cloud (autodiscover.outlook.com or an
    #   outlook.com / office.com / cloud.microsoft suffix), suppress -
    #   that is already classified separately. Only fall through to A when
    #   there is no CNAME. Note that
    #   a plain A query chases CNAMEs through dnspython, so an A query
    #   alone returns IPs even for M365 cloud endpoints - that's why the
    #   CNAME check has to come first.
    # - For other prefixes (owa / outlook / exchange / mail-ex / webmail):
    #   record only that the conventionally named endpoint resolves.
    _M365_CLOUD_SUFFIXES = (
        "autodiscover.outlook.com",
        "outlook.com",
        "mail.protection.outlook.com",
        "office.com",
        "office365.com",
        "cloud.microsoft",
    )

    def _is_m365_cloud_target(target: str) -> bool:
        t = target.lower().rstrip(".")
        return any(t == s or t.endswith("." + s) for s in _M365_CLOUD_SUFFIXES)

    async def _probe(prefix: str) -> str | None:
        fqdn = f"{prefix}.{domain}"
        if prefix == "autodiscover":
            # autodiscover keeps its CNAME-first M365-cloud suppression.
            cname_results = await dns_base.safe_resolve(
                fqdn,
                "CNAME",
                degraded_sources=ctx.degraded_sources,
                degraded_name="dns:cname",
            )
            if cname_results:
                target = cname_results[0].strip().lower().rstrip(".")
                if _is_m365_cloud_target(target):
                    return None  # Microsoft-hosted autodiscover is classified elsewhere
                # Non-Microsoft CNAME: count it only when the target is a
                # public name. An internal-suffix target is a leak, not a
                # publicly observable endpoint.
                return fqdn if _is_public_dns_name(target) else None
            # No CNAME: record a direct-A autodiscover endpoint. The A query
            # runs through _safe_resolve's canonical-name guard.
            return (
                fqdn
                if await dns_base.safe_resolve(
                    fqdn,
                    "A",
                    degraded_sources=ctx.degraded_sources,
                    degraded_name="dns:a",
                )
                else None
            )
        # owa / outlook / exchange / mail-ex / webmail: CNAME-first safe
        # resolution so an attacker-pointed prefix cannot drive an
        # A-query CNAME chase to an internal name.
        return fqdn if await _resolves_to_public_endpoint(fqdn, ctx.degraded_sources) else None

    probes = await asyncio.gather(*(_probe(p) for p in exchange_prefixes))
    found = [fqdn for fqdn in probes if fqdn is not None]
    if not found:
        return

    # ``webmail`` alone is generic and does not support even an Exchange-style
    # naming indicator, so require one of the narrower endpoint conventions.
    found_prefixes = {f.split(".", 1)[0] for f in found}
    strong_signals = {"owa", "outlook", "exchange", "mail-ex", "autodiscover"}
    has_strong_signal = bool(found_prefixes & strong_signals)
    if not has_strong_signal:
        return

    # Wildcard-DNS guard. Some apexes point ``*.<apex>`` at a single IP,
    # which causes every prefix above to resolve to the same address. Probe a
    # nonsense prefix and suppress the indicator when wildcard DNS is present.
    nonsense = f"this-is-not-a-real-host-xyz123.{domain}"
    if await _resolves_to_public_endpoint(nonsense, ctx.degraded_sources):
        return

    ctx.add(
        "Exchange-style endpoint indicator",
        "exchange-onprem",
        source_type="A",
        raw_value=", ".join(sorted(found)),
    )
    ctx.related_domains.update(found)


async def _detect_idp_hub(ctx: _DetectionCtx, domain: str) -> None:
    """Probe common identity-hub subdomain prefixes.

    Unlike the generic common-subdomain probe, this one accepts A
    records (not just CNAME) because self-hosted Shibboleth / ADFS
    IdPs typically point at an internal server via A, not via a
    CNAME to a SaaS vendor. When any of these subdomains resolves,
    it's a strong passive signal that the org runs federated SSO.

    The result is emitted as a ``federated-sso-hub`` slug and
    surfaces as an insight line via a new generator in
    ``insights.py``.
    """

    async def _probe(prefix: str) -> str | None:
        fqdn = f"{prefix}.{domain}"
        # CNAME-first via the safe helper. Self-hosted IdPs (direct A)
        # and SaaS-vendor IdPs (public CNAME) both count as resolving,
        # but a prefix the domain owner has delegated to an internal
        # name is not followed and does not leak. See
        # _resolves_to_public_endpoint.
        return fqdn if await _resolves_to_public_endpoint(fqdn, ctx.degraded_sources) else None

    probes = await asyncio.gather(*(_probe(p) for p in _IDP_SUBDOMAIN_PREFIXES))
    found = [fqdn for fqdn in probes if fqdn is not None]
    if not found:
        return

    ctx.related_domains.update(found)
    # Classify: shibboleth / idp / wayf / sp are Shibboleth / SAML
    # family; okta is the Okta SaaS IdP; adfs is Microsoft.
    # Emit the service name using the same friendly form
    # that _SLUG_DISPLAY_OVERRIDES maps the slug to, so pass 1 and
    # pass 2 of the categorizer agree on the display name and
    # don't produce a duplicate entry in the "Other" row.
    found_prefixes = {f.split(".", 1)[0] for f in found}
    if "okta" in found_prefixes:
        service_name = "Okta SSO hub"
        slug = "okta-sso-hub"
    elif "adfs" in found_prefixes:
        service_name = "ADFS SSO hub"
        slug = "adfs-sso-hub"
    else:
        # Generic SSO hub - could be Entra ID, Okta, Shibboleth, CAS, or
        # anything else. A DNS A record can't distinguish the product.
        service_name = "SSO hub"
        slug = "federated-sso-hub"
    ctx.add(
        service_name,
        slug,
        source_type="A",
        raw_value=", ".join(sorted(found)),
    )


# ── Public lightweight lookup for subdomain enrichment ─────────────────


async def lightweight_subdomain_lookup(subdomain: str) -> SourceResult:
    """Check only CNAME and TXT records for a subdomain - skip MX/NS/DKIM/SRV/crt.sh.

    Public API for the resolver's two-tier enrichment pipeline. Subdomains
    discovered via crt.sh or common-prefix probing don't need full DNS
    fingerprinting - CNAME and TXT are the high-signal record types.
    """
    ctx = _DetectionCtx()
    try:
        await asyncio.gather(
            _detect_cname_infra(ctx, subdomain),
            _detect_txt(ctx, subdomain),
        )
    except Exception as exc:
        return SourceResult(source_name="dns_records", error=str(exc), source_unavailable=True)
    ctx.enforce_match_mode_all()
    return SourceResult(
        source_name="dns_records",
        detected_services=tuple(sorted(ctx.services)),
        detected_slugs=tuple(sorted(ctx.slugs)),
        evidence=tuple(ctx.evidence),
        degraded_sources=tuple(sorted(ctx.degraded_sources)),
    )


async def medium_subdomain_lookup(subdomain: str) -> SourceResult:
    """Extended subdomain probe for top-signal prefixes.

    Adds MX + DKIM probing on top of the lightweight CNAME + TXT. Used for
    the handful of subdomains that are most likely to publish their own
    email / SaaS verification records distinct from the apex: `auth.*`,
    `sso.*`, `login.*`, `idp.*`, `api.*`, `mail.*`. A tier between
    lightweight (everything else) and full lookup (separate domains).

    Still passive, still zero-creds - just probes more record types on a
    small cap of subdomains that reliably publish verification data.
    """
    ctx = _DetectionCtx()
    try:
        await asyncio.gather(
            _detect_cname_infra(ctx, subdomain),
            _detect_txt(ctx, subdomain),
            _detect_mx(ctx, subdomain),
            _detect_dkim(ctx, subdomain),
        )
    except Exception as exc:
        return SourceResult(source_name="dns_records", error=str(exc), source_unavailable=True)
    ctx.enforce_match_mode_all()
    return SourceResult(
        source_name="dns_records",
        detected_services=tuple(sorted(ctx.services)),
        detected_slugs=tuple(sorted(ctx.slugs)),
        evidence=tuple(ctx.evidence),
        degraded_sources=tuple(sorted(ctx.degraded_sources)),
    )


# ── CNAME chain classifier (surface-attribution pipeline) ──────────────

# Hard caps for surface-attribution work. The DNS classifier is cheap (one
# CNAME query per related domain, 1-3 hops typical) but unbounded inputs
# warrant ceilings:
#   _SURFACE_MAX_HOSTS - most lookups stay under this; pathological CT
#     responses with thousands of subdomains get truncated rather than
#     paying full DNS cost.
#   _SURFACE_MAX_HOPS  - defends against CNAME chains that loop or stall
#     by giving up after a small number of hops.
#   _SURFACE_CONCURRENCY - bounds simultaneous DNS in flight so a large
#     related-domain set does not exhaust file descriptors or trip
#     resolver rate limits.
_SURFACE_MAX_HOSTS = 100
_SURFACE_MAX_HOPS = 5
_SURFACE_CONCURRENCY = 30


async def _resolves_to_public_endpoint(host: str, degraded_sources: set[str] | None = None) -> bool:
    """Return True when *host* resolves to a public endpoint, without
    turning an attacker-controlled subdomain into an internal-DNS oracle.

    Safe replacement for the A-first subdomain probes (IdP hub, Exchange-style
    endpoints, the wildcard guard). Those probes only need a yes/no
    "does this name resolve" signal, but an ``A`` / ``AAAA`` query makes
    the recursive resolver chase a CNAME server-side, so probing
    ``owa.<looked-up-domain>`` when the domain owner has pointed it at an
    internal name would query that internal name. Resolution discipline,
    mirroring the CNAME walker:

      1. Reject a non-public entry name before any query.
      2. CNAME query first (a CNAME query does not chase). A private
         CNAME target is rejected here, before any A/AAAA query fires,
         so the obvious attack costs zero internal queries. A public
         CNAME target means the name resolves publicly.
      3. Only when there is no CNAME do we issue A/AAAA, and that runs
         through ``_safe_resolve``'s canonical-name guard, so a
         type-dependent CNAME chase to a private name returns empty and
         is not reported.

    The boolean answer never carries the resolved name or address, so a
    rejected hop produces the same ``False`` as a name that does not
    resolve: no disclosure, no observable oracle.
    """
    if not _is_public_dns_name(host):
        return False
    cname = await dns_base.safe_resolve(
        host,
        "CNAME",
        degraded_sources=degraded_sources,
        degraded_name="dns:cname",
    )
    if cname:
        target = cname[0].strip().lower().rstrip(".")
        return _is_public_dns_name(target)
    for rdtype in ("A", "AAAA"):
        if await dns_base.safe_resolve(
            host,
            rdtype,
            degraded_sources=degraded_sources,
            degraded_name="dns:a",
        ):
            return True
    return False


async def _resolve_cname_chain(
    host: str,
    max_hops: int = _SURFACE_MAX_HOPS,
    degraded_sources: set[str] | None = None,
) -> list[str]:
    """Walk the CNAME chain for *host*, returning the list of targets.

    Returns an empty list when the host has no CNAME (typical for hosts
    with direct A records, or for stale CT entries that no longer
    resolve). Stops at *max_hops* to defend against pathological loops.

    **Attacker-controlled-target defenses (two layers).**

    1. **Entry-point validation.** ``host`` is checked
       against ``_is_public_dns_name`` before any query is issued.
       Names with private suffixes, IP literals, or single-label
       form are rejected without touching the resolver. The walker
       is invoked on entries from ``ctx.related_domains``, which is
       populated by several detectors; not every populator validates
       names before adding (see ``_detect_m365_cnames``
       redirect_domain extraction). Rejecting at the entry point
       removes the dependency on every populator getting it right.

    2. **Per-hop suffix denylist.** Every CNAME target
       returned by the resolver is validated against
       ``_is_public_dns_name`` before the walker continues. When the
       check fails, the walker stops at that hop without recording
       the rejected target.

    **Why this walker issues only CNAME queries.**
    The v1.9.4 audit established that calling A or AAAA on an
    attacker-influenced name causes the recursive resolver to chase
    deeper CNAMEs while answering, potentially querying
    private/internal names before the walker's suffix denylist has
    seen them. The v1.9.13 hardening pass added a terminus-only
    A/AAAA check, on the assumption that a prior CNAME query
    returning no results proved the terminus had no CNAME to chase.
    A 2026-05-17 scanner pass showed the assumption is wrong:
    authoritative DNS servers can return type-dependent answers, so
    a malicious server can answer the CNAME query for the terminus
    with NoAnswer while returning a CNAME to an internal name on
    the A or AAAA query. v1.9.14 reverts the terminus check and
    restores the v1.9.4 invariant: the walker issues CNAME queries
    only. CNAME queries do not cause recursive resolvers to chase
    further records; they return the immediate CNAME or nothing.

    This prevents the recursive A/AAAA chase; it does not prove that
    a public-looking CNAME answer came from public DNS. The MCP
    collection policy separately isolates the resolver view. Trusted
    operator lookups can retain split-horizon answers intentionally.
    """
    # Normalize the entry-point name before any further
    # use. Subsequent iterations work with lowercased targets
    # (the resolver's response is lowercased by ``_safe_resolve``),
    # so an unnormalized mixed-case host would slip through the
    # ``target == cur`` self-loop check on the first iteration.
    host = host.strip().lower().rstrip(".")
    # Entry-point validation. Reject the walk before issuing
    # any DNS query when ``host`` itself fails the public-suffix check.
    if not _is_public_dns_name(host):
        logger.debug(
            "CNAME chain walker: refusing non-public-suffix entry point %s",
            host,
        )
        return []

    chain: list[str] = []
    cur = host
    for _ in range(max_hops):
        results = await dns_base.safe_resolve(
            cur,
            "CNAME",
            degraded_sources=degraded_sources,
            degraded_name="dns:cname",
        )
        if not results:
            break
        target = results[0].lower().rstrip(".")
        if not target or target == cur:
            break
        if not _is_public_dns_name(target):
            logger.debug(
                "CNAME chain walker: refusing non-public-suffix hop from %s -> %s",
                cur,
                target,
            )
            break
        chain.append(target)
        cur = target

    return chain


# Cap on total motif observations per lookup. Prevents a domain
# with hundreds of related subdomains from flooding the chain_motifs
# field. Per-chain motif count is bounded implicitly by the catalog size.
_MAX_CHAIN_MOTIF_OBSERVATIONS = 50


async def _classify_related_surface(ctx: _DetectionCtx, queried_domain: str) -> None:
    """Resolve CNAME chains for related domains and attribute services.

    Runs after the main detector gather populates ``ctx.related_domains``.
    For each related host (capped at ``_SURFACE_MAX_HOSTS``), walks the
    CNAME chain and matches every hop against the cname_target fingerprint
    catalog. Each successful classification:

      * appends a SurfaceAttribution (subdomain to primary service, plus
        the fronting infrastructure when both tiers matched);
      * retains related-host attribution separately from apex services and
        slugs; the panel derives its subdomain summary from that surface;
      * emits an EvidenceRecord with the full chain for --explain.

    Application-tier matches always beat infrastructure-tier matches when
    a chain produces both - the primary attribution is the meaningful
    layer, and CDNs / load balancers fall to the supplementary slot.
    """
    ctx.record_catalog_query("cname_target", 0)
    rules = get_cname_target_rules()
    motifs_catalog = load_motifs()
    if not rules and not motifs_catalog:
        return

    # Sort longest-pattern-first so specific matches (e.g. ``cname.vercel-dns.com``)
    # win over substrings (``vercel.com``) when both would match the same hop.
    sorted_rules: tuple[Any, ...] = tuple(sorted(rules, key=lambda r: -len(r.pattern)))

    # Wildcard-DNS guard. Some apexes
    # answer every ``*.<apex>`` query with the same CNAME - typically a
    # CDN. Without this guard the common-subdomain and IDP-hub probes
    # generate dozens of fake "subdomains" that all CNAME to the same
    # target, and we mis-attribute every probed prefix as if the
    # subdomain genuinely existed and were intentionally pointed at a
    # SaaS. Probe a deliberately-bogus prefix; if it resolves and any
    # target's chain matches its terminal, that target is a wildcard
    # echo, not real evidence.
    wildcard_terminal: str | None = None
    nonsense_host = f"nonsense-classifier-guard-{int(time.time()) % 100000}.{queried_domain.lower()}"
    wildcard_chain = await _resolve_cname_chain(nonsense_host, degraded_sources=ctx.degraded_sources)
    if wildcard_chain:
        wildcard_terminal = wildcard_chain[-1]
        logger.debug(
            "Surface classifier: wildcard DNS detected on %s (terminal=%s) - filtering",
            queried_domain,
            wildcard_terminal,
        )

    targets = sorted(h for h in ctx.related_domains if h and "*" not in h and h != queried_domain.lower())
    if len(targets) > _SURFACE_MAX_HOSTS:
        logger.debug(
            "Surface classifier: %d related domains exceeds cap %d - truncating",
            len(targets),
            _SURFACE_MAX_HOSTS,
        )
        targets = targets[:_SURFACE_MAX_HOSTS]

    sem = asyncio.Semaphore(_SURFACE_CONCURRENCY)

    async def _process(host: str) -> tuple[str, list[str]] | None:
        # Isolate per-host failures: this gather runs after the main
        # detector gather and is awaited by _detect_services, so an
        # unhandled raise here would still abort the whole DNS source.
        # A failed host returns None and is skipped, like a no-chain host.
        try:
            async with sem:
                chain = await _resolve_cname_chain(host, degraded_sources=ctx.degraded_sources)
                if not chain:
                    return None
                # Filter wildcard echoes: when a host's terminal matches
                # the wildcard probe's terminal, the host is not genuinely
                # delegated - it just got the wildcard answer. Skip.
                if wildcard_terminal is not None and chain[-1] == wildcard_terminal:
                    return None
                return host, chain
        except Exception as exc:
            logger.debug("surface classifier failed for %s: %s", host, exc)
            return None

    results = await asyncio.gather(*(_process(h) for h in targets))

    for item in results:
        if item is None:
            continue
        host, chain = item

        # Motif matching runs alongside the rule-based classifier.
        # Motifs describe chain-shape (Cloudflare → AWS origin, etc.) and
        # complement single-hop application detection - they never
        # override it.
        if motifs_catalog and len(ctx.chain_motifs) < _MAX_CHAIN_MOTIF_OBSERVATIONS:
            for match in match_chain_motifs(chain, motifs_catalog, subdomain=host):
                ctx.chain_motifs.append(
                    ChainMotifObservation(
                        motif_name=match.motif_name,
                        display_name=match.display_name,
                        confidence=match.confidence,
                        subdomain=match.subdomain,
                        chain=match.chain,
                    )
                )
                if len(ctx.chain_motifs) >= _MAX_CHAIN_MOTIF_OBSERVATIONS:
                    break

        application, infrastructure = _classify_chain(chain, sorted_rules)
        ctx.record_catalog_query("cname_target")
        ctx.record_catalog_observation(
            "cname_target",
            host,
            chain[-1],
            classified=application is not None or infrastructure is not None,
        )
        if application is None and infrastructure is None:
            # Genuinely unclassified - preserve for the fingerprint-discovery
            # loop. The chain is real (wildcard echoes were filtered upstream)
            # and didn't match any cname_target rule, so it is a candidate
            # for a new fingerprint.
            ctx.unclassified_cname_chains.append(UnclassifiedCnameChain(subdomain=host, chain=tuple(chain)))
            continue

        primary = application if application is not None else infrastructure
        if primary is None:
            continue
        infra = infrastructure if (application is not None and infrastructure is not None) else None
        _record_surface_attribution(ctx, host, chain, primary, infra)


def _record_surface_attribution(
    ctx: _DetectionCtx,
    host: str,
    chain: list[str],
    primary: Any,
    infra: Any | None,
) -> None:
    """Record surface attribution, match bookkeeping, and CNAME evidence."""
    ctx.record_fp_match(primary.slug, "cname_target", primary.pattern)
    if infra is not None:
        ctx.record_fp_match(infra.slug, "cname_target", infra.pattern)
    ctx.surface_attributions.append(
        SurfaceAttribution(
            subdomain=host,
            primary_slug=primary.slug,
            primary_name=primary.name,
            primary_tier=primary.tier,
            infra_slug=infra.slug if infra is not None else None,
            infra_name=infra.name if infra is not None else None,
        )
    )
    # Emit an EvidenceRecord so --explain and JSON consumers can trace
    # the resolution path. We deliberately do NOT union the slug or
    # service name into ctx.services / ctx.slugs: apex DNS evidence
    # and subdomain CNAME-chain evidence answer different questions
    # ("what does the org use" vs "what is each subdomain hosting"),
    # and conflating them in the apex Services block makes the default
    # panel double-count items that already show up under the
    # Subdomain summary line.
    chain_repr = f"{host}: " + " -> ".join(chain)
    ctx.evidence.append(
        EvidenceRecord(
            source_type="CNAME",
            raw_value=chain_repr,
            rule_name=primary.name,
            slug=primary.slug,
        )
    )


# ── Main source class ──────────────────────────────────────────────────


class DNSSource:
    """Lookup source: DNS records for domain intelligence and tech stack fingerprinting."""

    @property
    def name(self) -> str:
        return "dns_records"

    async def lookup(self, domain: str, **kwargs: Any) -> SourceResult:
        """Query DNS records to detect services and fingerprint tech stack.

        All sub-detectors run concurrently via asyncio.gather for maximum
        throughput. A single domain lookup fires ~15-20 DNS queries in parallel
        instead of sequentially.

        Recognized kwargs:
          * ``skip_ct`` - when True, skip the cert-transparency providers
            (crt.sh, CertSpotter). Discovery still runs the common-subdomain
            probe and apex CNAME walks. Useful for high-volume validation
            runs where users want zero CT load.
          * ``active_probes`` - when True, opt in to the BIMI VMC certificate
            fetch (a direct request to a target-influenced host). Off by
            default; BIMI presence is still detected from the TXT record either
            way. Independently, a published MTA-STS record can trigger the
            standards-defined policy fetch from ``mta-sts.<domain>``.
        """
        skip_ct = bool(kwargs.get("skip_ct", False))
        active_probes = bool(kwargs.get("active_probes", False))
        raw_deadline = kwargs.get("soft_deadline_at")
        soft_deadline_at = float(raw_deadline) if isinstance(raw_deadline, (int, float)) else None
        try:
            with dns_base.dns_query_ledger() as ledger:
                ctx = await self._detect_services(
                    domain,
                    skip_ct=skip_ct,
                    active_probes=active_probes,
                    soft_deadline_at=soft_deadline_at,
                )
        except Exception as exc:
            return SourceResult(
                source_name="dns_records",
                error=f"DNS error for {domain}: {exc}",
                source_unavailable=True,
            )

        # Every DNS query timed out or found no usable nameserver, and nothing
        # else (CT) contributed: the DNS source made no observation at all.
        # Report that as a whole-source failure instead of an empty success,
        # so a lookup whose every source failed reaches ``all_sources_failed``.
        ct_cached = ctx.ct_cache_age_days is not None or ctx.ct_attempt_outcome == "cache_hit"
        ct_contributed = (
            bool(ctx.ct_related_domains)
            if ct_cached
            else collection_progress.ct_has_observations(
                ctx.ct_related_domains, ctx.cert_summary, ctx.infrastructure_clusters
            )
        )
        unavailable_reasons = ledger.unavailable_reasons()
        if ledger.all_unavailable and not ctx.services and not ct_contributed:
            detail = (
                f"reasons: {', '.join(unavailable_reasons)}"
                if unavailable_reasons
                else "timeout or no usable nameserver"
            )
            return SourceResult(
                source_name="dns_records",
                error=(
                    f"DNS resolution unavailable for {domain}: none of {ledger.attempted} DNS queries "
                    f"received a usable resolver response ({detail})"
                ),
                degraded_sources=tuple(sorted(ctx.degraded_sources)),
                source_unavailable=True,
                dns_unavailable_reasons=unavailable_reasons,
            )
        dns_name_status = ledger.name_status(domain)
        dns_record_ttls = ledger.record_type_min_ttls(domain)

        surface_tuple = tuple(sorted(ctx.surface_attributions, key=lambda s: s.subdomain))
        unclassified_tuple = tuple(sorted(ctx.unclassified_cname_chains, key=lambda u: u.subdomain))
        catalog_summaries = ctx.catalog_summaries()
        unclassified_dns = ctx.unclassified_dns_observations()
        chain_motifs_tuple = tuple(sorted(ctx.chain_motifs, key=lambda m: (m.subdomain, m.motif_name)))

        if ctx.services:
            return SourceResult(
                source_name="dns_records",
                m365_detected=ctx.m365,
                detected_services=tuple(sorted(ctx.services)),
                detected_slugs=tuple(sorted(ctx.slugs)),
                dmarc_policy=ctx.dmarc_policy,
                dmarc_testing=ctx.dmarc_testing,
                dmarc_np=ctx.dmarc_np,
                related_domains=tuple(sorted(ctx.related_domains)),
                degraded_sources=tuple(sorted(ctx.degraded_sources)),
                cert_summary=ctx.cert_summary,
                evidence=tuple(ctx.evidence),
                bimi_identity=ctx.bimi_identity,
                site_verification_tokens=tuple(sorted(ctx.site_verification_tokens)),
                mta_sts_mode=ctx.mta_sts_mode,
                dmarc_pct=ctx.dmarc_pct,
                ct_provider_used=ctx.ct_provider_used,
                ct_subdomain_count=ctx.ct_subdomain_count,
                ct_related_domains=tuple(sorted(ctx.ct_related_domains)),
                ct_cache_age_days=ctx.ct_cache_age_days,
                ct_attempt_outcome=ctx.ct_attempt_outcome,
                raw_dns_records=tuple(
                    (rtype, val) for rtype, vals in sorted(ctx.raw_dns_records.items()) for val in vals
                ),
                spf_include_count=ctx.spf_include_count,
                surface_attributions=surface_tuple,
                unclassified_cname_chains=unclassified_tuple,
                dns_catalog_summaries=catalog_summaries,
                unclassified_dns_observations=unclassified_dns,
                chain_motifs=chain_motifs_tuple,
                infrastructure_clusters=ctx.infrastructure_clusters,
                dns_name_status=dns_name_status,
                dns_unavailable_reasons=unavailable_reasons,
                dns_record_ttls=dns_record_ttls,
            )

        return SourceResult(
            source_name="dns_records",
            m365_detected=False,
            dmarc_policy=ctx.dmarc_policy,
            dmarc_testing=ctx.dmarc_testing,
            dmarc_np=ctx.dmarc_np,
            related_domains=tuple(sorted(ctx.related_domains)),
            degraded_sources=tuple(sorted(ctx.degraded_sources)),
            cert_summary=ctx.cert_summary,
            evidence=tuple(ctx.evidence),
            bimi_identity=ctx.bimi_identity,
            site_verification_tokens=tuple(sorted(ctx.site_verification_tokens)),
            mta_sts_mode=ctx.mta_sts_mode,
            dmarc_pct=ctx.dmarc_pct,
            ct_provider_used=ctx.ct_provider_used,
            ct_subdomain_count=ctx.ct_subdomain_count,
            ct_related_domains=tuple(sorted(ctx.ct_related_domains)),
            ct_cache_age_days=ctx.ct_cache_age_days,
            ct_attempt_outcome=ctx.ct_attempt_outcome,
            raw_dns_records=tuple((rtype, val) for rtype, vals in sorted(ctx.raw_dns_records.items()) for val in vals),
            spf_include_count=ctx.spf_include_count,
            surface_attributions=surface_tuple,
            unclassified_cname_chains=unclassified_tuple,
            dns_catalog_summaries=catalog_summaries,
            unclassified_dns_observations=unclassified_dns,
            chain_motifs=chain_motifs_tuple,
            infrastructure_clusters=ctx.infrastructure_clusters,
            dns_name_status=dns_name_status,
            dns_unavailable_reasons=unavailable_reasons,
            dns_record_ttls=dns_record_ttls,
        )

    @staticmethod
    async def _detect_services(
        domain: str,
        skip_ct: bool = False,
        active_probes: bool = False,
        soft_deadline_at: float | None = None,
    ) -> _DetectionCtx:
        """Async service detection - runs all sub-detectors concurrently.

        Each sub-detector handles one DNS record type and writes results
        into the shared _DetectionCtx. Since all coroutines run on the
        same event loop (no threads), there are no race conditions on ctx.

        When ``skip_ct`` is True, the cert-transparency probe is omitted.
        Surface attribution still runs against the common-subdomain probe
        and any other CNAME-discovered hosts; only the CT-fed contributions
        are absent from related_domains.

        ``active_probes`` is recorded on the context so the BIMI VMC fetch runs
        only when the operator opted in. The standards-defined MTA-STS policy
        fetch remains part of the default email-security detector when the
        domain publishes an MTA-STS record.
        """
        ctx = _DetectionCtx()
        ctx.active_probes = active_probes

        # Build the detector list as (name, coroutine) pairs. The name is a
        # stable label used for logging and degraded-source reporting (it
        # replaces fragile coroutine introspection). _detect_cert_intel is
        # skipped when skip_ct is True; the other sub-detectors run unchanged.
        detectors: list[tuple[str, Any]] = [
            ("txt", _detect_txt(ctx, domain)),
            ("mx", _detect_mx(ctx, domain)),
            ("m365_cnames", _detect_m365_cnames(ctx, domain)),
            ("gws_cnames", _detect_gws_cnames(ctx, domain)),
            ("dkim", _detect_dkim(ctx, domain)),
            ("email_security", _detect_email_security(ctx, domain)),
            ("ns", _detect_ns(ctx, domain)),
            ("cname_infra", _detect_cname_infra(ctx, domain)),
            ("domain_connect", _detect_domain_connect(ctx, domain)),
            ("subdomain_txt", _detect_subdomain_txt(ctx, domain)),
            ("caa", _detect_caa(ctx, domain)),
            ("srv", _detect_srv(ctx, domain)),
            ("common_subdomains", _detect_common_subdomains(ctx, domain)),
            ("hosting_a_record", _detect_hosting_from_a_record(ctx, domain)),
            ("idp_hub", _detect_idp_hub(ctx, domain)),
            ("exchange_endpoints", _detect_exchange_endpoints(ctx, domain)),
        ]
        if soft_deadline_at is None:
            if not skip_ct:
                detectors.append(("cert_intel", _detect_cert_intel(ctx, domain)))
            await asyncio.gather(*(_isolate_detector(name, coro, ctx, domain) for name, coro in detectors))
        else:
            spec = dns_base.BoundedGatherSpec(
                domain=domain,
                ctx=ctx,
                soft_deadline_at=soft_deadline_at,
                isolate_fn=_isolate_detector,
                ct_detector=None if skip_ct else _detect_cert_intel,
            )
            await dns_base.gather_detectors_bounded(detectors, spec)

        # Remove the queried domain itself from related_domains
        ctx.related_domains.discard(domain.lower())
        ctx.ct_related_domains.discard(domain.lower())

        # Surface-attribution pass. Runs after the main gather because it
        # depends on related_domains being fully populated by CT and the
        # common-subdomain probe.
        if soft_deadline_at is None:
            await _classify_related_surface(ctx, domain)
        else:
            remaining = soft_deadline_at - time.monotonic()
            if remaining > 0.45:
                try:
                    await asyncio.wait_for(_classify_related_surface(ctx, domain), timeout=remaining - 0.30)
                except TimeoutError:
                    ctx.degraded_sources.add("detector:surface_classifier")
            elif ctx.related_domains:
                ctx.degraded_sources.add("detector:surface_classifier")

        # Post-process: enforce match_mode: all - remove partial matches
        ctx.enforce_match_mode_all()

        return ctx


async def _isolate_detector(
    name: str,
    coro: Any,
    target_ctx: _DetectionCtx,
    domain: str,
    cut_event: asyncio.Event | None = None,
) -> None:
    unit = _PROGRESS_UNITS.get(name)
    if unit is not None and (cut_event is None or not cut_event.is_set()):
        collection_progress.emit(unit, "start")
    try:
        await coro
    except Exception as exc:
        logger.warning("DNS detector %r failed for %s: %s", name, domain, exc)
        target_ctx.degraded_sources.add(f"detector:{name}")
    if unit is not None and (cut_event is None or not cut_event.is_set()):
        collection_progress.emit(unit, "done", outcome=_unit_outcome(unit, target_ctx))
