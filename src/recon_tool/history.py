"""Opt-in local SQLite run history store and offline capsule comparisons.

Builds directly on caller-owned observation capsules (capsule.py) without
creating a second inference engine or treating caches or CT fallback queues
as history. Recon remains stateless unless the operator explicitly imports
capsules or enables local recording for an explicit domain scope.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from recon_tool.cache_paths import is_redirect_path
from recon_tool.capsule import (
    CAPSULE_SCHEMA_VERSION,
    CollectionContext,
    build_capsule,
    canonical_json_bytes,
    compare_capsules,
    current_interpretation_context,
    load_capsule,
    parse_utc_time,
    utc_text,
    validate_capsule,
    validate_collection_vantage,
    write_capsule,
)
from recon_tool.history_models import (
    DEFAULT_MAX_AGE_DAYS,
    DEFAULT_MAX_RUNS,
    HISTORY_DB_NAME,
    MAX_ALLOWED_AGE_DAYS,
    MAX_ALLOWED_RUNS,
    UNTRUSTED_DATA_NOTICE,
    VALID_HISTORY_FACT_KINDS,
    VALID_HISTORY_SOURCE_ROLES,
    HistoryCompareCategory,
    HistoryCompareOptions,
    HistoryComparison,
    HistoryConfig,
    HistoryDeleteResult,
    HistoryFactKind,
    HistoryImportResult,
    HistoryListQuery,
    HistoryOrigin,
    HistoryPruneResult,
    HistoryRecordOutcome,
    HistoryRunDetail,
    HistoryRunSummary,
    HistorySourceRole,
    HistoryStatus,
    domain_in_scope,
    parse_scope_patterns,
    resolve_history_dir,
)
from recon_tool.models import SourceResult, TenantInfo
from recon_tool.validator import strip_control_chars, validate_domain

__all__ = [
    "DEFAULT_MAX_AGE_DAYS",
    "DEFAULT_MAX_RUNS",
    "HISTORY_DB_NAME",
    "UNTRUSTED_DATA_NOTICE",
    "VALID_HISTORY_FACT_KINDS",
    "VALID_HISTORY_SOURCE_ROLES",
    "HistoryCompareCategory",
    "HistoryCompareOptions",
    "HistoryComparison",
    "HistoryConfig",
    "HistoryDeleteResult",
    "HistoryFactKind",
    "HistoryImportResult",
    "HistoryListQuery",
    "HistoryOrigin",
    "HistoryPruneResult",
    "HistoryRecordOutcome",
    "HistoryRunDetail",
    "HistoryRunSummary",
    "HistorySourceRole",
    "HistoryStatus",
    "compare_runs",
    "delete_run",
    "domain_in_scope",
    "export_run",
    "get_run",
    "history_status",
    "import_capsule",
    "import_capsule_file",
    "list_runs",
    "parse_scope_patterns",
    "prune_history",
    "record_failed_lookup",
    "record_lookup_run",
    "resolve_history_dir",
]

_SCHEMA_VERSION = 1
_EMAIL_RECORD_KEYS = frozenset({"MX", "TXT", "SPF", "DMARC", "DKIM", "BIMI", "MTA-STS", "TLSRPT", "TLS-RPT"})
_EMAIL_SCALAR_KEYS = frozenset(
    {"dmarc_policy", "dmarc_testing", "dmarc_pct", "dmarc_np", "mta_sts_mode", "spf_include_count"}
)
_EMAIL_OBJECT_KEYS = frozenset({"bimi_identity"})

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS history_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    content_digest TEXT UNIQUE NOT NULL,
    queried_domain TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    as_of TEXT NOT NULL,
    origin TEXT NOT NULL,
    vantage TEXT NOT NULL,
    ct_enabled INTEGER NOT NULL,
    direct_probes INTEGER NOT NULL,
    recon_version TEXT NOT NULL,
    normalizer_version TEXT NOT NULL,
    catalog_digest TEXT NOT NULL,
    model_digest TEXT NOT NULL,
    provider TEXT,
    confidence TEXT,
    degraded_sources_json TEXT NOT NULL,
    source_states_json TEXT NOT NULL,
    error_type TEXT,
    error_message TEXT,
    capsule_json TEXT,
    receipt_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_domain_started ON runs (queried_domain, started_at, run_id);
CREATE INDEX IF NOT EXISTS idx_runs_started ON runs (started_at, run_id);

CREATE TABLE IF NOT EXISTS run_facts (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    fact_id TEXT NOT NULL,
    source_role TEXT NOT NULL,
    kind TEXT NOT NULL,
    fact_key TEXT NOT NULL,
    fact_value_json TEXT NOT NULL,
    PRIMARY KEY (run_id, fact_id)
);

CREATE INDEX IF NOT EXISTS idx_run_facts_run_role ON run_facts (run_id, source_role, kind);
"""


def _ensure_owner_dir(path: Path) -> None:
    if is_redirect_path(path):
        raise ValueError(f"History directory must not be a symbolic link: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


def _harden_file_mode(path: Path) -> None:
    if sys.platform != "win32" and path.exists() and not is_redirect_path(path):
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


def _db_path(store_dir: Path) -> Path:
    return store_dir / HISTORY_DB_NAME


def _configure_conn(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _open_db_rw(store_dir: Path) -> sqlite3.Connection:
    db = _db_path(store_dir)
    if is_redirect_path(db):
        raise ValueError(f"History database must not be a symbolic link: {db}")
    _ensure_owner_dir(store_dir)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    os.close(os.open(db, flags, 0o600))
    if is_redirect_path(db):
        raise ValueError(f"History database must not be a symbolic link: {db}")
    conn = _configure_conn(sqlite3.connect(str(db), timeout=10.0))
    conn.executescript(_SCHEMA_SQL)
    conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
    conn.commit()
    _harden_file_mode(db)
    return conn


def _open_db_existing(store_dir: Path, *, read_only: bool) -> sqlite3.Connection | None:
    db = _db_path(store_dir)
    if is_redirect_path(store_dir) or is_redirect_path(db):
        raise ValueError(f"History database must not be a symbolic link: {db}")
    if not db.exists():
        return None
    target = f"{db.resolve().as_uri()}?mode=ro" if read_only else str(db)
    return _configure_conn(sqlite3.connect(target, uri=read_only, timeout=10.0))


def _open_db_ro(store_dir: Path) -> sqlite3.Connection | None:
    return _open_db_existing(store_dir, read_only=True)


def _run_id_from_digest(digest: str) -> str:
    hex_part = digest.split(":", 1)[-1]
    return f"run_{hex_part[:16]}"


def _source_states_from_capsule(capsule: Mapping[str, Any]) -> dict[str, str]:
    states: dict[str, str] = {}
    opps = capsule.get("source_opportunities")
    if isinstance(opps, list):
        for item in cast("list[object]", opps):
            if isinstance(item, Mapping):
                mapped = cast("Mapping[str, Any]", item)
                role = mapped.get("source_role")
                state = mapped.get("state")
                if isinstance(role, str) and isinstance(state, str):
                    states[role] = state
    return states


def _extract_degraded_sources(capsule: Mapping[str, Any]) -> list[str]:
    degraded: set[str] = set()
    snap = capsule.get("normalized_snapshot")
    if isinstance(snap, Mapping):
        raw = cast("Mapping[str, Any]", snap).get("degraded_sources")
        if isinstance(raw, list):
            for entry in cast("list[object]", raw):
                if isinstance(entry, str) and entry:
                    degraded.add(entry)
    opps = capsule.get("source_opportunities")
    if isinstance(opps, list):
        for item in cast("list[object]", opps):
            if isinstance(item, Mapping):
                mapped = cast("Mapping[str, Any]", item)
                role = mapped.get("source_role")
                state = mapped.get("state")
                if isinstance(role, str) and state in {"partial", "unavailable"}:
                    degraded.add(role)
    return sorted(degraded)


def _row_to_summary(row: sqlite3.Row) -> HistoryRunSummary:
    degraded_raw: object = json.loads(str(row["degraded_sources_json"]))
    states_raw: object = json.loads(str(row["source_states_json"]))
    degraded = tuple(str(item) for item in cast("list[object]", degraded_raw)) if isinstance(degraded_raw, list) else ()
    states = (
        {str(k): str(v) for k, v in cast("dict[object, object]", states_raw).items()}
        if isinstance(states_raw, dict)
        else {}
    )
    return HistoryRunSummary(
        run_id=str(row["run_id"]),
        content_digest=str(row["content_digest"]),
        queried_domain=str(row["queried_domain"]),
        recorded_at=str(row["recorded_at"]),
        started_at=str(row["started_at"]),
        ended_at=str(row["ended_at"]),
        as_of=str(row["as_of"]),
        origin=cast(HistoryOrigin, str(row["origin"])),
        vantage=str(row["vantage"]),
        ct_enabled=bool(row["ct_enabled"]),
        direct_probes=bool(row["direct_probes"]),
        recon_version=str(row["recon_version"]),
        normalizer_version=str(row["normalizer_version"]),
        catalog_digest=str(row["catalog_digest"]),
        model_digest=str(row["model_digest"]),
        provider=str(row["provider"]) if row["provider"] is not None else None,
        confidence=str(row["confidence"]) if row["confidence"] is not None else None,
        degraded_sources=degraded,
        source_states=states,
        has_capsule=row["capsule_json"] is not None,
        error_type=str(row["error_type"]) if row["error_type"] is not None else None,
        error_message=str(row["error_message"]) if row["error_message"] is not None else None,
    )


def _prune_connection(
    conn: sqlite3.Connection,
    *,
    max_runs: int | None,
    max_age_days: int | None,
    now: datetime,
) -> tuple[int, int]:
    """Delete expired or excess runs and their indexed facts inside one transaction."""
    delete_ids: set[str] = set()
    if max_age_days is not None:
        cutoff = utc_text(now - timedelta(days=max_age_days))
        rows = conn.execute("SELECT run_id FROM runs WHERE ended_at < ?", (cutoff,)).fetchall()
        delete_ids.update(str(r["run_id"]) for r in rows)
    if max_runs is not None:
        rows = conn.execute("SELECT run_id FROM runs ORDER BY started_at DESC, run_id DESC").fetchall()
        surviving = [str(r["run_id"]) for r in rows if str(r["run_id"]) not in delete_ids]
        if len(surviving) > max_runs:
            delete_ids.update(surviving[max_runs:])
    if not delete_ids:
        return 0, 0
    deleted_facts = 0
    for rid in sorted(delete_ids):
        cur_f = conn.execute("DELETE FROM run_facts WHERE run_id = ?", (rid,))
        deleted_facts += max(cur_f.rowcount, 0)
        conn.execute("DELETE FROM runs WHERE run_id = ?", (rid,))
    return len(delete_ids), deleted_facts


def _build_capsule_receipt(
    capsule: Mapping[str, Any],
    *,
    origin: HistoryOrigin,
    recorded_at: str,
    receipt_extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "record_type": "local_history_receipt",
        "capsule_schema_version": capsule["capsule_schema_version"],
        "queried_domain": capsule["queried_domain"],
        "content_digest": capsule["content_digest"],
        "origin": origin,
        "recorded_at": recorded_at,
        "collection": capsule["collection"],
        "interpretation_context": capsule["interpretation_context"],
        "source_opportunities": capsule["source_opportunities"],
        "observation_count": len(capsule["observations"]),
    }
    if receipt_extra:
        receipt["extra"] = dict(receipt_extra)
    return receipt


def import_capsule(
    capsule: Mapping[str, Any],
    *,
    store_dir: Path | None = None,
    origin: HistoryOrigin = "imported_capsule",
    receipt_extra: Mapping[str, Any] | None = None,
    retention: tuple[int | None, int | None] | None = None,
) -> HistoryImportResult:
    """Verify and idempotently store one observation capsule in the local SQLite history."""
    validate_capsule(capsule)
    target_dir = resolve_history_dir(store_dir)
    digest = str(capsule["content_digest"])
    run_id = _run_id_from_digest(digest)
    domain = str(capsule["queried_domain"])
    collection = cast("Mapping[str, Any]", capsule["collection"])
    options = cast("Mapping[str, Any]", collection["options"])
    interp_ctx = cast("Mapping[str, Any]", capsule["interpretation_context"])
    interp = cast("Mapping[str, Any]", capsule["interpretation"])
    rendered = cast("Mapping[str, Any]", interp["rendered_result"])
    observations = cast("list[Mapping[str, Any]]", capsule["observations"])
    recorded_at = utc_text(datetime.now(UTC))
    receipt = _build_capsule_receipt(capsule, origin=origin, recorded_at=recorded_at, receipt_extra=receipt_extra)

    conn = _open_db_rw(target_dir)
    try:
        with conn:
            existing = conn.execute("SELECT run_id FROM runs WHERE content_digest = ?", (digest,)).fetchone()
            if existing is not None:
                fact_row = conn.execute("SELECT COUNT(*) AS n FROM run_facts WHERE run_id = ?", (run_id,)).fetchone()
                count = int(fact_row["n"]) if fact_row is not None else 0
                return HistoryImportResult(
                    run_id=str(existing["run_id"]),
                    content_digest=digest,
                    queried_domain=domain,
                    status="duplicate",
                    already_present=True,
                    fact_count=count,
                )
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, content_digest, queried_domain, recorded_at,
                    started_at, ended_at, as_of, origin, vantage,
                    ct_enabled, direct_probes, recon_version, normalizer_version,
                    catalog_digest, model_digest, provider, confidence,
                    degraded_sources_json, source_states_json,
                    error_type, error_message, capsule_json, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    digest,
                    domain,
                    recorded_at,
                    utc_text(parse_utc_time(str(collection["started_at"]), "collection.started_at")),
                    utc_text(parse_utc_time(str(collection["ended_at"]), "collection.ended_at")),
                    utc_text(parse_utc_time(str(collection["as_of"]), "collection.as_of")),
                    origin,
                    str(collection["vantage"]),
                    1 if bool(options["ct_enabled"]) else 0,
                    1 if bool(options["direct_probes"]) else 0,
                    str(interp_ctx["recon_version"]),
                    str(interp_ctx["normalizer_version"]),
                    str(interp_ctx["catalog_digest"]),
                    str(interp_ctx["model_digest"]),
                    str(rendered["provider"]) if isinstance(rendered.get("provider"), str) else None,
                    str(rendered["confidence"]) if isinstance(rendered.get("confidence"), str) else None,
                    json.dumps(_extract_degraded_sources(capsule), sort_keys=True),
                    json.dumps(_source_states_from_capsule(capsule), sort_keys=True),
                    None,
                    None,
                    canonical_json_bytes(capsule).decode("utf-8"),
                    canonical_json_bytes(receipt).decode("utf-8"),
                ),
            )
            conn.executemany(
                """
                INSERT INTO run_facts (run_id, fact_id, source_role, kind, fact_key, fact_value_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        str(fact["fact_id"]),
                        str(fact["source_role"]),
                        str(fact["kind"]),
                        str(fact["key"]),
                        canonical_json_bytes(fact["value"]).decode("utf-8"),
                    )
                    for fact in observations
                ],
            )
            pruned = 0
            if retention is not None:
                pruned, _ = _prune_connection(
                    conn,
                    max_runs=retention[0],
                    max_age_days=retention[1],
                    now=datetime.now(UTC),
                )
        return HistoryImportResult(
            run_id=run_id,
            content_digest=digest,
            queried_domain=domain,
            status="imported",
            already_present=False,
            fact_count=len(observations),
            pruned_runs=pruned,
        )
    finally:
        conn.close()


def import_capsule_file(
    path: Path,
    *,
    store_dir: Path | None = None,
    retention: tuple[int | None, int | None] | None = None,
) -> HistoryImportResult:
    """Load, verify, and idempotently import a caller-owned observation capsule JSON file."""
    capsule = load_capsule(path)
    return import_capsule(capsule, store_dir=store_dir, origin="imported_capsule", retention=retention)


def _reconstruct_cached_source_results(info: TenantInfo) -> list[SourceResult]:
    """Build conservative partial SourceResult proxies for cached lookups."""
    role_degraded: dict[str, set[str]] = {src: {"cache_reconstructed"} for src in info.sources}
    other_degraded: list[str] = []
    for deg in info.degraded_sources:
        if deg in {"dns", "dns_records", "ct", "crt.sh", "certspotter"} or deg.startswith(
            ("dns:", "detector:", "resolver:", "http:")
        ):
            role_degraded.setdefault("dns_records", set()).add(deg)
        elif deg.startswith("source:") and (source_role := deg.removeprefix("source:")):
            role_degraded.setdefault(source_role, set()).add(deg)
        elif deg == "identity:oidc":
            role_degraded.setdefault("oidc_discovery", set()).add(deg)
        elif deg.startswith("identity:"):
            role_degraded.setdefault("user_realm", set()).add(deg)
        elif deg in role_degraded:
            role_degraded[deg].add(deg)
        else:
            other_degraded.append(deg)
    rebuilt = [
        SourceResult(
            source_name=src_name,
            tenant_id=info.tenant_id if src_name == "oidc_discovery" else None,
            display_name=info.display_name if src_name == "user_realm" else None,
            auth_type=info.auth_type if src_name == "user_realm" else None,
            m365_detected=bool(info.tenant_id) and src_name in {"oidc_discovery", "user_realm", "dns_records"},
            dmarc_policy=info.dmarc_policy if src_name == "dns_records" else None,
            degraded_sources=tuple(sorted(role_degraded[src_name])),
            partial_failure="reconstructed from result cache",
        )
        for src_name in info.sources
    ]
    for role, markers in role_degraded.items():
        if role not in info.sources:
            rebuilt.append(
                SourceResult(
                    source_name=role,
                    error="degraded during cached lookup",
                    source_unavailable=True,
                    degraded_sources=tuple(sorted(markers)),
                )
            )
    for deg in other_degraded:
        rebuilt.append(SourceResult(source_name=deg, error="degraded during cached lookup", source_unavailable=True))
    return rebuilt


def record_lookup_run(
    info: TenantInfo,
    results: Sequence[SourceResult],
    *,
    context: CollectionContext,
    collected: bool,
    config: HistoryConfig | None = None,
) -> HistoryRecordOutcome:
    """Record one normal in-scope lookup if opt-in local history is enabled.

    Writes nothing when disabled or out of scope. Never raises storage errors;
    instead returns ``attempted=True, saved=False, error=...`` so the caller can
    warn visibly without pretending the run was saved or failing network lookup.
    """
    try:
        cfg = config or HistoryConfig.from_environ()
    except ValueError as exc:
        return HistoryRecordOutcome(attempted=True, saved=False, status="config_error", error=str(exc))
    if not cfg.enabled or not domain_in_scope(info.queried_domain, cfg.scope):
        return HistoryRecordOutcome(attempted=False, saved=False, status="disabled_or_out_of_scope")
    try:
        effective_results = list(results) if collected else _reconstruct_cached_source_results(info)
        capsule = build_capsule(info, effective_results, context)
        if not collected:
            origin: HistoryOrigin = "lookup_cached"
        elif bool(info.degraded_sources):
            origin = "lookup_partial"
        else:
            origin = "lookup_live"
        extra = {
            "collected_live": collected,
            "result_cache_hit": not collected,
            "cached_at": info.cached_at,
        }
        res = import_capsule(
            capsule,
            store_dir=cfg.store_dir,
            origin=origin,
            receipt_extra=extra,
            retention=(cfg.max_runs, cfg.max_age_days),
        )
        return HistoryRecordOutcome(attempted=True, saved=True, run_id=res.run_id, status=res.status)
    except (OSError, sqlite3.Error, ValueError) as exc:
        return HistoryRecordOutcome(attempted=True, saved=False, status="write_failed", error=str(exc))


def record_failed_lookup(
    domain: str,
    error_type: str,
    error_message: str,
    *,
    context: CollectionContext,
    config: HistoryConfig | None = None,
) -> HistoryRecordOutcome:
    """Record a failed in-scope lookup receipt without masquerading as observed absence."""
    try:
        cfg = config or HistoryConfig.from_environ()
        normalized = validate_domain(domain, apex=False)
    except ValueError as exc:
        return HistoryRecordOutcome(attempted=True, saved=False, status="config_error", error=str(exc))
    if not cfg.enabled or not domain_in_scope(normalized, cfg.scope):
        return HistoryRecordOutcome(attempted=False, saved=False, status="disabled_or_out_of_scope")
    try:
        interp_ctx = current_interpretation_context()
        recorded_at = utc_text(datetime.now(UTC))
        started = utc_text(context.started_at)
        ended = utc_text(context.ended_at)
        safe_err = strip_control_chars(error_message, max_len=500)
        safe_type = strip_control_chars(error_type, max_len=64) or "lookup_error"
        vantage = validate_collection_vantage(context.vantage, label="history")
        receipt: dict[str, Any] = {
            "record_type": "local_history_failed_receipt",
            "capsule_schema_version": CAPSULE_SCHEMA_VERSION,
            "queried_domain": normalized,
            "origin": "lookup_failed",
            "recorded_at": recorded_at,
            "collection": {
                "started_at": started,
                "ended_at": ended,
                "as_of": ended,
                "options": {
                    "ct_enabled": context.ct_enabled,
                    "direct_probes": context.direct_probes,
                    "timeout_seconds": context.timeout_seconds,
                },
                "vantage": vantage,
            },
            "interpretation_context": interp_ctx,
            "error": {"error_type": safe_type, "message": safe_err},
        }
        digest = f"sha256:{hashlib.sha256(canonical_json_bytes(receipt)).hexdigest()}"
        run_id = _run_id_from_digest(digest)
        conn = _open_db_rw(cfg.store_dir)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO runs (
                        run_id, content_digest, queried_domain, recorded_at,
                        started_at, ended_at, as_of, origin, vantage,
                        ct_enabled, direct_probes, recon_version, normalizer_version,
                        catalog_digest, model_digest, provider, confidence,
                        degraded_sources_json, source_states_json,
                        error_type, error_message, capsule_json, receipt_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        digest,
                        normalized,
                        recorded_at,
                        started,
                        ended,
                        ended,
                        "lookup_failed",
                        vantage,
                        1 if context.ct_enabled else 0,
                        1 if context.direct_probes else 0,
                        interp_ctx["recon_version"],
                        interp_ctx["normalizer_version"],
                        interp_ctx["catalog_digest"],
                        interp_ctx["model_digest"],
                        None,
                        None,
                        json.dumps(["all_sources"]),
                        json.dumps({}),
                        safe_type,
                        safe_err,
                        None,
                        canonical_json_bytes(receipt).decode("utf-8"),
                    ),
                )
                _prune_connection(conn, max_runs=cfg.max_runs, max_age_days=cfg.max_age_days, now=datetime.now(UTC))
        finally:
            conn.close()
        return HistoryRecordOutcome(attempted=True, saved=True, run_id=run_id, status="recorded_failure")
    except (OSError, sqlite3.Error, ValueError) as exc:
        return HistoryRecordOutcome(attempted=True, saved=False, status="write_failed", error=str(exc))


def list_runs(
    store_dir: Path | None = None,
    *,
    query: HistoryListQuery | None = None,
) -> tuple[list[HistoryRunSummary], int]:
    """Return chronological saved runs and total matching count without network calls."""
    q = query or HistoryListQuery()
    if q.limit < 1 or q.limit > 500:
        raise ValueError("limit must be between 1 and 500")
    if q.offset < 0:
        raise ValueError("offset must be non-negative")
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_ro(target_dir)
    if conn is None:
        return [], 0
    domain_param = validate_domain(q.domain, apex=False) if q.domain is not None else None
    since_param = utc_text(parse_utc_time(q.since, "since")) if q.since is not None else None
    until_param = utc_text(parse_utc_time(q.until, "until")) if q.until is not None else None
    try:
        rows = conn.execute(
            """
            SELECT * FROM runs
            WHERE (? IS NULL OR queried_domain = ?)
              AND (? IS NULL OR started_at >= ?)
              AND (? IS NULL OR started_at <= ?)
            ORDER BY started_at ASC, run_id ASC
            """,
            (domain_param, domain_param, since_param, since_param, until_param, until_param),
        ).fetchall()
    finally:
        conn.close()
    summaries = [_row_to_summary(row) for row in rows]
    if q.allowed_scope is not None:
        summaries = [item for item in summaries if domain_in_scope(item.queried_domain, q.allowed_scope)]
    total = len(summaries)
    return summaries[q.offset : q.offset + q.limit], total


def _resolve_run_row(conn: sqlite3.Connection, run_id: str) -> sqlite3.Row:
    cleaned = run_id.strip()
    if not cleaned:
        raise ValueError("run_id must be non-empty")
    row = conn.execute(
        "SELECT * FROM runs WHERE run_id = ? OR content_digest = ?",
        (cleaned, cleaned),
    ).fetchone()
    if row is None:
        raise KeyError(f"Saved run not found: {cleaned}")
    return row


def get_run(
    store_dir: Path | None,
    run_id: str,
    *,
    fact_kind: str | None = None,
    source_role: str | None = None,
) -> HistoryRunDetail:
    """Return one saved run's non-secret receipt and indexed fact references."""
    if fact_kind is not None and fact_kind not in VALID_HISTORY_FACT_KINDS:
        valid = ", ".join(VALID_HISTORY_FACT_KINDS)
        raise ValueError(f"Unknown fact_kind {strip_control_chars(fact_kind)!r}. Valid values: {valid}")
    if source_role is not None and source_role not in VALID_HISTORY_SOURCE_ROLES:
        valid = ", ".join(VALID_HISTORY_SOURCE_ROLES)
        raise ValueError(f"Unknown source_role {strip_control_chars(source_role)!r}. Valid values: {valid}")
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_ro(target_dir)
    if conn is None:
        raise KeyError(f"Saved run not found: {run_id}")
    try:
        row = _resolve_run_row(conn, run_id)
        summary = _row_to_summary(row)
        receipt = cast("dict[str, Any]", json.loads(str(row["receipt_json"])))
        fact_rows = conn.execute(
            """
            SELECT fact_id, source_role, kind, fact_key, fact_value_json
            FROM run_facts
            WHERE run_id = ?
              AND (? IS NULL OR kind = ?)
              AND (? IS NULL OR source_role = ?)
            ORDER BY source_role ASC, kind ASC, fact_key ASC, fact_id ASC
            """,
            (summary.run_id, fact_kind, fact_kind, source_role, source_role),
        ).fetchall()
    finally:
        conn.close()
    facts = tuple(
        {
            "fact_id": str(fr["fact_id"]),
            "source_role": str(fr["source_role"]),
            "kind": str(fr["kind"]),
            "key": str(fr["fact_key"]),
            "value": json.loads(str(fr["fact_value_json"])),
        }
        for fr in fact_rows
    )
    return HistoryRunDetail(summary=summary, receipt=receipt, facts=facts, fact_count=len(facts))


def _is_email_fact(fact: Mapping[str, Any]) -> bool:
    kind = str(fact.get("kind", ""))
    key = str(fact.get("key", ""))
    value = str(fact.get("value", ""))
    if kind == "retained_dns_record":
        upper_key = key.upper()
        if upper_key in _EMAIL_RECORD_KEYS:
            if upper_key == "TXT":
                lowered = value.lower()
                return any(
                    tok in lowered for tok in ("v=spf1", "v=dmarc1", "v=dkim1", "v=bimi1", "v=stsv1", "v=tlsrpt")
                )
            return True
    if kind == "normalized_scalar" and key in _EMAIL_SCALAR_KEYS:
        return True
    return kind == "normalized_object" and key in _EMAIL_OBJECT_KEYS


def _filter_delta_category(delta: dict[str, Any], category: str) -> dict[str, Any]:
    normalized = category.strip().lower()
    if normalized != "email":
        raise ValueError(f"Unsupported history comparison category {category!r}; supported: 'email'")
    obs = cast("dict[str, Any]", delta["observation"])
    added = [item for item in cast("list[Mapping[str, Any]]", obs["added"]) if _is_email_fact(item)]
    removed = [item for item in cast("list[Mapping[str, Any]]", obs["removed"]) if _is_email_fact(item)]
    filtered = dict(delta)
    filtered["observation"] = {
        "changed": bool(added or removed),
        "added": added,
        "removed": removed,
        "suppressed_source_roles": list(obs["suppressed_source_roles"]),
    }
    return filtered


def _summarize_change_support(
    before_run_id: str,
    after_run_id: str,
    delta: Mapping[str, Any],
) -> tuple[str, ...]:
    obs = cast("Mapping[str, Any]", delta["observation"])
    regime = cast("Mapping[str, Any]", delta["collection_regime"])
    interp = cast("Mapping[str, Any]", delta["interpretation"])
    time_eval = cast("Mapping[str, Any]", delta["time_evaluation"])
    added = cast("list[Mapping[str, Any]]", obs["added"])
    removed = cast("list[Mapping[str, Any]]", obs["removed"])
    withheld = cast("list[str]", obs["suppressed_source_roles"])
    notes: list[str] = []
    if added or removed:
        notes.append(
            f"Confirmed observation changes between {before_run_id} and {after_run_id}: "
            f"{len(added)} added, {len(removed)} removed."
        )
    else:
        notes.append(f"No confirmed public observation fact changes between {before_run_id} and {after_run_id}.")
    if withheld:
        roles = ", ".join(withheld)
        notes.append(
            f"Changes withheld for source role(s) [{roles}] due to unavailable, partial, or mismatched collection "
            "opportunities; withheld roles are never reported as removals."
        )
    if regime["changed"]:
        fields = ", ".join(str(c["field"]) for c in cast("list[Mapping[str, Any]]", regime["changes"]))
        notes.append(f"Collection regime differed ({fields}); compare runs under this vantage/policy context.")
    if interp["changed"]:
        fields = ", ".join(str(c["field"]) for c in cast("list[Mapping[str, Any]]", interp["changes"]))
        notes.append(
            f"Interpretation context or rendering differed ({fields}); "
            "this does not by itself show a public fact change."
        )
    if time_eval["changed"]:
        notes.append(f"Evaluation time moved from {time_eval['before_as_of']} to {time_eval['after_as_of']}.")
    return tuple(notes)


def compare_runs(
    store_dir: Path | None,
    before_run_id: str,
    after_run_id: str,
    *,
    options: HistoryCompareOptions | None = None,
) -> HistoryComparison:
    """Compare two saved runs strictly offline using capsule.compare_capsules."""
    opts = options or HistoryCompareOptions()
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_ro(target_dir)
    if conn is None:
        raise KeyError("Local history store does not exist yet")
    try:
        before_row = _resolve_run_row(conn, before_run_id)
        after_row = _resolve_run_row(conn, after_run_id)
    finally:
        conn.close()
    if before_row["capsule_json"] is None:
        raise ValueError(f"Saved run {before_row['run_id']} is a failed-lookup receipt and has no observation capsule")
    if after_row["capsule_json"] is None:
        raise ValueError(f"Saved run {after_row['run_id']} is a failed-lookup receipt and has no observation capsule")
    before_cap = cast("dict[str, Any]", json.loads(str(before_row["capsule_json"])))
    after_cap = cast("dict[str, Any]", json.loads(str(after_row["capsule_json"])))
    delta = compare_capsules(
        before_cap,
        after_cap,
        before_as_of=opts.before_as_of,
        after_as_of=opts.after_as_of,
    )
    if opts.category is not None:
        delta = _filter_delta_category(delta, opts.category)
    b_id = str(before_row["run_id"])
    a_id = str(after_row["run_id"])
    return HistoryComparison(
        before_run_id=b_id,
        after_run_id=a_id,
        queried_domain=str(delta["queried_domain"]),
        category_filter=opts.category.strip().lower() if opts.category is not None else None,
        delta=delta,
        change_support_summary=_summarize_change_support(b_id, a_id, delta),
    )


def export_run(
    store_dir: Path | None,
    run_id: str,
    output_path: Path,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Export one saved run's verified observation capsule atomically to a local JSON file."""
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_ro(target_dir)
    if conn is None:
        raise KeyError(f"Saved run not found: {run_id}")
    try:
        row = _resolve_run_row(conn, run_id)
    finally:
        conn.close()
    if row["capsule_json"] is None:
        raise ValueError(f"Saved run {row['run_id']} is a failed-lookup receipt and cannot be exported as a capsule")
    capsule = cast("dict[str, Any]", json.loads(str(row["capsule_json"])))
    validate_capsule(capsule)
    write_capsule(output_path, capsule, overwrite=overwrite)
    return {
        "record_type": "local_history_export",
        "run_id": str(row["run_id"]),
        "queried_domain": str(row["queried_domain"]),
        "content_digest": str(row["content_digest"]),
        "path": str(output_path.resolve()),
    }


def delete_run(store_dir: Path | None, run_id: str) -> HistoryDeleteResult:
    """Delete one saved run and purge all associated indexed facts."""
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_existing(target_dir, read_only=False)
    if conn is None:
        return HistoryDeleteResult(run_id=run_id, deleted=False, deleted_facts=0)
    try:
        with conn:
            try:
                row = _resolve_run_row(conn, run_id)
            except KeyError:
                return HistoryDeleteResult(run_id=run_id, deleted=False, deleted_facts=0)
            resolved_id = str(row["run_id"])
            cur_f = conn.execute("DELETE FROM run_facts WHERE run_id = ?", (resolved_id,))
            conn.execute("DELETE FROM runs WHERE run_id = ?", (resolved_id,))
            return HistoryDeleteResult(run_id=resolved_id, deleted=True, deleted_facts=max(cur_f.rowcount, 0))
    finally:
        conn.close()


def prune_history(
    store_dir: Path | None = None,
    *,
    max_runs: int | None = None,
    max_age_days: int | None = None,
    now: datetime | None = None,
) -> HistoryPruneResult:
    """Enforce bounded local retention, purging both runs and indexed facts."""
    if max_runs is not None and (isinstance(max_runs, bool) or max_runs < 1 or max_runs > MAX_ALLOWED_RUNS):
        raise ValueError(f"max_runs must be between 1 and {MAX_ALLOWED_RUNS}")
    if max_age_days is not None and (
        isinstance(max_age_days, bool) or max_age_days < 1 or max_age_days > MAX_ALLOWED_AGE_DAYS
    ):
        raise ValueError(f"max_age_days must be between 1 and {MAX_ALLOWED_AGE_DAYS}")
    if max_runs is None and max_age_days is None:
        raise ValueError("Specify at least one of max_runs or max_age_days")
    target_dir = resolve_history_dir(store_dir)
    conn = _open_db_existing(target_dir, read_only=False)
    if conn is None:
        return HistoryPruneResult(deleted_runs=0, deleted_facts=0, remaining_runs=0, remaining_facts=0)
    try:
        with conn:
            deleted_runs, deleted_facts = _prune_connection(
                conn,
                max_runs=max_runs,
                max_age_days=max_age_days,
                now=now or datetime.now(UTC),
            )
            rem_runs = int(conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()["n"])
            rem_facts = int(conn.execute("SELECT COUNT(*) AS n FROM run_facts").fetchone()["n"])
        return HistoryPruneResult(
            deleted_runs=deleted_runs,
            deleted_facts=deleted_facts,
            remaining_runs=rem_runs,
            remaining_facts=rem_facts,
        )
    finally:
        conn.close()


def history_status(store_dir: Path | None = None, *, config: HistoryConfig | None = None) -> HistoryStatus:
    """Inspect local history configuration and counts without creating a database."""
    cfg = config or HistoryConfig.from_environ()
    target_dir = resolve_history_dir(store_dir) if store_dir is not None else cfg.store_dir
    db = _db_path(target_dir)
    conn = _open_db_ro(target_dir)
    if conn is None:
        return HistoryStatus(
            store_dir=str(target_dir),
            db_path=str(db),
            db_exists=False,
            recording_enabled=cfg.enabled,
            recording_scope=cfg.scope,
            agent_read_scope=cfg.agent_scope,
            run_count=0,
            fact_count=0,
            domain_count=0,
        )
    try:
        runs_n = int(conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()["n"])
        facts_n = int(conn.execute("SELECT COUNT(*) AS n FROM run_facts").fetchone()["n"])
        domains_n = int(conn.execute("SELECT COUNT(DISTINCT queried_domain) AS n FROM runs").fetchone()["n"])
    finally:
        conn.close()
    return HistoryStatus(
        store_dir=str(target_dir),
        db_path=str(db),
        db_exists=True,
        recording_enabled=cfg.enabled,
        recording_scope=cfg.scope,
        agent_read_scope=cfg.agent_scope,
        run_count=runs_n,
        fact_count=facts_n,
        domain_count=domains_n,
    )
