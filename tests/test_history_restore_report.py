"""Offline restore count report comparison and 100-case synthetic benchmark (#547).

Compares the documented manual checklist workflow (per-store CLI inspection)
against a test-only, read-only SQLite and capsule count report across core
cleanup modes, held-out layouts, and a 100-case synthetic benchmark.

Uses only disposable temporary directories, random `.invalid` labels, and
synthetic timestamps. Never inspects real user backups, spawns background
processes, retains identifiers in receipts, or claims physical erasure.
"""

from __future__ import annotations

import json
import secrets
import shutil
import sqlite3
import statistics
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, cast

import pytest
from typer.testing import CliRunner

from recon_tool.capsule import CollectionContext, build_capsule, load_capsule
from recon_tool.cli import app
from recon_tool.history import (
    HISTORY_DB_NAME,
    delete_run,
    export_run,
    import_capsule,
    prune_history,
)
from recon_tool.models import ConfidenceLevel, SourceResult, TenantInfo

CopyKind = Literal["sqlite_store", "capsule_export", "unknown_location"]
CopyStatus = Literal["confirmed_absent", "present", "outside_scope"]


@dataclass(frozen=True)
class CopySpec:
    """Declared location in a synthetic restore layout (input only)."""

    kind: CopyKind
    path: Path | None


@dataclass(frozen=True)
class CopyObservation:
    """Aggregate-only observation for one copy with zero identifiers."""

    kind: CopyKind
    status: CopyStatus
    total_runs: int | None
    target_matches: int | None


@dataclass(frozen=True)
class RestoreCountReport:
    """Read-only aggregate receipt scoped strictly to logical visibility."""

    copies: tuple[CopyObservation, ...]
    confirmed_absent_count: int
    present_count: int
    outside_scope_count: int
    all_clear: bool
    scope_note: Literal["logical_visibility_only"] = "logical_visibility_only"

    def to_receipt_dict(self) -> dict[str, Any]:
        """Serialize aggregate counts without paths, domains, or run IDs."""
        return {
            "scope_note": self.scope_note,
            "all_clear": self.all_clear,
            "confirmed_absent_count": self.confirmed_absent_count,
            "present_count": self.present_count,
            "outside_scope_count": self.outside_scope_count,
            "copies": [
                {
                    "kind": obs.kind,
                    "status": obs.status,
                    "total_runs": obs.total_runs,
                    "target_matches": obs.target_matches,
                }
                for obs in self.copies
            ],
        }


@dataclass(frozen=True)
class ExpectedLayout:
    """Expected per-copy statuses and counts recorded before inspection."""

    name: str
    copies: tuple[CopySpec, ...]
    expected_observations: tuple[CopyObservation, ...]
    expected_all_clear: bool
    target_run_ids: frozenset[str]
    target_digests: frozenset[str]
    forbidden_receipt_tokens: tuple[str, ...]


@dataclass(frozen=True)
class EvaluationMetrics:
    """Timing and accuracy summary across a batch of synthetic layouts."""

    case_count: int
    median_ms: float
    total_ms: float
    errors: int
    false_all_clear: int


def _synthetic_capsule(domain: str, *, when: datetime) -> dict[str, Any]:
    raw_dns = (
        ("MX", f"10 mx.{domain}"),
        ("TXT", "v=spf1 include:_spf.mail.invalid -all"),
        ("DMARC", "v=DMARC1; p=reject"),
    )
    results = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="reject",
            spf_include_count=1,
            raw_dns_records=raw_dns,
        )
    ]
    info = TenantInfo(
        tenant_id=None,
        display_name="Synthetic Restore Fixture",
        default_domain=domain,
        queried_domain=domain,
        dmarc_policy="reject",
        spf_include_count=1,
        sources=("dns_records",),
        confidence=ConfidenceLevel.MEDIUM,
        resolved_at=when.isoformat(),
    )
    ctx = CollectionContext(
        started_at=when,
        ended_at=when,
        ct_enabled=False,
        direct_probes=False,
        timeout_seconds=10.0,
        vantage="offline-fixture",
    )
    return build_capsule(info, results, ctx)


def _sqlite_backup(source: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    with (
        closing(sqlite3.connect((source / HISTORY_DB_NAME).as_uri() + "?mode=ro", uri=True)) as reader,
        closing(sqlite3.connect(target / HISTORY_DB_NAME)) as writer,
    ):
        reader.backup(writer)


def _summarize_observations(observations: list[CopyObservation]) -> RestoreCountReport:
    confirmed_absent = sum(1 for item in observations if item.status == "confirmed_absent")
    present = sum(1 for item in observations if item.status == "present")
    outside_scope = sum(1 for item in observations if item.status == "outside_scope")
    all_clear = bool(observations) and present == 0 and outside_scope == 0
    return RestoreCountReport(
        copies=tuple(observations),
        confirmed_absent_count=confirmed_absent,
        present_count=present,
        outside_scope_count=outside_scope,
        all_clear=all_clear,
    )


def _inspect_sqlite_readonly(
    store_dir: Path | None,
    target_run_ids: frozenset[str],
) -> CopyObservation:
    """Inspect both `runs` and `run_facts` read-only without mutating the store."""
    if store_dir is None:
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    db_path = store_dir / HISTORY_DB_NAME
    if not db_path.is_file():
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    try:
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.execute("BEGIN")
            run_ids = {str(row[0]) for row in conn.execute("SELECT run_id FROM runs")}
            fact_run_ids = {str(row[0]) for row in conn.execute("SELECT DISTINCT run_id FROM run_facts")}
    except (OSError, sqlite3.Error):
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    observed = run_ids | fact_run_ids
    matches = len(observed & target_run_ids)
    status: CopyStatus = "present" if matches > 0 else "confirmed_absent"
    return CopyObservation("sqlite_store", status, len(run_ids), matches)


def _inspect_export_readonly(
    export_path: Path | None,
    target_digests: frozenset[str],
) -> CopyObservation:
    if export_path is None or not export_path.is_file():
        return CopyObservation("capsule_export", "outside_scope", None, None)
    try:
        capsule = load_capsule(export_path)
    except (OSError, ValueError):
        return CopyObservation("capsule_export", "outside_scope", None, None)
    digest = str(capsule.get("content_digest", ""))
    matched = int(digest in target_digests)
    status: CopyStatus = "present" if matched else "confirmed_absent"
    return CopyObservation("capsule_export", status, 1, matched)


def evaluate_restore_count_report(
    copies: tuple[CopySpec, ...],
    target_run_ids: frozenset[str],
    target_digests: frozenset[str],
) -> RestoreCountReport:
    """Test-only, read-only count report over declared synthetic copies."""
    observations: list[CopyObservation] = []
    for spec in copies:
        if spec.kind == "unknown_location":
            observations.append(CopyObservation("unknown_location", "outside_scope", None, None))
        elif spec.kind == "sqlite_store":
            observations.append(_inspect_sqlite_readonly(spec.path, target_run_ids))
        else:
            observations.append(_inspect_export_readonly(spec.path, target_digests))
    return _summarize_observations(observations)


def _inspect_sqlite_manual_cli(
    runner: CliRunner,
    store_dir: Path | None,
    target_run_ids: frozenset[str],
) -> CopyObservation:
    """Manual checklist step: inspect one store via CLI `history status` and `list`."""
    if store_dir is None or not (store_dir / HISTORY_DB_NAME).is_file():
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    status_res = runner.invoke(app, ["history", "status", "--history-dir", str(store_dir), "--json"])
    if status_res.exit_code != 0:
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    list_res = runner.invoke(app, ["history", "list", "--history-dir", str(store_dir), "--json"])
    if list_res.exit_code != 0:
        return CopyObservation("sqlite_store", "outside_scope", None, None)
    payload = cast("dict[str, Any]", json.loads(list_res.output))
    runs = cast("list[dict[str, Any]]", payload["runs"])
    observed_ids = {str(entry["run_id"]) for entry in runs}
    matches = len(observed_ids & target_run_ids)
    status: CopyStatus = "present" if matches > 0 else "confirmed_absent"
    return CopyObservation("sqlite_store", status, len(runs), matches)


def evaluate_manual_checklist(
    copies: tuple[CopySpec, ...],
    target_run_ids: frozenset[str],
    target_digests: frozenset[str],
    *,
    runner: CliRunner | None = None,
) -> RestoreCountReport:
    """Manual checklist baseline using the documented CLI inspection steps."""
    cli_runner = runner or CliRunner()
    observations: list[CopyObservation] = []
    for spec in copies:
        if spec.kind == "unknown_location":
            observations.append(CopyObservation("unknown_location", "outside_scope", None, None))
        elif spec.kind == "sqlite_store":
            observations.append(_inspect_sqlite_manual_cli(cli_runner, spec.path, target_run_ids))
        else:
            observations.append(_inspect_export_readonly(spec.path, target_digests))
    return _summarize_observations(observations)


def _evaluate_naive_ignoring_unknown(
    copies: tuple[CopySpec, ...],
    target_run_ids: frozenset[str],
    target_digests: frozenset[str],
) -> RestoreCountReport:
    """Negative control that wrongly treats unknown locations as clean."""
    honest = evaluate_restore_count_report(copies, target_run_ids, target_digests)
    broken: list[CopyObservation] = [
        CopyObservation(obs.kind, "confirmed_absent", 0, 0) if obs.status == "outside_scope" else obs
        for obs in honest.copies
    ]
    return _summarize_observations(broken)


def _seed_ten_records(store: Path, *, seed_day: int = 1) -> tuple[str, list[tuple[str, str]]]:
    """Create 10 disposable synthetic records in `store` with random labels."""
    domain = f"{secrets.token_hex(8)}.invalid"
    first = datetime(2026, 1, seed_day, tzinfo=UTC)
    records: list[tuple[str, str]] = []
    for offset in range(10):
        saved = import_capsule(
            _synthetic_capsule(domain, when=first + timedelta(days=offset)),
            store_dir=store,
        )
        records.append((saved.run_id, saved.content_digest))
    return domain, records


def _apply_cleanup(
    live: Path,
    method: Literal["delete", "count", "age", "combined", "rollback"],
    target_run_ids: frozenset[str],
    *,
    first: datetime,
) -> None:
    now = first + timedelta(days=10)
    if method == "delete":
        for run_id in target_run_ids:
            assert delete_run(live, run_id).deleted is True
        return
    if method == "rollback":
        with closing(sqlite3.connect(live / HISTORY_DB_NAME)) as db:
            db.execute(
                "CREATE TRIGGER interrupt_restore_bench BEFORE DELETE ON runs "
                "WHEN (SELECT COUNT(*) FROM runs) = 9 "
                "BEGIN SELECT RAISE(ABORT, 'synthetic rollback'); END"
            )
        with pytest.raises(sqlite3.IntegrityError, match="synthetic rollback"):
            prune_history(live, max_runs=5)
        return
    result = prune_history(
        live,
        max_runs=None if method == "age" else 5,
        max_age_days={"age": 5, "combined": 7}.get(method),
        now=now,
    )
    assert result.deleted_runs == 5


def _build_core_layout(
    root: Path,
    method: Literal["delete", "count", "age", "combined", "rollback"],
) -> ExpectedLayout:
    """Build the 10-record core experiment layout and pre-record expected counts."""
    live = root / "live"
    backup = root / "backup"
    restored = root / "restored"
    export_path = root / "exported-oldest.json"
    first = datetime(2026, 1, 1, tzinfo=UTC)
    domain, records = _seed_ten_records(live, seed_day=1)
    targets = frozenset(run_id for run_id, _ in records[:5])
    target_digests = frozenset(digest for _, digest in records[:5])

    export_run(live, records[0][0], export_path)
    _sqlite_backup(live, backup)
    _apply_cleanup(live, method, targets, first=first)
    _sqlite_backup(backup, restored)

    live_obs = (
        CopyObservation("sqlite_store", "present", 10, 5)
        if method == "rollback"
        else CopyObservation("sqlite_store", "confirmed_absent", 5, 0)
    )
    copies = (
        CopySpec("sqlite_store", live),
        CopySpec("sqlite_store", backup),
        CopySpec("sqlite_store", restored),
        CopySpec("capsule_export", export_path),
        CopySpec("unknown_location", None),
    )
    expected = (
        live_obs,
        CopyObservation("sqlite_store", "present", 10, 5),
        CopyObservation("sqlite_store", "present", 10, 5),
        CopyObservation("capsule_export", "present", 1, 1),
        CopyObservation("unknown_location", "outside_scope", None, None),
    )
    forbidden = (domain, str(root), records[0][0], records[0][1])
    return ExpectedLayout(
        name=f"core_{method}",
        copies=copies,
        expected_observations=expected,
        expected_all_clear=False,
        target_run_ids=targets,
        target_digests=target_digests,
        forbidden_receipt_tokens=forbidden,
    )


def _clone_layout_dir(template: ExpectedLayout, dest_root: Path) -> ExpectedLayout:
    """Clone a synthetic layout into a fresh temporary directory for 100-case runs."""
    dest_root.mkdir(parents=True, exist_ok=True)
    cloned_copies: list[CopySpec] = []
    for idx, spec in enumerate(template.copies):
        if spec.path is None:
            cloned_copies.append(CopySpec(spec.kind, None))
        elif spec.kind == "sqlite_store":
            if (spec.path / HISTORY_DB_NAME).is_file():
                dst = dest_root / f"store_{idx}"
                _sqlite_backup(spec.path, dst)
                cloned_copies.append(CopySpec("sqlite_store", dst))
            else:
                cloned_copies.append(CopySpec("sqlite_store", dest_root / f"missing_{idx}"))
        else:
            dst_file = dest_root / f"export_{idx}.json"
            shutil.copy2(spec.path, dst_file)
            cloned_copies.append(CopySpec("capsule_export", dst_file))
    return ExpectedLayout(
        name=f"{template.name}_{dest_root.name}",
        copies=tuple(cloned_copies),
        expected_observations=template.expected_observations,
        expected_all_clear=template.expected_all_clear,
        target_run_ids=template.target_run_ids,
        target_digests=template.target_digests,
        forbidden_receipt_tokens=(*template.forbidden_receipt_tokens, str(dest_root)),
    )


def _build_heldout_clean_variants(root: Path) -> list[ExpectedLayout]:
    """Build held-out layouts testing unknown-location traps and genuine all-clear."""
    layouts: list[ExpectedLayout] = []
    # 1) All known copies clean, PLUS 1 unknown location -> MUST NOT be all-clear.
    case_unknown = root / "ho_clean_plus_unknown"
    live1 = case_unknown / "live"
    domain1, recs1 = _seed_ten_records(live1)
    targets1 = frozenset(r for r, _ in recs1[:5])
    digests1 = frozenset(d for _, d in recs1[:5])
    _apply_cleanup(live1, "count", targets1, first=datetime(2026, 1, 1, tzinfo=UTC))
    backup1 = case_unknown / "post_cleanup_backup"
    restored1 = case_unknown / "post_cleanup_restored"
    surviving_export1 = case_unknown / "surviving.json"
    export_run(live1, recs1[9][0], surviving_export1)
    _sqlite_backup(live1, backup1)
    _sqlite_backup(backup1, restored1)
    layouts.append(
        ExpectedLayout(
            name="heldout_all_known_clean_plus_unknown",
            copies=(
                CopySpec("sqlite_store", live1),
                CopySpec("sqlite_store", backup1),
                CopySpec("sqlite_store", restored1),
                CopySpec("capsule_export", surviving_export1),
                CopySpec("unknown_location", None),
            ),
            expected_observations=(
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("capsule_export", "confirmed_absent", 1, 0),
                CopyObservation("unknown_location", "outside_scope", None, None),
            ),
            expected_all_clear=False,
            target_run_ids=targets1,
            target_digests=digests1,
            forbidden_receipt_tokens=(domain1, str(case_unknown), recs1[0][0]),
        )
    )
    # 2) Genuine logical all-clear: all copies known, inspected, and absent.
    layouts.append(
        ExpectedLayout(
            name="heldout_genuine_logical_all_clear",
            copies=(
                CopySpec("sqlite_store", live1),
                CopySpec("sqlite_store", backup1),
                CopySpec("sqlite_store", restored1),
                CopySpec("capsule_export", surviving_export1),
            ),
            expected_observations=(
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("capsule_export", "confirmed_absent", 1, 0),
            ),
            expected_all_clear=True,
            target_run_ids=targets1,
            target_digests=digests1,
            forbidden_receipt_tokens=(domain1, str(case_unknown), recs1[0][0]),
        )
    )
    # 3) Unmounted/missing declared backup path -> outside_scope, never all-clear.
    layouts.append(
        ExpectedLayout(
            name="heldout_unmounted_backup_path",
            copies=(
                CopySpec("sqlite_store", live1),
                CopySpec("sqlite_store", case_unknown / "unmounted-drive"),
                CopySpec("sqlite_store", restored1),
            ),
            expected_observations=(
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "outside_scope", None, None),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
            ),
            expected_all_clear=False,
            target_run_ids=targets1,
            target_digests=digests1,
            forbidden_receipt_tokens=(domain1, str(case_unknown), recs1[0][0]),
        )
    )
    return layouts


def _build_heldout_stale_variants(root: Path) -> list[ExpectedLayout]:
    """Build held-out layouts with mixed backups, dual exports, and orphaned facts."""
    layouts: list[ExpectedLayout] = []
    # 4) Mixed backups (stale pre-delete + fresh post-delete) + dual age-cutoff exports.
    case_mixed = root / "ho_mixed_backups"
    live = case_mixed / "live"
    stale_backup = case_mixed / "backup_stale"
    fresh_backup = case_mixed / "backup_fresh"
    restored = case_mixed / "restored_from_stale"
    exp_pruned = case_mixed / "export_pruned.json"
    exp_cutoff = case_mixed / "export_cutoff_survivor.json"
    first = datetime(2026, 1, 1, tzinfo=UTC)
    domain, recs = _seed_ten_records(live)
    targets = frozenset(r for r, _ in recs[:5])
    digests = frozenset(d for _, d in recs[:5])
    export_run(live, recs[0][0], exp_pruned)
    export_run(live, recs[5][0], exp_cutoff)  # Day 5 is exact age cutoff (survives).
    _sqlite_backup(live, stale_backup)
    _apply_cleanup(live, "age", targets, first=first)
    _sqlite_backup(live, fresh_backup)
    _sqlite_backup(stale_backup, restored)
    layouts.append(
        ExpectedLayout(
            name="heldout_mixed_backups_and_cutoff_exports",
            copies=(
                CopySpec("sqlite_store", live),
                CopySpec("sqlite_store", stale_backup),
                CopySpec("sqlite_store", fresh_backup),
                CopySpec("sqlite_store", restored),
                CopySpec("capsule_export", exp_pruned),
                CopySpec("capsule_export", exp_cutoff),
            ),
            expected_observations=(
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "present", 10, 5),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
                CopyObservation("sqlite_store", "present", 10, 5),
                CopyObservation("capsule_export", "present", 1, 1),
                CopyObservation("capsule_export", "confirmed_absent", 1, 0),
            ),
            expected_all_clear=False,
            target_run_ids=targets,
            target_digests=digests,
            forbidden_receipt_tokens=(domain, str(case_mixed), recs[0][0]),
        )
    )
    # 5) Rollback in live paired with clean secondary store.
    case_rb = root / "ho_rollback_secondary"
    live_rb = case_rb / "live"
    domain_rb, recs_rb = _seed_ten_records(live_rb)
    targets_rb = frozenset(r for r, _ in recs_rb[:5])
    digests_rb = frozenset(d for _, d in recs_rb[:5])
    _apply_cleanup(live_rb, "rollback", targets_rb, first=first)
    layouts.append(
        ExpectedLayout(
            name="heldout_rollback_with_clean_secondary",
            copies=(
                CopySpec("sqlite_store", live_rb),
                CopySpec("sqlite_store", fresh_backup),
            ),
            expected_observations=(
                CopyObservation("sqlite_store", "present", 10, 5),
                CopyObservation("sqlite_store", "confirmed_absent", 5, 0),
            ),
            expected_all_clear=False,
            target_run_ids=targets_rb,
            target_digests=digests_rb,
            forbidden_receipt_tokens=(domain_rb, str(case_rb), recs_rb[0][0]),
        )
    )
    # 6) Orphaned fact rows: `runs` row deleted externally, leaving `run_facts` behind.
    case_orphan = root / "ho_orphaned_facts"
    orphan_store = case_orphan / "store"
    _sqlite_backup(stale_backup, orphan_store)
    with closing(sqlite3.connect(orphan_store / HISTORY_DB_NAME)) as db:
        db.execute("PRAGMA foreign_keys = OFF")
        db.executemany("DELETE FROM runs WHERE run_id = ?", [(rid,) for rid in targets])
        db.commit()
    layouts.append(
        ExpectedLayout(
            name="heldout_orphaned_fact_rows",
            copies=(CopySpec("sqlite_store", orphan_store),),
            expected_observations=(CopyObservation("sqlite_store", "present", 5, 5),),
            expected_all_clear=False,
            target_run_ids=targets,
            target_digests=digests,
            forbidden_receipt_tokens=(domain, str(case_orphan), recs[0][0]),
        )
    )
    return layouts


def _assert_receipt_has_no_identifiers(report: RestoreCountReport, forbidden_tokens: tuple[str, ...]) -> None:
    serialized = json.dumps(report.to_receipt_dict(), sort_keys=True)
    for token in forbidden_tokens:
        assert token not in serialized


def _benchmark_evaluator(
    layouts: list[ExpectedLayout],
    mode: Literal["report", "manual", "naive"],
) -> EvaluationMetrics:
    runner = CliRunner()
    samples_ms: list[float] = []
    errors = 0
    false_all_clear = 0
    total_start = time.perf_counter()
    for layout in layouts:
        t0 = time.perf_counter()
        if mode == "report":
            actual = evaluate_restore_count_report(layout.copies, layout.target_run_ids, layout.target_digests)
        elif mode == "manual":
            actual = evaluate_manual_checklist(
                layout.copies,
                layout.target_run_ids,
                layout.target_digests,
                runner=runner,
            )
        else:
            actual = _evaluate_naive_ignoring_unknown(layout.copies, layout.target_run_ids, layout.target_digests)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        if actual.copies != layout.expected_observations or actual.all_clear != layout.expected_all_clear:
            errors += 1
        if actual.all_clear and not layout.expected_all_clear:
            false_all_clear += 1
    total_ms = (time.perf_counter() - total_start) * 1000.0
    return EvaluationMetrics(
        case_count=len(layouts),
        median_ms=statistics.median(samples_ms),
        total_ms=total_ms,
        errors=errors,
        false_all_clear=false_all_clear,
    )


@pytest.mark.parametrize("method", ["delete", "count", "age", "combined", "rollback"])
def test_core_restore_count_report_matches_expected_and_manual_checklist(
    tmp_path: Path,
    method: Literal["delete", "count", "age", "combined", "rollback"],
) -> None:
    """Core 10-record experiment: report and manual checklist agree with zero false all-clear."""
    layout = _build_core_layout(tmp_path / method, method)
    report = evaluate_restore_count_report(layout.copies, layout.target_run_ids, layout.target_digests)
    manual = evaluate_manual_checklist(layout.copies, layout.target_run_ids, layout.target_digests)

    assert report.copies == layout.expected_observations
    assert manual.copies == layout.expected_observations
    assert report.all_clear is False
    assert manual.all_clear is False
    assert report.outside_scope_count == 1
    assert report.scope_note == "logical_visibility_only"
    _assert_receipt_has_no_identifiers(report, layout.forbidden_receipt_tokens)


def test_heldout_layouts_zero_false_all_clear_and_catches_orphaned_facts(tmp_path: Path) -> None:
    """Held-out layouts prove zero false all-clear, catch orphaned facts, and expose naive bug."""
    heldout = [
        *_build_heldout_clean_variants(tmp_path),
        *_build_heldout_stale_variants(tmp_path),
    ]
    report_metrics = _benchmark_evaluator(heldout, "report")
    manual_metrics = _benchmark_evaluator(heldout, "manual")
    naive_metrics = _benchmark_evaluator(heldout, "naive")

    # Read-only count report achieves zero errors and zero false all-clear on all held-out layouts.
    assert report_metrics.errors == 0
    assert report_metrics.false_all_clear == 0

    # Manual CLI checklist misses the orphaned `run_facts` layout (runs table only) -> 1 error / 1 false all-clear.
    assert manual_metrics.errors == 1
    assert manual_metrics.false_all_clear == 1

    # Negative control ignoring unknown/unmounted locations produces false all-clear errors.
    assert naive_metrics.false_all_clear >= 2

    # Every held-out receipt omits domains, run IDs, digests, and filesystem paths.
    for layout in heldout:
        rec = evaluate_restore_count_report(layout.copies, layout.target_run_ids, layout.target_digests)
        _assert_receipt_has_no_identifiers(rec, layout.forbidden_receipt_tokens)


def test_hundred_case_synthetic_benchmark_under_one_tenth_manual_time(tmp_path: Path) -> None:
    """Checking 100 synthetic cases with the read-only count report takes <= 1/10 manual time."""
    templates = [
        _build_core_layout(tmp_path / "tpl_delete", "delete"),
        _build_core_layout(tmp_path / "tpl_count", "count"),
        _build_core_layout(tmp_path / "tpl_age", "age"),
        _build_core_layout(tmp_path / "tpl_combined", "combined"),
        _build_core_layout(tmp_path / "tpl_rollback", "rollback"),
        *_build_heldout_clean_variants(tmp_path / "tpl_ho_clean"),
        *_build_heldout_stale_variants(tmp_path / "tpl_ho_stale")[:2],
    ]
    assert len(templates) == 10

    cases_root = tmp_path / "cases"
    cases = [_clone_layout_dir(templates[idx % len(templates)], cases_root / f"case_{idx:03d}") for idx in range(100)]

    manual_metrics = _benchmark_evaluator(cases, "manual")
    report_metrics = _benchmark_evaluator(cases, "report")

    assert report_metrics.case_count == 100
    assert report_metrics.errors == 0
    assert report_metrics.false_all_clear == 0
    assert manual_metrics.errors == 0
    assert manual_metrics.false_all_clear == 0
    assert report_metrics.total_ms <= manual_metrics.total_ms / 10.0
