"""Acceptance, CLI, access-boundary, and live stdio MCP tests for local run history (#481).

Uses only synthetic `.invalid` capsules and fixtures. Verifies offline
chronological history, capsule integrity, withheld-source barriers, catalog and
vantage separation, retention purging, disabled-by-default statelessness,
visible write-failure warnings, remote/out-of-scope MCP denial, and real local
stdio MCP JSON-RPC queries with a network socket tripwire.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import secrets
import sqlite3
import sys
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from typer.testing import CliRunner

from recon_tool.capsule import (
    CollectionContext,
    build_capsule,
    content_digest,
    load_capsule,
    write_capsule,
)
from recon_tool.cli import app
from recon_tool.exit_codes import EXIT_INTERNAL, EXIT_VALIDATION
from recon_tool.history import (
    HISTORY_DB_NAME,
    VALID_HISTORY_FACT_KINDS,
    VALID_HISTORY_SOURCE_ROLES,
    HistoryCompareOptions,
    HistoryConfig,
    HistoryListQuery,
    compare_runs,
    delete_run,
    domain_in_scope,
    export_run,
    get_run,
    history_status,
    import_capsule,
    import_capsule_file,
    list_runs,
    parse_scope_patterns,
    prune_history,
    record_failed_lookup,
    record_lookup_run,
)
from recon_tool.mcp_client.sdk_compat import ToolError
from recon_tool.models import ConfidenceLevel, ReconLookupError, SourceResult, TenantInfo
from recon_tool.remote_server import prepare_remote_mcp
from recon_tool.server import history as server_history
from recon_tool.server.history import (
    HISTORY_MCP_TOOL_NAMES,
    compare_history_runs,
    get_history_run,
    list_history_runs,
    remote_mcp_request_scope,
)


@dataclass(frozen=True)
class _CapsuleOpts:
    dmarc_policy: str | None = "none"
    mx_target: str = "mx1.mail.invalid"
    vantage: str = "office-west"
    ct_enabled: bool = True
    dns_unavailable: bool = False


def _make_capsule(
    domain: str,
    *,
    when: datetime,
    opts: _CapsuleOpts | None = None,
) -> dict[str, Any]:
    cfg = opts or _CapsuleOpts()
    if cfg.dns_unavailable:
        results = [SourceResult(source_name="dns_records", error="DNS timeout", source_unavailable=True)]
        info = TenantInfo(
            tenant_id=None,
            display_name="Managed Synthetic",
            default_domain=domain,
            queried_domain=domain,
            sources=(),
            degraded_sources=("dns_records",),
            confidence=ConfidenceLevel.LOW,
            resolved_at=when.isoformat(),
        )
    else:
        raw_dns = (
            ("MX", f"10 {cfg.mx_target}"),
            ("TXT", "v=spf1 include:_spf.mail.invalid -all"),
            ("DMARC", f"v=DMARC1; p={cfg.dmarc_policy or 'none'}"),
        )
        results = [
            SourceResult(
                source_name="dns_records",
                dmarc_policy=cfg.dmarc_policy,
                spf_include_count=1,
                raw_dns_records=raw_dns,
            )
        ]
        info = TenantInfo(
            tenant_id=None,
            display_name="Managed Synthetic",
            default_domain=domain,
            queried_domain=domain,
            dmarc_policy=cfg.dmarc_policy,
            spf_include_count=1,
            sources=("dns_records",),
            confidence=ConfidenceLevel.MEDIUM,
            resolved_at=when.isoformat(),
        )
    ctx = CollectionContext(
        started_at=when,
        ended_at=when,
        ct_enabled=cfg.ct_enabled,
        direct_probes=False,
        timeout_seconds=30.0,
        vantage=cfg.vantage,
    )
    return build_capsule(info, results, ctx)


def _snapshot(source: Path, target: Path) -> None:
    target.mkdir()
    with (
        closing(sqlite3.connect((source / HISTORY_DB_NAME).as_uri() + "?mode=ro", uri=True)) as reader,
        closing(sqlite3.connect(target / HISTORY_DB_NAME)) as writer,
    ):
        reader.backup(writer)


def _inventory(store: Path | None, targets: set[str]) -> tuple[str, int, int] | None:
    """Report only aggregate observations from known, disposable stores."""
    if store is None or not (store / HISTORY_DB_NAME).is_file():
        return None
    with closing(sqlite3.connect((store / HISTORY_DB_NAME).as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        runs = {row[0] for row in db.execute("SELECT run_id FROM runs")}
        facts = {row[0] for row in db.execute("SELECT DISTINCT run_id FROM run_facts")}
    assert runs == facts  # Every synthetic run has indexed facts.
    matches = len(runs & targets)
    return ("present" if matches else "absent", len(runs), matches)


@pytest.mark.parametrize("method", ["delete", "count", "age", "combined", "rollback"])
def test_history_restore_boundaries(tmp_path: Path, method: str) -> None:
    """Reopen each copy independently. A missing location has no count."""
    live, backup, restored = (tmp_path / name for name in ("live", "before", "restored"))
    export = tmp_path / "copy.json"
    first = datetime(2026, 1, 1, tzinfo=UTC)
    now = first + timedelta(days=10)
    domain = f"{secrets.token_hex(8)}.invalid"
    records = [import_capsule(_make_capsule(domain, when=first + timedelta(days=i)), store_dir=live) for i in range(10)]
    targets = {record.run_id for record in records[:5]}
    before = ("present", 10, 5)
    after = before if method == "rollback" else ("absent", 5, 0)
    assert _inventory(live, targets) == before
    export_run(live, records[0].run_id, export)
    _snapshot(live, backup)
    if method == "delete":
        for run_id in targets:
            assert delete_run(live, run_id).deleted
    elif method == "rollback":
        # Abort after deleting facts and at least one complete row.
        with closing(sqlite3.connect(live / HISTORY_DB_NAME)) as db:
            db.execute(
                "CREATE TRIGGER interrupt BEFORE DELETE ON runs WHEN (SELECT COUNT(*) FROM runs) = 9 "
                "BEGIN SELECT RAISE(ABORT, 'synthetic interruption'); END"
            )
        with pytest.raises(sqlite3.IntegrityError, match="synthetic interruption"):
            prune_history(live, max_runs=5)
    else:
        # Day five is exactly on the age boundary. Combined applies both limits.
        result = prune_history(
            live,
            max_runs=None if method == "age" else 5,
            max_age_days={"age": 5, "combined": 7}.get(method),
            now=now,
        )
        assert result.deleted_runs == 5
    assert _inventory(live, targets) == after
    assert _inventory(restored, targets) is None
    assert not restored.exists()
    _snapshot(backup, restored)
    assert _inventory(restored, targets) == before
    assert _inventory(backup, targets) == before
    assert load_capsule(export)["content_digest"] == records[0].content_digest
    assert _inventory(None, targets) is None
    assert _inventory(live, targets) == after


def _with_updated_catalog_digest(capsule: dict[str, Any]) -> dict[str, Any]:
    """Return a valid capsule with identical facts and an updated catalog_digest."""
    updated = json.loads(json.dumps(capsule))
    updated["interpretation_context"]["catalog_digest"] = "sha256:" + ("f" * 64)
    updated.pop("content_digest", None)
    updated["content_digest"] = content_digest(updated)
    return updated


def test_scope_parsing_and_matching() -> None:
    patterns = parse_scope_patterns("Managed.Invalid, *.Sub.Invalid, managed.invalid")
    assert patterns == ("managed.invalid", "*.sub.invalid")
    assert domain_in_scope("managed.invalid", patterns) is True
    assert domain_in_scope("mail.sub.invalid", patterns) is True
    assert domain_in_scope("sub.invalid", patterns) is True
    assert domain_in_scope("evilsub.invalid", patterns) is False
    assert domain_in_scope("other.invalid", patterns) is False
    assert domain_in_scope("managed.invalid", ()) is False
    with pytest.raises(ValueError, match="domain"):
        parse_scope_patterns("*")


def test_import_idempotent_compare_barriers_catalog_and_vantage(tmp_path: Path) -> None:
    store = tmp_path / "hist"
    c1 = _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 10, 0, tzinfo=UTC))
    c2 = _make_capsule(
        "managed.invalid",
        when=datetime(2026, 12, 10, 10, 0, tzinfo=UTC),
        opts=_CapsuleOpts(dmarc_policy="reject", mx_target="mx2.mail.invalid"),
    )
    c3_catalog = _with_updated_catalog_digest(c2)
    c4_unavail = _make_capsule(
        "managed.invalid",
        when=datetime(2026, 12, 12, 10, 0, tzinfo=UTC),
        opts=_CapsuleOpts(dns_unavailable=True),
    )
    c5_vantage = _make_capsule(
        "managed.invalid",
        when=datetime(2026, 12, 14, 10, 0, tzinfo=UTC),
        opts=_CapsuleOpts(dmarc_policy="reject", mx_target="mx2.mail.invalid", vantage="branch-east", ct_enabled=False),
    )

    cap_path = tmp_path / "run1.json"
    write_capsule(cap_path, c1)

    r1 = import_capsule_file(cap_path, store_dir=store)
    r1_dup = import_capsule_file(cap_path, store_dir=store)
    assert r1.status == "imported"
    assert r1.already_present is False
    assert r1_dup.status == "duplicate"
    assert r1_dup.already_present is True
    assert r1_dup.run_id == r1.run_id

    r2 = import_capsule(c2, store_dir=store)
    r3 = import_capsule(c3_catalog, store_dir=store)
    r4 = import_capsule(c4_unavail, store_dir=store)
    r5 = import_capsule(c5_vantage, store_dir=store)

    # Re-open cleanly (restart simulation) and verify chronological ordering.
    runs, total = list_runs(store, query=HistoryListQuery(domain="managed.invalid"))
    assert total == 5
    assert [r.run_id for r in runs] == [r1.run_id, *sorted([r2.run_id, r3.run_id]), r4.run_id, r5.run_id]

    # 1) Known email change between r1 and r2.
    cmp_email = compare_runs(store, r1.run_id, r2.run_id, options=HistoryCompareOptions(category="email"))
    assert cmp_email.delta["observation"]["changed"] is True
    added_vals = [str(f["value"]) for f in cmp_email.delta["observation"]["added"]]
    removed_vals = [str(f["value"]) for f in cmp_email.delta["observation"]["removed"]]
    assert any("reject" in v for v in added_vals)
    assert any("mx2.mail.invalid" in v for v in added_vals)
    assert any("none" in v for v in removed_vals)
    assert all(f["fact_id"].startswith("sha256:") for f in cmp_email.delta["observation"]["added"])

    # 2) Identical facts with updated catalog digest -> interpretation change only, zero observation change.
    cmp_cat = compare_runs(store, r2.run_id, r3.run_id)
    assert cmp_cat.delta["observation"]["changed"] is False
    assert cmp_cat.delta["interpretation"]["changed"] is True
    assert any(c["field"] == "catalog_digest" for c in cmp_cat.delta["interpretation"]["changes"])
    assert any("Interpretation context" in note for note in cmp_cat.change_support_summary)

    # 3) Unavailable source NEVER reported as removal; listed in suppressed_source_roles.
    cmp_unavail = compare_runs(store, r2.run_id, r4.run_id, options=HistoryCompareOptions(category="email"))
    assert cmp_unavail.delta["observation"]["removed"] == []
    assert "dns_records" in cmp_unavail.delta["observation"]["suppressed_source_roles"]
    assert any("withheld" in note.lower() for note in cmp_unavail.change_support_summary)

    # 4) Policy/vantage mismatch visibly recorded in collection_regime.
    cmp_vantage = compare_runs(store, r2.run_id, r5.run_id)
    regime_fields = {c["field"] for c in cmp_vantage.delta["collection_regime"]["changes"]}
    assert "vantage" in regime_fields
    assert "options" in regime_fields


def test_export_delete_and_retention_purge_runs_and_fact_index(tmp_path: Path) -> None:
    store = tmp_path / "hist-purge"
    import_capsule(
        _make_capsule("managed.invalid", when=datetime(2026, 1, 1, 0, 0, tzinfo=UTC)),
        store_dir=store,
    )
    r2 = import_capsule(
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dmarc_policy="quarantine"),
        ),
        store_dir=store,
    )
    r3 = import_capsule(
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 10, 0, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dmarc_policy="reject"),
        ),
        store_dir=store,
    )

    exported = tmp_path / "exported.json"
    exp_receipt = export_run(store, r2.run_id, exported)
    assert exp_receipt["run_id"] == r2.run_id
    assert load_capsule(exported)["content_digest"] == r2.content_digest

    # Delete r3 and verify BOTH runs and run_facts rows are purged in SQLite.
    del_res = delete_run(store, r3.run_id)
    assert del_res.deleted is True
    assert del_res.deleted_facts > 0
    assert delete_run(store, r3.run_id).deleted is False

    # Prune old run r1 by age (> 30 days before 2026-12-15).
    prune_res = prune_history(store, max_age_days=30, now=datetime(2026, 12, 15, 0, 0, tzinfo=UTC))
    assert prune_res.deleted_runs == 1
    assert prune_res.deleted_facts > 0
    assert prune_res.remaining_runs == 1

    conn = sqlite3.connect(str(store / HISTORY_DB_NAME))
    try:
        remaining_run_ids = [row[0] for row in conn.execute("SELECT run_id FROM runs").fetchall()]
        fact_run_ids = {row[0] for row in conn.execute("SELECT DISTINCT run_id FROM run_facts").fetchall()}
    finally:
        conn.close()
    assert remaining_run_ids == [r2.run_id]
    assert fact_run_ids == {r2.run_id}


def test_disabled_history_writes_nothing_and_enabled_records_outcomes(tmp_path: Path) -> None:
    store = tmp_path / "opt-in-store"
    now = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
    ctx = CollectionContext(
        started_at=now,
        ended_at=now,
        ct_enabled=True,
        direct_probes=False,
        timeout_seconds=30.0,
    )
    info = TenantInfo(
        tenant_id=None,
        display_name="Managed Synthetic",
        default_domain="managed.invalid",
        queried_domain="managed.invalid",
        dmarc_policy="reject",
        sources=("dns_records",),
        confidence=ConfidenceLevel.MEDIUM,
        resolved_at=now.isoformat(),
    )
    res = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="reject",
            raw_dns_records=(("DMARC", "v=DMARC1; p=reject"),),
        )
    ]

    # Disabled by default -> writes nothing at all.
    disabled_cfg = HistoryConfig(enabled=False, scope=("managed.invalid",), store_dir=store)
    out_disabled = record_lookup_run(info, res, context=ctx, collected=True, config=disabled_cfg)
    assert out_disabled.attempted is False
    assert out_disabled.saved is False
    assert not store.exists()

    # Out of scope -> writes nothing.
    enabled_cfg = HistoryConfig(enabled=True, scope=("managed.invalid",), store_dir=store)
    other_info = TenantInfo(
        tenant_id=None,
        display_name="Other Synthetic",
        default_domain="other.invalid",
        queried_domain="other.invalid",
        sources=("dns_records",),
        resolved_at=now.isoformat(),
    )
    out_other = record_lookup_run(other_info, res, context=ctx, collected=True, config=enabled_cfg)
    assert out_other.attempted is False
    assert not store.exists()

    # Live, partial, cached, and failed in-scope outcomes all record cleanly.
    live_out = record_lookup_run(info, res, context=ctx, collected=True, config=enabled_cfg)
    assert live_out.saved is True
    cached_out = record_lookup_run(info, [], context=ctx, collected=False, config=enabled_cfg)
    assert cached_out.saved is True
    partial_info = TenantInfo(
        tenant_id=None,
        display_name="Managed Synthetic",
        default_domain="managed.invalid",
        queried_domain="managed.invalid",
        dmarc_policy="reject",
        sources=("dns_records",),
        degraded_sources=("ct",),
        resolved_at=now.isoformat(),
    )
    partial_out = record_lookup_run(
        partial_info,
        [*res, SourceResult(source_name="ct", error="timeout", source_unavailable=True)],
        context=ctx,
        collected=True,
        config=enabled_cfg,
    )
    assert partial_out.saved is True
    failed_out = record_failed_lookup(
        "managed.invalid",
        "all_sources_failed",
        "DNS and HTTP unavailable",
        context=ctx,
        config=enabled_cfg,
    )
    assert failed_out.saved is True
    assert failed_out.run_id is not None

    saved_runs, total = list_runs(store)
    assert total == 4
    origins = {r.origin for r in saved_runs}
    assert origins == {"lookup_live", "lookup_cached", "lookup_partial", "lookup_failed"}

    # Failed-lookup receipt cannot be compared as a verified capsule.
    with pytest.raises(ValueError, match="failed-lookup receipt"):
        compare_runs(store, live_out.run_id or "", failed_out.run_id)


def test_cli_lookup_surfaces_history_write_failure_and_records_failed_lookup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = tmp_path / "cli-opt-in"
    now = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
    info = TenantInfo(
        tenant_id=None,
        display_name="Managed Synthetic",
        default_domain="managed.invalid",
        queried_domain="managed.invalid",
        dmarc_policy="reject",
        sources=("dns_records",),
        confidence=ConfidenceLevel.MEDIUM,
        resolved_at=now.isoformat(),
    )
    res = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="reject",
            raw_dns_records=(("DMARC", "v=DMARC1; p=reject"),),
        )
    ]
    # Storage failure surfaces visibly via CLI without failing the lookup.
    blocking_file = tmp_path / "not-a-dir"
    blocking_file.write_text("file", encoding="utf-8")
    monkeypatch.setenv("RECON_HISTORY_ENABLED", "1")
    monkeypatch.setenv("RECON_HISTORY_SCOPE", "managed.invalid")
    monkeypatch.setenv("RECON_HISTORY_DIR", str(blocking_file))

    async def _fake_resolve(
        _console: Any, _validated: str, *, options: Any
    ) -> tuple[TenantInfo, list[SourceResult], bool]:
        del options
        return info, res, True

    cli_lookup_mod = importlib.import_module("recon_tool.cli.lookup")
    monkeypatch.setattr(cli_lookup_mod, "_lookup_resolve_standard", _fake_resolve)
    runner = CliRunner()
    cli_res = runner.invoke(app, ["managed.invalid", "--json"])
    assert cli_res.exit_code == 0, cli_res.output
    assert "local history write failed" in cli_res.output

    # Failed lookup via CLI still exits with lookup error while recording receipt when dir is writable.
    monkeypatch.setenv("RECON_HISTORY_DIR", str(store))

    async def _fake_fail(
        _console: Any, _validated: str, *, options: Any
    ) -> tuple[TenantInfo, list[SourceResult], bool]:
        del options
        raise ReconLookupError(domain="managed.invalid", message="offline", error_type="all_sources_failed")

    monkeypatch.setattr(cli_lookup_mod, "_lookup_resolve_standard", _fake_fail)
    fail_res = runner.invoke(app, ["managed.invalid"])
    assert fail_res.exit_code != 0


@pytest.mark.asyncio
async def test_mcp_history_requires_separate_agent_scope_and_blocks_out_of_scope_and_remote(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = tmp_path / "mcp-hist"
    c1 = _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 0, 0, tzinfo=UTC))
    c2 = _make_capsule(
        "managed.invalid",
        when=datetime(2026, 12, 10, 0, 0, tzinfo=UTC),
        opts=_CapsuleOpts(dmarc_policy="reject"),
    )
    c_secret = _make_capsule(
        "secret.invalid",
        when=datetime(2026, 12, 5, 0, 0, tzinfo=UTC),
        opts=_CapsuleOpts(dmarc_policy="reject"),
    )
    r1 = import_capsule(c1, store_dir=store)
    r2 = import_capsule(c2, store_dir=store)
    r_secret = import_capsule(c_secret, store_dir=store)

    monkeypatch.setenv("RECON_HISTORY_DIR", str(store))
    monkeypatch.setenv("RECON_HISTORY_ENABLED", "1")
    monkeypatch.setenv("RECON_HISTORY_SCOPE", "managed.invalid,secret.invalid")
    monkeypatch.delenv("RECON_HISTORY_AGENT_SCOPE", raising=False)
    monkeypatch.delenv("RECON_REMOTE_AUTH_MODE", raising=False)
    monkeypatch.delenv("RECON_REMOTE_BEARER_TOKEN", raising=False)

    # Recording enabled does NOT authorize MCP agent reads!
    with pytest.raises(ToolError, match="RECON_HISTORY_AGENT_SCOPE"):
        await list_history_runs()
    with pytest.raises(ToolError, match="RECON_HISTORY_AGENT_SCOPE"):
        await get_history_run(r1.run_id)
    with pytest.raises(ToolError, match="RECON_HISTORY_AGENT_SCOPE"):
        await compare_history_runs(r1.run_id, r2.run_id)

    # Narrow agent scope to managed.invalid only.
    monkeypatch.setenv("RECON_HISTORY_AGENT_SCOPE", "managed.invalid")
    listed = await list_history_runs()
    assert listed["total_in_scope"] == 2
    assert {r["queried_domain"] for r in listed["runs"]} == {"managed.invalid"}
    assert listed["network_calls"] == 0

    # Out-of-scope domain or run ID refused cleanly.
    with pytest.raises(ToolError, match="outside"):
        await list_history_runs(domain="secret.invalid")
    with pytest.raises(ToolError, match="outside"):
        await get_history_run(r_secret.run_id)
    with pytest.raises(ToolError, match="outside"):
        await compare_history_runs(r1.run_id, r_secret.run_id)

    # Remote HTTP MCP mode: runtime request scope AND remote env both refuse!
    with remote_mcp_request_scope(), pytest.raises(ToolError, match="remote MCP mode"):
        await list_history_runs()
    monkeypatch.setenv("RECON_REMOTE_AUTH_MODE", "static-bearer")
    with pytest.raises(ToolError, match="remote MCP mode"):
        await get_history_run(r1.run_id)
    monkeypatch.delenv("RECON_REMOTE_AUTH_MODE", raising=False)

    # prepare_remote_mcp removes all three local history tools from advertised remote MCP surface.
    class _StubTool:
        def __init__(self, name: str) -> None:
            self.name = name
            self.annotations = type("_Ann", (), {"readOnlyHint": True})()

    class _StubMCP:
        def __init__(self) -> None:
            self.removed: list[str] = []
            self.settings = type("_S", (), {})()

        async def list_tools(self) -> list[_StubTool]:
            return [_StubTool("lookup_tenant"), *(_StubTool(n) for n in sorted(HISTORY_MCP_TOOL_NAMES))]

        def remove_tool(self, name: str) -> None:
            self.removed.append(name)

        def streamable_http_app(self) -> object:
            return object()

    def _fake_http(*_args: object, **_kwargs: object) -> object:
        return object()

    stub = _StubMCP()
    monkeypatch.setattr("recon_tool.remote_server.streamable_http_asgi_app", _fake_http)
    await prepare_remote_mcp(stub)
    assert set(stub.removed) >= HISTORY_MCP_TOOL_NAMES
    assert "lookup_tenant" not in stub.removed


def test_cli_history_commands_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "cli-hist"
    monkeypatch.setenv("RECON_HISTORY_DIR", str(store))
    monkeypatch.delenv("RECON_HISTORY_ENABLED", raising=False)
    monkeypatch.delenv("RECON_HISTORY_AGENT_SCOPE", raising=False)

    c1_path = tmp_path / "c1.json"
    c2_path = tmp_path / "c2.json"
    write_capsule(c1_path, _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 0, 0, tzinfo=UTC)))
    write_capsule(
        c2_path,
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 10, 0, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dmarc_policy="reject"),
        ),
    )

    runner = CliRunner()
    st0 = runner.invoke(app, ["history", "status"])
    assert st0.exit_code == 0
    assert "not created" in " ".join(st0.output.split())
    assert history_status(store).db_exists is False

    imp1 = runner.invoke(app, ["history", "import", str(c1_path), "--json"])
    assert imp1.exit_code == 0, imp1.output
    r1_id = json.loads(imp1.output)["run_id"]
    imp2 = runner.invoke(app, ["history", "import", str(c2_path)])
    assert imp2.exit_code == 0, imp2.output
    r2_id = list_runs(store)[0][1].run_id

    ls_res = runner.invoke(app, ["history", "list", "--domain", "managed.invalid"])
    assert ls_res.exit_code == 0
    assert r1_id in ls_res.output
    assert r2_id in ls_res.output

    show_res = runner.invoke(app, ["history", "show", r2_id])
    assert show_res.exit_code == 0
    assert "managed.invalid" in show_res.output

    cmp_res = runner.invoke(app, ["history", "compare", r1_id, r2_id, "--category", "email"])
    assert cmp_res.exit_code == 0
    assert "zero network calls" in cmp_res.output

    exp_path = tmp_path / "out-cap.json"
    exp_res = runner.invoke(app, ["history", "export", r1_id, "--output", str(exp_path)])
    assert exp_res.exit_code == 0
    assert exp_path.exists()

    prune_res = runner.invoke(app, ["history", "prune", "--max-runs", "1"])
    assert prune_res.exit_code == 0
    assert "Pruned 1 run(s)" in prune_res.output

    del_res = runner.invoke(app, ["history", "delete", r2_id])
    assert del_res.exit_code == 0
    assert "Deleted run" in del_res.output

    # JSON surfaces for status/list/show/compare/export/prune/delete and error paths.
    assert json.loads(runner.invoke(app, ["history", "status", "--json"]).output)["db_exists"] is True
    assert json.loads(runner.invoke(app, ["history", "list", "--json"]).output)["record_type"] == "local_history_list"
    assert runner.invoke(app, ["history", "show", "run_nonexistent"]).exit_code == EXIT_VALIDATION
    assert runner.invoke(app, ["history", "compare", "run_a", "run_b"]).exit_code == EXIT_VALIDATION
    assert runner.invoke(app, ["history", "prune"]).exit_code == EXIT_VALIDATION
    assert runner.invoke(app, ["history", "import", str(tmp_path / "missing.json")]).exit_code in (
        EXIT_VALIDATION,
        EXIT_INTERNAL,
    )


@pytest.mark.asyncio
async def test_live_stdio_mcp_answers_email_change_question_with_citations_and_zero_network(
    tmp_path: Path,
) -> None:
    """Qualify the local stdio MCP runtime with a socket tripwire proving zero network calls."""
    store = tmp_path / "stdio-hist"
    r1 = import_capsule(
        _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 9, 0, tzinfo=UTC)),
        store_dir=store,
    )
    r2 = import_capsule(
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 12, 9, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dmarc_policy="reject", mx_target="mx2.mail.invalid"),
        ),
        store_dir=store,
    )
    r3_unavail = import_capsule(
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 14, 9, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dns_unavailable=True),
        ),
        store_dir=store,
    )

    launcher = tmp_path / "stdio_history_tripwire.py"
    launcher.write_text(
        """
import socket
import sys

def _forbid(*_args, **_kwargs):
    raise RuntimeError("NETWORK CALL FORBIDDEN IN OFFLINE HISTORY QUERY")

socket.create_connection = _forbid
socket.getaddrinfo = _forbid

from recon_tool.server import mcp
mcp.run(transport="stdio")
""".lstrip(),
        encoding="utf-8",
    )

    env = {
        **os.environ,
        "RECON_HISTORY_DIR": str(store),
        "RECON_HISTORY_AGENT_SCOPE": "managed.invalid",
        "RECON_MCP_FORCE_STDIO": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    env.pop("RECON_REMOTE_AUTH_MODE", None)
    env.pop("RECON_REMOTE_BEARER_TOKEN", None)

    def _tool_json(call_result: Any) -> dict[str, Any]:
        raw_text = getattr(call_result.content[0], "text", None)
        assert isinstance(raw_text, str)
        return cast("dict[str, Any]", json.loads(raw_text))

    params = StdioServerParameters(command=sys.executable, args=[str(launcher)], env=env, cwd=str(tmp_path))
    async with asyncio.timeout(60), stdio_client(params) as (reader, writer), ClientSession(reader, writer) as session:
        await session.initialize()
        listed_tools = await session.list_tools()
        tool_names = {t.name for t in listed_tools.tools}
        assert tool_names >= HISTORY_MCP_TOOL_NAMES

        # Step 1: Discover saved runs for managed.invalid in Dec 2026.
        list_call = await session.call_tool(
            "list_history_runs",
            {"domain": "managed.invalid", "since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
        )
        assert getattr(list_call, "isError", False) is not True
        list_data = _tool_json(list_call)
        assert list_data["network_calls"] == 0
        assert [row["run_id"] for row in list_data["runs"]] == [r1.run_id, r2.run_id, r3_unavail.run_id]

        # Step 2: Compare r1 vs r2 for email changes and cite supporting fact_ids.
        cmp_call = await session.call_tool(
            "compare_history_runs",
            {"before_run_id": r1.run_id, "after_run_id": r2.run_id, "category": "email"},
        )
        assert getattr(cmp_call, "isError", False) is not True
        cmp_data = _tool_json(cmp_call)
        assert cmp_data["network_calls"] == 0
        assert cmp_data["before_run_id"] == r1.run_id
        assert cmp_data["after_run_id"] == r2.run_id
        assert cmp_data["comparison"]["observation"]["changed"] is True
        assert all(item["fact_id"].startswith("sha256:") for item in cmp_data["comparison"]["observation"]["added"])

        # Step 3: Compare r2 vs unavailable r3 -> withheld, never reported as removal.
        unavail_call = await session.call_tool(
            "compare_history_runs",
            {"before_run_id": r2.run_id, "after_run_id": r3_unavail.run_id, "category": "email"},
        )
        unavail_data = _tool_json(unavail_call)
        assert unavail_data["comparison"]["observation"]["removed"] == []
        assert "dns_records" in unavail_data["comparison"]["observation"]["suppressed_source_roles"]

        # Step 4: Inspect exact supporting facts for r2.
        detail_call = await session.call_tool(
            "get_history_run",
            {"run_id": r2.run_id, "source_role": "dns_records"},
        )
        detail_data = _tool_json(detail_call)
        assert detail_data["network_calls"] == 0
        assert detail_data["summary"]["run_id"] == r2.run_id
        assert detail_data["fact_count"] > 0
        assert server_history.is_remote_mcp_active() is False

        # Step 5 (#493): Unknown filter values return tool errors, never silent empty matches.
        bad_kind_call = await session.call_tool(
            "get_history_run",
            {"run_id": r2.run_id, "fact_kind": "normalised_scalar"},
        )
        assert bool(getattr(bad_kind_call, "is_error", getattr(bad_kind_call, "isError", False))) is True
        bad_role_call = await session.call_tool(
            "get_history_run",
            {"run_id": r2.run_id, "source_role": "bogus"},
        )
        assert bool(getattr(bad_role_call, "is_error", getattr(bad_role_call, "isError", False))) is True


@pytest.mark.asyncio
async def test_history_validation_and_json_cli_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="RECON_HISTORY_MAX_RUNS"):
        HistoryConfig.from_environ({"RECON_HISTORY_MAX_RUNS": "abc"})
    with pytest.raises(ValueError, match="RECON_HISTORY_MAX_AGE_DAYS"):
        HistoryConfig.from_environ({"RECON_HISTORY_MAX_AGE_DAYS": "0"})

    store = tmp_path / "edge-hist"
    r1 = import_capsule(
        _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 0, 0, tzinfo=UTC)),
        store_dir=store,
    )
    r2 = import_capsule(
        _make_capsule(
            "managed.invalid",
            when=datetime(2026, 12, 5, 0, 0, tzinfo=UTC),
            opts=_CapsuleOpts(dmarc_policy="reject"),
        ),
        store_dir=store,
    )
    assert get_run(store, r1.run_id, fact_kind="retained_dns_record").fact_count > 0
    with pytest.raises(ValueError, match="limit"):
        list_runs(store, query=HistoryListQuery(limit=0))
    with pytest.raises(ValueError, match="offset"):
        list_runs(store, query=HistoryListQuery(offset=-1))
    with pytest.raises(ValueError, match="Unsupported history comparison category"):
        compare_runs(store, r1.run_id, r2.run_id, options=HistoryCompareOptions(category="unknown"))

    monkeypatch.setenv("RECON_HISTORY_DIR", str(store))
    monkeypatch.setenv("RECON_HISTORY_AGENT_SCOPE", "managed.invalid")
    monkeypatch.delenv("RECON_REMOTE_AUTH_MODE", raising=False)
    monkeypatch.delenv("RECON_REMOTE_BEARER_TOKEN", raising=False)
    with pytest.raises(ToolError, match="limit"):
        await list_history_runs(limit=0)
    with pytest.raises(ToolError, match="Invalid domain"):
        await list_history_runs(domain="bad domain!")
    with pytest.raises(ToolError, match="not found"):
        await get_history_run("run_0000000000000000")
    with pytest.raises(ToolError, match="Unsupported"):
        await compare_history_runs(r1.run_id, r2.run_id, category=cast("Any", "unknown"))

    runner = CliRunner()
    assert (
        json.loads(runner.invoke(app, ["history", "show", r1.run_id, "--json"]).output)["summary"]["run_id"]
        == r1.run_id
    )
    cmp_json = json.loads(runner.invoke(app, ["history", "compare", r1.run_id, r2.run_id, "--json"]).output)
    assert cmp_json["before_run_id"] == r1.run_id
    exp_out = tmp_path / "exp2.json"
    exp_json = json.loads(runner.invoke(app, ["history", "export", r1.run_id, "-o", str(exp_out), "--json"]).output)
    assert exp_json["run_id"] == r1.run_id
    prune_json = json.loads(runner.invoke(app, ["history", "prune", "--max-runs", "1", "--json"]).output)
    assert prune_json["deleted_runs"] == 1
    del_json = json.loads(runner.invoke(app, ["history", "delete", r2.run_id, "--json"]).output)
    assert del_json["deleted"] is True


@pytest.mark.asyncio
async def test_history_unknown_filters_refused_with_valid_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #493: unknown fact_kind and source_role values are refused with the accepted list."""
    from recon_tool.server import mcp

    store = tmp_path / "filter-hist"
    saved = import_capsule(
        _make_capsule("managed.invalid", when=datetime(2026, 12, 1, 0, 0, tzinfo=UTC)),
        store_dir=store,
    )

    with pytest.raises(ValueError, match="Unknown fact_kind") as kind_exc:
        get_run(store, saved.run_id, fact_kind="normalised_scalar")
    for expected in VALID_HISTORY_FACT_KINDS:
        assert expected in str(kind_exc.value)

    with pytest.raises(ValueError, match="Unknown source_role") as role_exc:
        get_run(store, saved.run_id, source_role="bogus")
    for expected in VALID_HISTORY_SOURCE_ROLES:
        assert expected in str(role_exc.value)

    monkeypatch.setenv("RECON_HISTORY_DIR", str(store))
    monkeypatch.setenv("RECON_HISTORY_AGENT_SCOPE", "managed.invalid")
    monkeypatch.delenv("RECON_REMOTE_AUTH_MODE", raising=False)
    monkeypatch.delenv("RECON_REMOTE_BEARER_TOKEN", raising=False)

    runner = CliRunner()
    cli_res = runner.invoke(app, ["history", "show", saved.run_id, "--source-role", "bogus"])
    assert cli_res.exit_code == EXIT_VALIDATION
    assert "Unknown source_role" in cli_res.output
    for expected in VALID_HISTORY_SOURCE_ROLES:
        assert expected in cli_res.output

    with pytest.raises(ToolError, match="Unknown fact_kind"):
        await get_history_run(saved.run_id, fact_kind=cast("Any", "normalised_scalar"))
    with pytest.raises(ToolError, match="Unknown source_role"):
        await get_history_run(saved.run_id, source_role=cast("Any", "bogus"))

    tools = await mcp.list_tools()
    tool = next(item for item in tools if item.name == "get_history_run")
    schema = cast("dict[str, Any]", getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", {}))
    props = cast("dict[str, Any]", schema["properties"])
    fact_kind_enum = next(opt["enum"] for opt in props["fact_kind"]["anyOf"] if "enum" in opt)
    source_role_enum = next(opt["enum"] for opt in props["source_role"]["anyOf"] if "enum" in opt)
    assert tuple(fact_kind_enum) == VALID_HISTORY_FACT_KINDS
    assert tuple(source_role_enum) == VALID_HISTORY_SOURCE_ROLES
