"""CLI commands for opt-in local SQLite run history and offline comparisons."""

from __future__ import annotations

__lazy_modules__: frozenset[str] = frozenset(
    {
        "dataclasses",
        "json",
        "recon_tool.cli.shared",
        "recon_tool.exit_codes",
        "recon_tool.formatter",
        "recon_tool.history",
        "recon_tool.validator",
    }
)

import json
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.markup import escape

from recon_tool.cli.shared import fmt_exc, preflight_artifact_output
from recon_tool.exit_codes import EXIT_INTERNAL, EXIT_VALIDATION
from recon_tool.formatter import get_console, render_error
from recon_tool.history import (
    UNTRUSTED_DATA_NOTICE,
    HistoryCompareOptions,
    HistoryListQuery,
    HistoryRunSummary,
    compare_runs,
    delete_run,
    export_run,
    get_run,
    history_status,
    import_capsule_file,
    list_runs,
    prune_history,
)
from recon_tool.history_models import VALID_HISTORY_SOURCE_ROLES
from recon_tool.validator import strip_control_chars

history_app = typer.Typer(
    help="Manage opt-in local run history and offline capsule comparisons.",
    no_args_is_help=True,
)

__all__ = ["history_app"]


def _safe(value: object) -> str:
    return escape(strip_control_chars(str(value)))


def _summary_dict(item: HistoryRunSummary) -> dict[str, Any]:
    return {
        "run_id": item.run_id,
        "content_digest": item.content_digest,
        "queried_domain": item.queried_domain,
        "recorded_at": item.recorded_at,
        "started_at": item.started_at,
        "ended_at": item.ended_at,
        "as_of": item.as_of,
        "origin": item.origin,
        "vantage": item.vantage,
        "ct_enabled": item.ct_enabled,
        "direct_probes": item.direct_probes,
        "recon_version": item.recon_version,
        "normalizer_version": item.normalizer_version,
        "catalog_digest": item.catalog_digest,
        "model_digest": item.model_digest,
        "provider": item.provider,
        "confidence": item.confidence,
        "degraded_sources": list(item.degraded_sources),
        "source_states": dict(item.source_states),
        "has_capsule": item.has_capsule,
        "error_type": item.error_type,
        "error_message": item.error_message,
    }


@history_app.command("import", short_help="Verify and import a local observation capsule.")
def import_cmd(
    path: Annotated[Path, typer.Argument(help="Observation capsule JSON path.")],
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit import receipt as JSON."),
) -> None:
    """Verify integrity and idempotently store a caller-owned observation capsule."""
    try:
        result = import_capsule_file(path, store_dir=history_dir)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps({"record_type": "local_history_import", **asdict(result)}, indent=2))
        return
    console = get_console()
    title = "Observation capsule imported" if not result.already_present else "Observation capsule already stored"
    console.print(f"[bold]{title}[/bold]")
    console.print(f"  Run ID   {_safe(result.run_id)}")
    console.print(f"  Domain   {_safe(result.queried_domain)}")
    console.print(f"  Digest   {_safe(result.content_digest)}")
    console.print(f"  Facts    {result.fact_count}")


@history_app.command("list", short_help="List saved local runs chronologically without network calls.")
def list_cmd(
    domain: str | None = typer.Option(None, "--domain", "-d", help="Filter by exact normalized domain."),
    since: str | None = typer.Option(None, "--since", help="Lower ISO 8601 UTC timestamp bound."),
    until: str | None = typer.Option(None, "--until", help="Upper ISO 8601 UTC timestamp bound."),
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit run list as JSON."),
) -> None:
    """List saved runs from the local SQLite history store chronologically."""
    try:
        items, total = list_runs(
            history_dir,
            query=HistoryListQuery(domain=domain, since=since, until=until, limit=200),
        )
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        payload = {
            "record_type": "local_history_list",
            "total": total,
            "returned": len(items),
            "runs": [_summary_dict(item) for item in items],
            "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        }
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    console = get_console()
    console.print(f"[bold]Local run history[/bold] ({len(items)} of {total} runs, offline)")
    if not items:
        console.print("  No saved runs match.")
        return
    for item in items:
        degraded = f" degraded={','.join(item.degraded_sources)}" if item.degraded_sources else ""
        console.print(
            f"  {_safe(item.run_id)}  {_safe(item.started_at)}  {_safe(item.queried_domain)}  "
            f"origin={_safe(item.origin)} vantage={_safe(item.vantage)}{_safe(degraded)}"
        )


@history_app.command("show", short_help="Inspect one saved run's receipt and fact references.")
def show_cmd(
    run_id: Annotated[str, typer.Argument(help="Saved run ID or full content digest.")],
    source_role: str | None = typer.Option(
        None,
        "--source-role",
        help=f"Filter indexed facts by source role ({', '.join(VALID_HISTORY_SOURCE_ROLES)}).",
    ),
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit run detail as JSON."),
) -> None:
    """Display one saved run's receipt, versions, source states, and fact IDs."""
    try:
        detail = get_run(history_dir, run_id, source_role=source_role)
    except (KeyError, ValueError) as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        payload = {
            "record_type": "local_history_run",
            "summary": _summary_dict(detail.summary),
            "receipt": detail.receipt,
            "fact_count": detail.fact_count,
            "facts": list(detail.facts),
            "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        }
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    s = detail.summary
    console = get_console()
    console.print("[bold]Saved history run[/bold] (offline)")
    console.print(f"  Run ID     {_safe(s.run_id)}")
    console.print(f"  Domain     {_safe(s.queried_domain)}")
    console.print(f"  Started    {_safe(s.started_at)}")
    console.print(f"  Origin     {_safe(s.origin)}")
    console.print(f"  Vantage    {_safe(s.vantage)}")
    console.print(f"  Provider   {_safe(s.provider or 'not observed')}")
    console.print(f"  Versions   recon={_safe(s.recon_version)} normalizer={_safe(s.normalizer_version)}")
    console.print(f"  Catalog    {_safe(s.catalog_digest)}")
    console.print(f"  Facts      {detail.fact_count}")
    if s.error_type:
        console.print(f"  Error      {_safe(s.error_type)}: {_safe(s.error_message or '')}")


@history_app.command("compare", short_help="Compare two saved runs offline preserving withheld barriers.")
def compare_cmd(
    before_run_id: Annotated[str, typer.Argument(help="Earlier saved run ID or digest.")],
    after_run_id: Annotated[str, typer.Argument(help="Later saved run ID or digest.")],
    category: str | None = typer.Option(None, "--category", help="Optional observation filter (e.g. email)."),
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit classified comparison as JSON."),
) -> None:
    """Classify observation, collection, time, and interpretation differences offline."""
    try:
        comp = compare_runs(
            history_dir,
            before_run_id,
            after_run_id,
            options=HistoryCompareOptions(category=category),
        )
    except (KeyError, ValueError) as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        payload = {
            "record_type": "local_history_comparison",
            "before_run_id": comp.before_run_id,
            "after_run_id": comp.after_run_id,
            "queried_domain": comp.queried_domain,
            "category_filter": comp.category_filter,
            "change_support_summary": list(comp.change_support_summary),
            "comparison": comp.delta,
            "untrusted_data_notice": comp.untrusted_data_notice,
        }
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    obs = comp.delta["observation"]
    console = get_console()
    console.print("[bold]Local history comparison[/bold] (offline, zero network calls)")
    console.print(f"  Domain     {_safe(comp.queried_domain)}")
    console.print(f"  Runs       {_safe(comp.before_run_id)} -> {_safe(comp.after_run_id)}")
    console.print(
        f"  Observed   {len(obs['added'])} added, {len(obs['removed'])} removed, "
        f"{len(obs['suppressed_source_roles'])} source roles withheld"
    )
    for note in comp.change_support_summary:
        console.print(f"  Note       {_safe(note)}")


@history_app.command("export", short_help="Export a saved run back to a caller-owned capsule file.")
def export_cmd(
    run_id: Annotated[str, typer.Argument(help="Saved run ID or content digest.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Destination capsule JSON path.")],
    force: bool = typer.Option(False, "--force", help="Replace an existing output file."),
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit export receipt as JSON."),
) -> None:
    """Write one saved run's verified capsule atomically to a local JSON file."""
    try:
        preflight_artifact_output(output, force=force, label="Capsule")
        receipt = export_run(history_dir, run_id, output, overwrite=force)
    except (FileExistsError, KeyError, ValueError) as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps(receipt, ensure_ascii=False, indent=2))
        return
    console = get_console()
    console.print("[bold]History run exported[/bold]")
    console.print(f"  Run ID   {_safe(receipt['run_id'])}")
    console.print(f"  File     {_safe(receipt['path'])}")


@history_app.command("delete", short_help="Delete one saved run and purge its indexed facts.")
def delete_cmd(
    run_id: Annotated[str, typer.Argument(help="Saved run ID or content digest.")],
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit deletion receipt as JSON."),
) -> None:
    """Remove one saved run and its indexed observation facts from the local store."""
    try:
        result = delete_run(history_dir, run_id)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps({"record_type": "local_history_delete", **asdict(result)}, indent=2))
        return
    console = get_console()
    if result.deleted:
        console.print(f"Deleted run {_safe(result.run_id)} ({result.deleted_facts} indexed facts purged).")
    else:
        console.print(f"Saved run not found: {_safe(result.run_id)}")


@history_app.command("prune", short_help="Apply bounded local retention limits.")
def prune_cmd(
    max_runs: int | None = typer.Option(None, "--max-runs", help="Keep at most this many newest runs."),
    max_age_days: int | None = typer.Option(None, "--max-age-days", help="Delete runs older than this many days."),
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit prune receipt as JSON."),
) -> None:
    """Prune expired or excess runs and purge their indexed facts."""
    try:
        result = prune_history(history_dir, max_runs=max_runs, max_age_days=max_age_days)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps({"record_type": "local_history_prune", **asdict(result)}, indent=2))
        return
    console = get_console()
    console.print(
        f"Pruned {result.deleted_runs} run(s) and {result.deleted_facts} fact(s); "
        f"remaining: {result.remaining_runs} run(s), {result.remaining_facts} fact(s)."
    )


@history_app.command("status", short_help="Inspect local history settings and store counts.")
def status_cmd(
    history_dir: Annotated[Path | None, typer.Option("--history-dir", help="Local history directory override.")] = None,
    json_output: bool = typer.Option(False, "--json", help="Emit history status as JSON."),
) -> None:
    """Show opt-in recording settings, separate agent-read scope, and store counts."""
    try:
        st = history_status(history_dir)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps({"record_type": "local_history_status", **asdict(st)}, indent=2))
        return
    console = get_console()
    console.print("[bold]Local run history status[/bold]")
    console.print(f"  Store dir        {_safe(st.store_dir)}", soft_wrap=True)
    console.print(
        f"  Database         {_safe(st.db_path)} ({'present' if st.db_exists else 'not created'})",
        soft_wrap=True,
    )
    console.print(f"  Recording        {'enabled' if st.recording_enabled else 'disabled'}")
    console.print(f"  Recording scope  {_safe(', '.join(st.recording_scope) or '(none)')}")
    console.print(f"  Agent read scope {_safe(', '.join(st.agent_read_scope) or '(none - MCP reads denied)')}")
    console.print(f"  Stored runs      {st.run_count} ({st.fact_count} facts across {st.domain_count} domains)")
