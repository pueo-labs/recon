"""CLI commands for the opt-in resumable CertSpotter CT fallback batch queue."""

from __future__ import annotations

__lazy_modules__: frozenset[str] = frozenset(
    {
        "asyncio",
        "datetime",
        "json",
        "recon_tool.cli.batch",
        "recon_tool.cli.shared",
        "recon_tool.ct_queue",
        "recon_tool.exit_codes",
        "recon_tool.formatter",
        "recon_tool.validator",
    }
)

import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.markup import escape

from recon_tool.cli.batch import read_batch_domain_lines, read_stdin_domain_lines
from recon_tool.cli.shared import fmt_exc
from recon_tool.ct_budget import ANONYMOUS_MAX_PER_DAY, ANONYMOUS_MAX_PER_HOUR, BudgetPolicy
from recon_tool.ct_queue import (
    QueueConfig,
    QueueProgressEvent,
    QueueRunOptions,
    QueueRunSummary,
    clear_queue,
    enqueue_domains,
    inspect_queue,
    resolve_queue_path,
    run_queue,
)
from recon_tool.exit_codes import EXIT_INTERNAL, EXIT_VALIDATION
from recon_tool.formatter import get_console, get_err_console, render_error
from recon_tool.validator import strip_control_chars, validate_domain

ct_queue_app = typer.Typer(
    help="Manage opt-in resumable CertSpotter CT fallback batch queues.",
    no_args_is_help=True,
)

__all__ = ["ct_queue_app"]


def _safe(value: object) -> str:
    return escape(strip_control_chars(str(value)))


def _fmt_epoch(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat()


def _summary_to_dict(summary: QueueRunSummary) -> dict[str, object]:
    return {
        "record_type": "ct_fallback_queue_summary",
        "queue_path": summary.queue_path,
        "provider": summary.provider,
        "profile": summary.profile,
        "counts": {
            "total": summary.total,
            "complete": summary.complete,
            "complete_empty": summary.complete_empty,
            "partial": summary.partial,
            "deferred": summary.deferred,
            "pending": summary.pending,
            "unavailable": summary.unavailable,
        },
        "wire_attempts_this_run": summary.wire_attempts_this_run,
        "settled_from_cache_this_run": summary.settled_from_cache_this_run,
        "stopped_by_operator": summary.stopped_by_operator,
        "next_eligible_at": _fmt_epoch(summary.next_eligible_at),
        "budget": {
            "scope": summary.budget.scope,
            "provider": summary.budget.provider,
            "daily_used": summary.budget.daily_used,
            "daily_limit": summary.budget.daily_limit,
            "hourly_used": summary.budget.hourly_used,
            "effective_hourly_limit": summary.budget.effective_hourly_limit,
            "next_eligible_at": _fmt_epoch(summary.budget.next_eligible_at),
            "backoff_until": _fmt_epoch(summary.budget.backoff_until),
            "consecutive_failures": summary.budget.consecutive_failures,
            "total_reserved": summary.budget.total_reserved,
        },
        "items": [
            {
                "domain": item.domain,
                "status": item.status,
                "complete_empty": item.complete_empty,
                "provenance": item.provenance,
                "subdomain_count": item.subdomain_count,
                "pages_fetched": item.pages_fetched,
                "wire_attempts": item.wire_attempts,
                "defer_reason": item.defer_reason,
                "not_before": _fmt_epoch(item.not_before),
                "last_error": item.last_error,
                "updated_at": item.updated_at,
            }
            for item in summary.items
        ],
    }


def _render_summary(summary: QueueRunSummary, *, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(_summary_to_dict(summary), ensure_ascii=False, indent=2))
        return
    console = get_console()
    console.print("[bold]CT fallback queue[/bold]")
    console.print(f"  Queue         {_safe(summary.queue_path)}")
    console.print(
        f"  Progress      complete={summary.complete} (empty={summary.complete_empty}) "
        f"partial={summary.partial} deferred={summary.deferred} "
        f"pending={summary.pending} unavailable={summary.unavailable} / total={summary.total}"
    )
    console.print(
        f"  Budget        daily={summary.budget.daily_used}/{summary.budget.daily_limit} "
        f"hourly={summary.budget.hourly_used}/{summary.budget.effective_hourly_limit} "
        f"wire_this_run={summary.wire_attempts_this_run} cache_settled={summary.settled_from_cache_this_run}"
    )
    next_iso = _fmt_epoch(summary.next_eligible_at)
    if next_iso is not None:
        console.print(f"  Next eligible {_safe(next_iso)}")
    if summary.stopped_by_operator:
        console.print("  Stopped       operator stop or request cap reached; resume explicitly later")
    for item in summary.items:
        label = "complete (empty)" if item.status == "complete" and item.complete_empty else item.status
        prov = item.provenance or "none"
        detail = f"provenance={prov} subs={item.subdomain_count} pages={item.pages_fetched} wire={item.wire_attempts}"
        if item.defer_reason:
            detail += f" defer={item.defer_reason}"
        if item.not_before is not None:
            detail += f" not_before={_fmt_epoch(item.not_before)}"
        console.print(f"    {_safe(item.domain):32s} {_safe(label):18s} {_safe(detail)}")


def _read_domains_source(source: Path) -> list[tuple[int, str]]:
    if str(source) == "-":
        return read_stdin_domain_lines(sys.stdin)
    with source.open("r", encoding="utf-8-sig") as handle:
        return read_batch_domain_lines(handle)


def _render_missing_queue(queue_path: Path, queue: str) -> None:
    safe_queue = _safe(queue)
    flag = "" if queue == "default" else f" --queue {safe_queue}"
    render_error(f"Queue not found: {queue_path}")
    get_err_console().print(
        f"Create it first with: recon ct-queue add <file>{flag}",
        style="dim",
        soft_wrap=True,
    )


@ct_queue_app.command("add", short_help="Admit domains from a file or stdin into a local queue.")
def add(
    domains_file: Annotated[Path, typer.Argument(help="File of domains (one per line) or '-' for stdin.")],
    queue: str = typer.Option("default", "--queue", "-q", help="Queue name or JSON file path."),
    max_per_day: int = typer.Option(
        ANONYMOUS_MAX_PER_DAY,
        "--max-per-day",
        help="Conservative local daily request ceiling (may lower anonymous default).",
    ),
    max_per_hour: int = typer.Option(
        ANONYMOUS_MAX_PER_HOUR,
        "--max-per-hour",
        help="Conservative local hourly request ceiling (may lower anonymous default).",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit queue state as JSON."),
) -> None:
    """Admit operator-supplied domains into an opt-in local CertSpotter fallback queue."""
    try:
        domain_lines = _read_domains_source(domains_file)
        if not domain_lines:
            raise ValueError("No domains found in input")
        domains: list[str] = []
        for line_no, raw in domain_lines:
            try:
                domains.append(validate_domain(raw))
            except ValueError as exc:
                detail = strip_control_chars(str(exc))
                raise ValueError(f"Line {line_no}: {detail}. No domains were admitted.") from exc
        queue_path = resolve_queue_path(queue)
        config = QueueConfig(budget_policy=BudgetPolicy(max_per_day=max_per_day, max_per_hour=max_per_hour))
        summary = enqueue_domains(queue_path, domains, config=config)
    except (ValueError, UnicodeDecodeError) as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    _render_summary(summary, json_output=json_output)


@ct_queue_app.command("run", short_help="Explicitly run or resume a local CT fallback queue.")
def run(
    queue: str = typer.Option("default", "--queue", "-q", help="Queue name or JSON file path."),
    max_requests: int | None = typer.Option(
        None,
        "--max-requests",
        help="Stop after at most this many wire requests in this invocation.",
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress per-domain progress lines."),
    json_output: bool = typer.Option(False, "--json", help="Emit final queue summary as JSON."),
) -> None:
    """Process eligible entries in a local CT fallback queue without daemon retries."""
    console = get_console()

    def _on_progress(event: QueueProgressEvent) -> None:
        if quiet or json_output:
            return
        reason = f" ({event.defer_reason})" if event.defer_reason else ""
        console.print(
            f"  [dim]{_safe(event.domain)}[/dim] -> {_safe(event.status)}{_safe(reason)} "
            f"[dim]provenance={_safe(event.provenance or 'none')} subs={event.subdomain_count}[/dim]"
        )

    try:
        queue_path = resolve_queue_path(queue)
        if not queue_path.exists():
            _render_missing_queue(queue_path, queue)
            raise typer.Exit(code=EXIT_VALIDATION)
        summary = asyncio.run(
            run_queue(
                queue_path,
                options=QueueRunOptions(max_requests=max_requests, on_progress=_on_progress),
            )
        )
    except KeyboardInterrupt:
        try:
            summary = inspect_queue(resolve_queue_path(queue))
        except (OSError, ValueError) as exc:
            render_error(fmt_exc(exc))
            raise typer.Exit(code=EXIT_INTERNAL) from exc
        if not json_output:
            console.print("Stopped by operator; durable progress preserved.")
        _render_summary(summary, json_output=json_output)
        return
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    _render_summary(summary, json_output=json_output)


@ct_queue_app.command("status", short_help="Inspect local queue progress, deferrals, and provenance.")
def status(
    queue: str = typer.Option("default", "--queue", "-q", help="Queue name or JSON file path."),
    json_output: bool = typer.Option(False, "--json", help="Emit queue status as JSON."),
) -> None:
    """Show durable progress, deferred windows, and provenance without network calls."""
    try:
        queue_path = resolve_queue_path(queue)
        if not queue_path.exists():
            _render_missing_queue(queue_path, queue)
            raise typer.Exit(code=EXIT_VALIDATION)
        summary = inspect_queue(queue_path)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    _render_summary(summary, json_output=json_output)


@ct_queue_app.command("clear", short_help="Remove a local CT fallback queue file.")
def clear(
    queue: str = typer.Option("default", "--queue", "-q", help="Queue name or JSON file path."),
    json_output: bool = typer.Option(False, "--json", help="Emit deletion receipt as JSON."),
) -> None:
    """Delete one local CT fallback queue file."""
    try:
        queue_path = resolve_queue_path(queue)
        removed = clear_queue(queue_path)
    except ValueError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from exc
    except OSError as exc:
        render_error(fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from exc
    if json_output:
        typer.echo(json.dumps({"queue_path": str(queue_path), "removed": removed}, indent=2))
        return
    get_console().print(
        f"Removed CT fallback queue {_safe(queue_path)}" if removed else f"No CT fallback queue at {_safe(queue_path)}"
    )
