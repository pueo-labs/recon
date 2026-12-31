# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownArgumentType=none
"""Batch command implementation: input bounds, per-domain processing, emitters.

Extracted from cli.py (docs/roadmap.md god-file track). Plain command-logic
helpers; the Typer app and the thin @app.command wrappers stay in cli.py, which
imports this module and references the orchestrators through a small assignment
facade. Imports the shared cli helpers / formatter; never imports cli.py.
"""

from __future__ import annotations

__lazy_modules__: frozenset[str] = frozenset(
    {
        "asyncio",
        "recon_tool.cache_paths",
        "recon_tool.cli.batch_summary",
        "recon_tool.cli.shared",
        "recon_tool.exit_codes",
        "recon_tool.formatter",
        "recon_tool.validator",
    }
)

import asyncio
import io
import logging
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from pathlib import Path
from typing import Any, Literal, TextIO, TypeVar, cast

import typer
from rich.markup import escape

from recon_tool.cache_paths import is_redirect_path
from recon_tool.cli.batch_summary import build_batch_summary_document as _batch_build_summary_document
from recon_tool.cli.batch_summary import emit_batch_summary as batch_emit_summary
from recon_tool.cli.shared import fmt_exc as _fmt_exc
from recon_tool.cli.shared import raise_lookup_error, reject_unavailable_dns_view
from recon_tool.exit_codes import (
    EXIT_INTERNAL,
    EXIT_VALIDATION,
)
from recon_tool.formatter import get_console, get_err_console
from recon_tool.validator import strip_control_chars

logger = logging.getLogger("recon")

_BatchErrorKind = Literal["validation", "lookup", "timeout"]
_UNEXPECTED_BATCH_ERROR = "Internal batch error. Retry: recon --debug batch ... for details."


class _BatchInputError(ValueError):
    """Batch input exceeded a safety bound (size or domain count)."""


# Batch-input safety bounds. Cap the per-line read (so a newline-free
# multi-GB "line" cannot be buffered whole), the cumulative bytes (so a stream
# of millions of blank/comment lines, which never increments the domain count,
# cannot loop unbounded), and the domain count itself (to prevent OOM).
_MAX_BATCH_DOMAINS = 10000


_MAX_BATCH_LINE_BYTES = 1024


_MAX_BATCH_FILE_BYTES = 10 * 1024 * 1024

_T = TypeVar("_T")
_R = TypeVar("_R")


def read_batch_domain_lines(stream: TextIO) -> list[tuple[int, str]]:
    """Stream ``(1-based line_number, text)`` pairs under the batch safety bounds.

    Reads line by line so a huge input is never buffered whole, skips blank
    and ``#``-comment lines while keeping original file line numbers, and
    raises :class:`_BatchInputError` if the input exceeds the cumulative-size
    or domain-count cap.
    """
    domains: list[tuple[int, str]] = []
    total_bytes = 0
    line_no = 0
    while True:
        line = stream.readline(_MAX_BATCH_LINE_BYTES + 1)
        if not line:
            break
        line_no += 1
        try:
            line_bytes = len(line.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise _BatchInputError("Batch input is not valid UTF-8") from exc
        # Measure the line's content, not its terminator. Counting the newline
        # made the cap depend on position: 1024 content bytes was rejected
        # mid-file but accepted as the final unterminated line.
        if len(line.rstrip("\r\n").encode("utf-8")) > _MAX_BATCH_LINE_BYTES:
            msg = f"Batch input line exceeds maximum length of {_MAX_BATCH_LINE_BYTES} bytes"
            raise _BatchInputError(msg)
        total_bytes += line_bytes
        if total_bytes > _MAX_BATCH_FILE_BYTES:
            msg = f"Batch input exceeds maximum size of {_MAX_BATCH_FILE_BYTES // (1024 * 1024)} MB"
            raise _BatchInputError(msg)
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            domains.append((line_no, stripped))
            if len(domains) > _MAX_BATCH_DOMAINS:
                msg = f"Batch input exceeds maximum of {_MAX_BATCH_DOMAINS} domains"
                raise _BatchInputError(msg)
    return domains


def read_batch_domains(stream: TextIO) -> list[str]:
    """Stream domain lines from a text stream under the batch safety bounds.

    Reads line by line so a huge input is never buffered whole, skips blank
    and ``#``-comment lines, and raises :class:`_BatchInputError` if the input
    exceeds the cumulative-size or domain-count cap. Shared by the file path
    and the stdin path (``recon batch -``).
    """
    return [domain for _line_no, domain in read_batch_domain_lines(stream)]


def read_stdin_domain_lines(stream: Any) -> list[tuple[int, str]]:
    """Read ``-`` stdin input as UTF-8 with 1-based line numbers."""
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        # A test harness or embedder supplied an already-decoded text stream.
        return read_batch_domain_lines(stream)
    wrapper = io.TextIOWrapper(buffer, encoding="utf-8-sig")
    try:
        return read_batch_domain_lines(wrapper)
    finally:
        wrapper.detach()


def _read_stdin_domains(stream: Any) -> list[str]:
    """Read ``recon batch -`` input as UTF-8 regardless of the console codepage.

    ``sys.stdin`` decodes with the platform default, which on Windows is the
    ANSI codepage. Piping a UTF-8 domain list therefore mojibaked non-ASCII
    labels into a *different* registrable domain and looked up the wrong target
    with exit 0, instead of raising the ``UnicodeDecodeError`` the caller
    already handles. Reading the binary buffer keeps the file and stdin paths on
    one decoder, and ``utf-8-sig`` drops a leading BOM the same way the file
    path does. ``detach`` releases the buffer so the wrapper never closes the
    real stdin on collection.
    """
    return [domain for _line_no, domain in read_stdin_domain_lines(stream)]


read_stdin_domains = _read_stdin_domains


async def discover(
    domain: str,
    *,
    output_path: str | None,
    skip_ct: bool,
    timeout: float,
    drop_intra_org: bool,
    min_count: int,
) -> None:
    """Single-domain fingerprint-discovery pipeline.

    Resolves the domain, walks the unclassified CNAME chains the surface
    classifier captured, applies the intra-org and already-covered filters,
    and emits the candidate list in the same shape as the corpus-scale
    ``triage_candidates.py``. Output is consumable by the
    ``/recon-fingerprint-triage`` skill.
    """
    import json as json_mod

    from recon_tool.discovery import find_candidates, load_runtime_patterns
    from recon_tool.formatter import render_error
    from recon_tool.models import ReconLookupError
    from recon_tool.resolver import resolve_tenant
    from recon_tool.validator import validate_domain

    try:
        validated = validate_domain(domain)
    except ValueError as exc:
        render_error(str(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from None

    if output_path is not None:
        out_preflight = Path(output_path)
        if out_preflight.exists() and not out_preflight.is_file():
            render_error(f"Cannot write output file {out_preflight}: path is not a file")
            raise typer.Exit(code=EXIT_VALIDATION) from None

    try:
        info, _results = await resolve_tenant(validated, timeout=timeout, skip_ct=skip_ct)
    except ReconLookupError as exc:
        raise_lookup_error(exc, domain=validated)
    except Exception as exc:
        render_error(_fmt_exc(exc))
        raise typer.Exit(code=EXIT_INTERNAL) from None

    # Convert TenantInfo's unclassified_cname_chains into the (apex, [{subdomain, chain}])
    # shape ``find_candidates`` consumes. Same data, different transport.
    unclassified_records = [
        {"subdomain": uc.subdomain, "chain": list(uc.chain)} for uc in info.unclassified_cname_chains
    ]
    candidates = find_candidates(
        [(info.queried_domain, unclassified_records)],
        existing_patterns=load_runtime_patterns(),
        min_count=min_count,
        drop_intra_org=drop_intra_org,
    )

    payload = json_mod.dumps(candidates, indent=2)
    if output_path is None:
        typer.echo(payload)
    else:
        out = Path(output_path)
        if is_redirect_path(out):
            render_error(f"Cannot write output file {out}: target must not be a symbolic link")
            raise typer.Exit(code=EXIT_VALIDATION) from None
        try:
            _write_text_atomic(out, payload)
        except OSError as exc:
            # A bad --output path (a directory, read-only, or missing
            # permission) is a user error, not a recon bug: report it cleanly
            # instead of letting it reach the crash handler.
            render_error(f"Cannot write output file {out}: {exc}")
            raise typer.Exit(code=EXIT_VALIDATION) from None
        typer.echo(f"wrote {out} ({len(candidates)} candidates)", err=True)


def _write_text_atomic(path: Path, payload: str) -> None:
    """Write ``payload`` via a sibling temp file and atomic ``os.replace``."""
    import contextlib
    import os
    import tempfile

    if is_redirect_path(path):
        raise OSError(f"target must not be a symbolic link: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if is_redirect_path(path):
            raise OSError(f"target must not be a symbolic link: {path}")
        os.replace(temporary_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary_name)
        raise


def batch_validate_flags(
    *,
    json_output: bool,
    markdown: bool,
    csv_output: bool,
    ndjson: bool,
    include_ecosystem: bool,
    summary: bool = False,
    summary_schema: str = "2.1",
) -> None:
    """Reject mutually-exclusive output flags and the --include-ecosystem constraint."""
    from recon_tool.formatter import render_error

    if sum([json_output, markdown, csv_output, ndjson]) > 1:
        render_error("--json, --md, --csv, and --ndjson are mutually exclusive")
        raise typer.Exit(code=EXIT_VALIDATION)
    # --summary is a batch-scope aggregate. It pairs with --json (machine
    # output) or stands alone (panel); the per-domain formats have no cohort view.
    if summary and (markdown or csv_output or ndjson):
        render_error("--summary cannot combine with --md, --csv, or --ndjson")
        raise typer.Exit(code=EXIT_VALIDATION)
    if summary_schema not in {"2.1", "2.2"}:
        render_error("--summary-schema must be 2.1 or 2.2")
        raise typer.Exit(code=EXIT_VALIDATION)
    if not summary and summary_schema != "2.1":
        render_error("--summary-schema requires --summary")
        raise typer.Exit(code=EXIT_VALIDATION)
    # --include-ecosystem requires --json. The hypergraph is a batch-scope
    # envelope sibling to the per-domain entries with no natural place in the
    # panel, markdown, CSV, or NDJSON outputs (NDJSON streams per-domain and the
    # hypergraph needs the full set).
    if include_ecosystem and not json_output:
        render_error("--include-ecosystem requires --json")
        raise typer.Exit(code=EXIT_VALIDATION)
    reject_unavailable_dns_view()


def _batch_load_domains(file: str, console: Any, *, announce_dupes: bool) -> list[str]:
    """Read the domain list (file path or "-" for stdin), dedupe in input order.

    Raises ``typer.Exit`` on a missing/unreadable/malformed file or an empty list.
    """
    import sys as sys_mod

    from recon_tool.formatter import render_error

    # A literal "-" reads the domain list from stdin (cat domains.txt | recon
    # batch -); otherwise treat the argument as a file path. Both go through the
    # same bounded line reader.
    from_stdin = file == "-"
    try:
        if from_stdin:
            domain_list = _read_stdin_domains(sys_mod.stdin)
        else:
            path = Path(file)
            if not path.exists():
                render_error(f"File not found: {file}")
                raise typer.Exit(code=EXIT_VALIDATION)
            with path.open(encoding="utf-8-sig") as f:
                domain_list = read_batch_domains(f)
    except _BatchInputError as exc:
        render_error(str(exc))
        raise typer.Exit(code=EXIT_VALIDATION) from None
    except UnicodeDecodeError as exc:
        # A non-UTF-8 file (or stdin) raises UnicodeDecodeError, a ValueError
        # that is not an OSError, so it would otherwise escape to the crash
        # handler and read as an internal bug rather than bad input.
        render_error(f"Cannot decode input as UTF-8: {exc}")
        raise typer.Exit(code=EXIT_VALIDATION) from None
    except OSError as exc:
        # A path that cannot be read is operator input, not an internal fault.
        # A directory, a missing file, and a permission failure all arrive here,
        # and the contract lists those under the validation code.
        render_error(f"Cannot read file: {exc}")
        raise typer.Exit(code=EXIT_VALIDATION) from None

    if not domain_list:
        source = "stdin" if from_stdin else "file"
        render_error(f"No domains found in {source}")
        raise typer.Exit(code=EXIT_VALIDATION)

    # Deduplicate while preserving the first spelling supplied by the operator.
    # Valid inputs use the same registrable-apex key as the lookup itself, so a
    # URL, sub-host, and apex cannot schedule duplicate concurrent work. Invalid
    # inputs retain their normalized raw spelling so each distinct malformed
    # value still produces its normal per-domain validation error.
    from recon_tool.validator import validate_domain

    seen: set[tuple[str, str]] = set()
    unique_domains: list[str] = []
    for d in domain_list:
        normalized_raw = d.lower().strip()
        try:
            dedupe_key = ("valid", validate_domain(d))
        except ValueError:
            dedupe_key = ("invalid", normalized_raw)
        if dedupe_key not in seen:
            seen.add(dedupe_key)
            unique_domains.append(d)
    if len(unique_domains) < len(domain_list) and announce_dupes:
        skipped = len(domain_list) - len(unique_domains)
        console.print(f"  [dim]{skipped} duplicate(s) removed[/dim]")
    return unique_domains


def _batch_apply_fusion(
    info: Any,
    *,
    network: Any,
    priors_override: dict[str, float],
) -> Any:
    """Bayesian fusion for batch results: ``posterior_observations`` + ``slug_confidences``.

    Pure post-processing over the already-resolved TenantInfo, no extra network
    calls. Unlike ``_lookup_apply_fusion`` this omits ``evidence_ranked`` on each
    posterior, preserving the batch JSON shape that shipped before this refactor.
    """
    from dataclasses import replace

    from recon_tool.bayesian import infer_from_tenant_info
    from recon_tool.collection_view import collection_observable_evidence
    from recon_tool.fusion import compute_slug_posteriors
    from recon_tool.models import NodeConflict, NodeUnitCounterfactual, PosteriorObservation

    result = infer_from_tenant_info(
        info,
        network=network,
        priors_override=priors_override,
    )
    return replace(
        info,
        slug_confidences=compute_slug_posteriors(collection_observable_evidence(info)),
        posterior_observations=tuple(
            PosteriorObservation(
                name=p.name,
                description=p.description,
                posterior=p.posterior,
                interval_low=p.interval_low,
                interval_high=p.interval_high,
                evidence_used=p.evidence_used,
                n_eff=p.n_eff,
                sparse=p.sparse,
                conflict_provenance=tuple(
                    NodeConflict(field=c.field, sources=c.sources, magnitude=c.magnitude) for c in p.conflict_provenance
                ),
                # evidence_ranked stays deliberately omitted here (the batch
                # JSON shape freeze predates it); the 2.2.0 diagnostics are
                # additive and carried in both lookup and batch shapes.
                entropy_reduction_nats=p.entropy_reduction_nats,
                unit_counterfactuals=tuple(
                    NodeUnitCounterfactual(
                        unit=c.unit,
                        kind=c.kind,
                        observed=c.observed,
                        posterior_without=c.posterior_without,
                        delta=c.delta,
                    )
                    for c in p.unit_counterfactuals
                ),
            )
            for p in result.posteriors
        ),
    )


def batch_emit_json(
    results: list[object],
    batch_infos: dict[str, Any],
    *,
    include_ecosystem: bool,
    cohort_summary: dict[str, Any] | None = None,
) -> None:
    """Assemble the batch JSON array (with cross-domain enrichment) and emit it."""
    import json as json_mod

    from recon_tool.collection_view import collection_observable_info

    if cohort_summary is not None and not include_ecosystem:
        raise ValueError("cohort_summary requires the BatchResult ecosystem wrapper")

    json_results: list[dict[str, Any]] = [r for r in results if r is not None]  # type: ignore[misc]

    # Cross-domain projections must consume the same collection-aware view as
    # each serialized domain. Otherwise raw partial detector state can leak a
    # shared TXT token, BIMI organization, or channel-owned slug after that
    # observation channel has been marked unavailable.
    observable_infos = {domain: collection_observable_info(info) for domain, info in batch_infos.items()}

    if observable_infos:
        from recon_tool.batch_correlation import attach_batch_correlations

        attach_batch_correlations(json_results, observable_infos)

    # Ecosystem hypergraph. Off by default. When opted in via
    # --include-ecosystem, emit hyperedges over the batch's TenantInfo set as a
    # top-level envelope sibling to the per-domain entries.
    if include_ecosystem:
        # SH9: when --include-ecosystem is set, always emit the BatchResult
        # wrapper, even when no domain resolved. Previously this fell back to a
        # bare array on an all-failed batch, flipping the top-level type exactly
        # when a consumer's error path is already stressed. Errors ride under
        # domains; hyperedges are empty when there were no resolved infos.
        from recon_tool.ecosystem import build_ecosystem_report

        ecosystem = build_ecosystem_report(observable_infos, input_count=len(json_results))
        ecosystem_payload: dict[str, Any] = {
            "record_type": "batch_result",  # SH7 discriminator
            "ecosystem_hyperedges": [
                {
                    "edge_type": e.edge_type,
                    "key": e.key,
                    "members": list(e.members),
                }
                for e in ecosystem.hyperedges
            ],
            "domains": json_results,
            "ecosystem_completeness": ecosystem.completeness,
        }
        if cohort_summary is not None:
            ecosystem_payload["cohort_summary"] = cohort_summary
        typer.echo(json_mod.dumps(ecosystem_payload, indent=2))
        return

    typer.echo(json_mod.dumps(json_results, indent=2))


def _create_batch_task(coroutine: Coroutine[Any, Any, _R]) -> asyncio.Task[_R]:
    """Release an unscheduled coroutine if the event loop rejects task creation."""
    try:
        return asyncio.create_task(coroutine)
    except BaseException:
        coroutine.close()
        raise


async def _batch_map_ordered(
    items: Sequence[_T],
    process_one: Callable[[_T], Awaitable[_R]],
    *,
    max_pending: int,
) -> list[_R]:
    """Process items with a bounded worker pool and restore input order."""
    if max_pending < 1:
        raise ValueError("max_pending must be at least 1")

    results: list[_R | None] = [None] * len(items)
    next_index = 0

    async def worker() -> None:
        nonlocal next_index
        while next_index < len(items):
            index = next_index
            next_index += 1
            results[index] = await process_one(items[index])

    workers: list[asyncio.Task[None]] = []
    try:
        for _ in range(min(max_pending, len(items))):
            workers.append(_create_batch_task(worker()))
        await asyncio.gather(*workers)
    finally:
        for worker_task in workers:
            if not worker_task.done():
                worker_task.cancel()
        if workers:
            await asyncio.gather(*workers, return_exceptions=True)

    return cast(list[_R], results)


async def _batch_emit_ndjson(
    domain_list: list[str],
    process_one: Callable[[str], Coroutine[Any, Any, object]],
    error_prefix: str,
    *,
    max_pending: int,
) -> None:
    """Stream one JSON object per line, flushed as each domain completes.

    Skips the post-batch enrichment (shared tokens, tenant peers, display-name
    clusters) because those need every result before any can be emitted. Trades
    batch-wide enrichment for concurrency-bounded in-flight work, constant
    completed-result memory, and visible progress on large corpora.
    """
    import json as json_mod
    import sys as sys_mod

    if max_pending < 1:
        raise ValueError("max_pending must be at least 1")

    domain_iter = iter(enumerate(domain_list))
    pending: dict[asyncio.Task[object], int] = {}

    def schedule_next() -> None:
        try:
            index, domain = next(domain_iter)
        except StopIteration:
            return
        pending[_create_batch_task(process_one(domain))] = index

    try:
        for _ in range(min(max_pending, len(domain_list))):
            schedule_next()
        while pending:
            done, _ = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for future in sorted(done, key=pending.__getitem__):
                pending.pop(future)
                result = await future
                if isinstance(result, dict):
                    typer.echo(json_mod.dumps(result))
                    # Flush stdout so downstream pipelines see each line as it lands.
                    sys_mod.stdout.flush()
                elif isinstance(result, str) and result.startswith(error_prefix):
                    typer.echo(result.removeprefix(error_prefix), err=True)
                schedule_next()
    finally:
        remaining = tuple(pending)
        for task in remaining:
            task.cancel()
        if remaining:
            await asyncio.gather(*remaining, return_exceptions=True)


def _batch_render_results(
    results: list[object],
    batch_infos: dict[str, Any],
    console: Any,
    *,
    json_output: bool,
    csv_output: bool,
    markdown: bool,
    include_ecosystem: bool,
    error_prefix: str,
) -> None:
    """Render gathered batch results in input order for the chosen output mode."""
    from recon_tool.formatter import render_error

    if json_output:
        batch_emit_json(results, batch_infos, include_ecosystem=include_ecosystem)
    elif csv_output:
        from recon_tool.formatter import format_batch_csv

        csv_rows: list[Any] = [r for r in results if isinstance(r, tuple) and len(r) == 3]
        typer.echo(format_batch_csv(csv_rows), nl=False)
    elif markdown:
        for r in results:
            if r is None:
                continue
            # A resolve error is carried as an internal sentinel-prefixed string
            # (see error_prefix). Surface it on stderr like the default branch
            # instead of echoing the NUL sentinel into the markdown stdout.
            if isinstance(r, str) and r.startswith(error_prefix):
                render_error(r[len(error_prefix) :])
            else:
                typer.echo(r)
                typer.echo("---\n")
    else:
        for r in results:
            if r is None:
                continue
            if isinstance(r, str) and r.startswith(error_prefix):
                render_error(r[len(error_prefix) :])
            else:
                console.print(r, crop=False)
                console.print()


def _batch_error_result(
    domain: str,
    message: str,
    *,
    error_kind: _BatchErrorKind,
    json_output: bool,
    ndjson: bool,
    csv_output: bool,
    markdown: bool,
    error_prefix: str,
) -> object:
    """Shape a per-domain error for the active output mode.

    Every mode reports every failed domain. Markdown used to drop validation
    errors specifically, so a run over a list with malformed rows exited 0 with
    nothing on stdout or stderr about them, while the same list under --json,
    --csv, --ndjson, and the default panel all reported them. The sentinel below
    is routed to stderr by the markdown renderer, which keeps the report body
    clean without hiding the failure.
    """
    if json_output or ndjson:
        # SH8: machine-readable error_kind comes from structured control flow,
        # never from the user-facing error text.
        # SH7: record_type discriminator (this is the error shape).
        return {"domain": domain, "error": message, "error_kind": error_kind, "record_type": "error"}
    if csv_output:
        return (domain, None, message)
    return f"{error_prefix}{domain}: {message}"


def _batch_success_result(
    info: Any,
    domain: str,
    *,
    json_output: bool,
    ndjson: bool,
    csv_output: bool,
    markdown: bool,
    include_unclassified: bool,
) -> object:
    """Shape a successful per-domain result for the active output mode."""
    from recon_tool.formatter import format_tenant_dict, format_tenant_markdown, render_tenant_panel

    if json_output or ndjson:
        return format_tenant_dict(info, include_unclassified=include_unclassified)
    if csv_output:
        return (domain, info, None)
    if markdown:
        return format_tenant_markdown(info)
    return render_tenant_panel(info)


async def _batch_process_one(
    domain: str,
    *,
    semaphore: asyncio.Semaphore,
    batch_infos: dict[str, Any] | None,
    timeout: float,
    skip_ct: bool,
    fusion: bool,
    json_output: bool,
    ndjson: bool,
    csv_output: bool,
    markdown: bool,
    include_unclassified: bool,
    error_prefix: str,
    fusion_network: Any | None = None,
    fusion_priors_override: dict[str, float] | None = None,
    fusion_configuration_error: str | None = None,
    skip_render: bool = False,
) -> object:
    """Resolve a single domain under the semaphore and shape its result.

    Stashes the TenantInfo in ``batch_infos`` when post-batch processing needs
    it. Streaming NDJSON passes ``None`` so completed records can be released.
    """
    from recon_tool.models import ReconLookupError
    from recon_tool.resolver import resolve_tenant
    from recon_tool.validator import validate_domain

    try:
        validated = validate_domain(domain)
    except ValueError as exc:
        return _batch_error_result(
            domain,
            str(exc),
            error_kind="validation",
            json_output=json_output,
            ndjson=ndjson,
            csv_output=csv_output,
            markdown=markdown,
            error_prefix=error_prefix,
        )

    async with semaphore:
        try:
            # Small delay between domains to avoid burst-flooding upstream
            # endpoints (Microsoft, DNS). The semaphore caps concurrency, but
            # without a delay all N domains fire at once.
            await asyncio.sleep(0.1)
            info, _results = await resolve_tenant(validated, timeout=timeout, skip_ct=skip_ct)
            if fusion:
                if fusion_configuration_error is not None:
                    return _batch_error_result(
                        domain,
                        fusion_configuration_error,
                        error_kind="lookup",
                        json_output=json_output,
                        ndjson=ndjson,
                        csv_output=csv_output,
                        markdown=markdown,
                        error_prefix=error_prefix,
                    )
                if fusion_network is None or fusion_priors_override is None:
                    raise RuntimeError("Batch fusion configuration was not initialized")
                info = _batch_apply_fusion(
                    info,
                    network=fusion_network,
                    priors_override=fusion_priors_override,
                )
            if skip_render:
                result: object = None
            else:
                result = _batch_success_result(
                    info,
                    domain,
                    json_output=json_output,
                    ndjson=ndjson,
                    csv_output=csv_output,
                    markdown=markdown,
                    include_unclassified=include_unclassified,
                )
            # A formatting failure becomes an error record, so it must not
            # also contribute peers, hyperedges, or a successful summary row.
            if batch_infos is not None:
                batch_infos[info.queried_domain] = info
            return result
        except ReconLookupError as exc:
            return _batch_error_result(
                domain,
                str(exc),
                error_kind="timeout" if exc.error_type == "timeout" else "lookup",
                json_output=json_output,
                ndjson=ndjson,
                csv_output=csv_output,
                markdown=markdown,
                error_prefix=error_prefix,
            )
        except Exception as exc:
            logger.debug("Unexpected batch processing error for %s: %r", validated, exc, exc_info=True)
            return _batch_error_result(
                domain,
                _UNEXPECTED_BATCH_ERROR,
                error_kind="lookup",
                json_output=json_output,
                ndjson=ndjson,
                csv_output=csv_output,
                markdown=markdown,
                error_prefix=error_prefix,
            )


async def batch(
    file: str,
    json_output: bool,
    markdown: bool,
    concurrency: int,
    timeout: float,
    csv_output: bool = False,
    *,
    include_unclassified: bool = False,
    skip_ct: bool = False,
    ndjson: bool = False,
    include_ecosystem: bool = False,
    fusion: bool = False,
    summary: bool = False,
    summary_schema: str = "2.1",
) -> None:
    """Process multiple domains from a file with controlled concurrency.

    Rate limiting: Each domain hits 3+ external endpoints concurrently.
    The semaphore caps domain-level concurrency, and the HTTP transport
    retries on 429/503 with exponential backoff. For large batch files,
    an inter-domain delay prevents burst-flooding upstream endpoints.

    Output modes:
      * default - rendered tenant panel per domain
      * ``json_output`` - single JSON array at the end (back-compat shape)
      * ``markdown`` - rendered markdown per domain
      * ``csv_output`` - flat CSV of headline fields
      * ``ndjson`` - one JSON object per line, flushed as each domain
        completes. Recommended for large corpora where ``json_output`` would
        buffer the entire result set in memory.
    """
    from recon_tool.models import TenantInfo as _TenantInfo

    console = get_console()

    batch_validate_flags(
        json_output=json_output,
        markdown=markdown,
        csv_output=csv_output,
        ndjson=ndjson,
        include_ecosystem=include_ecosystem,
        summary=summary,
        summary_schema=summary_schema,
    )

    domain_list = _batch_load_domains(
        file, console, announce_dupes=not json_output and not markdown and not csv_output and not ndjson
    )

    semaphore = asyncio.Semaphore(concurrency)

    # The model and operator override are one coherent batch-scope snapshot.
    # Loading them per domain repeats YAML and filesystem work, and a prior file
    # edited during a run could otherwise make one batch internally inconsistent.
    # Keep the snapshot local to this invocation rather than using a process-global
    # cache, so separate CLI/MCP calls continue to observe configuration changes.
    fusion_network: Any | None = None
    fusion_priors_override: dict[str, float] | None = None
    fusion_configuration_error: str | None = None
    if fusion:
        from recon_tool.bayesian import load_network, load_priors_override

        try:
            fusion_network = load_network()
            fusion_priors_override = load_priors_override()
        except ValueError as exc:
            # Preserve the pre-optimization per-domain error contract. Valid
            # domains still resolve before fusion, then receive the same loader
            # failure in their normal output shape; malformed domains remain
            # validation errors and one configuration read still serves the run.
            fusion_configuration_error = str(exc)
        except Exception as exc:
            logger.debug("Unexpected batch fusion configuration error: %r", exc, exc_info=True)
            fusion_configuration_error = _UNEXPECTED_BATCH_ERROR

    # Batch-scope token clustering. Each successful resolution
    # stashes its TenantInfo here keyed by the canonical queried domain,
    # so the post-processing pass can compute `shared_verification_tokens`
    # across every domain in the batch. Scoped to this batch run - never
    # persisted to disk cache, never shared between batch invocations.
    batch_infos: dict[str, _TenantInfo] = {}

    # Sentinel prefix for error messages returned from _process_one.
    # Errors are collected as strings and printed in order after all tasks complete,
    # preventing interleaved output from concurrent coroutines.
    _ERROR_PREFIX = "\x00ERR:"

    async def _run_one(domain: str) -> object:
        """Bind the batch-scoped state and delegate to ``_batch_process_one``."""
        return await _batch_process_one(
            domain,
            semaphore=semaphore,
            batch_infos=None if ndjson else batch_infos,
            timeout=timeout,
            skip_ct=skip_ct,
            fusion=fusion,
            json_output=json_output,
            ndjson=ndjson,
            csv_output=csv_output,
            markdown=markdown,
            include_unclassified=include_unclassified,
            error_prefix=_ERROR_PREFIX,
            fusion_network=fusion_network,
            fusion_priors_override=fusion_priors_override,
            fusion_configuration_error=fusion_configuration_error,
            skip_render=summary and not include_ecosystem,
        )

    # Retained output needs every result, but scheduling remains bounded to the
    # requested concurrency and the helper restores input-file order.
    total = len(domain_list)
    completed = 0

    async def _tracked(domain: str) -> object:
        nonlocal completed
        result = await _run_one(domain)
        completed += 1
        if not summary and not json_output and not markdown and not csv_output:
            safe = escape(strip_control_chars(domain))
            get_err_console().print(f"  [{completed}/{total}] {safe}", style="dim", highlight=False)
        return result

    from recon_tool.http import shared_http_transport

    # Reuse one SSRF-safe connection pool across all domains in this batch so
    # repeated calls to public identity/CT endpoints avoid per-domain TLS and
    # SSLContext setup while preserving per-request timeouts, retry policy,
    # cookie isolation, and DNS-rebinding admission.
    async with shared_http_transport():
        # NDJSON streaming path, flushed per-domain (see helper for the trade-off).
        if ndjson:
            await _batch_emit_ndjson(domain_list, _run_one, _ERROR_PREFIX, max_pending=concurrency)
            return

        results = await _batch_map_ordered(domain_list, _tracked, max_pending=concurrency)

    # --summary normally collapses the batch into one aggregate-only cohort
    # summary. With the JSON ecosystem wrapper, retain the per-domain and
    # overlap records and attach that same summary as an additive sibling.
    if summary:
        if include_ecosystem:
            document = _batch_build_summary_document(
                batch_infos,
                len(domain_list),
                schema_version=summary_schema,
            )
            batch_emit_json(
                results,
                batch_infos,
                include_ecosystem=True,
                cohort_summary=document,
            )
            return
        batch_emit_summary(
            batch_infos,
            len(domain_list),
            console,
            as_json=json_output,
            schema_version=summary_schema,
        )
        return

    _batch_render_results(
        results,
        batch_infos,
        console,
        json_output=json_output,
        csv_output=csv_output,
        markdown=markdown,
        include_ecosystem=include_ecosystem,
        error_prefix=_ERROR_PREFIX,
    )

    # Human panel mode keeps exit code 0 for mixed results (record-oriented
    # contract) but prints a completion footer so operators need not recount.
    if not summary and not json_output and not markdown and not csv_output and not ndjson:
        error_count = sum(1 for item in results if isinstance(item, str) and item.startswith(_ERROR_PREFIX))
        ok_count = len(results) - error_count
        get_err_console().print(
            f"  Batch complete: {ok_count} ok · {error_count} failed · {len(results)} total",
            style="dim",
            highlight=False,
        )
