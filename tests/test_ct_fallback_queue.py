"""Fake-provider, fake-clock, and competing-process tests for opt-in CT fallback (#480).

These tests verify local scheduling, pagination completion, cache settlement,
cross-process budget enforcement, and durable resume mechanics using synthetic
`.invalid` domains only. They do not measure real provider quota availability.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from recon_tool.cli import app
from recon_tool.ct_budget import (
    ANONYMOUS_MAX_PER_DAY,
    ANONYMOUS_MAX_PER_HOUR,
    BudgetPolicy,
    CTRequestBudget,
    budget_scope_id,
)
from recon_tool.ct_cache import CTCacheEntry, CTCacheRecord, ct_cache_get, ct_cache_store
from recon_tool.ct_queue import (
    CertSpotterLivePageFetcher,
    PageOutcome,
    QueueConfig,
    QueueProgressEvent,
    QueueRunOptions,
    clear_queue,
    enqueue_domains,
    inspect_queue,
    parse_certspotter_response,
    resolve_queue_path,
    run_queue,
)
from recon_tool.exit_codes import EXIT_INTERNAL, EXIT_VALIDATION

_BASE_EPOCH = 1_765_756_800.0  # 2025-12-15T00:00:00Z


@dataclass
class _FakeClock:
    now: float = _BASE_EPOCH

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _ScriptedFetcher:
    """Deterministic fake single-page CertSpotter provider."""

    def __init__(self, script: dict[tuple[str, str | None], list[PageOutcome]]) -> None:
        self._script = {key: list(values) for key, values in script.items()}
        self.calls: list[tuple[str, str | None]] = []

    async def fetch_page(self, domain: str, after_cursor: str | None) -> PageOutcome:
        self.calls.append((domain, after_cursor))
        queue = self._script.get((domain, after_cursor))
        if not queue:
            return PageOutcome(kind="page", issuances=(), last_id=None, complete=True)
        return queue.pop(0) if len(queue) > 1 else queue[0]


def _issuance(issuance_id: str, dns_names: list[str]) -> dict[str, Any]:
    return {
        "id": issuance_id,
        "dns_names": dns_names,
        "issuer": {"friendly_name": "Synthetic CA"},
        "not_before": "2026-10-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    }


def _make_memory_cache(
    initial: dict[str, tuple[CTCacheEntry, float]] | None = None,
    clock: Callable[[], float] | None = None,
) -> tuple[
    dict[str, tuple[CTCacheEntry, float]],
    Callable[[str, int], CTCacheEntry | None],
    Callable[[CTCacheRecord], None],
]:
    store: dict[str, tuple[CTCacheEntry, float]] = dict(initial or {})
    now_fn = clock or (lambda: _BASE_EPOCH)

    def get_fn(domain: str, ttl: int) -> CTCacheEntry | None:
        entry_pair = store.get(domain)
        if entry_pair is None:
            return None
        entry, stored_at = entry_pair
        if now_fn() - stored_at > ttl:
            return None
        return entry

    def store_fn(record: CTCacheRecord) -> None:
        existing = store.get(record.domain)
        if record.complete is False and existing is not None and existing[0].complete is True:
            return
        entry = CTCacheEntry(
            subdomains=tuple(record.subdomains),
            cert_summary=record.cert_summary,
            provider_used=record.provider_used,
            cached_at="2026-12-15T00:00:00+00:00",
            age_days=0,
            infrastructure_clusters=record.infrastructure_clusters,
            complete=record.complete,
        )
        store[record.domain] = (entry, now_fn())

    return store, get_fn, store_fn


def test_budget_policy_enforces_anonymous_ceilings_and_non_secret_scope() -> None:
    with pytest.raises(ValueError, match="max_per_day"):
        BudgetPolicy(max_per_day=ANONYMOUS_MAX_PER_DAY + 1)
    with pytest.raises(ValueError, match="max_per_hour"):
        BudgetPolicy(max_per_hour=ANONYMOUS_MAX_PER_HOUR + 1)
    lower = BudgetPolicy(max_per_day=3, max_per_hour=2, min_interval_s=10.0)
    assert lower.max_per_day == 3
    assert lower.max_per_hour == 2

    scope_a = budget_scope_id("certspotter", "profile-a")
    scope_b = budget_scope_id("certspotter", "profile-b")
    assert scope_a != scope_b
    assert "profile-a" not in scope_a


def test_partial_ct_cache_write_does_not_refresh_or_overwrite_fresh_complete_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
    ct_cache_store(
        CTCacheRecord(
            domain="alpha.invalid",
            subdomains=["app.alpha.invalid", "api.alpha.invalid"],
            cert_summary=None,
            provider_used="certspotter",
            complete=True,
        )
    )
    cache_file = tmp_path / "ct-cache" / "alpha.invalid.json"
    original_mtime = cache_file.stat().st_mtime - 3600.0
    os.utime(cache_file, (original_mtime, original_mtime))
    before_bytes = cache_file.read_bytes()

    # Partial write must not downgrade completeness or refresh the mtime clock.
    ct_cache_store(
        CTCacheRecord(
            domain="alpha.invalid",
            subdomains=["only-one.alpha.invalid"],
            cert_summary=None,
            provider_used="certspotter",
            complete=False,
        )
    )
    assert cache_file.read_bytes() == before_bytes
    assert cache_file.stat().st_mtime == pytest.approx(original_mtime, abs=1e-2)
    loaded = ct_cache_get("alpha.invalid")
    assert loaded is not None
    assert loaded.complete is True
    assert loaded.subdomains == ("app.alpha.invalid", "api.alpha.invalid")


@pytest.mark.asyncio
async def test_fresh_complete_cache_settles_with_zero_wire_while_partial_cache_does_not(tmp_path: Path) -> None:
    clock = _FakeClock()
    complete_entry = CTCacheEntry(
        subdomains=("portal.cached.invalid",),
        cert_summary=None,
        provider_used="certspotter",
        cached_at="2026-12-15T00:00:00+00:00",
        age_days=1,
        complete=True,
    )
    partial_entry = CTCacheEntry(
        subdomains=("one.partial.invalid",),
        cert_summary=None,
        provider_used="certspotter",
        cached_at="2026-12-15T00:00:00+00:00",
        age_days=0,
        complete=False,
    )
    _store, cache_get, cache_store = _make_memory_cache(
        {
            "cached.invalid": (complete_entry, clock.now - 3600.0),
            "partial.invalid": (partial_entry, clock.now - 60.0),
        },
        clock=clock,
    )
    fetcher = _ScriptedFetcher(
        {
            ("partial.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("10", ["a.partial.invalid"]),), last_id="10")
            ],
            ("partial.invalid", "10"): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
        }
    )
    qpath = tmp_path / "queue-cache.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=4, min_interval_s=0.0))
    enqueue_domains(qpath, ["cached.invalid", "partial.invalid"], config=cfg, state_root=tmp_path, clock=clock)

    summary = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher,
            state_root=tmp_path,
            clock=clock,
            cache_get=cache_get,
            cache_store=cache_store,
        ),
    )
    by_domain = {item.domain: item for item in summary.items}
    assert by_domain["cached.invalid"].status == "complete"
    assert by_domain["cached.invalid"].provenance == "ct_cache_complete"
    assert by_domain["cached.invalid"].wire_attempts == 0
    assert by_domain["partial.invalid"].status == "complete"
    assert by_domain["partial.invalid"].provenance == "certspotter_live"
    assert by_domain["partial.invalid"].wire_attempts == 2
    assert summary.settled_from_cache_this_run == 1
    assert summary.wire_attempts_this_run == 2
    assert fetcher.calls == [("partial.invalid", None), ("partial.invalid", "10")]


@pytest.mark.asyncio
async def test_uncached_complete_empty_is_distinct_from_partial_and_unavailable(tmp_path: Path) -> None:
    clock = _FakeClock()
    store, cache_get, cache_store = _make_memory_cache(clock=clock)
    fetcher = _ScriptedFetcher(
        {
            ("empty.invalid", None): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
            ("full.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("1", ["sso.full.invalid"]),), last_id="1")
            ],
            ("full.invalid", "1"): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
        }
    )
    qpath = tmp_path / "queue-empty.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=4, min_interval_s=0.0))
    enqueue_domains(qpath, ["empty.invalid", "full.invalid"], config=cfg, state_root=tmp_path, clock=clock)

    summary = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    by_domain = {item.domain: item for item in summary.items}
    assert summary.complete == 2
    assert summary.complete_empty == 1
    assert by_domain["empty.invalid"].status == "complete"
    assert by_domain["empty.invalid"].complete_empty is True
    assert by_domain["empty.invalid"].subdomain_count == 0
    assert by_domain["full.invalid"].status == "complete"
    assert by_domain["full.invalid"].complete_empty is False
    assert by_domain["full.invalid"].subdomain_count == 1
    assert store["empty.invalid"][0].complete is True
    assert store["full.invalid"][0].complete is True


@pytest.mark.asyncio
async def test_multipage_crossing_budget_boundary_defers_and_resumes_without_duplicate_pages(tmp_path: Path) -> None:
    clock = _FakeClock()
    store, cache_get, cache_store = _make_memory_cache(clock=clock)
    fetcher = _ScriptedFetcher(
        {
            ("multi.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("100", ["a.multi.invalid"]),), last_id="100")
            ],
            ("multi.invalid", "100"): [
                PageOutcome(kind="page", issuances=(_issuance("200", ["b.multi.invalid"]),), last_id="200")
            ],
            ("multi.invalid", "200"): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
        }
    )
    qpath = tmp_path / "queue-multi.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=2, min_interval_s=0.0))
    enqueue_domains(qpath, ["multi.invalid"], config=cfg, state_root=tmp_path, clock=clock)

    run1 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run1.deferred == 1
    assert run1.complete == 0
    assert run1.wire_attempts_this_run == 2
    item1 = run1.items[0]
    assert item1.after_cursor == "200"
    assert item1.defer_reason == "hourly_budget_exhausted"
    assert store["multi.invalid"][0].complete is False

    # Re-running while still deferred must send ZERO wire traffic.
    clock.advance(1800.0)
    run_early = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run_early.wire_attempts_this_run == 0
    assert run_early.deferred == 1
    assert len(fetcher.calls) == 2

    # Advance past the 1-hour window and resume: only cursor "200" is fetched, settling complete.
    clock.advance(1805.0)
    run2 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run2.complete == 1
    assert run2.wire_attempts_this_run == 1
    assert run2.items[0].subdomain_count == 2
    assert set(store["multi.invalid"][0].subdomains) == {"a.multi.invalid", "b.multi.invalid"}
    assert store["multi.invalid"][0].complete is True
    assert fetcher.calls == [("multi.invalid", None), ("multi.invalid", "100"), ("multi.invalid", "200")]


@pytest.mark.asyncio
async def test_429_honors_retry_after_and_blocks_traffic_while_deferred(tmp_path: Path) -> None:
    clock = _FakeClock()
    _store, cache_get, cache_store = _make_memory_cache(clock=clock)
    fetcher = _ScriptedFetcher(
        {
            ("rl.invalid", None): [
                PageOutcome(kind="rate_limited", retry_after_s=240.0, error="HTTP 429"),
                PageOutcome(kind="page", issuances=(), last_id=None, complete=True),
            ]
        }
    )
    qpath = tmp_path / "queue-429.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=4, min_interval_s=0.0))
    enqueue_domains(qpath, ["rl.invalid"], config=cfg, state_root=tmp_path, clock=clock)

    run1 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run1.deferred == 1
    assert run1.items[0].defer_reason == "server_429"
    assert run1.items[0].not_before == pytest.approx(clock.now + 240.0)
    assert run1.budget.effective_hourly_limit == 3

    # Still within Retry-After window -> 0 wire attempts.
    clock.advance(120.0)
    run2 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run2.wire_attempts_this_run == 0
    assert len(fetcher.calls) == 1

    # Past Retry-After window -> completes cleanly.
    clock.advance(125.0)
    run3 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run3.complete == 1
    assert run3.complete_empty == 1
    assert len(fetcher.calls) == 2


@pytest.mark.asyncio
async def test_timeout_and_truncated_pages_never_promote_partial_to_complete(tmp_path: Path) -> None:
    clock = _FakeClock()
    store, cache_get, cache_store = _make_memory_cache(clock=clock)
    fetcher = _ScriptedFetcher(
        {
            ("timeout.invalid", None): [PageOutcome(kind="timeout", error="read timeout")],
            ("trunc.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("50", ["ok.trunc.invalid"]),), last_id="50")
            ],
            ("trunc.invalid", "50"): [PageOutcome(kind="truncated", error="unexpected EOF")],
        }
    )
    qpath = tmp_path / "queue-failures.json"
    cfg = QueueConfig(
        max_failures_per_domain=2,
        budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=4, min_interval_s=0.0),
    )
    enqueue_domains(qpath, ["timeout.invalid", "trunc.invalid"], config=cfg, state_root=tmp_path, clock=clock)

    run1 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    by1 = {i.domain: i for i in run1.items}
    assert by1["timeout.invalid"].status == "deferred"
    assert by1["trunc.invalid"].status == "partial"
    assert by1["trunc.invalid"].defer_reason == "truncated_page"
    assert store["trunc.invalid"][0].complete is False

    # Advance past retry window and hit failure #2 -> both become terminal unavailable, never complete.
    clock.advance(3700.0)
    run2 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    by2 = {i.domain: i for i in run2.items}
    assert by2["timeout.invalid"].status == "unavailable"
    assert by2["trunc.invalid"].status == "unavailable"
    assert run2.complete == 0
    assert store["trunc.invalid"][0].complete is False


@pytest.mark.asyncio
async def test_cancel_and_restart_resumes_without_redoing_settled_entries(tmp_path: Path) -> None:
    clock = _FakeClock()
    _store, cache_get, cache_store = _make_memory_cache(clock=clock)
    fetcher = _ScriptedFetcher(
        {
            ("one.invalid", None): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
            ("two.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("1", ["x.two.invalid"]),), last_id="1")
            ],
            ("two.invalid", "1"): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
            ("three.invalid", None): [PageOutcome(kind="page", issuances=(), last_id=None, complete=True)],
        }
    )
    qpath = tmp_path / "queue-cancel.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=10, max_per_hour=4, min_interval_s=0.0))
    enqueue_domains(
        qpath, ["one.invalid", "two.invalid", "three.invalid"], config=cfg, state_root=tmp_path, clock=clock
    )

    events: list[QueueProgressEvent] = []
    # Stop cleanly right after 2 wire attempts (one.invalid complete + two.invalid page 1).
    run1 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher,
            max_requests=2,
            on_progress=events.append,
            state_root=tmp_path,
            clock=clock,
            cache_get=cache_get,
            cache_store=cache_store,
        ),
    )
    assert run1.stopped_by_operator is True
    assert run1.complete == 1
    assert run1.partial == 1
    assert run1.pending == 1
    assert len(events) == 2

    # Resume after restart: one.invalid must NOT be re-fetched; two.invalid resumes at cursor "1".
    run2 = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    assert run2.complete == 3
    assert run2.wire_attempts_this_run == 2
    assert fetcher.calls == [
        ("one.invalid", None),
        ("two.invalid", None),
        ("two.invalid", "1"),
        ("three.invalid", None),
    ]


def test_two_competing_processes_respect_shared_budget_ceiling(tmp_path: Path) -> None:
    """Spawn two real OS processes competing for one shared budget (limit=3)."""
    q1 = tmp_path / "queue-p1.json"
    q2 = tmp_path / "queue-p2.json"
    cfg = QueueConfig(budget_policy=BudgetPolicy(max_per_day=3, max_per_hour=3, min_interval_s=0.0))
    fixed_now = lambda: _BASE_EPOCH  # noqa: E731
    enqueue_domains(q1, [f"a{i}.invalid" for i in range(4)], config=cfg, state_root=tmp_path, clock=fixed_now)
    enqueue_domains(q2, [f"b{i}.invalid" for i in range(4)], config=cfg, state_root=tmp_path, clock=fixed_now)

    worker_code = """
import asyncio, json, sys
from pathlib import Path
from recon_tool.ct_queue import PageOutcome, QueueRunOptions, run_queue

qpath = Path(sys.argv[1])
root = Path(sys.argv[2])
fixed_now = float(sys.argv[3])

class FakeFetcher:
    def __init__(self):
        self.count = 0
    async def fetch_page(self, domain, after_cursor):
        self.count += 1
        await asyncio.sleep(0.01)
        return PageOutcome(kind="page", issuances=(), last_id=None, complete=True)

fetcher = FakeFetcher()
summary = asyncio.run(
    run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher,
            state_root=root,
            clock=lambda: fixed_now,
            cache_get=lambda _d, _t: None,
            cache_store=lambda _r: None,
        ),
    )
)
print(json.dumps({"wire": fetcher.count, "complete": summary.complete, "deferred": summary.deferred}))
"""
    p1 = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", worker_code, str(q1), str(tmp_path), str(_BASE_EPOCH)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", worker_code, str(q2), str(tmp_path), str(_BASE_EPOCH)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out1, err1 = p1.communicate(timeout=30)
    out2, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2

    r1 = json.loads(out1)
    r2 = json.loads(out2)
    assert r1["wire"] + r2["wire"] == 3
    assert r1["complete"] + r2["complete"] == 3
    budget = CTRequestBudget(policy=cfg.budget_policy, state_root=tmp_path, clock=fixed_now)
    snap = budget.snapshot(now=_BASE_EPOCH)
    assert snap.total_reserved == 3
    assert snap.daily_used == 3


def test_response_parser_and_cli_surface_show_deferred_status_and_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from recon_tool.ct_queue import parse_certspotter_response

    req = httpx.Request("GET", "https://api.certspotter.com/v1/issuances")
    r_429 = httpx.Response(429, headers={"Retry-After": "95"}, request=req)
    assert parse_certspotter_response(r_429, "a.invalid").retry_after_s == 95.0
    r_trunc = httpx.Response(200, content=b'[{"id": "1"', request=req)
    assert parse_certspotter_response(r_trunc, "a.invalid").kind == "truncated"
    r_noid = httpx.Response(200, json=[{"dns_names": ["a.invalid"]}], request=req)
    assert parse_certspotter_response(r_noid, "a.invalid").kind == "truncated"
    r_404 = httpx.Response(404, request=req)
    assert parse_certspotter_response(r_404, "a.invalid").kind == "terminal_error"

    monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
    domains_file = tmp_path / "domains.txt"
    domains_file.write_text("# comment\nalpha.invalid\nbeta.invalid\n", encoding="utf-8")

    runner = CliRunner()
    add_res = runner.invoke(
        app,
        ["ct-queue", "add", str(domains_file), "--queue", "demo", "--max-per-day", "5", "--json"],
    )
    assert add_res.exit_code == 0, add_res.output
    added = json.loads(add_res.output)
    assert added["counts"]["pending"] == 2
    assert added["budget"]["daily_limit"] == 5

    status_res = runner.invoke(app, ["ct-queue", "status", "--queue", "demo"])
    assert status_res.exit_code == 0, status_res.output
    assert "alpha.invalid" in status_res.output
    assert "provenance=none" in status_res.output

    qpath = resolve_queue_path("demo")
    assert inspect_queue(qpath).total == 2
    clear_res = runner.invoke(app, ["ct-queue", "clear", "--queue", "demo", "--json"])
    assert clear_res.exit_code == 0
    assert json.loads(clear_res.output)["removed"] is True
    assert clear_queue(qpath) is False


def test_budget_validation_daily_pacing_recovery_and_corrupt_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_per_day"):
        BudgetPolicy(max_per_day=0)
    with pytest.raises(ValueError, match="max_per_hour"):
        BudgetPolicy(max_per_hour=0)
    with pytest.raises(ValueError, match="min_interval_s"):
        BudgetPolicy(min_interval_s=-1.0)
    with pytest.raises(ValueError, match="Budget provider"):
        budget_scope_id("  ", "anonymous")

    elevated = BudgetPolicy(max_per_day=50, max_per_hour=10, min_interval_s=15.0, allow_higher_than_anonymous=True)
    assert elevated.max_per_day == 50

    clock = _FakeClock()
    budget = CTRequestBudget(
        policy=BudgetPolicy(max_per_day=2, max_per_hour=2, min_interval_s=30.0),
        state_root=tmp_path,
        clock=clock,
    )
    budget.state_path.parent.mkdir(parents=True, exist_ok=True)
    budget.state_path.write_text("{corrupt json", encoding="utf-8")
    r1 = budget.try_reserve()
    assert r1.granted is True

    # Immediate second request hits pacing_interval.
    r_pace = budget.try_reserve()
    assert r_pace.granted is False
    assert r_pace.reason == "pacing_interval"

    # Past pacing interval -> hits daily cap after second request.
    clock.advance(35.0)
    assert budget.try_reserve().granted is True
    clock.advance(35.0)
    r_day = budget.try_reserve()
    assert r_day.granted is False
    assert r_day.reason == "daily_budget_exhausted"

    # Trigger 429 throttle then verify hourly cap recovers after one quiet hour.
    budget.record_rate_limit(retry_after_s=None)
    assert budget.snapshot().effective_hourly_limit == 1
    clock.advance(3700.0)
    assert budget.snapshot().effective_hourly_limit == 2

    # Unsupported state version resets cleanly to defaults.
    budget.state_path.write_text(json.dumps({"version": 999}), encoding="utf-8")
    assert budget.snapshot().total_reserved == 0


@pytest.mark.asyncio
async def test_queue_config_validation_page_cap_and_cache_settle_while_blocked(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Queue provider"):
        QueueConfig(provider="")
    with pytest.raises(ValueError, match="freshness_ttl_s"):
        QueueConfig(freshness_ttl_s=0)
    with pytest.raises(ValueError, match="max_failures_per_domain"):
        QueueConfig(max_failures_per_domain=0)
    with pytest.raises(ValueError, match="max_pages_per_domain"):
        QueueConfig(max_pages_per_domain=0)
    with pytest.raises(ValueError, match="Queue name"):
        resolve_queue_path("bad name!")
    assert resolve_queue_path(str(tmp_path / "custom.json")).name == "custom.json"

    clock = _FakeClock()
    complete_entry = CTCacheEntry(
        subdomains=("ok.cached2.invalid",),
        cert_summary=None,
        provider_used="certspotter",
        cached_at="2026-12-15T00:00:00+00:00",
        age_days=1,
        complete=True,
    )
    _store, cache_get, cache_store = _make_memory_cache(
        {"cached2.invalid": (complete_entry, clock.now - 10.0)},
        clock=clock,
    )
    fetcher = _ScriptedFetcher(
        {
            ("capped.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("1", ["a.capped.invalid"]),), last_id="1")
            ],
            ("exhaust.invalid", None): [
                PageOutcome(kind="page", issuances=(_issuance("2", ["b.exhaust.invalid"]),), last_id="2")
            ],
        }
    )
    qpath = tmp_path / "qcap.json"
    cfg = QueueConfig(
        max_pages_per_domain=1,
        budget_policy=BudgetPolicy(max_per_day=1, max_per_hour=1, min_interval_s=0.0),
    )
    enqueue_domains(
        qpath,
        ["capped.invalid", "exhaust.invalid", "cached2.invalid"],
        config=cfg,
        state_root=tmp_path,
        clock=clock,
    )

    with pytest.raises(ValueError, match="max_requests"):
        await run_queue(qpath, options=QueueRunOptions(max_requests=0, fetcher=fetcher, state_root=tmp_path))

    summary = await run_queue(
        qpath,
        options=QueueRunOptions(
            fetcher=fetcher, state_root=tmp_path, clock=clock, cache_get=cache_get, cache_store=cache_store
        ),
    )
    by = {i.domain: i for i in summary.items}
    # Hit page cap -> remains partial, never promoted to complete.
    assert by["capped.invalid"].status == "partial"
    assert by["capped.invalid"].defer_reason == "local_page_cap_reached"
    # Budget exhausted for exhaust.invalid, yet cached2.invalid STILL settles from cache!
    assert by["exhaust.invalid"].status == "deferred"
    assert by["cached2.invalid"].status == "complete"
    assert by["cached2.invalid"].provenance == "ct_cache_complete"
    assert summary.settled_from_cache_this_run == 1


@pytest.mark.asyncio
async def test_live_fetcher_and_response_parser_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    req = httpx.Request("GET", "https://api.certspotter.com/v1/issuances")
    assert parse_certspotter_response(httpx.Response(503, request=req), "a.invalid").kind == "transient_error"
    assert (
        parse_certspotter_response(httpx.Response(200, json={"not": "list"}, request=req), "a.invalid").kind
        == "truncated"
    )
    assert (
        parse_certspotter_response(httpx.Response(200, json=["not-obj"], request=req), "a.invalid").kind == "truncated"
    )
    r_bad_ra = httpx.Response(429, headers={"Retry-After": "not-a-number"}, request=req)
    assert parse_certspotter_response(r_bad_ra, "a.invalid").retry_after_s is None

    responses: list[httpx.Response | Exception] = [
        httpx.Response(200, json=[{"id": "42", "dns_names": ["x.a.invalid"], "issuer": "Let's Encrypt"}], request=req),
        httpx.Response(200, json=[], request=req),
        httpx.ReadTimeout("timed out"),
        httpx.ConnectError("reset"),
    ]
    seen_params: list[dict[str, object] | None] = []

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def get(self, _url: str, *, params: dict[str, object] | None = None) -> httpx.Response:
            seen_params.append(params)
            nxt = responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

    def _make_client(**_kw: object) -> _FakeClient:
        return _FakeClient()

    monkeypatch.setattr("recon_tool.ct_queue.http_client", _make_client)
    fetcher = CertSpotterLivePageFetcher(timeout_s=2.0)

    o1 = await fetcher.fetch_page("a.invalid", None)
    assert o1.kind == "page"
    assert o1.last_id == "42"
    assert o1.complete is False
    o2 = await fetcher.fetch_page("a.invalid", "42")
    assert o2.kind == "page"
    assert o2.complete is True
    assert seen_params[1] is not None
    assert seen_params[1].get("after") == "42"
    assert (await fetcher.fetch_page("a.invalid", None)).kind == "timeout"
    assert (await fetcher.fetch_page("a.invalid", None)).kind == "transient_error"


def test_cli_ct_queue_run_stdin_errors_and_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
    runner = CliRunner()

    # Empty stdin rejected.
    empty_res = runner.invoke(app, ["ct-queue", "add", "-", "--queue", "cliq"], input="# only comments\n")
    assert empty_res.exit_code == EXIT_VALIDATION

    # Missing file -> EXIT_INTERNAL.
    missing_res = runner.invoke(app, ["ct-queue", "add", str(tmp_path / "nope.txt"), "--queue", "cliq"])
    assert missing_res.exit_code == EXIT_INTERNAL

    # Missing queue status/run -> EXIT_VALIDATION.
    assert runner.invoke(app, ["ct-queue", "status", "--queue", "missingq"]).exit_code == EXIT_VALIDATION
    assert runner.invoke(app, ["ct-queue", "run", "--queue", "missingq"]).exit_code == EXIT_VALIDATION

    # Admit via stdin.
    add_res = runner.invoke(app, ["ct-queue", "add", "-", "--queue", "cliq"], input="one.invalid\ntwo.invalid\n")
    assert add_res.exit_code == 0, add_res.output

    # Monkeypatch live fetcher to return complete empty for one.invalid and 429 for two.invalid.
    class _CliFakeFetcher:
        async def fetch_page(self, domain: str, _after: str | None) -> PageOutcome:
            if domain == "one.invalid":
                return PageOutcome(kind="page", issuances=(), last_id=None, complete=True)
            return PageOutcome(kind="rate_limited", retry_after_s=120.0, error="429")

    def _no_cache_get(_domain: str, _ttl: int = 0) -> CTCacheEntry | None:
        return None

    def _no_cache_store(_record: CTCacheRecord) -> None:
        return None

    monkeypatch.setattr("recon_tool.ct_queue.CertSpotterLivePageFetcher", _CliFakeFetcher)
    monkeypatch.setattr("recon_tool.ct_queue.ct_cache_get", _no_cache_get)
    monkeypatch.setattr("recon_tool.ct_queue.ct_cache_store", _no_cache_store)

    run_res = runner.invoke(app, ["ct-queue", "run", "--queue", "cliq", "--max-requests", "1"])
    assert run_res.exit_code == 0, run_res.output
    assert "complete (empty)" in run_res.output
    assert "Stopped" in run_res.output

    # Second run hits 429 on two.invalid and renders deferred status + next eligible.
    run2 = runner.invoke(app, ["ct-queue", "run", "--queue", "cliq", "--quiet"])
    assert run2.exit_code == 0, run2.output
    assert "Next eligible" in run2.output
    assert "defer=" in run2.output

    # KeyboardInterrupt during run cleanly inspects durable queue and exits 0.
    def _raise_kb(_qpath: Path, **_kw: object) -> object:
        raise KeyboardInterrupt

    monkeypatch.setattr("recon_tool.cli.ct_queue.run_queue", _raise_kb)
    kb_res = runner.invoke(app, ["ct-queue", "run", "--queue", "cliq"])
    assert kb_res.exit_code == 0, kb_res.output
    assert "Stopped by operator" in kb_res.output

    # Clear text output twice (removed, then absent).
    clr1 = runner.invoke(app, ["ct-queue", "clear", "--queue", "cliq"])
    assert clr1.exit_code == 0
    assert "Removed CT fallback queue" in clr1.output
    clr2 = runner.invoke(app, ["ct-queue", "clear", "--queue", "cliq"])
    assert clr2.exit_code == 0
    assert "No CT fallback queue" in clr2.output


def test_ct_queue_add_names_bad_line_and_missing_queue_gives_next_step(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #495: ct-queue add names the bad line; missing queue gives the create command."""
    monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
    runner = CliRunner()

    bad_file = tmp_path / "q.txt"
    bad_file.write_text("example.com\nexample.org\nEXAMPLE.com\nnot_a_domain\n\n", encoding="utf-8")
    res = runner.invoke(app, ["ct-queue", "add", str(bad_file), "--queue", "probe"])
    assert res.exit_code == EXIT_VALIDATION
    assert "Line 4:" in res.output
    assert "not_a_domain" in res.output
    assert "No domains were admitted." in res.output
    assert not (tmp_path / "ct-fallback" / "queue-probe.json").exists()

    # Blank and comment lines preserve true 1-based file line numbers.
    commented_file = tmp_path / "commented.txt"
    commented_file.write_text("# header\n\nexample.com\nnot_a_domain\n", encoding="utf-8")
    commented_res = runner.invoke(app, ["ct-queue", "add", str(commented_file), "--queue", "probe"])
    assert commented_res.exit_code == EXIT_VALIDATION
    assert "Line 4:" in commented_res.output
    assert "No domains were admitted." in commented_res.output

    # Stdin preserves 1-based line numbers too.
    stdin_res = runner.invoke(app, ["ct-queue", "add", "-", "--queue", "probe"], input="example.com\n\nnot_a_domain\n")
    assert stdin_res.exit_code == EXIT_VALIDATION
    assert "Line 3:" in stdin_res.output
    assert "No domains were admitted." in stdin_res.output

    # Direct Python admission also names the failing entry and notes all-or-nothing rejection.
    direct_path = tmp_path / "direct-queue.json"
    with pytest.raises(ValueError, match=r"Entry 2:.*not_a_domain.*No domains were admitted\."):
        enqueue_domains(direct_path, ["example.com", "not_a_domain"])
    assert not direct_path.exists()

    # Missing queue errors include the exact next command to run.
    status_res = runner.invoke(app, ["ct-queue", "status", "--queue", "probe"])
    assert status_res.exit_code == EXIT_VALIDATION
    assert "Queue not found:" in status_res.output
    assert "recon ct-queue add <file> --queue probe" in status_res.output

    run_res = runner.invoke(app, ["ct-queue", "run", "--queue", "probe"])
    assert run_res.exit_code == EXIT_VALIDATION
    assert "Queue not found:" in run_res.output
    assert "recon ct-queue add <file> --queue probe" in run_res.output

    default_status = runner.invoke(app, ["ct-queue", "status"])
    assert default_status.exit_code == EXIT_VALIDATION
    assert "recon ct-queue add <file>" in default_status.output
    assert "--queue default" not in default_status.output


@pytest.mark.asyncio
async def test_terminal_link_completes_queue_item_in_one_page_and_503_honors_retry_after(
    tmp_path: Path,
) -> None:
    req = httpx.Request("GET", "https://api.certspotter.com/v1/issuances")
    terminal_resp = httpx.Response(
        200,
        json=[
            {
                "id": "18605860762",
                "dns_names": ["api.onepage.invalid"],
                "issuer": {"friendly_name": "Let's Encrypt"},
                "not_before": "2026-12-01T00:00:00Z",
                "not_after": "2027-03-01T00:00:00Z",
            }
        ],
        headers={
            "Link": '<https://api.certspotter.com/issuances?after=18605860762>; rel="next"; results="false"',
        },
        request=req,
    )
    outage_resp = httpx.Response(
        503,
        headers={"Retry-After": "900"},
        json={"code": "service_outage", "message": "temporarily unavailable"},
        request=req,
    )

    terminal_outcome = parse_certspotter_response(terminal_resp, "onepage.invalid")
    assert terminal_outcome.kind == "page"
    assert terminal_outcome.complete is True
    assert len(terminal_outcome.issuances) == 1

    outage_outcome = parse_certspotter_response(outage_resp, "outage.invalid")
    assert outage_outcome.kind == "transient_error"
    assert outage_outcome.retry_after_s == 900.0
    assert outage_outcome.error == "CertSpotter returned HTTP 503 (service_outage)"

    qpath = tmp_path / "terminal-and-outage.json"
    clock = _FakeClock()

    enqueue_domains(qpath, ["onepage.invalid", "outage.invalid"], state_root=tmp_path, clock=clock)
    stored: dict[str, CTCacheRecord] = {}
    calls: list[str] = []

    class _LocalScriptedFetcher:
        async def fetch_page(self, domain: str, after_cursor: str | None) -> PageOutcome:
            assert after_cursor is None
            calls.append(domain)
            return terminal_outcome if domain == "onepage.invalid" else outage_outcome

    opts = QueueRunOptions(
        fetcher=_LocalScriptedFetcher(),
        state_root=tmp_path,
        clock=clock,
        cache_get=lambda _d, _ttl: None,
        cache_store=lambda rec: stored.__setitem__(rec.domain, rec),
    )
    await run_queue(qpath, options=opts)
    clock.advance(400.0)
    summary = await run_queue(qpath, options=opts)

    by = {item.domain: item for item in summary.items}
    assert calls == ["onepage.invalid", "outage.invalid"]
    assert by["onepage.invalid"].status == "complete"
    assert by["onepage.invalid"].pages_fetched == 1
    assert by["onepage.invalid"].subdomain_count == 1
    assert stored["onepage.invalid"].complete is True
    assert stored["onepage.invalid"].subdomains == ["api.onepage.invalid"]

    assert by["outage.invalid"].status == "deferred"
    assert by["outage.invalid"].last_error == "CertSpotter returned HTTP 503 (service_outage)"
    assert by["outage.invalid"].not_before is not None
    assert by["outage.invalid"].not_before >= clock.now + 900.0
