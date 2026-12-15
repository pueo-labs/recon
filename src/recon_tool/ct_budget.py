"""Cross-process shared request budget for opt-in CT fallback batches.

Enforces conservative local ceilings before every transport attempt, including
continuation pages, failures, and concurrent processes. State is scoped by
provider and non-secret profile hash and persisted with owner-only permissions
under ``state_dir() / "ct-fallback"``.

SSLMate's $0 Small plan lists 10 full-domain requests per hour plus burst and
per-minute limits, while the unauthenticated CertSpotter API reference publishes
no numeric anonymous allowance and restricts anonymous use to personal or
evaluation purposes. Recon's defaults below are Recon's conservative local
anonymous policy, never an inferred provider allowance, and user settings may
only lower anonymous ceilings.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import sys
import tempfile
import time
from collections.abc import Callable, Generator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

from recon_tool.json_limits import is_json_object, load_bounded_json_file
from recon_tool.paths import state_dir

__all__ = [
    "ANONYMOUS_MAX_PER_DAY",
    "ANONYMOUS_MAX_PER_HOUR",
    "ANONYMOUS_MIN_INTERVAL_S",
    "BudgetPolicy",
    "BudgetReservation",
    "BudgetSnapshot",
    "CTRequestBudget",
    "budget_scope_id",
    "ct_fallback_state_dir",
    "exclusive_file_lock",
    "write_json_atomic",
]

# Conservative local defaults for unauthenticated CertSpotter traffic.
# User settings may lower these ceilings for anonymous runs, never raise them.
ANONYMOUS_MAX_PER_DAY = 10
ANONYMOUS_MAX_PER_HOUR = 4
ANONYMOUS_MIN_INTERVAL_S = 30.0

_STATE_VERSION = 1
_MAX_BUDGET_BYTES = 128 * 1024
_MAX_RETRY_AFTER_S = 24.0 * 3600.0
_LOCK_TIMEOUT_S = 15.0
_LOCK_POLL_S = 0.01
_FAILURE_BACKOFF_THRESHOLD = 3
_FAILURE_BACKOFF_S = 120.0
_MAX_BACKOFF_S = 3600.0


def ct_fallback_state_dir() -> Path:
    """Return the persistent local directory for opt-in CT fallback state."""
    return state_dir() / "ct-fallback"


def budget_scope_id(provider: str, profile: str = "anonymous") -> str:
    """Return a non-secret, filesystem-safe scope hash for provider + profile."""
    normalized_provider = provider.strip().lower()
    normalized_profile = profile.strip() or "anonymous"
    if not normalized_provider:
        raise ValueError("Budget provider must be non-empty")
    digest = hashlib.sha256(f"{normalized_provider}\0{normalized_profile}".encode()).hexdigest()
    return f"{normalized_provider}-{digest[:16]}"


def _next_utc_midnight_epoch(now: float) -> float:
    dt = datetime.fromtimestamp(now, tz=UTC)
    tomorrow = datetime(dt.year, dt.month, dt.day, tzinfo=UTC) + timedelta(days=1)
    return tomorrow.timestamp()


def _utc_day_start_epoch(now: float) -> float:
    dt = datetime.fromtimestamp(now, tz=UTC)
    return datetime(dt.year, dt.month, dt.day, tzinfo=UTC).timestamp()


@dataclass(frozen=True)
class BudgetPolicy:
    """Configured per-scope ceilings for CT fallback transport attempts."""

    max_per_day: int = ANONYMOUS_MAX_PER_DAY
    max_per_hour: int = ANONYMOUS_MAX_PER_HOUR
    min_interval_s: float = ANONYMOUS_MIN_INTERVAL_S
    allow_higher_than_anonymous: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.max_per_day, bool) or self.max_per_day < 1:
            raise ValueError("max_per_day must be a positive integer")
        if isinstance(self.max_per_hour, bool) or self.max_per_hour < 1:
            raise ValueError("max_per_hour must be a positive integer")
        if not math.isfinite(self.min_interval_s) or self.min_interval_s < 0.0:
            raise ValueError("min_interval_s must be finite and non-negative")
        if not self.allow_higher_than_anonymous:
            if self.max_per_day > ANONYMOUS_MAX_PER_DAY:
                msg = f"Anonymous max_per_day cannot exceed conservative ceiling {ANONYMOUS_MAX_PER_DAY}"
                raise ValueError(msg)
            if self.max_per_hour > ANONYMOUS_MAX_PER_HOUR:
                msg = f"Anonymous max_per_hour cannot exceed conservative ceiling {ANONYMOUS_MAX_PER_HOUR}"
                raise ValueError(msg)


@dataclass(frozen=True)
class BudgetReservation:
    """Decision returned before a single CT transport attempt."""

    granted: bool
    reason: str
    deferred_until: float | None = None
    daily_used: int = 0
    hourly_used: int = 0
    effective_hourly_limit: int = 0


@dataclass(frozen=True)
class BudgetSnapshot:
    """Read-only view of shared budget accounting for status reporting."""

    scope: str
    provider: str
    daily_used: int
    daily_limit: int
    hourly_used: int
    effective_hourly_limit: int
    next_eligible_at: float | None
    backoff_until: float | None
    consecutive_failures: int
    total_reserved: int


def _ensure_owner_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path) -> Generator[None, None, None]:
    """Acquire an OS-level exclusive lock across processes (Windows and POSIX)."""
    _ensure_owner_dir(lock_path.parent)
    no_follow = int(getattr(os, "O_NOFOLLOW", 0))
    flags = os.O_CREAT | os.O_RDWR | no_follow
    fd = os.open(lock_path, flags, 0o600)
    try:
        _lock_fd(fd)
        try:
            yield
        finally:
            _unlock_fd(fd)
    finally:
        os.close(fd)


def _lock_fd(fd: int) -> None:
    deadline = time.monotonic() + _LOCK_TIMEOUT_S
    if sys.platform == "win32":
        import msvcrt

        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for CT budget lock") from None
                time.sleep(_LOCK_POLL_S)
    else:
        import fcntl

        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for CT budget lock") from None
                time.sleep(_LOCK_POLL_S)


def _unlock_fd(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)


def write_json_atomic(path: Path, payload: dict[str, object]) -> None:
    _ensure_owner_dir(path.parent)
    encoded = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
        os.replace(tmp_path, path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


@dataclass
class _BudgetState:
    request_timestamps: list[float]
    next_eligible_at: float
    backoff_until: float
    effective_hourly_cap: int
    throttled_at: float
    consecutive_failures: int
    total_reserved: int


def _default_state(policy: BudgetPolicy) -> _BudgetState:
    return _BudgetState(
        request_timestamps=[],
        next_eligible_at=0.0,
        backoff_until=0.0,
        effective_hourly_cap=policy.max_per_hour,
        throttled_at=0.0,
        consecutive_failures=0,
        total_reserved=0,
    )


def _parse_float(raw: object, default: float = 0.0) -> float:
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        return default
    val = float(raw)
    return val if math.isfinite(val) and val >= 0.0 else default


def _parse_int(raw: object, default: int = 0) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return default
    return raw


def _load_state(path: Path, policy: BudgetPolicy) -> _BudgetState:
    if not path.exists():
        return _default_state(policy)
    try:
        raw, _stat, _age = load_bounded_json_file(path, maximum_bytes=_MAX_BUDGET_BYTES)
    except (OSError, ValueError, json.JSONDecodeError, RecursionError):
        return _default_state(policy)
    if not is_json_object(raw) or raw.get("version") != _STATE_VERSION:
        return _default_state(policy)
    raw_ts = raw.get("request_timestamps")
    timestamps: list[float] = []
    if isinstance(raw_ts, list):
        for item in cast("list[object]", raw_ts):
            if not isinstance(item, bool) and isinstance(item, int | float):
                val = float(item)
                if math.isfinite(val) and val >= 0.0:
                    timestamps.append(val)
    cap = _parse_int(raw.get("effective_hourly_cap"), policy.max_per_hour)
    clamped_cap = max(1, min(cap, policy.max_per_hour))
    return _BudgetState(
        request_timestamps=timestamps,
        next_eligible_at=_parse_float(raw.get("next_eligible_at")),
        backoff_until=_parse_float(raw.get("backoff_until")),
        effective_hourly_cap=clamped_cap,
        throttled_at=_parse_float(raw.get("throttled_at")),
        consecutive_failures=_parse_int(raw.get("consecutive_failures")),
        total_reserved=_parse_int(raw.get("total_reserved")),
    )


def _serialize_state(scope: str, provider: str, state: _BudgetState) -> dict[str, object]:
    return {
        "version": _STATE_VERSION,
        "scope": scope,
        "provider": provider,
        "request_timestamps": state.request_timestamps,
        "next_eligible_at": state.next_eligible_at,
        "backoff_until": state.backoff_until,
        "effective_hourly_cap": state.effective_hourly_cap,
        "throttled_at": state.throttled_at,
        "consecutive_failures": state.consecutive_failures,
        "total_reserved": state.total_reserved,
    }


def _prune_and_count(state: _BudgetState, policy: BudgetPolicy, now: float) -> tuple[list[float], list[float], int]:
    day_start = _utc_day_start_epoch(now)
    hour_start = now - 3600.0
    cutoff = min(day_start, hour_start)
    # Keep timestamps within the active UTC day or trailing hour; drop stale ones.
    kept = sorted(ts for ts in state.request_timestamps if cutoff <= ts <= now + 60.0)
    state.request_timestamps = kept
    daily = [ts for ts in kept if ts >= day_start]
    hourly = [ts for ts in kept if ts >= hour_start]
    # Restore throttled hourly cap after one quiet hour without 429s.
    if state.throttled_at > 0.0 and now - state.throttled_at >= 3600.0:
        state.effective_hourly_cap = policy.max_per_hour
        state.throttled_at = 0.0
    effective_hour = max(1, min(policy.max_per_hour, state.effective_hourly_cap))
    return daily, hourly, effective_hour


class CTRequestBudget:
    """Durable, cross-process shared request budget scoped by provider and profile."""

    def __init__(
        self,
        *,
        provider: str = "certspotter",
        profile: str = "anonymous",
        policy: BudgetPolicy | None = None,
        state_root: Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.provider = provider.strip().lower()
        self.scope = budget_scope_id(self.provider, profile)
        self.policy = policy or BudgetPolicy()
        self._root = state_root if state_root is not None else ct_fallback_state_dir()
        self._state_path = self._root / f"budget-{self.scope}.json"
        self._lock_path = self._root / f"budget-{self.scope}.lock"
        self._clock = clock or time.time

    @property
    def state_path(self) -> Path:
        return self._state_path

    def try_reserve(self, now: float | None = None) -> BudgetReservation:
        """Reserve one transport slot atomically before sending any request."""
        ts = self._clock() if now is None else now
        with exclusive_file_lock(self._lock_path):
            state = _load_state(self._state_path, self.policy)
            daily, hourly, eff_hour = _prune_and_count(state, self.policy, ts)
            denied = self._check_denial(state, daily, hourly, eff_hour, ts)
            if denied is not None:
                return denied
            state.request_timestamps.append(ts)
            state.next_eligible_at = max(state.next_eligible_at, ts + self.policy.min_interval_s)
            state.total_reserved += 1
            write_json_atomic(self._state_path, _serialize_state(self.scope, self.provider, state))
            return BudgetReservation(
                granted=True,
                reason="granted",
                deferred_until=None,
                daily_used=len(daily) + 1,
                hourly_used=len(hourly) + 1,
                effective_hourly_limit=eff_hour,
            )

    def _check_denial(
        self,
        state: _BudgetState,
        daily: list[float],
        hourly: list[float],
        eff_hour: int,
        now: float,
    ) -> BudgetReservation | None:
        if state.backoff_until > now:
            return BudgetReservation(
                granted=False,
                reason="server_backoff",
                deferred_until=state.backoff_until,
                daily_used=len(daily),
                hourly_used=len(hourly),
                effective_hourly_limit=eff_hour,
            )
        if len(daily) >= self.policy.max_per_day:
            return BudgetReservation(
                granted=False,
                reason="daily_budget_exhausted",
                deferred_until=_next_utc_midnight_epoch(now),
                daily_used=len(daily),
                hourly_used=len(hourly),
                effective_hourly_limit=eff_hour,
            )
        if len(hourly) >= eff_hour:
            return BudgetReservation(
                granted=False,
                reason="hourly_budget_exhausted",
                deferred_until=hourly[0] + 3600.0,
                daily_used=len(daily),
                hourly_used=len(hourly),
                effective_hourly_limit=eff_hour,
            )
        if state.next_eligible_at > now:
            return BudgetReservation(
                granted=False,
                reason="pacing_interval",
                deferred_until=state.next_eligible_at,
                daily_used=len(daily),
                hourly_used=len(hourly),
                effective_hourly_limit=eff_hour,
            )
        return None

    def record_rate_limit(self, *, retry_after_s: float | None = None, now: float | None = None) -> float:
        """Record an HTTP 429, honor valid Retry-After, and reduce allowance."""
        ts = self._clock() if now is None else now
        with exclusive_file_lock(self._lock_path):
            state = _load_state(self._state_path, self.policy)
            _prune_and_count(state, self.policy, ts)
            state.consecutive_failures += 1
            state.effective_hourly_cap = max(1, min(self.policy.max_per_hour, state.effective_hourly_cap - 1))
            state.throttled_at = ts
            exp_backoff = min(
                _MAX_BACKOFF_S, max(self.policy.min_interval_s, 60.0) * (2 ** (state.consecutive_failures - 1))
            )
            wait_s = exp_backoff
            if retry_after_s is not None and math.isfinite(retry_after_s) and retry_after_s > 0.0:
                wait_s = max(wait_s, min(retry_after_s, _MAX_RETRY_AFTER_S))
            deferred_until = max(state.backoff_until, ts + wait_s)
            state.backoff_until = deferred_until
            state.next_eligible_at = max(state.next_eligible_at, deferred_until)
            write_json_atomic(self._state_path, _serialize_state(self.scope, self.provider, state))
            return deferred_until

    def record_transport_failure(self, *, now: float | None = None) -> float:
        """Record a non-429 failure; consumed request budget is never refunded."""
        ts = self._clock() if now is None else now
        with exclusive_file_lock(self._lock_path):
            state = _load_state(self._state_path, self.policy)
            _prune_and_count(state, self.policy, ts)
            state.consecutive_failures += 1
            deferred_until = ts + self.policy.min_interval_s
            if state.consecutive_failures >= _FAILURE_BACKOFF_THRESHOLD:
                factor = 2 ** (state.consecutive_failures - _FAILURE_BACKOFF_THRESHOLD)
                wait_s = min(_MAX_BACKOFF_S, _FAILURE_BACKOFF_S * factor)
                deferred_until = max(state.backoff_until, ts + wait_s)
                state.backoff_until = deferred_until
                state.next_eligible_at = max(state.next_eligible_at, deferred_until)
            write_json_atomic(self._state_path, _serialize_state(self.scope, self.provider, state))
            return deferred_until

    def record_success(self, *, now: float | None = None) -> None:
        """Reset consecutive failure streak on a valid provider page."""
        ts = self._clock() if now is None else now
        with exclusive_file_lock(self._lock_path):
            state = _load_state(self._state_path, self.policy)
            _prune_and_count(state, self.policy, ts)
            state.consecutive_failures = 0
            state.backoff_until = 0.0
            write_json_atomic(self._state_path, _serialize_state(self.scope, self.provider, state))

    def snapshot(self, now: float | None = None) -> BudgetSnapshot:
        """Return current shared budget accounting without mutating state."""
        ts = self._clock() if now is None else now
        with exclusive_file_lock(self._lock_path):
            state = _load_state(self._state_path, self.policy)
            daily, hourly, eff_hour = _prune_and_count(state, self.policy, ts)
            return BudgetSnapshot(
                scope=self.scope,
                provider=self.provider,
                daily_used=len(daily),
                daily_limit=self.policy.max_per_day,
                hourly_used=len(hourly),
                effective_hourly_limit=eff_hour,
                next_eligible_at=state.next_eligible_at if state.next_eligible_at > ts else None,
                backoff_until=state.backoff_until if state.backoff_until > ts else None,
                consecutive_failures=state.consecutive_failures,
                total_reserved=state.total_reserved,
            )
