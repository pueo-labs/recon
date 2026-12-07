# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportMissingParameterType=none, reportPrivateUsage=none, reportUnknownArgumentType=none
# pyright: reportUnknownMemberType=none, reportUnknownParameterType=none, reportUnknownVariableType=none
"""Tests for the CT pipeline resilience changes.

Covers:
  - Global CT-call semaphore caps process-wide concurrency.
  - CertSpotter rate-limited empty response raises (so dns.py marks
    the provider as degraded, instead of silently soft-failing).
  - The cert-intel orchestrator consults the CT cache BEFORE hitting
    live providers, so corpus re-runs serve fresh entries from disk.

These behaviors were added to address the 2026-05-27 finding that
99.9% of a 5241-domain corpus run had crt.sh marked degraded and
98%+ of records had CertSpotter return empty (rate-limit-as-empty)
without any degradation marker, leaving the cert / cluster / lexical
layers blind despite ``--ct`` being passed.
"""

from __future__ import annotations

import asyncio
import gc
import weakref
from datetime import UTC
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import recon_tool.rate_limit as rate_limit_module
from recon_tool.rate_limit import (
    AdaptiveRateLimiter,
    RateLimited,
    ct_rate_limiter_crtsh,
)
from recon_tool.sources.cert_providers import (
    _CT_GLOBAL_CONCURRENCY,
    CertSpotterProvider,
    _get_ct_semaphore,
    _parse_retry_after,
)


class TestGlobalCTSemaphore:
    @pytest.mark.asyncio
    async def test_semaphore_value_is_bounded(self) -> None:
        """The CT semaphore caps concurrent CT calls process-wide so
        batch concurrency cannot multiply rate-limit pressure."""
        sem = _get_ct_semaphore()
        # Acquire twice (should succeed because cap is 2)
        await sem.acquire()
        await sem.acquire()
        assert sem.locked(), (
            f"Semaphore should be exhausted after {_CT_GLOBAL_CONCURRENCY} acquires; got locked={sem.locked()}"
        )
        sem.release()
        sem.release()
        assert not sem.locked()

    @pytest.mark.asyncio
    async def test_semaphore_is_per_loop_singleton(self) -> None:
        """Two calls in the same loop return the same semaphore."""
        a = _get_ct_semaphore()
        b = _get_ct_semaphore()
        assert a is b


class TestCertSpotterRateLimitedRaises:
    @pytest.mark.asyncio
    async def test_429_with_no_pages_raises(self) -> None:
        """A 429 on the first page must raise so the orchestrator can
        mark CertSpotter as degraded. Without this fix, the provider
        returned ``([], None, None)`` and dns.py treated it as a soft
        success (no degradation marker on the result)."""
        provider = CertSpotterProvider()

        mock_resp_429 = MagicMock(spec=httpx.Response)
        mock_resp_429.status_code = 429
        mock_resp_429.headers = {}  # no Retry-After

        with (
            patch.object(provider, "_fetch_page", new=AsyncMock(return_value=mock_resp_429)),
            pytest.raises(httpx.HTTPError, match="rate-limited"),
        ):
            await provider.query("example.com")

    @pytest.mark.asyncio
    async def test_429_after_partial_pages_returns_partial(self) -> None:
        """When 429 fires AFTER at least one page succeeded, raise a partial
        rate-limit signal so the caller retains data and marks degraded."""
        from recon_tool.sources.cert_providers import CertProviderPartialRateLimit

        provider = CertSpotterProvider()

        # First page: valid issuance
        first_resp = MagicMock(spec=httpx.Response)
        first_resp.status_code = 200
        first_resp.json = MagicMock(
            return_value=[
                {
                    "id": "1",
                    "dns_names": ["app.example.com"],
                    "issuer": {"friendly_name": "Test CA"},
                    "not_before": "2025-01-01T00:00:00Z",
                    "not_after": "2026-01-01T00:00:00Z",
                }
            ]
        )

        # Second page: rate-limited (with empty headers - no Retry-After)
        second_resp = MagicMock(spec=httpx.Response)
        second_resp.status_code = 429
        second_resp.headers = {}

        with (
            patch.object(provider, "_fetch_page", new=AsyncMock(side_effect=[first_resp, second_resp])),
            pytest.raises(CertProviderPartialRateLimit) as exc_info,
        ):
            await provider.query("example.com")

        assert "app.example.com" in exc_info.value.subdomains, (
            "Expected partial data from page 1 to survive the page-2 rate limit; "
            f"got subdomains={exc_info.value.subdomains}"
        )
        assert exc_info.value.cert_summary is not None
        assert exc_info.value.provider_name == "certspotter"


class TestAdaptiveRateLimiter:
    @pytest.mark.asyncio
    async def test_first_request_does_not_wait(self) -> None:
        """A fresh limiter grants the first slot immediately."""
        import time

        lim = AdaptiveRateLimiter("t", min_interval_s=1.0, max_interval_s=60.0, persist=False)
        start = time.monotonic()
        await lim.acquire()
        assert time.monotonic() - start < 0.1, "first acquire should be immediate"

    @pytest.mark.asyncio
    async def test_max_wait_exceeded_raises(self) -> None:
        """A saturated limiter raises rather than blocking the run."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=600.0,
            max_interval_s=600.0,
            start_interval_s=600.0,
            max_wait_s=0.1,
            persist=False,
        )
        await lim.acquire()  # consume the first slot
        with pytest.raises(RateLimited):
            await lim.acquire()

    @pytest.mark.asyncio
    async def test_queued_acquire_rechecks_later_retry_after(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A waiter must honor a Retry-After received while it is asleep."""

        class Clock:
            now = 0.0

            def monotonic(self) -> float:
                return self.now

        clock = Clock()
        monkeypatch.setattr(
            rate_limit_module,
            "time",
            SimpleNamespace(monotonic=clock.monotonic),
        )
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=10.0,
            start_interval_s=1.0,
            max_wait_s=10.0,
            failure_threshold=99,
            persist=False,
        )
        first_sleep_started = asyncio.Event()
        resume_first_sleep = asyncio.Event()
        observed_sleeps: list[float] = []

        async def controlled_sleep(delay: float) -> None:
            observed_sleeps.append(delay)
            if len(observed_sleeps) == 1:
                first_sleep_started.set()
                await resume_first_sleep.wait()
            clock.now += delay

        monkeypatch.setattr(
            rate_limit_module,
            "asyncio",
            SimpleNamespace(sleep=controlled_sleep, timeout=asyncio.timeout),
        )

        await lim.acquire()
        waiter = asyncio.create_task(lim.acquire())
        await first_sleep_started.wait()
        lim.on_rate_limited(retry_after_s=5.0)
        resume_first_sleep.set()
        await waiter

        assert observed_sleeps == [1.0, 4.0]
        assert clock.now == 5.0

    @pytest.mark.asyncio
    async def test_queued_acquire_rechecks_breaker_after_sleep(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A breaker opened during a wait must prevent the queued request."""

        class Clock:
            now = 0.0

            def monotonic(self) -> float:
                return self.now

        clock = Clock()
        monkeypatch.setattr(
            rate_limit_module,
            "time",
            SimpleNamespace(monotonic=clock.monotonic),
        )
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=10.0,
            start_interval_s=1.0,
            max_wait_s=10.0,
            failure_threshold=1,
            persist=False,
        )
        sleep_started = asyncio.Event()
        resume_sleep = asyncio.Event()

        async def controlled_sleep(delay: float) -> None:
            sleep_started.set()
            await resume_sleep.wait()
            clock.now += delay

        monkeypatch.setattr(
            rate_limit_module,
            "asyncio",
            SimpleNamespace(sleep=controlled_sleep, timeout=asyncio.timeout),
        )

        await lim.acquire()
        waiter = asyncio.create_task(lim.acquire())
        await sleep_started.wait()
        lim.on_other_failure()
        resume_sleep.set()

        with pytest.raises(RateLimited, match="circuit breaker open"):
            await waiter
        assert lim.snapshot()["local_decline_count"] == 1

    @pytest.mark.asyncio
    async def test_new_acquire_observes_breaker_while_existing_waiter_sleeps(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A sleeping waiter must not hide an open breaker from new callers."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=10.0,
            start_interval_s=1.0,
            max_wait_s=10.0,
            failure_threshold=1,
            persist=False,
        )
        sleep_started = asyncio.Event()
        resume_sleep = asyncio.Event()

        async def controlled_sleep(_delay: float) -> None:
            sleep_started.set()
            await resume_sleep.wait()

        monkeypatch.setattr(rate_limit_module.asyncio, "sleep", controlled_sleep)

        await lim.acquire()
        existing_waiter = asyncio.create_task(lim.acquire())
        await sleep_started.wait()
        lim.on_other_failure()

        with pytest.raises(RateLimited, match="circuit breaker open"):
            await asyncio.wait_for(lim.acquire(), timeout=0.1)

        resume_sleep.set()
        with pytest.raises(RateLimited, match="circuit breaker open"):
            await existing_waiter
        assert lim.snapshot()["local_decline_count"] == 2

    @pytest.mark.asyncio
    async def test_exact_wait_budget_boundary_declines_without_sleep(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A slot at the deadline cannot complete within the wait budget."""

        class Clock:
            now = 0.0

            def monotonic(self) -> float:
                return self.now

        clock = Clock()
        sleep = AsyncMock()
        monkeypatch.setattr(rate_limit_module.time, "monotonic", clock.monotonic)
        monkeypatch.setattr(rate_limit_module.asyncio, "sleep", sleep)
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=1.0,
            start_interval_s=1.0,
            max_wait_s=1.0,
            failure_threshold=99,
            persist=False,
        )

        await lim.acquire()
        with pytest.raises(RateLimited, match="does not fit remaining wait budget"):
            await lim.acquire()
        sleep.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_zero_wait_budget_allows_only_an_immediately_available_slot(self) -> None:
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=1.0,
            start_interval_s=1.0,
            max_wait_s=0.0,
            failure_threshold=99,
            persist=False,
        )

        await lim.acquire()
        with pytest.raises(RateLimited, match="does not fit remaining wait budget"):
            await lim.acquire()

    @pytest.mark.asyncio
    async def test_later_backoff_cannot_extend_total_wait_budget(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Repeated state changes share the acquire call's original budget."""

        class Clock:
            now = 0.0

            def monotonic(self) -> float:
                return self.now

        clock = Clock()
        monkeypatch.setattr(
            rate_limit_module,
            "time",
            SimpleNamespace(monotonic=clock.monotonic),
        )
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=10.0,
            start_interval_s=1.0,
            max_wait_s=2.0,
            failure_threshold=99,
            persist=False,
        )
        first_sleep_started = asyncio.Event()
        resume_first_sleep = asyncio.Event()
        observed_sleeps: list[float] = []

        async def controlled_sleep(delay: float) -> None:
            observed_sleeps.append(delay)
            first_sleep_started.set()
            await resume_first_sleep.wait()
            clock.now += delay

        monkeypatch.setattr(
            rate_limit_module,
            "asyncio",
            SimpleNamespace(sleep=controlled_sleep, timeout=asyncio.timeout),
        )

        await lim.acquire()
        waiter = asyncio.create_task(lim.acquire())
        await first_sleep_started.wait()
        lim.on_rate_limited(retry_after_s=5.0)
        resume_first_sleep.set()

        with pytest.raises(RateLimited, match="does not fit remaining wait budget"):
            await waiter
        assert observed_sleeps == [1.0]
        assert lim.snapshot()["local_decline_count"] == 1

    @pytest.mark.asyncio
    async def test_on_rate_limited_increases_interval(self) -> None:
        """A 429 doubles the interval. Several in a row reach the cap."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=16.0,
            start_interval_s=1.0,
            failure_threshold=99,  # don't trip the breaker for this test
            persist=False,
        )
        snap0 = lim.snapshot()["interval_s"]
        lim.on_rate_limited()
        snap1 = lim.snapshot()["interval_s"]
        lim.on_rate_limited()
        snap2 = lim.snapshot()["interval_s"]
        assert snap1 == 2.0 * snap0
        assert snap2 == 2.0 * snap1

    @pytest.mark.asyncio
    async def test_retry_after_floors_the_interval(self) -> None:
        """Retry-After supplied to on_rate_limited is a hard floor."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=300.0,
            start_interval_s=2.0,
            failure_threshold=99,
            persist=False,
        )
        lim.on_rate_limited(retry_after_s=45.0)
        assert lim.snapshot()["interval_s"] == 45.0

    @pytest.mark.asyncio
    async def test_breaker_opens_after_consecutive_failures(self) -> None:
        """failure_threshold consecutive failures open the breaker."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=300.0,
            start_interval_s=1.0,
            failure_threshold=3,
            persist=False,
            cooldown_s=60.0,
        )
        lim.on_rate_limited()
        lim.on_rate_limited()
        assert not lim.snapshot()["breaker_open"]
        lim.on_rate_limited()
        assert lim.snapshot()["breaker_open"]
        # Acquire while open raises immediately.
        with pytest.raises(RateLimited, match="circuit breaker open"):
            await lim.acquire()

    @pytest.mark.asyncio
    async def test_success_resets_breaker(self) -> None:
        """A successful probe closes the breaker and resets cooldown."""
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=300.0,
            start_interval_s=1.0,
            failure_threshold=2,
            persist=False,
            cooldown_s=60.0,
        )
        lim.on_rate_limited()
        lim.on_rate_limited()
        assert lim.snapshot()["breaker_open"]
        lim.on_success()
        assert not lim.snapshot()["breaker_open"]
        assert lim.snapshot()["consecutive_failures"] == 0

    @pytest.mark.asyncio
    async def test_success_decreases_interval_toward_min(self) -> None:
        """Repeated successes ratchet the interval down toward min_interval.

        With success_decrease=0.9 and start=10.0, the interval halves
        roughly every seven successes. We do not require an exact
        clamp to min_interval here; we assert the floor never undershoots
        and the trend is monotonic-decreasing toward it.
        """
        lim = AdaptiveRateLimiter(
            "t",
            min_interval_s=1.0,
            max_interval_s=300.0,
            start_interval_s=10.0,
            persist=False,
        )
        prev = lim.snapshot()["interval_s"]
        for _ in range(30):
            lim.on_success()
            now = lim.snapshot()["interval_s"]
            assert now >= 1.0, f"interval undershot min_interval: {now}"
            assert now <= prev + 1e-9, f"interval went up after on_success: {prev} -> {now}"
            prev = now
        assert lim.snapshot()["interval_s"] == 1.0


class TestLimiterLoopOwnership:
    @pytest.mark.asyncio
    async def test_factory_is_singleton_within_one_loop(self) -> None:
        assert ct_rate_limiter_crtsh() is ct_rate_limiter_crtsh()

    def test_closed_loop_and_limiter_are_collectible(self) -> None:
        loop_refs: list[weakref.ReferenceType[asyncio.AbstractEventLoop]] = []
        limiter_refs: list[weakref.ReferenceType[AdaptiveRateLimiter]] = []

        async def build_limiter() -> AdaptiveRateLimiter:
            limiter = ct_rate_limiter_crtsh()
            await limiter.acquire()
            sleeping = asyncio.create_task(limiter.acquire())
            await asyncio.sleep(0)
            contending = asyncio.create_task(limiter.acquire())
            await asyncio.sleep(0)
            sleeping.cancel()
            contending.cancel()
            await asyncio.gather(sleeping, contending, return_exceptions=True)
            return limiter

        for _ in range(3):
            loop = asyncio.new_event_loop()
            try:
                limiter = loop.run_until_complete(build_limiter())
                loop_refs.append(weakref.ref(loop))
                limiter_refs.append(weakref.ref(limiter))
            finally:
                loop.close()
            del limiter
            del loop

        gc.collect()
        assert all(ref() is None for ref in loop_refs)
        assert all(ref() is None for ref in limiter_refs)

    @pytest.mark.asyncio
    async def test_crtsh_limiter_floor_avoids_429_under_five_per_minute_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from collections import deque

        from recon_tool import rate_limit

        limiter = ct_rate_limiter_crtsh()
        assert limiter.min_interval_s >= 12.0

        now = [1000.0]

        async def _advance(seconds: float) -> None:
            now[0] += seconds

        monkeypatch.setattr(rate_limit.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(rate_limit.asyncio, "sleep", _advance)
        test_limiter = AdaptiveRateLimiter(
            "crt.sh-window-test",
            min_interval_s=limiter.min_interval_s,
            max_interval_s=limiter.max_interval_s,
            start_interval_s=limiter.snapshot()["interval_s"],
            max_wait_s=60.0,
            failure_threshold=3,
            cooldown_s=60.0,
            persist=False,
        )
        accepted: deque[float] = deque()
        refused = 0
        for _ in range(60):
            await test_limiter.acquire()
            while accepted and now[0] - accepted[0] >= 60.0:
                accepted.popleft()
            if len(accepted) < 5:
                accepted.append(now[0])
                test_limiter.on_success()
            else:
                refused += 1
                test_limiter.on_rate_limited()
        assert refused == 0


class TestRetryAfterParsing:
    def test_numeric_seconds(self) -> None:
        from unittest.mock import MagicMock

        resp = MagicMock()
        resp.headers = {"retry-after": "12"}
        assert _parse_retry_after(resp) == 12.0

    def test_missing_header(self) -> None:
        from unittest.mock import MagicMock

        resp = MagicMock()
        resp.headers = {}
        assert _parse_retry_after(resp) is None

    def test_negative_value_ignored(self) -> None:
        from unittest.mock import MagicMock

        resp = MagicMock()
        resp.headers = {"retry-after": "-1"}
        assert _parse_retry_after(resp) is None

    def test_http_date_unparseable_returns_none(self) -> None:
        """HTTP-date form is not supported. Returning None means the
        caller falls back to the no-wait branch, which is acceptable
        because the rate limiter will pace the next call anyway."""
        from unittest.mock import MagicMock

        resp = MagicMock()
        resp.headers = {"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}
        assert _parse_retry_after(resp) is None


class TestAdaptiveRateLimiterPersistence:
    """Persistence carries breaker / interval state across process restarts.

    A fresh process should inherit "crt.sh tripped 10 minutes ago, still in
    cooldown" so the limiter does not burst on startup before learning. Stale
    state (older than `_PERSIST_MAX_AGE_SECONDS`) is ignored on load."""

    def test_state_round_trips(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
        lim = AdaptiveRateLimiter(
            "round-trip",
            min_interval_s=5.0,
            max_interval_s=300.0,
            start_interval_s=30.0,
            failure_threshold=3,
            cooldown_s=60.0,
        )
        # Drive it into a known state: 2 rate-limits (interval doubles
        # twice), no breaker yet.
        lim.on_rate_limited()
        lim.on_rate_limited()
        # Force a persist write.
        lim._persist_state(force=True)

        # Construct a fresh instance with the same name -> should
        # load the persisted state.
        lim2 = AdaptiveRateLimiter(
            "round-trip",
            min_interval_s=5.0,
            max_interval_s=300.0,
            start_interval_s=30.0,
            failure_threshold=3,
            cooldown_s=60.0,
        )
        snap = lim2.snapshot()
        assert snap["interval_s"] >= 60.0, f"expected inherited >= 60s, got {snap['interval_s']}"
        assert snap["consecutive_failures"] == 2

    def test_stale_state_is_ignored(self, tmp_path, monkeypatch) -> None:
        """A persisted file with `saved_at` > 24h ago should not be honored.

        Inheriting day-old punishment would punish operators returning the
        next morning for yesterday's burst, which is the wrong behavior."""
        import json as _json
        from datetime import datetime, timedelta

        monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
        state_dir = tmp_path / "rate-limit-state"
        state_dir.mkdir(parents=True, exist_ok=True)
        old = datetime.now(UTC) - timedelta(hours=48)
        (state_dir / "stale.json").write_text(
            _json.dumps(
                {
                    "_state_version": 1,
                    "name": "stale",
                    "saved_at": old.isoformat().replace("+00:00", "Z"),
                    "interval_s": 300.0,
                    "current_cooldown_s": 600.0,
                    "consecutive_failures": 5,
                    "breaker_open": True,
                    "breaker_remaining_s": 300.0,
                }
            ),
            encoding="utf-8",
        )
        lim = AdaptiveRateLimiter(
            "stale",
            min_interval_s=5.0,
            max_interval_s=300.0,
            start_interval_s=30.0,
        )
        snap = lim.snapshot()
        assert snap["interval_s"] == 30.0, "stale state should not override start_interval_s"
        assert snap["consecutive_failures"] == 0
        assert not snap["breaker_open"]

    def test_persist_can_be_disabled(self, tmp_path, monkeypatch) -> None:
        """`persist=False` keeps the limiter entirely in memory."""
        monkeypatch.setenv("RECON_CONFIG_DIR", str(tmp_path))
        lim = AdaptiveRateLimiter(
            "no-persist",
            min_interval_s=1.0,
            max_interval_s=300.0,
            persist=False,
        )
        lim.on_rate_limited()
        # No state file should appear on disk.
        path = tmp_path / "rate-limit-state" / "no-persist.json"
        assert not path.exists()


class TestCertIntelCacheFirst:
    @pytest.fixture(autouse=True)
    def _mock_crtsh(self):
        """Override the conftest.py autouse fixture that patches
        ``_detect_cert_intel`` to a noop. This test needs the real
        implementation to verify the cache-first short-circuit."""
        return

    @pytest.mark.asyncio
    async def test_fresh_cache_short_circuits_providers(self) -> None:
        """A populated CT cache entry should serve as the result without
        hitting either live provider. Corpus re-runs of size 5000+ have
        no business re-hitting crt.sh for apexes that were just fetched.
        """
        from datetime import datetime

        from recon_tool.ct_cache import CTCacheEntry
        from recon_tool.models import CertSummary
        from recon_tool.sources.dns import _detect_cert_intel, _DetectionCtx

        ctx = _DetectionCtx()
        cached = CTCacheEntry(
            subdomains=("api.example.com", "id.example.com"),
            cert_summary=CertSummary(
                cert_count=10,
                issuer_diversity=2,
                issuance_velocity=3,
                newest_cert_age_days=1,
                oldest_cert_age_days=90,
                top_issuers=("Let's Encrypt",),
                wildcard_sibling_clusters=(),
                deployment_bursts=(),
            ),
            provider_used="crt.sh",
            cached_at=datetime.now(UTC).isoformat(),
            age_days=2,
        )

        crtsh_query = AsyncMock()
        certspotter_query = AsyncMock()

        with (
            patch("recon_tool.ct_cache.ct_cache_get", return_value=cached),
            patch("recon_tool.sources.cert_providers.CrtshProvider.query", crtsh_query),
            patch("recon_tool.sources.cert_providers.CertSpotterProvider.query", certspotter_query),
        ):
            await _detect_cert_intel(ctx, "example.com")

        crtsh_query.assert_not_called()
        certspotter_query.assert_not_called()
        assert ctx.ct_provider_used == "crt.sh (cached)"
        assert ctx.ct_subdomain_count == 2
        assert "api.example.com" in ctx.related_domains
        # ct_attempt_outcome must reflect the cache hit so the
        # operator can tell this record was served from cache and the
        # absence of live CT data was intentional, not a degradation.
        assert ctx.ct_attempt_outcome == "cache_hit"

    @pytest.mark.asyncio
    async def test_summary_only_cache_short_circuits_providers(self) -> None:
        from datetime import datetime

        from recon_tool.ct_cache import CTCacheEntry
        from recon_tool.models import CertSummary
        from recon_tool.sources.dns import _detect_cert_intel, _DetectionCtx

        ctx = _DetectionCtx()
        summary = CertSummary(1, 1, 0, 1, 1, ("Issuer",))
        cached = CTCacheEntry(
            subdomains=(),
            cert_summary=summary,
            infrastructure_clusters=None,
            provider_used="crt.sh",
            cached_at=datetime.now(UTC).isoformat(),
            age_days=1,
        )
        crtsh_query = AsyncMock()
        certspotter_query = AsyncMock()

        with (
            patch("recon_tool.ct_cache.ct_cache_get", return_value=cached),
            patch("recon_tool.sources.cert_providers.CrtshProvider.query", crtsh_query),
            patch("recon_tool.sources.cert_providers.CertSpotterProvider.query", certspotter_query),
        ):
            await _detect_cert_intel(ctx, "example.com")

        crtsh_query.assert_not_called()
        certspotter_query.assert_not_called()
        assert ctx.cert_summary == summary
        assert ctx.ct_attempt_outcome == "cache_hit"
