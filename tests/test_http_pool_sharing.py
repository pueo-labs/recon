"""Tests for SSRF-safe shared HTTP connection pooling across lookups and batches."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest

from recon_tool import http as http_mod
from recon_tool.cli.batch import batch
from recon_tool.http import http_client, shared_http_transport
from recon_tool.models import ConfidenceLevel, SourceResult, TenantInfo
from recon_tool.resolver import SourcePool, resolve_tenant
from recon_tool.sources.base import LookupSource


class _RecordingTransport(httpx.AsyncBaseTransport):
    """Test double that tracks construction, requests, headers, and close calls."""

    instances: ClassVar[list[_RecordingTransport]] = []

    def __init__(self) -> None:
        super().__init__()
        self.requests: list[httpx.Request] = []
        self.closed = 0
        self.next_status = 200
        self.response_headers: dict[str, str] = {}
        self.instances.append(self)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(
            status_code=self.next_status,
            headers=self.response_headers,
            content=b"ok",
            request=request,
        )

    async def aclose(self) -> None:
        self.closed += 1


@pytest.mark.asyncio
async def test_shared_http_transport_reuses_single_pool_and_closes_on_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecordingTransport.instances.clear()
    monkeypatch.setattr(http_mod, "_SSRFSafeTransport", _RecordingTransport)

    async with shared_http_transport() as outer:
        assert len(_RecordingTransport.instances) == 1
        transport = _RecordingTransport.instances[0]
        assert outer is transport

        async with http_client(timeout=2.5, retry_transient=True) as client_a:
            resp = await client_a.get("https://public-a.example/one")
            assert resp.status_code == 200
            assert client_a.timeout == httpx.Timeout(2.5)

        assert transport.closed == 0

        async with shared_http_transport() as nested:
            assert nested is outer
            assert len(_RecordingTransport.instances) == 1
            async with http_client(timeout=12.0, retry_transient=False) as client_b:
                resp = await client_b.get("https://public-b.example/two")
                assert resp.status_code == 200
                assert client_b.timeout == httpx.Timeout(12.0)

        assert transport.closed == 0
        assert len(transport.requests) == 2

    assert transport.closed == 1

    # Outside the shared scope, http_client creates and closes its own transport.
    async with http_client() as standalone:
        await standalone.get("https://standalone.example/three")

    assert len(_RecordingTransport.instances) == 2
    assert _RecordingTransport.instances[1].closed == 1


@pytest.mark.asyncio
async def test_shared_pool_isolates_cookies_and_retry_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecordingTransport.instances.clear()
    monkeypatch.setattr(http_mod, "_SSRFSafeTransport", _RecordingTransport)

    sleep_calls: list[float] = []

    async def _fast_sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr(http_mod.asyncio, "sleep", _fast_sleep)

    async with shared_http_transport():
        transport = _RecordingTransport.instances[0]
        transport.response_headers = {"Set-Cookie": "session=secret-token; Path=/"}

        async with http_client() as client_one:
            await client_one.get("https://shared-host.example/first")

        transport.response_headers = {}
        async with http_client() as client_two:
            await client_two.get("https://shared-host.example/second")

        assert "cookie" not in {k.lower() for k in transport.requests[1].headers}

        # Non-retrying caller gets 429 on first attempt; retrying caller retries.
        transport.next_status = 429
        before_no_retry = len(transport.requests)
        async with http_client(retry_transient=False) as ct_client:
            resp = await ct_client.get("https://ct.example/query")
            assert resp.status_code == 429
        assert len(transport.requests) - before_no_retry == 1
        assert sleep_calls == []

        before_retry = len(transport.requests)
        async with http_client(retry_transient=True) as retry_client:
            resp = await retry_client.get("https://id.example/query")
            assert resp.status_code == 429
        assert len(transport.requests) - before_retry == http_mod.MAX_RETRIES + 1
        assert len(sleep_calls) == http_mod.MAX_RETRIES


@pytest.mark.asyncio
async def test_shared_pool_rechecks_ssrf_and_dns_rebinding_per_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns_answers = ["93.184.216.34", "127.0.0.1"]
    observed_hosts: list[str] = []

    async def _fake_refusal(host: str) -> http_mod.DestinationRefusal | None:
        observed_hosts.append(host)
        ip = dns_answers.pop(0)
        if ip.startswith("127."):
            return http_mod.DestinationRefusal("private_address", host, ip)
        return None

    async def _fake_core_request(self: Any, request: httpx.Request) -> httpx.Response:
        del self
        return httpx.Response(200, content=b"public-ok", request=request)

    monkeypatch.setattr(http_mod, "_destination_refusal_async", _fake_refusal)
    monkeypatch.setattr(http_mod.CoreHTTPTransport, "handle_async_request", _fake_core_request)

    async with shared_http_transport():
        async with http_client(retry_transient=False) as c1:
            ok_resp = await c1.get("https://rebind.example/first")
            assert ok_resp.status_code == 200

        async with http_client(retry_transient=False) as c2:
            with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
                await c2.get("https://rebind.example/second")

    assert observed_hosts == ["rebind.example", "rebind.example"]


@pytest.mark.asyncio
async def test_shared_pool_resets_and_closes_on_exception_and_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecordingTransport.instances.clear()
    monkeypatch.setattr(http_mod, "_SSRFSafeTransport", _RecordingTransport)

    with pytest.raises(RuntimeError, match="boom"):
        async with shared_http_transport():
            raise RuntimeError("boom")

    assert len(_RecordingTransport.instances) == 1
    assert _RecordingTransport.instances[0].closed == 1

    async def _cancellable() -> None:
        async with shared_http_transport():
            await asyncio.sleep(60)

    task = asyncio.create_task(_cancellable())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert len(_RecordingTransport.instances) == 2
    assert _RecordingTransport.instances[1].closed == 1


class _StubHTTPSource(LookupSource):
    """Minimal LookupSource that opens http_client() once per lookup."""

    def __init__(self, source_name: str) -> None:
        self._name = source_name

    @property
    def name(self) -> str:
        return self._name

    async def lookup(self, domain: str, **kwargs: Any) -> SourceResult:
        async with http_client(kwargs.get("client"), retry_transient=False) as client:
            await client.get(f"https://{self._name}.example/{domain}")
        return SourceResult(source_name=self._name, detected_services=(self._name,), detected_slugs=(self._name,))


@pytest.mark.asyncio
async def test_single_resolve_tenant_shares_one_transport_across_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecordingTransport.instances.clear()
    monkeypatch.setattr(http_mod, "_SSRFSafeTransport", _RecordingTransport)

    pool = SourcePool([_StubHTTPSource("src-a"), _StubHTTPSource("src-b"), _StubHTTPSource("src-c")])
    info, results = await resolve_tenant("alpha.invalid", pool=pool, skip_ct=True)

    assert info.queried_domain == "alpha.invalid"
    assert len(results) == 3
    assert len(_RecordingTransport.instances) == 1
    assert len(_RecordingTransport.instances[0].requests) == 3
    assert _RecordingTransport.instances[0].closed == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("ndjson", [False, True])
async def test_batch_reuses_one_shared_transport_across_domains(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ndjson: bool,
) -> None:
    _RecordingTransport.instances.clear()
    monkeypatch.setattr(http_mod, "_SSRFSafeTransport", _RecordingTransport)

    domains_file = tmp_path / "domains.txt"
    domains_file.write_text("alpha.invalid\nbeta.invalid\ngamma.invalid\n", encoding="utf-8")

    async def _fake_resolve(domain: str, **_kwargs: Any) -> tuple[TenantInfo, list[SourceResult]]:
        async with http_client(retry_transient=False) as c1:
            await c1.get(f"https://id.example/{domain}")
        async with http_client(timeout=5.0, retry_transient=True) as c2:
            await c2.get(f"https://ct.example/{domain}")
        return (
            TenantInfo(
                tenant_id=None,
                display_name="",
                default_domain="",
                queried_domain=domain,
                confidence=ConfidenceLevel.LOW,
                sources=("dns",),
            ),
            [],
        )

    monkeypatch.setattr("recon_tool.resolver.resolve_tenant", _fake_resolve)

    await batch(
        str(domains_file),
        json_output=not ndjson,
        markdown=False,
        concurrency=2,
        timeout=30.0,
        ndjson=ndjson,
        summary=False,
    )

    assert len(_RecordingTransport.instances) == 1
    assert len(_RecordingTransport.instances[0].requests) == 6
    assert _RecordingTransport.instances[0].closed == 1
