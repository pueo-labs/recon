"""Security-hardening regression suite for v2.34.1."""

from __future__ import annotations

import importlib
import io
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from recon_tool.capsule import CollectionContext, build_capsule
from recon_tool.chain import ChainOptions, resolve_chain
from recon_tool.cli import app as cli_app
from recon_tool.exit_codes import EXIT_VALIDATION
from recon_tool.formatter.panel import render_sources_detail
from recon_tool.formatter.serialize import format_tenant_csv_row
from recon_tool.history import delete_run, get_run, import_capsule, prune_history
from recon_tool.mcp_client.sdk_compat import ToolError
from recon_tool.models import ConfidenceLevel, EvidenceRecord, SourceResult, TenantInfo
from recon_tool.resolver import SourcePool
from recon_tool.server import introspection
from recon_tool.sources import dns_base, dns_email
from recon_tool.sources.base import LookupSource
from recon_tool.sources.cert_providers import CrtshProvider
from recon_tool.sources.dns_base import DetectionCtx
from recon_tool.sources.google import GoogleSource
from recon_tool.sources.google_identity import GoogleIdentitySource
from recon_tool.sources.oidc import OIDCSource
from recon_tool.sources.userrealm import UserRealmSource


class _ChainStubSource(LookupSource):
    """Stub source feeding synthetic related_domains into resolve_chain."""

    def __init__(self, mapping: dict[str, SourceResult]) -> None:
        self._mapping = mapping

    @property
    def name(self) -> str:
        return "dns_records"

    async def lookup(self, domain: str, **_kwargs: Any) -> SourceResult:
        return self._mapping.get(domain, SourceResult(source_name="dns_records"))


@pytest.mark.asyncio
async def test_exchange_dkim_rejects_malicious_onmicrosoft_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B1: Malicious CNAME targets are never promoted into related_domains."""

    async def fake_safe_resolve(qname: str, _rdtype: str, **_kwargs: Any) -> list[str]:
        if qname.startswith("selector1._domainkey."):
            return [
                "selector1._domainkey.evil?foo=1.onmicrosoft.com",
                "selector1._domainkey.evil#frag.onmicrosoft.com",
                "selector1._domainkey.evil_bad.onmicrosoft.com",
            ]
        if qname.startswith("selector2._domainkey."):
            return ["selector2._domainkey.synthetic-tenant.onmicrosoft.com"]
        return []

    monkeypatch.setattr(dns_base, "safe_resolve", fake_safe_resolve)
    ctx = DetectionCtx()
    await dns_email.detect_dkim(ctx, "alpha.invalid")
    assert ctx.related_domains == {"synthetic-tenant.onmicrosoft.com"}


@pytest.mark.asyncio
async def test_resolve_chain_skips_invalid_related_domains() -> None:
    """B1: Chain resolver rejects malformed related_domains before queueing them."""
    seen: list[str] = []

    class _RecordingSource(_ChainStubSource):
        async def lookup(self, domain: str, **_kwargs: Any) -> SourceResult:
            seen.append(domain)
            return await super().lookup(domain)

    root_res = SourceResult(
        source_name="dns_records",
        related_domains=(
            "evil.invalid?output=json&extra=1",
            "user@evil.invalid",
            "valid-rel.invalid",
        ),
        detected_services=("DMARC",),
        detected_slugs=("dmarc",),
    )
    rel_res = SourceResult(
        source_name="dns_records",
        detected_services=("Slack",),
        detected_slugs=("slack",),
    )
    pool = SourcePool([_RecordingSource({"root.invalid": root_res, "valid-rel.invalid": rel_res})])
    report = await resolve_chain("root.invalid", options=ChainOptions(depth=1, pool=pool))
    assert seen == ["root.invalid", "valid-rel.invalid"]
    assert [r.domain for r in report.results] == ["root.invalid", "valid-rel.invalid"]


@pytest.mark.asyncio
async def test_crtsh_provider_uses_encoded_query_params(monkeypatch: pytest.MonkeyPatch) -> None:
    """B1: CrtshProvider passes q via httpx params rather than raw URL string interpolation."""
    captured_urls: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_urls.append(request.url)
        return httpx.Response(200, json=[])

    class _FakeLimiter:
        async def acquire(self) -> None:
            return None

        def on_success(self) -> None:
            return None

        def on_rate_limited(self, **_kwargs: Any) -> None:
            return None

        def on_other_failure(self) -> None:
            return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr("recon_tool.sources.cert_providers.ct_rate_limiter_crtsh", _FakeLimiter)

    class _ClientCtx:
        async def __aenter__(self) -> httpx.AsyncClient:
            return client

        async def __aexit__(self, *_exc: object) -> None:
            await client.aclose()

    def _fake_http_client(**_kwargs: Any) -> _ClientCtx:
        return _ClientCtx()

    monkeypatch.setattr("recon_tool.sources.cert_providers.http_client", _fake_http_client)
    provider = CrtshProvider()
    subdomains, summary, _clusters = await provider.query("alpha.invalid&injected=1")
    assert subdomains == []
    assert summary is None
    assert len(captured_urls) == 1
    assert captured_urls[0].params["q"] == "%.alpha.invalid&injected=1"
    assert captured_urls[0].params["output"] == "json"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_domain",
    [
        "alpha.invalid?x=1",
        "alpha.invalid#frag",
        "user@alpha.invalid",
        "alpha.invalid:443",
        "alpha invalid",
        "alpha.invalid\x00",
    ],
)
async def test_source_direct_callers_reject_url_delimiters_and_whitespace(
    bad_domain: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B1: Direct lookup sources reject unsafe URL delimiters, whitespace, and control characters."""
    oidc_res = await OIDCSource().lookup(bad_domain)
    user_res = await UserRealmSource().lookup(bad_domain)
    g_id_res = await GoogleIdentitySource().lookup(bad_domain)
    gws_res = await GoogleSource().lookup(bad_domain, active_probes=True)
    for res in (oidc_res, user_res, g_id_res, gws_res):
        assert res.error is not None
        assert "Invalid domain format" in res.error

    async def fake_safe_resolve(qname: str, _rdtype: str, **_kwargs: Any) -> list[str]:
        if qname.startswith("_mta-sts."):
            return ["v=STSv1; id=20261223"]
        return []

    def forbid_http_client(**_kwargs: Any) -> object:
        raise AssertionError("MTA-STS policy fetch must not run for unsafe domain")

    monkeypatch.setattr(dns_base, "safe_resolve", fake_safe_resolve)
    monkeypatch.setattr(dns_email, "_http_client", forbid_http_client)
    ctx = DetectionCtx()
    await dns_email.detect_email_security(ctx, bad_domain)
    assert ctx.mta_sts_mode is None


@pytest.mark.asyncio
async def test_oidc_and_userrealm_handle_json_recursion_error() -> None:
    """B1: Deeply nested JSON triggering RecursionError degrades cleanly to source unavailability."""

    class _RecursiveResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> object:
            raise RecursionError("max recursion depth exceeded")

    class _FakeClient:
        async def get(self, *_args: Any, **_kwargs: Any) -> _RecursiveResponse:
            return _RecursiveResponse()

        async def post(self, *_args: Any, **_kwargs: Any) -> _RecursiveResponse:
            raise httpx.HTTPError("skip autodiscover")

    client = _FakeClient()
    oidc_res = await OIDCSource().lookup("alpha.invalid", client=client)
    assert oidc_res.source_unavailable is True
    assert oidc_res.error is not None

    user_res = await UserRealmSource().lookup("alpha.invalid", client=client)
    assert "identity:user_realm" in user_res.degraded_sources


def test_render_sources_detail_neutralizes_rich_markup_and_osc8_links() -> None:
    """B2: Untrusted source_name, region, and details cannot inject Rich markup or OSC 8 hyperlinks."""
    payload = "[link=https://evil.invalid]click[/link][bold red]alert[/bold red]"
    table = render_sources_detail(
        [
            SourceResult(
                source_name="custom[link=https://evil.invalid]src[/link]",
                tenant_id=None,
                region=payload,
                error=f"bad {payload}",
                source_unavailable=True,
            )
        ]
    )
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=True, color_system="truecolor", width=300, legacy_windows=False)
    console.print(table)
    rendered = buf.getvalue()
    assert "\x1b]8;" not in rendered
    assert "\x1b[1;31m" not in rendered
    assert "[link=https://evil.invalid]" in rendered
    assert "[bold red]alert[/bold red]" in rendered


@pytest.mark.asyncio
async def test_google_cse_probe_disables_redirects_and_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    """B3: Direct CSE probe requests with follow_redirects=False and retry_transient=False."""
    recorded: dict[str, Any] = {}

    class _FakeResp:
        status_code = 302
        headers: ClassVar[dict[str, str]] = {"location": "http://169.254.169.254/latest/meta-data/"}

        def json(self) -> object:
            return {}

    class _FakeClient:
        async def get(self, url: str, **kwargs: Any) -> _FakeResp:
            recorded["url"] = url
            recorded["get_kwargs"] = kwargs
            return _FakeResp()

    class _Ctx:
        def __init__(self, *_args: Any, **kwargs: Any) -> None:
            recorded["client_kwargs"] = kwargs

        async def __aenter__(self) -> _FakeClient:
            return _FakeClient()

        async def __aexit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr("recon_tool.sources.google.http_client", _Ctx)
    result = await GoogleSource().lookup("alpha.invalid", active_probes=True)
    assert result.error is not None
    assert recorded["client_kwargs"]["retry_transient"] is False
    assert recorded["get_kwargs"]["follow_redirects"] is False


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("\ufeff=CMD('calc')", "'\ufeff=CMD('calc')"),
        ("\u00a0+1+1", "'\u00a0+1+1"),
        ("\u200b@SUM(1,1)", "'\u200b@SUM(1,1)"),
        ("\u3000-2*3", "'\u3000-2*3"),
        ("  Safe Synthetic Corp", "  Safe Synthetic Corp"),
    ],
)
def test_csv_safe_neutralizes_unicode_whitespace_and_bom_formula_prefixes(raw_name: str, expected: str) -> None:
    """B4: CSV neutralization strips leading Unicode whitespace and Cf format characters before prefix check."""
    info = TenantInfo(
        tenant_id=None,
        display_name=raw_name,
        default_domain="alpha.invalid",
        queried_domain="alpha.invalid",
        confidence=ConfidenceLevel.LOW,
    )
    row = format_tenant_csv_row(info)
    assert row["display_name"] == expected


def test_history_ro_mode_blocks_writes_while_delete_and_prune_succeed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B5: Read-only SQLite opener rejects writes, while delete_run and prune_history use RW and succeed."""
    store = tmp_path / "sec-hist"
    dt1 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    dt2 = datetime(2026, 12, 10, 10, 0, tzinfo=UTC)
    info = TenantInfo(None, "History Sec", "histsec.invalid", "histsec.invalid", sources=("dns_records",))
    res = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="reject",
            raw_dns_records=(("DMARC", "v=DMARC1; p=reject"),),
        )
    ]
    r1 = import_capsule(build_capsule(info, res, CollectionContext(dt1, dt1, False, False, 30.0)), store_dir=store)
    info2 = replace(info, display_name="History Sec Two", dmarc_policy="quarantine")
    res2 = [
        SourceResult(
            source_name="dns_records",
            dmarc_policy="quarantine",
            raw_dns_records=(("DMARC", "v=DMARC1; p=quarantine"),),
        )
    ]
    r2 = import_capsule(build_capsule(info2, res2, CollectionContext(dt2, dt2, False, False, 30.0)), store_dir=store)

    observed_connects: list[tuple[str, bool]] = []
    real_connect = sqlite3.connect

    def spy_connect(target: str, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        uri = bool(kwargs.get("uri", False))
        observed_connects.append((target, uri))
        conn = real_connect(target, *args, **kwargs)
        if uri:
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                conn.execute("DELETE FROM runs")
        return conn

    with monkeypatch.context() as mp:
        mp.setattr(sqlite3, "connect", spy_connect)
        assert get_run(store, r1.run_id).summary.run_id == r1.run_id

    assert any(uri and target.endswith("?mode=ro") for target, uri in observed_connects)
    assert delete_run(store, r1.run_id).deleted is True
    pruned = prune_history(store, max_runs=1)
    assert pruned.remaining_runs == 1
    assert get_run(store, r2.run_id).summary.run_id == r2.run_id


def test_history_rejects_redirected_store_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """B5: Redirected/symlinked history directories and DB files are refused."""
    store = tmp_path / "redir-hist"
    store.mkdir()

    def _redirect_hit(path: Path) -> bool:
        return path == store

    monkeypatch.setattr("recon_tool.history_models.is_redirect_path", _redirect_hit)
    info = TenantInfo(None, "Redir Sec", "redir.invalid", "redir.invalid", sources=("dns_records",))
    now = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    capsule = build_capsule(
        info,
        [SourceResult(source_name="dns_records")],
        CollectionContext(now, now, False, False, 30.0),
    )
    with pytest.raises(ValueError, match="symbolic link"):
        import_capsule(capsule, store_dir=store)


@pytest.mark.asyncio
async def test_explain_signal_strips_control_chars_from_unknown_signal_error() -> None:
    """B6: explain_signal strips ANSI and control chars from unknown signal_name errors."""
    with pytest.raises(ToolError) as caught:
        await introspection.explain_signal("bad\x1b[31msig\r\n")
    msg = str(caught.value)
    assert "\x1b" not in msg
    assert "\r" not in msg
    assert "\n" not in msg


def test_discover_output_refuses_symlink_or_redirect_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B6: recon discover --output refuses writing to a symlink or reparse target."""
    out = tmp_path / "out.json"
    info = TenantInfo(
        tenant_id=None,
        display_name="Discover Sec",
        default_domain="disc.invalid",
        queried_domain="disc.invalid",
        sources=("dns_records",),
        evidence=(EvidenceRecord("DMARC", "v=DMARC1; p=reject", "DMARC", "dmarc"),),
    )

    async def fake_resolve(_domain: str, **_kwargs: Any) -> tuple[TenantInfo, list[SourceResult]]:
        return info, [SourceResult(source_name="dns_records")]

    def _out_redirect(path: Path) -> bool:
        return path == out

    cli_batch_mod = importlib.import_module("recon_tool.cli.batch")
    monkeypatch.setattr("recon_tool.resolver.resolve_tenant", fake_resolve)
    monkeypatch.setattr(cli_batch_mod, "is_redirect_path", _out_redirect)
    runner = CliRunner()
    res = runner.invoke(cli_app, ["discover", "disc.invalid", "--output", str(out)])
    assert res.exit_code == EXIT_VALIDATION
    assert "symbolic link" in res.output
    assert not out.exists()
