"""Source-ingestion sanitization and error-handling regression tests."""

from __future__ import annotations

import json
from typing import cast

import httpx
import pytest

from recon_tool.sources.google import GoogleSource, parse_cse_config
from recon_tool.sources.google_identity import GoogleIdentitySource
from recon_tool.sources.userrealm import UserRealmSource
from recon_tool.validator import has_no_control_chars


def test_parse_cse_config_scrubs_control_chars_and_bounds_key_services() -> None:
    malicious_payload: dict[str, object] = {
        "discovery_uri": "not-a-url\x1b[31m\nInjected\u202eText",
        "client_id": "client-\x1b]52;c;ZHVtbXk=\x07id",
        "kacls_url": "https://kacls.alpha.invalid/\x00bad\r\npath",
        "key_services": [{"provider": f"vendor-{idx:03d}\x1b[2J"} for idx in range(80)]
        + [{"provider": "\x00\x07\u200f   "}],
    }

    parsed = parse_cse_config(malicious_payload, "alpha.invalid")
    assert parsed["cse_enabled"] is True
    for key in ("cse_idp", "cse_client_id", "cse_kacls"):
        val = parsed[key]
        assert isinstance(val, str)
        assert has_no_control_chars(val)
    providers_raw = parsed["cse_key_providers"]
    assert isinstance(providers_raw, list)
    providers = [item for item in cast("list[object]", providers_raw) if isinstance(item, str)]
    assert len(providers) == 64
    assert all(has_no_control_chars(item) for item in providers)


def test_parse_cse_config_drops_control_only_values() -> None:
    parsed = parse_cse_config(
        {
            "discovery_uri": "\x00\x07\u202e   ",
            "client_id": "\r\n\t",
            "kacls_url": "\x00\x7f\u200e",
            "key_services": [{"provider": "\x1f\u2066"}],
        },
        "alpha.invalid",
    )
    assert parsed == {"cse_enabled": True}


@pytest.mark.asyncio
async def test_google_source_lookup_scrubs_malformed_cse_idp_and_handles_recursion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cse.alpha.invalid":
            return httpx.Response(
                200,
                json={"discovery_uri": "opaque-idp\x1b[31m\nfake-line"},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await GoogleSource().lookup("alpha.invalid", active_probes=True, client=client)

    assert "Google Workspace CSE" in result.detected_services
    manager_entries = [s for s in result.detected_services if s.startswith("CSE Key Manager:")]
    assert len(manager_entries) == 1
    assert has_no_control_chars(manager_entries[0])
    assert "\n" not in manager_entries[0]

    def raise_recursion(_self: httpx.Response) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(httpx.Response, "json", raise_recursion)

    def ok_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as client:
        degraded = await GoogleSource().lookup("alpha.invalid", active_probes=True, client=client)

    assert degraded.source_unavailable is True


@pytest.mark.asyncio
async def test_userrealm_source_scrubs_control_chars_from_federation_brand_name() -> None:
    payload = json.dumps(
        {
            "FederationBrandName": "Alpha\x1b]0;pwn\x07\nCorp\u202eLtd",
            "NameSpaceType": "Federated",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if "GetUserRealm.srf" in str(request.url):
            return httpx.Response(200, content=payload.encode("utf-8"))
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await UserRealmSource().lookup("alpha.invalid", client=client)

    assert result.display_name is not None
    assert has_no_control_chars(result.display_name)
    assert "\n" not in result.display_name
    for ev in result.evidence:
        assert has_no_control_chars(ev.raw_value)


@pytest.mark.asyncio
async def test_google_identity_external_redirect_extracts_clean_unrecognized_idp_host() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"location": "https://sso.vendor.invalid/saml/login"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await GoogleIdentitySource().lookup("alpha.invalid", client=client)

    assert result.google_idp_name == "sso.vendor.invalid"
    assert has_no_control_chars(result.google_idp_name)
