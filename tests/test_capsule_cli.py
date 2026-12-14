"""CLI coverage for capture, offline replay, and classified comparison."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from typer.testing import CliRunner

from recon_tool.capsule import CollectionContext, build_capsule, content_digest, write_capsule
from recon_tool.cli import app
from recon_tool.exit_codes import EXIT_VALIDATION
from recon_tool.models import ConfidenceLevel, EvidenceRecord, SourceResult, TenantInfo

runner = CliRunner()
_END = datetime(2026, 8, 13, 12, 0, 3, tzinfo=UTC)


def _fixture() -> tuple[TenantInfo, list[SourceResult]]:
    evidence = EvidenceRecord("TXT", "v=DMARC1; p=reject", "DMARC", "dmarc")
    info = TenantInfo(
        tenant_id=None,
        display_name="Example Industries Ltd",
        default_domain="example.com",
        queried_domain="example.com",
        confidence=ConfidenceLevel.HIGH,
        services=("DMARC",),
        slugs=("dmarc",),
        dmarc_policy="reject",
        evidence=(evidence,),
        resolved_at=_END.isoformat(),
        ct_attempt_outcome="skipped",
    )
    source = SourceResult(
        source_name="dns_records",
        dmarc_policy="reject",
        raw_dns_records=(("TXT", evidence.raw_value),),
        evidence=(evidence,),
        ct_attempt_outcome="skipped",
    )
    return info, [source]


def _written_capsule(path: Path, *, vantage: str = "caller-local", extra: SourceResult | None = None) -> None:
    info, results = _fixture()
    if extra is not None:
        results.append(extra)
    capsule = build_capsule(
        info,
        results,
        CollectionContext(
            started_at=_END - timedelta(seconds=2),
            ended_at=_END,
            ct_enabled=False,
            direct_probes=False,
            timeout_seconds=30.0,
            vantage=vantage,
        ),
    )
    write_capsule(path, capsule)


def test_capsule_help_lists_three_operations() -> None:
    result = runner.invoke(app, ["capsule", "--help"])
    assert result.exit_code == 0
    assert "capture" in result.stdout
    assert "replay" in result.stdout
    assert "compare" in result.stdout


def test_capture_writes_capsule_and_json_receipt(tmp_path: Path) -> None:
    output = tmp_path / "example-capsule.json"
    info, results = _fixture()
    with patch("recon_tool.resolver.resolve_tenant", new=AsyncMock(return_value=(info, results))) as resolve:
        result = runner.invoke(
            app,
            [
                "capsule",
                "capture",
                "example.com",
                "--output",
                str(output),
                "--no-ct",
                "--timeout",
                "30",
                "--vantage",
                "resolver-west",
                "--json",
            ],
        )
    assert result.exit_code == 0, result.output
    receipt = json.loads(result.stdout)
    capsule = json.loads(output.read_text(encoding="utf-8"))
    assert receipt["record_type"] == "observation_capsule_write"
    assert receipt["queried_domain"] == "example.com"
    assert receipt["content_digest"] == capsule["content_digest"]
    assert capsule["collection"]["vantage"] == "resolver-west"
    assert capsule["collection"]["options"]["ct_enabled"] is False
    resolve.assert_awaited_once_with(
        "example.com",
        timeout=30.0,
        skip_ct=True,
        active_probes=False,
    )


def test_capture_human_receipt_is_informative(tmp_path: Path) -> None:
    output = tmp_path / "example-capsule.json"
    info, results = _fixture()
    with patch("recon_tool.resolver.resolve_tenant", new=AsyncMock(return_value=(info, results))):
        result = runner.invoke(app, ["capsule", "capture", "example.com", "-o", str(output), "--no-ct"])
    assert result.exit_code == 0, result.output
    assert "Observation capsule written" in result.stdout
    assert "Observations" in result.stdout
    assert "source roles" in result.stdout
    assert "sha256:" in result.stdout


@pytest.mark.parametrize("value", ["--ascii", "--color", "--no-color", "--debug", "--version", "-V", "--"])
def test_capture_preserves_root_flag_spellings_as_option_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.chdir(tmp_path)
    resolve = AsyncMock(return_value=_fixture())
    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(
            app, ["capsule", "capture", "example.com", "-o", value, "--vantage", value, "--no-ct", "--json"]
        )

    assert result.exit_code == 0, result.output
    receipt = json.loads(result.stdout)
    output = tmp_path / value
    assert receipt["path"] == str(output)
    assert json.loads(output.read_text(encoding="utf-8"))["collection"]["vantage"] == value
    resolve.assert_awaited_once_with("example.com", timeout=120.0, skip_ct=True, active_probes=False)


@pytest.mark.parametrize("value", ["--ascii", "--no-color", "--debug", "--version", "--"])
def test_capture_help_after_flag_shaped_value_does_not_collect(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    resolve = AsyncMock(side_effect=AssertionError("Help must not collect"))
    monkeypatch.setattr("recon_tool.resolver.resolve_tenant", resolve)

    result = runner.invoke(app, ["capsule", "capture", "example.com", "--vantage", value, "--help"])

    assert result.exit_code == 0, result.output
    assert "Collection" in result.output or "collection" in result.output
    resolve.assert_not_awaited()


def test_capture_refuses_existing_file_without_force(tmp_path: Path) -> None:
    output = tmp_path / "example-capsule.json"
    _written_capsule(output)
    info, results = _fixture()
    with patch("recon_tool.resolver.resolve_tenant", new=AsyncMock(return_value=(info, results))) as resolve:
        result = runner.invoke(app, ["capsule", "capture", "example.com", "-o", str(output), "--no-ct"])
    assert result.exit_code == EXIT_VALIDATION
    assert "already exists" in result.output
    resolve.assert_not_awaited()


@pytest.mark.parametrize("vantage", ["", " padded", "trailing ", "line\nbreak", "control\x1b", "x" * 129])
def test_capture_rejects_invalid_vantage_before_collection(tmp_path: Path, vantage: str) -> None:
    output = tmp_path / "capsule.json"
    resolve = AsyncMock(return_value=_fixture())
    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(app, ["capsule", "capture", "example.com", "-o", str(output), "--vantage", vantage])
    assert result.exit_code == EXIT_VALIDATION
    assert "vantage" in result.output
    resolve.assert_not_awaited()
    assert not output.exists()


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("destination", ["directory", "missing-parent"])
def test_capture_rejects_unusable_destination_before_collection(tmp_path: Path, force: bool, destination: str) -> None:
    output = tmp_path if destination == "directory" else tmp_path / "missing" / "capsule.json"
    resolve = AsyncMock(return_value=_fixture())
    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(
            app, ["capsule", "capture", "example.com", "-o", str(output), *(["--force"] if force else [])]
        )
    assert result.exit_code == EXIT_VALIDATION
    resolve.assert_not_awaited()


def test_capture_force_replaces_existing_capsule(tmp_path: Path) -> None:
    output = tmp_path / "capsule.json"
    output.write_text("caller-owned", encoding="utf-8")
    resolve = AsyncMock(return_value=_fixture())
    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(app, ["capsule", "capture", "example.com", "-o", str(output), "--force", "--json"])
    assert result.exit_code == 0, result.output
    resolve.assert_awaited_once()
    assert json.loads(output.read_text(encoding="utf-8"))["record_type"] == "observation_capsule"


def test_capture_preserves_file_created_during_collection(tmp_path: Path) -> None:
    output = tmp_path / "capsule.json"

    async def resolve(*_args: object, **_kwargs: object):
        output.write_text("concurrent writer", encoding="utf-8")
        return _fixture()

    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(app, ["capsule", "capture", "example.com", "-o", str(output)])
    assert result.exit_code == EXIT_VALIDATION
    assert output.read_text(encoding="utf-8") == "concurrent writer"


def test_capture_rejects_invalid_domain_before_collection(tmp_path: Path) -> None:
    output = tmp_path / "bad.json"
    resolve = AsyncMock()
    with patch("recon_tool.resolver.resolve_tenant", new=resolve):
        result = runner.invoke(app, ["capsule", "capture", "not a domain", "-o", str(output)])
    assert result.exit_code == EXIT_VALIDATION
    assert not output.exists()
    resolve.assert_not_awaited()


def test_replay_json_is_parseable_and_names_no_network_result(tmp_path: Path) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    result = runner.invoke(app, ["capsule", "replay", str(path), "--json"])
    assert result.exit_code == 0, result.output
    replay = json.loads(result.stdout)
    assert replay["record_type"] == "observation_capsule_replay"
    assert replay["queried_domain"] == "example.com"
    assert replay["result"]["record_type"] == "lookup"


def test_replay_human_output_surfaces_context_and_network_boundary(tmp_path: Path) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    result = runner.invoke(app, ["capsule", "replay", str(path)])
    assert result.exit_code == 0, result.output
    assert "Observation capsule replay" in result.stdout
    assert "Context match" in result.stdout
    assert "Network calls" in result.stdout
    assert "none" in result.stdout


def test_compare_json_classifies_collection_and_time(tmp_path: Path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    _written_capsule(before, vantage="resolver-a")
    _written_capsule(after, vantage="resolver-b")
    result = runner.invoke(
        app,
        [
            "capsule",
            "compare",
            str(before),
            str(after),
            "--after-as-of",
            "2026-08-14T12:00:03Z",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    delta = json.loads(result.stdout)
    assert delta["record_type"] == "observation_capsule_delta"
    assert delta["observation"]["changed"] is False
    assert delta["collection_regime"]["changed"] is True
    assert delta["time_evaluation"]["changed"] is True
    assert delta["interpretation"]["changed"] is False


def test_compare_human_output_names_four_classes(tmp_path: Path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    _written_capsule(before)
    _written_capsule(after)
    result = runner.invoke(app, ["capsule", "compare", str(before), str(after)])
    assert result.exit_code == 0, result.output
    assert "Observation" in result.stdout
    assert "Collection" in result.stdout
    assert "Time evaluation" in result.stdout
    assert "Interpretation" in result.stdout


def test_replay_rejects_missing_or_malformed_capsule(tmp_path: Path) -> None:
    missing = runner.invoke(app, ["capsule", "replay", str(tmp_path / "missing.json")])
    assert missing.exit_code == EXIT_VALIDATION

    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{", encoding="utf-8")
    malformed = runner.invoke(app, ["capsule", "replay", str(malformed_path)])
    assert malformed.exit_code == EXIT_VALIDATION
    assert "Could not load capsule" in malformed.output


@pytest.mark.parametrize("as_of", ["", "tomorrow", "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_replay_rejects_invalid_as_of(tmp_path: Path, as_of: str) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    result = runner.invoke(app, ["capsule", "replay", str(path), "--as-of", as_of])
    assert result.exit_code == EXIT_VALIDATION
    assert "as_of" in result.output


@pytest.mark.parametrize("option", ["--before-as-of", "--after-as-of"])
def test_compare_rejects_explicit_empty_time(tmp_path: Path, option: str) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    result = runner.invoke(app, ["capsule", "compare", str(path), str(path), option, "", "--json"])
    assert result.exit_code == EXIT_VALIDATION
    assert result.stdout == ""
    assert option[2:].replace("-", "_") in result.stderr


def test_replay_rejects_ambiguous_nested_keys_before_digest_check(tmp_path: Path) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    original = path.read_text(encoding="utf-8")
    ambiguous = original.replace('"vantage":', r'"vant\u0061ge": "discarded", "vantage":', 1)
    assert json.loads(ambiguous) == json.loads(original)
    path.write_text(ambiguous, encoding="utf-8")
    result = runner.invoke(app, ["capsule", "replay", str(path), "--json"])
    assert result.exit_code == EXIT_VALIDATION
    assert result.stdout == ""
    assert "duplicate JSON" in result.stderr
    assert "discarded" not in result.stderr


@pytest.mark.parametrize("conflict", ["empty_with_facts", "value_without_facts", "degraded_with_value"])
def test_replay_rejects_inconsistent_opportunities_even_with_matching_digest(tmp_path: Path, conflict: str) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    capsule = json.loads(path.read_text(encoding="utf-8"))
    row = capsule["source_opportunities"][0]
    if conflict == "empty_with_facts":
        row["state"] = "observed_empty"
    elif conflict == "value_without_facts":
        capsule["observations"] = []
    else:
        row["degraded_markers"] = ["dns:partial"]
    del capsule["content_digest"]
    capsule["content_digest"] = content_digest(capsule)
    path.write_text(json.dumps(capsule), encoding="utf-8")
    result = runner.invoke(app, ["capsule", "replay", str(path), "--json"])
    assert result.exit_code == EXIT_VALIDATION
    assert result.stdout == ""
    assert "source_opportunities" in result.stderr


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("new_fact", [False, True])
def test_compare_withholds_role_when_instance_count_changes(tmp_path: Path, reverse: bool, new_fact: bool) -> None:
    one, two = tmp_path / "one.json", tmp_path / "two.json"
    _written_capsule(one)
    extra = SourceResult(source_name="dns_records", default_domain="example.com") if new_fact else _fixture()[1][0]
    _written_capsule(two, extra=extra)
    paths = [str(two), str(one)] if reverse else [str(one), str(two)]
    args = ["capsule", "compare", *paths]
    result = runner.invoke(app, [*args, "--json"])
    assert result.exit_code == 0, result.output
    delta = json.loads(result.stdout)
    assert delta["has_changes"] is True
    assert delta["collection_regime"]["changed"] is True
    (change,) = delta["collection_regime"]["changes"]
    assert change["field"] == "source_opportunity:dns_records"
    assert change["before"]["instance_count"] == (2 if reverse else 1)
    assert change["after"]["instance_count"] == (1 if reverse else 2)
    assert delta["observation"] == {
        "changed": False,
        "added": [],
        "removed": [],
        "suppressed_source_roles": ["dns_records"],
    }
    human = runner.invoke(app, args)
    assert human.exit_code == 0, human.output
    assert "dns_records" in human.stdout


def test_compare_displays_normalized_times_only_when_different(tmp_path: Path) -> None:
    path = tmp_path / "capsule.json"
    _written_capsule(path)
    args = ["capsule", "compare", str(path), str(path), "--after-as-of"]
    same = runner.invoke(app, [*args, "2026-08-13T13:00:03+01:00"])
    assert "Time evaluation unchanged" in same.stdout
    assert "2026-08" not in same.stdout
    later = runner.invoke(app, [*args, "2026-08-14T13:00:03+01:00"])
    assert "2026-08-13T12:00:03+00:00" in later.stdout
    assert "2026-08-14T12:00:03+00:00" in later.stdout


def test_compare_limits_and_escapes_withheld_roles_without_hiding_comparable_changes(tmp_path: Path) -> None:
    before, after = tmp_path / "before.json", tmp_path / "after.json"
    _written_capsule(before)
    info, _ = _fixture()
    results = [SourceResult(source_name="dns_records"), SourceResult(source_name="[bold]literal[/bold]")]
    results.extend(SourceResult(source_name=f"extra_{i}") for i in range(6))
    context = CollectionContext(
        started_at=_END - timedelta(seconds=2),
        ended_at=_END,
        ct_enabled=False,
        direct_probes=False,
        timeout_seconds=30.0,
    )
    write_capsule(after, build_capsule(info, results, context))
    args = ["capsule", "compare", str(before), str(after)]
    human = runner.invoke(app, args)
    assert human.exit_code == 0, human.output
    assert "[bold]literal[/bold]" in human.stdout
    assert "+2 more" in " ".join(human.stdout.split())
    assert "extra_5" not in human.stdout
    delta = json.loads(runner.invoke(app, [*args, "--json"]).stdout)
    assert len(delta["observation"]["suppressed_source_roles"]) == 7
    assert {item["source_role"] for item in delta["observation"]["removed"]} == {"dns_records"}
