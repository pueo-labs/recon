# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportPrivateUsage=none
"""Regressions for the schema-pinned Agent Plugins candidate."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator

from scripts import check_agent_plugin as candidate
from scripts import generate_agent_plugin as generator

ROOT = Path(__file__).resolve().parents[1]


def _copy_candidate(tmp_path: Path) -> Path:
    output = tmp_path / "agent-plugin"
    shutil.copytree(candidate.DEFAULT_PLUGIN_ROOT, output)
    return output


def _json(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _project_version() -> str:
    """The declared package version, read the same way the validator reads it."""
    return candidate._project_version(candidate.DEFAULT_PROJECT)


def test_committed_candidate_is_current_and_valid() -> None:
    assert generator.main(["--check"]) == 0

    version, digest = candidate.validate_candidate()

    # The candidate is generated from the runtime sources, so its version
    # tracks the package by construction, and `test_version_drift_fails_closed`
    # already proves a mismatch fails closed. Asserting that relationship
    # rather than a snapshot literal keeps every ordinary version bump from
    # tripping a gate that is not about versions. The frozen thing here is the
    # contract digest, which is pinned exactly and must never move silently.
    assert version == _project_version()
    assert digest == "403a5860dc547ab0fd8961023d196e0b72ec6524ed2c1cb7da4253899628eafe"


def test_every_generated_skill_and_package_file_has_lf_checkout_policy() -> None:
    paths = [path.relative_to(ROOT).as_posix() for path in generator.rendered_files()]
    result = subprocess.run(  # noqa: S603 - generated repository paths, no shell execution
        ["git", "check-attr", "eol", "--", *paths],  # noqa: S607 - repository-local attribute query
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    assert len(result.stdout.splitlines()) == len(paths)
    assert all(line.endswith(": eol: lf") for line in result.stdout.splitlines())


@pytest.mark.parametrize(
    ("name", "size", "digest"),
    [
        (
            "plugin.schema.json",
            1805,
            "0a4aad95ce337878ad38802ebf0daa3fde76abe3f65400c86bcbb1ec0b3ab883",
        ),
        (
            "mcp.schema.json",
            3408,
            "6539175bfcdf43085855183e86da40ea94b166547a72b47ae9a0a390516d3acb",
        ),
    ],
)
def test_vendored_schema_snapshot_is_exact_and_valid(name: str, size: int, digest: str) -> None:
    raw = (candidate.DEFAULT_SCHEMA_ROOT / name).read_bytes()
    schema = json.loads(raw)

    assert len(raw) == size
    assert hashlib.sha256(raw).hexdigest() == digest
    Draft202012Validator.check_schema(schema)


def test_candidate_has_only_the_frozen_complete_package_files() -> None:
    assert candidate._relative_files(candidate.DEFAULT_PLUGIN_ROOT) == candidate.EXPECTED_FILES
    assert sorted(path.name for path in (candidate.DEFAULT_PLUGIN_ROOT / "skills").iterdir()) == sorted(
        candidate.EXPECTED_SKILLS
    )


def test_generated_skills_remove_client_only_and_experimental_frontmatter() -> None:
    for skill_id in candidate.EXPECTED_SKILLS:
        frontmatter, body = candidate._parse_skill(candidate.DEFAULT_PLUGIN_ROOT / "skills" / skill_id / "SKILL.md")
        assert set(frontmatter) == candidate.PORTABLE_SKILL_FIELDS
        assert frontmatter["name"] == skill_id
        assert frontmatter["license"] == "Apache-2.0"
        assert "argument-hint" not in frontmatter
        assert "allowed-tools" not in frontmatter
        assert body.strip()


def test_portable_output_mode_projection_preserves_cli_recipe_and_actual_mcp_api() -> None:
    from recon_tool.server.lookup import lookup_tenant

    _, native_body = generator._split_skill(generator.SOURCE_SKILLS["recon"])
    portable_body = generator._portable_output_modes(native_body)

    # Keep the complete native CLI recipe, including its JSON capture and saved
    # artifact headline, unchanged beneath the explicit CLI-only branch.
    cli_start = '```bash\nrecon "<domain>" --full --json'
    next_mode = "### Explain mode"
    native_cli = native_body.split(cli_start, 1)[1].split(next_mode, 1)[0]
    portable_cli = portable_body.split(cli_start, 1)[1].split(next_mode, 1)[0]
    assert portable_cli == native_cli

    # Validate the documented MCP call against the real registered callable;
    # a CLI flag or invented MCP argument cannot silently replace this route.
    import inspect

    arguments = inspect.signature(lookup_tenant).bind("example.invalid", format="json")
    assert arguments.arguments == {"domain": "example.invalid", "format": "json"}
    mcp_branch = portable_body.split("With connected MCP,", 1)[1].split("For the CLI fallback only,", 1)[0]
    assert 'lookup_tenant(domain, format="json")' in mcp_branch
    assert "both a file-write tool and a\nwritable user workspace" in mcp_branch
    assert "artifact delivery is unavailable" in mcp_branch
    assert "Do not\nclaim a file was saved" in mcp_branch
    assert "unless the user explicitly requests inline JSON" in mcp_branch
    assert "Ask for full details or evidence." in portable_body


def test_candidate_uses_one_explicit_complete_surface_stdio_server() -> None:
    mcp = _json(candidate.DEFAULT_PLUGIN_ROOT / "mcp.json")

    assert mcp == {
        "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
        "mcpServers": {
            "recon": {
                "type": "stdio",
                "command": "recon",
                "args": ["mcp"],
                "env": {"RECON_CONFIG_DIR": "${PLUGIN_DATA}/recon"},
            }
        },
    }
    inventory = _json(ROOT / "docs" / "surface-inventory.json")
    assert inventory["mcp"]["tool_count"] == 26


def test_unknown_plugin_field_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    manifest = _json(root / "plugin.json")
    manifest["unsupported"] = True
    _write_json(root / "plugin.json", manifest)

    with pytest.raises(candidate.CandidateError, match="pinned schema"):
        candidate.validate_candidate(root)


def test_duplicate_manifest_key_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    path = root / "plugin.json"
    text = path.read_text(encoding="utf-8")
    path.write_bytes(text.replace('  "name": "recon",', '  "name": "first",\n  "name": "recon",', 1).encode())

    with pytest.raises(candidate.CandidateError, match="duplicate JSON key"):
        candidate.validate_candidate(root)


def test_unsupported_schema_version_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    manifest = _json(root / "plugin.json")
    manifest["$schema"] = "https://agent-plugins.org/schemas/2.0.0/plugin.schema.json"
    _write_json(root / "plugin.json", manifest)

    with pytest.raises(candidate.CandidateError, match="pinned schema"):
        candidate.validate_candidate(root)


@pytest.mark.parametrize(
    "server",
    [
        {"type": "stdio", "command": "recon mcp"},
        {"type": "stdio", "command": "recon", "args": ["mcp"], "env": {"TOKEN": "x"}},
        {"type": "streamable-http", "url": "https://example.invalid/mcp"},
    ],
)
def test_noncanonical_server_launch_fails_closed(tmp_path: Path, server: dict[str, Any]) -> None:
    root = _copy_candidate(tmp_path)
    mcp = _json(root / "mcp.json")
    mcp["mcpServers"] = {"recon": server}
    _write_json(root / "mcp.json", mcp)

    with pytest.raises(candidate.CandidateError, match="exact recon stdio launch"):
        candidate.validate_candidate(root)


def test_client_only_skill_field_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    path = root / "skills" / "recon" / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    path.write_bytes(text.replace("---\n", "---\nargument-hint: <domain>\n", 1).encode())

    with pytest.raises(candidate.CandidateError, match="frontmatter fields drifted"):
        candidate.validate_candidate(root)


def test_relocated_package_keeps_documentation_references_resolvable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _copy_candidate(tmp_path)
    unrelated = tmp_path / "unrelated working directory"
    unrelated.mkdir()
    monkeypatch.chdir(unrelated)

    assert candidate.validate_candidate(root)[0] == _project_version()
    _, triage = candidate._parse_skill(root / "skills" / "recon-fingerprint-triage" / "SKILL.md")
    for doc in ("fingerprints", "catalog-strategy"):
        assert f"https://github.com/pueo-labs/recon/blob/v{_project_version()}/docs/{doc}.md" in triage
    assert "`docs/catalog-maintenance.md`" in triage
    assert f"/blob/v{_project_version()}/docs/catalog-maintenance.md" not in triage


@pytest.mark.parametrize(
    "target",
    ["references/missing.md", "../../../outside.md", "%2e%2e/%2e%2e/%2e%2e/outside.md", "file:///checkout/docs.md"],
)
def test_unportable_documentation_link_fails_closed(tmp_path: Path, target: str) -> None:
    root = _copy_candidate(tmp_path)
    (tmp_path / "outside.md").write_text("Not bundled", encoding="utf-8")
    path = root / "skills" / "recon-fingerprint-triage" / "SKILL.md"
    path.write_bytes(path.read_bytes() + f"\n[Required guide]({target})\n".encode())

    with pytest.raises(candidate.CandidateError, match="documentation link"):
        candidate.validate_candidate(root)


def test_bundled_documentation_link_survives_relocation(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    path = root / "skills" / "recon" / "SKILL.md"
    candidate._validate_document_links(path, "[License](../../LICENSE) [Section](#section)", root)


@pytest.mark.parametrize("state_path", ["./state", "${PLUGIN_ROOT}/state", "~/.recon", "${UNKNOWN}/state"])
def test_portable_state_must_use_client_data_directory(tmp_path: Path, state_path: str) -> None:
    root = _copy_candidate(tmp_path)
    mcp = _json(root / "mcp.json")
    mcp["mcpServers"]["recon"]["env"]["RECON_CONFIG_DIR"] = state_path
    _write_json(root / "mcp.json", mcp)

    with pytest.raises(candidate.CandidateError, match="exact recon stdio launch"):
        candidate.validate_candidate(root)


def test_duplicate_skill_key_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    path = root / "skills" / "recon" / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    path.write_bytes(text.replace("---\n", "---\nname: duplicate\n", 1).encode())

    with pytest.raises(candidate.CandidateError, match="duplicate YAML key"):
        candidate.validate_candidate(root)


def test_skill_directory_name_mismatch_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    path = root / "skills" / "recon" / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    path.write_bytes(text.replace("name: recon\n", "name: other\n", 1).encode())

    with pytest.raises(candidate.CandidateError, match="name must match its directory"):
        candidate.validate_candidate(root)


def test_version_drift_fails_closed(tmp_path: Path) -> None:
    project = tmp_path / "pyproject.toml"
    project.write_text('[project]\nversion = "9.9.9"\n', encoding="utf-8")

    with pytest.raises(candidate.CandidateError, match="version does not match"):
        candidate.validate_candidate(project_file=project)


def test_schema_snapshot_tampering_fails_before_validation(tmp_path: Path) -> None:
    schema_root = tmp_path / "schemas"
    shutil.copytree(candidate.DEFAULT_SCHEMA_ROOT, schema_root)
    path = schema_root / "plugin.schema.json"
    path.write_bytes(path.read_bytes() + b" ")

    with pytest.raises(candidate.CandidateError, match="schema snapshot drifted"):
        candidate.validate_candidate(schema_root=schema_root)


def test_extra_package_file_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    (root / "unexpected.txt").write_text("unexpected", encoding="utf-8")

    with pytest.raises(candidate.CandidateError, match="file set drifted"):
        candidate.validate_candidate(root)


def test_extra_empty_package_directory_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    (root / "unexpected").mkdir()

    with pytest.raises(candidate.CandidateError, match="directory set drifted"):
        candidate.validate_candidate(root)


def test_oversized_manifest_fails_closed(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    (root / "plugin.json").write_bytes(b" " * (candidate.MAX_JSON_BYTES + 1))

    with pytest.raises(candidate.CandidateError, match=r"plugin\.json size"):
        candidate.validate_candidate(root)


def test_symlink_fails_closed_when_supported(tmp_path: Path) -> None:
    root = _copy_candidate(tmp_path)
    link = root / "unexpected-link"
    try:
        link.symlink_to(root / "README.md")
    except OSError:
        pytest.skip("symlink creation is unavailable")

    with pytest.raises(candidate.CandidateError, match="symlink"):
        candidate.validate_candidate(root)


def test_cli_reports_only_aggregate_package_state(capsys: pytest.CaptureFixture[str]) -> None:
    assert candidate.main([]) == 0

    captured = capsys.readouterr()
    assert captured.err == ""
    assert "PASS: schema-pinned Agent Plugins candidate" in captured.out
    assert "skills=2 mcp_tools=26" in captured.out
    assert ".invalid" not in captured.out


def test_cli_fails_closed_for_missing_package(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert candidate.main(["--plugin-root", str(tmp_path / "missing")]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "FAIL: candidate root" in captured.err


def test_readme_keeps_standards_and_claim_boundaries_separate() -> None:
    readme = (candidate.DEFAULT_PLUGIN_ROOT / "README.md").read_text(encoding="utf-8")

    assert "Version 1.0.0 is Published" in readme
    assert "not an unqualified compatibility or conformance claim" in readme
    assert "Open Knowledge Format v0.2 projection" in readme
    assert "permissions" in readme
    assert "https://agent-plugins.org/specification" in readme
    assert "agent-portability-evaluation-declaration.md" in readme


def test_active_docs_publish_offline_candidate_state_and_client_gate() -> None:
    active_paths = (
        ROOT / "ROADMAP.md",
        ROOT / "agents" / "README.md",
        ROOT / "docs" / "roadmap.md",
        ROOT / "docs" / "engineering-refinement-plan.md",
        ROOT / "docs" / "strategic-gap-audit.md",
        ROOT / "docs" / "agent-portability-evaluation-declaration.md",
        ROOT / "validation" / "README.md",
    )
    documents = [path.read_text(encoding="utf-8") for path in active_paths]
    normalized = [" ".join(document.lower().split()) for document in documents]

    assert all("candidate" in document for document in normalized)
    assert all("client" in document for document in normalized)
    assert all("conformance claim" in document or "compatibility claim" in document for document in normalized)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://github.com/pueo-labs/recon/blob/main/agents/README.md" in readme
    normalized.append(" ".join(readme.lower().split()))
    stale_phrases = (
        "build the schema-pinned portable candidate",
        "next operation is the schema-pinned portable candidate",
        "does not ship a portable package",
        "before building or collecting the v2.15 portable-package candidate",
    )
    assert all(phrase not in document for document in normalized for phrase in stale_phrases)
