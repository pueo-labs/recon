from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_TEXT_SUFFIXES = {
    ".cfg",
    ".cff",
    ".json",
    ".md",
    ".py",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}
LOCAL_TOOL_ARTIFACT_PROBES = {
    ".coverage": ".coverage",
    ".hypothesis": ".hypothesis/probe",
    ".pytest_cache": ".pytest_cache/probe",
    ".ruff_cache": ".ruff_cache/probe",
    ".venv": ".venv/probe",
    ".claude": ".claude/probe",
}
# Deliberately tracked under an otherwise ignored local-tool root. This file
# carries the attribution policy, which has to apply to every clone rather than
# to one machine, and prose cannot enforce it because the trailer is appended by
# the tool rather than written by the model. See the Attribution and authorship
# section of AGENTS.md.
LOCAL_TOOL_TRACKED_EXCEPTIONS = frozenset({".claude/settings.json"})


def _tracked_files() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files"],  # noqa: S607 - fixed developer-tool argv
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    return [line.strip().replace("\\", "/") for line in result.stdout.splitlines() if line.strip()]


def _git_ignores(relative_path: str) -> bool:
    result = subprocess.run(  # noqa: S603 - fixed developer-tool argv with test-controlled probes
        ["git", "check-ignore", "--quiet", "--", relative_path],  # noqa: S607 - fixed developer-tool argv
        cwd=ROOT,
        check=False,
    )
    return result.returncode == 0


def _non_root_agent_dirs() -> list[str]:
    skipped = {".agent", ".git", ".hypothesis", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".venv"}
    offenders: list[str] = []
    for child in ROOT.iterdir():
        if not child.is_dir() or child.name in skipped:
            continue
        for path in child.rglob(".agent"):
            if path.is_dir():
                offenders.append(path.relative_to(ROOT).as_posix())
    return sorted(offenders)


def test_agent_and_log_working_directories_are_gitignored() -> None:
    obsolete_docs_agent_dir = "docs/" + ".agent/"
    gitignore_lines = {
        line.strip()
        for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }

    assert "/.agent/" in gitignore_lines
    assert "/logs/" in gitignore_lines
    assert ".agent/" not in gitignore_lines
    assert "logs/" not in gitignore_lines
    assert obsolete_docs_agent_dir not in gitignore_lines


def test_agent_and_log_ignore_rules_are_root_anchored() -> None:
    nested_agent_probe = "docs/" + ".agent/probe.md"

    assert _git_ignores(".agent/probe.md")
    assert _git_ignores("logs/probe.txt")
    assert not _git_ignores(nested_agent_probe)
    assert not _git_ignores("docs/logs/probe.txt")


def test_no_nested_agent_working_directories_exist() -> None:
    assert _non_root_agent_dirs() == []


def test_local_tool_artifact_roots_are_gitignored_and_untracked() -> None:
    tracked = set(_tracked_files())

    for root_name, probe in LOCAL_TOOL_ARTIFACT_PROBES.items():
        tracked_under_root = [
            path
            for path in tracked
            if (path == root_name or path.startswith(f"{root_name}/")) and path not in LOCAL_TOOL_TRACKED_EXCEPTIONS
        ]
        assert _git_ignores(probe), root_name
        assert tracked_under_root == []


def test_tracked_local_tool_exceptions_are_present() -> None:
    """The carve-out above must stay a real tracked file, not a stale allowance.

    If the attribution policy file stops being tracked, the rule silently
    reverts to per-machine configuration, which is the failure this guards.
    """
    tracked = set(_tracked_files())

    assert tracked >= LOCAL_TOOL_TRACKED_EXCEPTIONS


def test_public_tracked_text_does_not_reference_docs_agent_state() -> None:
    forbidden = "docs/" + ".agent"
    offenders: list[str] = []

    for relative in _tracked_files():
        path = ROOT / relative
        if not path.exists():
            continue
        if path.suffix.lower() not in PUBLIC_TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if forbidden in text:
            offenders.append(relative)

    assert offenders == []


def test_root_package_shadow_is_not_tracked() -> None:
    tracked_root_package_paths = [path for path in _tracked_files() if path.startswith("recon_tool/")]

    assert tracked_root_package_paths == []


def test_documentation_index_lists_every_top_level_markdown_page() -> None:
    docs_root = ROOT / "docs"
    index = (docs_root / "README.md").read_text(encoding="utf-8")
    missing = sorted(
        path.name for path in docs_root.glob("*.md") if path.name != "README.md" and f"({path.name})" not in index
    )

    assert missing == []


def test_documentation_index_lists_root_governance_records() -> None:
    index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    required = (
        "../CHANGELOG.md",
        "../SECURITY.md",
        "../CODE_OF_CONDUCT.md",
        "../LICENSE",
        "../THIRD-PARTY-NOTICES.md",
        "../CITATION.cff",
        "../AGENTS.md",
    )

    assert all(f"({target})" in index for target in required)


def test_shared_agent_instruction_files_are_tracked_and_minimal() -> None:
    tracked = set(_tracked_files())
    assert "AGENTS.md" in tracked
    assert "CLAUDE.md" in tracked
    assert not _git_ignores("CLAUDE.md")
    assert _git_ignores("CLAUDE.local.md")
    assert (ROOT / "CLAUDE.md").read_text(encoding="utf-8").strip() == "@AGENTS.md"
    for name in ("AGENTS.md", "CLAUDE.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for forbidden_path in ("C:\\Users\\", "/Users/", "/home/"):
            assert forbidden_path not in text, f"{name} contains personal path prefix {forbidden_path!r}"
