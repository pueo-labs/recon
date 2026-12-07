# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportIndexIssue=none, reportPrivateUsage=none, reportUnknownArgumentType=none
# pyright: reportUnknownVariableType=none
"""Tests for `recon mcp install` — the MCP-config installer.

Covers the pure-data layer in `recon_tool.mcp_install` (path resolution,
JSON merge, refusal cases) and the typer command surface in
`recon_tool.cli`. Filesystem effects are confined to ``tmp_path``.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from recon_tool.cli import app
from recon_tool.cli.mcp import _render_install_verification
from recon_tool.mcp_client.install import (
    SUPPORTED_CLIENTS,
    InstallError,
    _os_family,
    build_recon_block,
    default_scope,
    install,
    plan_install,
    resolve_config_path,
)

runner = CliRunner()


class TestOSFamily:
    @pytest.mark.parametrize(
        ("platform_name", "expected"),
        [
            ("win32", "windows"),
            ("Win64", "windows"),
            ("darwin", "darwin"),
            ("linux", "linux"),
            ("linux2", "linux"),
            ("freebsd13", "linux"),
        ],
    )
    def test_buckets(self, platform_name: str, expected: str) -> None:
        assert _os_family(platform_name) == expected


class TestResolveConfigPath:
    def test_claude_desktop_windows_user(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "AppData" / "Roaming"))

        path = resolve_config_path("claude-desktop", "user", platform_name="win32")
        assert path == tmp_path / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"

    def test_claude_desktop_macos_user(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        path = resolve_config_path("claude-desktop", "user", platform_name="darwin")
        assert path == tmp_path / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"

    def test_claude_desktop_linux_user(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        path = resolve_config_path("claude-desktop", "user", platform_name="linux")
        assert path == tmp_path / ".config" / "Claude" / "claude_desktop_config.json"

    def test_claude_desktop_has_no_workspace_scope(self) -> None:
        with pytest.raises(ValueError, match="workspace-scoped"):
            resolve_config_path("claude-desktop", "workspace")

    def test_vscode_requires_explicit_user_profile_path(self) -> None:
        with pytest.raises(ValueError, match="no portable default path"):
            resolve_config_path("vscode", "user")

    def test_vscode_workspace(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.chdir(tmp_path)

        path = resolve_config_path("vscode", "workspace")
        assert path == tmp_path / ".vscode" / "mcp.json"

    def test_cursor_workspace(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.chdir(tmp_path)

        path = resolve_config_path("cursor", "workspace")
        assert path == tmp_path / ".cursor" / "mcp.json"

    def test_cursor_user_all_oses(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        for os_name in ("win32", "darwin", "linux"):
            assert resolve_config_path("cursor", "user", platform_name=os_name) == tmp_path / ".cursor" / "mcp.json"

    def test_windsurf_user_paths(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        for os_name in ("win32", "darwin", "linux"):
            assert (
                resolve_config_path("windsurf", "user", platform_name=os_name)
                == tmp_path / ".codeium" / "windsurf" / "mcp_config.json"
            )

    def test_kiro_workspace(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.chdir(tmp_path)
        assert resolve_config_path("kiro", "workspace") == tmp_path / ".kiro" / "settings" / "mcp.json"

    def test_claude_code_workspace(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.chdir(tmp_path)
        assert resolve_config_path("claude-code", "workspace") == tmp_path / ".mcp.json"

    def test_claude_code_user_default_path(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        for os_name in ("win32", "darwin", "linux"):
            assert resolve_config_path("claude-code", "user", platform_name=os_name) == tmp_path / ".claude.json"

    def test_claude_code_user_respects_claude_config_dir(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        custom_dir = tmp_path / "custom-claude-profile"
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(custom_dir))
        for os_name in ("win32", "darwin", "linux"):
            assert resolve_config_path("claude-code", "user", platform_name=os_name) == custom_dir / ".claude.json"


class TestDefaultScope:
    def test_clients_with_user_default_to_user(self) -> None:
        for client in ("claude-desktop", "cursor", "windsurf", "kiro", "claude-code", "codex", "gemini"):
            assert default_scope(client) == "user"  # pyright: ignore[reportArgumentType]

    def test_workspace_only_clients_default_to_workspace(self) -> None:
        assert default_scope("vscode") == "workspace"


class TestBuildReconBlock:
    def test_uses_running_interpreter_even_when_recon_is_on_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("recon_tool.mcp_install.sys.executable", "/opt/python/bin/python3")
        block = build_recon_block()
        assert block["command"] == "/opt/python/bin/python3"
        assert block["args"][0] == "-c"
        assert block["env"] == {"PYTHONSAFEPATH": "1"}
        assert block["autoApprove"] == []

    def test_falls_back_to_python_safe_launcher(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The fallback uses ``python -c "<sys.path-stripping launcher>"``
        instead of ``python -m recon_tool.server``. The ``-m`` form
        was vulnerable on Python 3.10 (where ``PYTHONSAFEPATH`` is a
        no-op) because Python adds cwd to sys.path before importing
        the named module — so a malicious ``recon_tool/server.py`` in
        cwd would shadow the install. The ``-c`` form runs an
        explicit ``sys.path[:] = [p for p in sys.path if p not in ('', '.')]``
        before any ``recon_tool`` import, blocking the cwd-shadow
        attack at the language level."""

        monkeypatch.setattr("recon_tool.mcp_install.sys.executable", "/opt/python/bin/python3")
        block = build_recon_block()
        assert block["command"] == "/opt/python/bin/python3"
        # Args must be ``-c`` followed by a launcher that filters
        # cwd-equivalent entries out of sys.path BEFORE importing
        # recon_tool.
        args = block["args"]
        assert isinstance(args, list)
        assert args[0] == "-c"
        assert len(args) == 2
        launcher = args[1]
        assert isinstance(launcher, str)
        # The launcher must strip the cwd entry before any
        # recon_tool import. We assert on the substring that does
        # the strip and on the import order.
        assert "sys.path" in launcher
        assert "''" in launcher  # filter pattern includes empty-string strip
        # The recon_tool import must come AFTER the path strip in
        # source order; otherwise the strip would not protect the
        # import.
        path_strip_pos = launcher.find("sys.path")
        recon_import_pos = launcher.find("from recon_tool")
        assert 0 <= path_strip_pos < recon_import_pos, (
            "sys.path strip must precede the recon_tool import in the launcher"
        )


class TestPlanAndInstallCreate:
    """Fresh-config path: file doesn't exist yet."""

    def test_plan_create_when_file_absent(self, tmp_path: Path) -> None:
        target = tmp_path / "newdir" / "mcp.json"
        plan = plan_install("cursor", "user", config_path_override=target)
        assert plan.action == "create"
        assert plan.existing_block is None
        assert tmp_path / "newdir" in plan.parent_dirs_to_create

    def test_install_creates_file_and_writes_block(self, tmp_path: Path) -> None:
        target = tmp_path / "subdir" / "mcp.json"
        result = install("cursor", "user", config_path_override=target)

        assert result.path == target
        assert result.action == "create"
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["mcpServers"]["recon"]["args"] == build_recon_block()["args"]
        assert data["mcpServers"]["recon"]["autoApprove"] == []

    def test_install_dry_run_writes_nothing(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        result = install("cursor", "user", config_path_override=target, dry_run=True)
        assert result.action == "noop-dry-run"
        assert not target.exists()


class TestPlanAndInstallMerge:
    """Existing file path: must merge into mcpServers without clobbering siblings."""

    def test_merge_preserves_other_servers(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "other-tool": {"command": "other", "args": ["serve"]},
                    },
                    "unrelatedTopLevel": {"keep": True},
                }
            ),
            encoding="utf-8",
        )

        result = install("cursor", "user", config_path_override=target)
        assert result.action == "merge"

        data = json.loads(target.read_text(encoding="utf-8"))
        assert "other-tool" in data["mcpServers"]
        assert data["mcpServers"]["other-tool"]["command"] == "other"
        assert "recon" in data["mcpServers"]
        assert data["unrelatedTopLevel"]["keep"] is True

    def test_merge_when_recon_already_matches_is_noop(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        block = build_recon_block()
        target.write_text(json.dumps({"mcpServers": {"recon": block}}), encoding="utf-8")

        plan = plan_install("cursor", "user", config_path_override=target)
        assert plan.action == "merge"
        assert plan.existing_block == block

    def test_merge_when_no_mcpservers_key_yet(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(json.dumps({"theme": "dark"}), encoding="utf-8")

        result = install("cursor", "user", config_path_override=target)
        assert result.action == "merge"
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["theme"] == "dark"
        assert "recon" in data["mcpServers"]


class TestInstallRefusals:
    def test_deep_existing_json_is_refused_cleanly(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            '{"x":' + "[" * 20_000 + "0" + "]" * 20_000 + "}",
            encoding="utf-8",
        )

        with pytest.raises(InstallError, match="nested"):
            plan_install("cursor", "user", config_path_override=target)

    def test_oversized_existing_json_is_refused_cleanly(self, tmp_path: Path) -> None:
        from recon_tool.mcp_client.config_json import MAX_CLIENT_CONFIG_BYTES

        target = tmp_path / "mcp.json"
        target.write_bytes(b" " * (MAX_CLIENT_CONFIG_BYTES + 1))

        with pytest.raises(InstallError, match="maximum size"):
            plan_install("cursor", "user", config_path_override=target)

    def test_refuse_overwrite_differing_recon_block_without_force(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "recon": {"command": "uvx", "args": ["--from", "recon-tool", "recon", "mcp"]},
                    }
                }
            ),
            encoding="utf-8",
        )

        with pytest.raises(InstallError, match="already has"):
            plan_install("cursor", "user", config_path_override=target)

    def test_force_overwrites_existing_recon_block(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps({"mcpServers": {"recon": {"command": "old-binary", "args": ["mcp"]}}}),
            encoding="utf-8",
        )

        result = install("cursor", "user", config_path_override=target, force=True)
        assert result.action == "replace"
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["mcpServers"]["recon"]["command"] != "old-binary"

    @pytest.mark.parametrize("malformed", [None, "managed-externally", [], 7, False])
    def test_refuse_non_object_existing_recon_block(self, tmp_path: Path, malformed: object) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(json.dumps({"mcpServers": {"recon": malformed}}), encoding="utf-8")

        with pytest.raises(InstallError, match="not an object"):
            plan_install("cursor", "user", config_path_override=target)

    def test_refuse_unparseable_json(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text("{not: valid json", encoding="utf-8")

        with pytest.raises(InstallError, match="not valid JSON"):
            plan_install("cursor", "user", config_path_override=target)

    def test_refuse_when_top_level_is_not_object(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(json.dumps([1, 2, 3]), encoding="utf-8")

        with pytest.raises(InstallError, match="not an object"):
            plan_install("cursor", "user", config_path_override=target)

    def test_refuse_when_mcpservers_is_not_object(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(json.dumps({"mcpServers": "wrong"}), encoding="utf-8")

        with pytest.raises(InstallError, match="not an object"):
            plan_install("cursor", "user", config_path_override=target)

    def test_refuse_when_config_path_is_a_directory(self, tmp_path: Path) -> None:
        # Common reflex error: trailing slash, or pointing at a parent.
        with pytest.raises(InstallError, match="directory, not a config file"):
            plan_install("cursor", "user", config_path_override=tmp_path)


class TestUserFieldPreservation:
    """The fork audit found that --force used to clobber `env`,
    `disabled`, and a non-empty `autoApprove`. These tests pin the
    fixed behavior: only `command` and `args` are authoritative on
    the install side; everything else the user added stays."""

    def test_force_preserves_custom_env_dict(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "recon": {
                            "command": "old-recon",
                            "args": ["mcp"],
                            "env": {"DEBUG": "1", "RECON_HOME": "/srv/recon"},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        install("cursor", "user", config_path_override=target, force=True)
        data = json.loads(target.read_text(encoding="utf-8"))
        recon = data["mcpServers"]["recon"]
        assert recon["env"] == {"DEBUG": "1", "RECON_HOME": "/srv/recon"}
        assert recon["command"] != "old-recon"  # canonical refresh still happened

    def test_force_preserves_existing_autoapprove_entries(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "recon": {
                            "command": "old-recon",
                            "args": ["mcp"],
                            "autoApprove": ["lookup_tenant", "analyze_posture"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        install("cursor", "user", config_path_override=target, force=True)
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["mcpServers"]["recon"]["autoApprove"] == ["lookup_tenant", "analyze_posture"]

    def test_force_preserves_disabled_and_unknown_keys(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "recon": {
                            "command": "old-recon",
                            "args": ["mcp"],
                            "disabled": False,
                            "_note": "kept by ops on 2026-04-01",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        install("cursor", "user", config_path_override=target, force=True)
        data = json.loads(target.read_text(encoding="utf-8"))
        recon = data["mcpServers"]["recon"]
        assert recon["disabled"] is False
        assert recon["_note"] == "kept by ops on 2026-04-01"

    def test_install_seeds_empty_autoapprove_only_when_absent(self, tmp_path: Path) -> None:
        """A fresh install should surface the canonical `autoApprove: []`
        so users see the field exists; reruns must not reset it."""
        target = tmp_path / "mcp.json"

        install("cursor", "user", config_path_override=target)
        data1 = json.loads(target.read_text(encoding="utf-8"))
        assert data1["mcpServers"]["recon"]["autoApprove"] == []

        # Operator hand-edits to allow some tools.
        data1["mcpServers"]["recon"]["autoApprove"] = ["lookup_tenant"]
        target.write_text(json.dumps(data1), encoding="utf-8")

        # Rerun must not reset their hand-curated list.
        install("cursor", "user", config_path_override=target)
        data2 = json.loads(target.read_text(encoding="utf-8"))
        assert data2["mcpServers"]["recon"]["autoApprove"] == ["lookup_tenant"]


class TestIdempotency:
    """Reruns on an unchanged config must short-circuit — no rewrite,
    no mtime change, no Cursor/VS Code file-watcher reload loop."""

    def test_rerun_with_only_canonical_keys_is_noop(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        install("cursor", "user", config_path_override=target)
        first_mtime = target.stat().st_mtime_ns

        # Sleep is unnecessary — if we write at all, mtime changes;
        # if we don't, mtime is identical regardless of clock resolution.
        install("cursor", "user", config_path_override=target)

        assert target.stat().st_mtime_ns == first_mtime

    def test_rerun_after_user_added_extra_field_still_idempotent(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        install("cursor", "user", config_path_override=target)

        # Operator adds a field the canonical block doesn't know about.
        data = json.loads(target.read_text(encoding="utf-8"))
        data["mcpServers"]["recon"]["disabled"] = False
        target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        first_mtime = target.stat().st_mtime_ns

        # Without --force, rerun must succeed (the canonical fields are
        # unchanged) AND must not rewrite the file (idempotency holds
        # over the operator's extra fields).
        result = install("cursor", "user", config_path_override=target)
        assert result.action == "merge"
        assert target.stat().st_mtime_ns == first_mtime

        data2 = json.loads(target.read_text(encoding="utf-8"))
        assert data2["mcpServers"]["recon"]["disabled"] is False


class TestEncodingAndLineEndings:
    """The fork audit flagged BOM, ensure_ascii, and CRLF risk on
    Windows. Pin the fixed behavior."""

    def test_utf8_bom_is_consumed_on_read(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        # Some Windows tools (Notepad with old encoding setting,
        # PowerShell `>` redirect on certain versions) prepend a BOM.
        body = json.dumps({"mcpServers": {"other-tool": {"command": "x"}}})
        target.write_bytes("﻿".encode() + body.encode("utf-8"))

        # Must not raise InstallError("not valid JSON").
        result = install("cursor", "user", config_path_override=target)
        assert result.action == "merge"
        data = json.loads(target.read_text(encoding="utf-8"))
        assert "other-tool" in data["mcpServers"]
        assert "recon" in data["mcpServers"]

    def test_unicode_in_unrelated_fields_round_trips(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {"sibling": {"description": "café — résumé"}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        install("cursor", "user", config_path_override=target)

        # Read as raw bytes so we can assert no \uXXXX escape sequences leaked in.
        raw = target.read_bytes().decode("utf-8")
        assert "café" in raw
        assert "résumé" in raw
        assert "\\u00e9" not in raw

    def test_writes_lf_line_endings_even_on_windows(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        install("cursor", "user", config_path_override=target)

        raw_bytes = target.read_bytes()
        # No CR bytes anywhere — pure LF.
        assert b"\r\n" not in raw_bytes
        assert b"\r" not in raw_bytes


class TestCLI:
    def test_install_help(self) -> None:
        result = runner.invoke(app, ["mcp", "install", "--help"])
        assert result.exit_code == 0
        assert "client" in result.output.lower()

    def test_install_verification_keeps_commands_copyable_at_narrow_width(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        output = io.StringIO()
        console = Console(file=output, width=40, color_system=None)
        monkeypatch.setattr("recon_tool.cli.mcp.get_err_console", lambda: console)

        config_path = Path("profile with spaces") / "mcp.json"
        _render_install_verification("claude-desktop", config_path)

        lines = output.getvalue().splitlines()
        assert any(line.strip() == "recon doctor --mcp" for line in lines)
        assert any(line.strip() == "recon mcp doctor" for line in lines)
        assert any(
            line.strip().startswith("recon doctor --client=claude-desktop --config-path ") and str(config_path) in line
            for line in lines
        )
        assert not any(line.startswith("--client=") for line in lines)

    def test_install_dry_run_emits_plan_without_writing(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
                "--dry-run",
            ],
        )
        assert result.exit_code == 0
        assert "client" in result.output
        assert "cursor" in result.output
        assert "dry-run" in result.output.lower()
        assert "sys.path[:] = [p for p in sys.path" in result.output
        assert "sys.path[:] = ;" not in result.output
        block_start = result.output.index("{", result.output.index("new client stanza:"))
        parsed_block, _ = json.JSONDecoder().raw_decode(result.output[block_start:])
        expected = plan_install("cursor", "user", config_path_override=target)
        assert parsed_block == {"mcpServers": {"recon": expected.new_block}}
        assert not target.exists()

    def test_install_dry_run_stdout_carries_only_the_stanza_json(self, tmp_path: Path) -> None:
        """`recon mcp install --dry-run > stanza.json` must capture valid
        JSON: the client/scope/path/action plan lines are diagnostics and
        belong on stderr, leaving the stanza as the sole stdout payload."""
        target = tmp_path / "mcp.json"
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
                "--dry-run",
            ],
        )
        assert result.exit_code == 0
        parsed = json.loads(result.stdout)
        expected = plan_install("cursor", "user", config_path_override=target)
        assert parsed == {"mcpServers": {"recon": expected.new_block}}
        assert "client" in result.stderr
        assert "dry-run" in result.stderr.lower()

    def test_install_plan_renders_markup_like_path_as_literal(self, tmp_path: Path) -> None:
        target = tmp_path / "[bold]config" / "mcp.json"
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
                "--dry-run",
            ],
        )

        assert result.exit_code == 0
        assert "[bold]config" in "".join(result.output.split())
        assert not target.exists()

    def test_install_refusal_renders_hostile_detail_as_bounded_literal(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        hostile = "[red]forged[/red]\n  ok  forged-row\x1b]52;c;cGF5bG9hZA==\x07" + "x" * 2500

        def _refuse(*_args: object, **_kwargs: object) -> object:
            raise InstallError(hostile)

        monkeypatch.setattr("recon_tool.mcp_client.install.plan_install", _refuse)
        result = runner.invoke(app, ["mcp", "install", "--client", "cursor"])

        assert result.exit_code == 2
        assert "[red]forged[/red]" in result.output
        assert "\n  ok  forged-row" not in result.output
        assert "\x1b]52" not in result.output
        assert "[truncated]" in result.output

    def test_install_vscode_dry_run_uses_servers_key(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "vscode",
                "--config-path",
                str(target),
                "--dry-run",
            ],
        )

        assert result.exit_code == 0
        block_start = result.output.index("{", result.output.index("new client stanza:"))
        parsed_block, _ = json.JSONDecoder().raw_decode(result.output[block_start:])
        expected = plan_install("vscode", "workspace", config_path_override=target)
        assert parsed_block == {"servers": {"recon": expected.new_block}}
        assert "mcpServers" not in parsed_block
        assert not target.exists()

    def test_install_writes_file(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
            ],
        )
        assert result.exit_code == 0
        assert target.exists()
        data = json.loads(target.read_text(encoding="utf-8"))
        assert "recon" in data["mcpServers"]
        assert "recon doctor --mcp" in result.output
        assert "recon mcp doctor" in result.output
        assert "recon doctor --client=cursor" in result.output

    def test_install_unknown_client_validation_error(self) -> None:
        result = runner.invoke(app, ["mcp", "install", "--client", "atom"])
        assert result.exit_code != 0
        assert "Unknown client" in result.output or "atom" in result.output

    def test_install_bad_scope_validation_error(self, tmp_path: Path) -> None:
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--scope",
                "global",
                "--config-path",
                str(tmp_path / "x.json"),
            ],
        )
        assert result.exit_code != 0
        assert "scope" in result.output.lower()

    def test_install_refuses_existing_recon_without_force(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "recon": {"command": "old", "args": ["mcp"]},
                    }
                }
            ),
            encoding="utf-8",
        )
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
            ],
        )
        assert result.exit_code != 0
        assert "refused" in result.output.lower() or "already" in result.output.lower()

    def test_install_with_force_replaces(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps({"mcpServers": {"recon": {"command": "old", "args": ["mcp"]}}}),
            encoding="utf-8",
        )
        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                str(target),
                "--force",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["mcpServers"]["recon"]["command"] != "old"


class TestAtomicWrite:
    """A failed write must never leave the user with a truncated config.

    The fix uses a sibling tempfile + os.replace, so the rename is the
    only file-content-changing op the operator's filesystem ever sees.
    """

    def test_no_tmpfile_debris_after_successful_install(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"

        install("cursor", "user", config_path_override=target)

        # Only the real config should be present — no `*.tmp` siblings.
        siblings = sorted(p.name for p in tmp_path.iterdir())
        assert siblings == ["mcp.json"], f"unexpected debris: {siblings}"

    def test_install_preserves_config_symlink(self, tmp_path: Path) -> None:
        real_target = tmp_path / "real" / "mcp.json"
        real_target.parent.mkdir()
        real_target.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
        link = tmp_path / "mcp.json"
        try:
            link.symlink_to(real_target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        install("cursor", "user", config_path_override=link)

        assert link.is_symlink()
        assert "recon" in json.loads(real_target.read_text(encoding="utf-8"))["mcpServers"]

    def test_partial_write_failure_preserves_original_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "mcp.json"
        original = (
            json.dumps(
                {"mcpServers": {"sibling": {"command": "untouched", "args": ["serve"]}}},
                indent=2,
            )
            + "\n"
        )
        target.write_text(original, encoding="utf-8")

        # Simulate a disk-full / network-drop / antivirus-block on the
        # final rename step. The tempfile got written, but the rename
        # never completed.
        original_replace = os.replace

        def _failing_replace(_src: str, _dst: str) -> None:
            raise OSError("simulated disk full")

        monkeypatch.setattr("recon_tool.mcp_install.os.replace", _failing_replace)

        with pytest.raises(OSError, match="simulated disk full"):
            install("cursor", "user", config_path_override=target)

        # Original file must still be byte-for-byte intact.
        assert target.read_text(encoding="utf-8") == original
        # No tempfile debris left next to the real config.
        siblings = sorted(p.name for p in tmp_path.iterdir())
        assert siblings == ["mcp.json"], f"tempfile leaked: {siblings}"

        # And recovery: with the simulated failure cleared, the next
        # install run must succeed and produce a clean merged config.
        monkeypatch.setattr("recon_tool.mcp_install.os.replace", original_replace)
        install("cursor", "user", config_path_override=target)
        merged = json.loads(target.read_text(encoding="utf-8"))
        assert "sibling" in merged["mcpServers"]
        assert "recon" in merged["mcpServers"]


class TestPathExpansion:
    """`--config-path` reflexively gets `~`-prefixed paths from operators
    on macOS / Linux. Pathlib doesn't expand them on its own."""

    def test_tilde_expands_in_cli_config_path(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Pretend $HOME is tmp_path so `~/...` resolves under our test sandbox.
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                "~/recon-test.json",
            ],
        )
        assert result.exit_code == 0, result.output
        expected = tmp_path / "recon-test.json"
        assert expected.exists()
        data = json.loads(expected.read_text(encoding="utf-8"))
        assert "recon" in data["mcpServers"]

    def test_envvar_expands_in_cli_config_path(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECON_TEST_DIR", str(tmp_path))

        # ``${RECON_TEST_DIR}`` (curly-brace POSIX form) is expanded by
        # ``os.path.expandvars`` on every platform — Python's stdlib
        # treats both ``$name`` and ``${name}`` as portable, while
        # ``%name%`` is Windows-only. Pick the cross-platform form so
        # the install code path runs the same way under CI on Linux
        # and on Windows-local development.
        import os

        raw = os.path.join("${RECON_TEST_DIR}", "envvar-test.json")

        result = runner.invoke(
            app,
            [
                "mcp",
                "install",
                "--client",
                "cursor",
                "--config-path",
                raw,
            ],
        )
        assert result.exit_code == 0, result.output
        assert (tmp_path / "envvar-test.json").exists()


class TestHomeDirFailure:
    """`Path.home()` raises RuntimeError when neither HOME nor USERPROFILE
    is set. Some Docker images and CI sandboxes hit this. The install
    command should produce an actionable error, not a Python traceback."""

    def test_unresolvable_home_produces_install_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _raise() -> Path:
            raise RuntimeError("Could not determine home directory.")

        monkeypatch.setattr(Path, "home", staticmethod(_raise))

        with pytest.raises(InstallError, match="cannot resolve user home"):
            resolve_config_path("cursor", "user", platform_name="linux")


class TestSupportedClientsConstantStaysCurrent:
    """Catches the failure where someone adds a new client to the path
    table but forgets to expose it in SUPPORTED_CLIENTS (or vice versa)."""

    def test_every_supported_client_resolves_a_path(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        monkeypatch.chdir(tmp_path)
        for client in SUPPORTED_CLIENTS:
            scope = default_scope(client)
            path = resolve_config_path(client, scope)
            assert path is not None
            if client == "codex":
                assert path.name == "config.toml"
            else:
                assert path.name.endswith(".json")


class TestVscodeServersKey:
    """VS Code's .vscode/mcp.json maps servers under a top-level `servers`
    key, not `mcpServers`. Codex uses `mcp_servers`. Every other client uses
    `mcpServers`."""

    def test_servers_key_helper(self) -> None:
        from recon_tool.mcp_client.install import servers_key

        assert servers_key("vscode") == "servers"
        assert servers_key("claude-code") == "mcpServers"
        assert servers_key("claude-desktop") == "mcpServers"
        assert servers_key("cursor") == "mcpServers"
        assert servers_key("windsurf") == "mcpServers"
        assert servers_key("kiro") == "mcpServers"
        assert servers_key("codex") == "mcp_servers"
        assert servers_key("gemini") == "mcpServers"

    def test_install_vscode_writes_servers_not_mcpservers(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        install("vscode", "workspace", config_path_override=target)
        data = json.loads(target.read_text(encoding="utf-8"))
        assert "servers" in data
        assert "mcpServers" not in data
        assert data["servers"]["recon"]["args"] == build_recon_block()["args"]
        assert data["servers"]["recon"]["type"] == "stdio"
        assert "autoApprove" not in data["servers"]["recon"]

    def test_install_vscode_removes_legacy_unsupported_autoapprove(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(
            json.dumps(
                {
                    "servers": {
                        "recon": {
                            "command": "old",
                            "args": ["mcp"],
                            "autoApprove": ["lookup_tenant"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        install("vscode", "workspace", config_path_override=target, force=True)

        recon_block = json.loads(target.read_text(encoding="utf-8"))["servers"]["recon"]
        assert recon_block["type"] == "stdio"
        assert "autoApprove" not in recon_block

    def test_install_claude_code_defers_to_client_permissions(self, tmp_path: Path) -> None:
        target = tmp_path / ".claude.json"

        install("claude-code", "user", config_path_override=target)

        recon_block = json.loads(target.read_text(encoding="utf-8"))["mcpServers"]["recon"]
        assert "autoApprove" not in recon_block

    def test_install_vscode_merges_into_existing_servers(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        target.write_text(json.dumps({"servers": {"other": {"command": "x"}}}), encoding="utf-8")
        install("vscode", "workspace", config_path_override=target)
        data = json.loads(target.read_text(encoding="utf-8"))
        assert "other" in data["servers"]
        assert "recon" in data["servers"]

    def test_install_non_vscode_still_writes_mcpservers(self, tmp_path: Path) -> None:
        target = tmp_path / "mcp.json"
        install("cursor", "user", config_path_override=target)
        data = json.loads(target.read_text(encoding="utf-8"))
        assert "mcpServers" in data
        assert "servers" not in data


class TestWorkspaceSymlinkSafety:
    def test_implicit_workspace_symlink_escaping_cwd_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        target = outside / "mcp.json"
        target.write_text("{}", encoding="utf-8")

        vscode_dir = workspace / ".vscode"
        vscode_dir.mkdir()
        link = vscode_dir / "mcp.json"
        try:
            link.symlink_to(target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        monkeypatch.chdir(workspace)
        with pytest.raises(InstallError, match="outside current directory"):
            plan_install("vscode", "workspace")

        with pytest.raises(InstallError, match="outside current directory"):
            install("vscode", "workspace")

    def test_implicit_workspace_symlink_dir_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        outside = tmp_path / "outside_vscode"
        outside.mkdir()
        target = outside / "mcp.json"
        target.write_text("{}", encoding="utf-8")

        vscode_link = workspace / ".vscode"
        try:
            vscode_link.symlink_to(outside)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        monkeypatch.chdir(workspace)
        with pytest.raises(InstallError, match="outside current directory"):
            plan_install("vscode", "workspace")

        with pytest.raises(InstallError, match="outside current directory"):
            install("vscode", "workspace")

    def test_implicit_workspace_symlink_inside_cwd_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        target = workspace / "actual_mcp.json"
        target.write_text("{}", encoding="utf-8")

        vscode_dir = workspace / ".vscode"
        vscode_dir.mkdir()
        link = vscode_dir / "mcp.json"
        try:
            link.symlink_to(target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        monkeypatch.chdir(workspace)
        with pytest.raises(InstallError, match="workspace symlink"):
            plan_install("vscode", "workspace")

        with pytest.raises(InstallError, match="workspace symlink"):
            install("vscode", "workspace")

    def test_explicit_symlink_binds_target_path(self, tmp_path: Path) -> None:
        real_target = tmp_path / "real" / "mcp.json"
        real_target.parent.mkdir()
        real_target.write_text("{}", encoding="utf-8")
        link = tmp_path / "mcp.json"
        try:
            link.symlink_to(real_target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        plan = plan_install("cursor", "user", config_path_override=link)
        assert plan.target_path == real_target.resolve()

        result = install("cursor", "user", config_path_override=link)
        assert result.target_path == real_target.resolve()
        assert link.is_symlink()
        assert "recon" in json.loads(real_target.read_text(encoding="utf-8"))["mcpServers"]

    def test_link_swap_redirection_is_detected_and_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_target = tmp_path / "real" / "mcp.json"
        real_target.parent.mkdir()
        real_target.write_text("{}", encoding="utf-8")
        evil_target = tmp_path / "evil" / "mcp.json"
        evil_target.parent.mkdir()
        evil_target.write_text("{}", encoding="utf-8")

        link = tmp_path / "mcp.json"
        try:
            link.symlink_to(real_target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        from recon_tool.mcp_client.install import _atomic_write_text

        with pytest.raises(InstallError, match="target path changed"):
            _atomic_write_text(link, "{}", target_path=evil_target.resolve())

    def test_cli_displays_target_when_symlinked(self, tmp_path: Path) -> None:
        real_target = tmp_path / "real" / "mcp.json"
        real_target.parent.mkdir()
        real_target.write_text("{}", encoding="utf-8")
        link = tmp_path / "mcp.json"
        try:
            link.symlink_to(real_target)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable: {exc}")

        result = runner.invoke(app, ["mcp", "install", "--client", "cursor", "--config-path", str(link), "--dry-run"])
        assert result.exit_code == 0
        normalized = "".join(result.output.split())
        assert "target" in result.output
        assert "real" in normalized
        assert real_target.name in normalized


def test_mcp_install_help_renders_codex_toml_table_literally() -> None:
    result = runner.invoke(app, ["mcp", "install", "--help"])
    assert result.exit_code == 0
    assert "[mcp_servers.recon]" in result.output
    assert "receives a  TOML table" not in result.output
