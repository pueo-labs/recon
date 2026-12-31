# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownArgumentType=none, reportUnknownMemberType=none, reportUnknownVariableType=none
"""Regression checks for current maintainer and architecture documentation."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from datetime import date
from pathlib import Path

import pytest
import yaml

from recon_tool.formatter.serialize import CSV_COLUMNS

ROOT = Path(__file__).resolve().parents[1]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _project_release() -> tuple[str, str]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    match = re.search(rf"^## \[{re.escape(version)}] - (\d{{4}}-\d{{2}}-\d{{2}})$", _read("CHANGELOG.md"), re.MULTILINE)
    assert match is not None
    return version, match.group(1)


def test_historical_commit_references_resolve_to_corrected_ids() -> None:
    security = _read("docs/security-audit-resolutions.md")
    roadmap = _read("docs/roadmap-history.md")
    combined = "\n".join((security, roadmap))

    for invalid in (
        "f9b3415",
        "6abbae1",
        "722220f",
        "f8b12dd",
        "b81a701",
        "ec14bdc",
        "cca815c",
    ):
        assert f"`{invalid}`" not in combined

    for corrected in (
        "3e09a42",
        "e3c5965",
        "332534d",
        "07c2bb4",
        "8abc036",
        "8799840",
        "c116abf",
    ):
        assert f"`{corrected}`" in combined


def test_backticked_commit_receipts_exist() -> None:
    shallow = subprocess.run(
        ["git", "rev-parse", "--is-shallow-repository"],  # noqa: S607
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if shallow.returncode == 0 and shallow.stdout.strip() == "true":
        pytest.skip("historical receipt validation requires full Git history; the CI repository-policy job enforces it")

    paths = [
        ROOT / "CHANGELOG.md",
        *(ROOT / "docs").rglob("*.md"),
        *(ROOT / "validation").rglob("*.md"),
    ]
    hashes = {
        match.group(1)
        for path in paths
        for match in re.finditer(r"`([0-9a-f]{7,40})`", path.read_text(encoding="utf-8"))
    }
    missing = []
    for commit_hash in sorted(hashes):
        result = subprocess.run(  # noqa: S603 - validated hex receipt from tracked docs
            ["git", "cat-file", "-e", f"{commit_hash}^{{commit}}"],  # noqa: S607
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
        if result.returncode != 0:
            missing.append(commit_hash)

    assert missing == []


def test_active_contributor_paths_use_src_layout() -> None:
    contributing = _read("CONTRIBUTING.md")
    validation = _read("validation/README.md")

    assert re.search(r"(?<!src/)recon_tool/", contributing) is None
    assert re.search(r"(?<!src/)recon_tool/", validation) is None

    for filename in (
        "ai.yaml",
        "crm-marketing.yaml",
        "data-analytics.yaml",
        "discovered-signals.yaml",
        "email.yaml",
        "infrastructure.yaml",
        "productivity.yaml",
        "security.yaml",
        "surface.yaml",
        "verifications.yaml",
        "verticals.yaml",
    ):
        assert filename in contributing


def test_security_and_maintainer_docs_name_current_runtime_surfaces() -> None:
    security = _read("docs/security.md")
    resolutions = _read("docs/security-audit-resolutions.md")
    loop = _read("docs/maintainer-loop-runbook.md")

    for required in (
        "src/recon_tool/data/fingerprints.generated.json",
        "src/recon_tool/server/app.py",
        "blocking `pip-audit` gates",
        "MTA-STS",
        "explicit opt-in direct probes",
    ):
        assert required in security

    assert ".agent/maintainer-loop-state.json" in loop
    assert "validation/local/maintainer-loop-state.json" not in loop
    for receipt in (
        "src/recon_tool/sources/dns_tables.py::is_public_dns_name",
        "src/recon_tool/sources/dns.py::_resolve_cname_chain",
        "src/recon_tool/sources/dns_infra.py::detect_m365_cnames",
    ):
        assert receipt in resolutions

    assert "Closed in v2.6.4: unresolved HTTP destinations and MCP diagnostic side effects" in resolutions
    assert "| **Fully closed** | **v2.6.4** |" in resolutions
    assert "| **Fully closed** | **Unreleased** |" not in resolutions


def test_security_triage_rules_preserve_revision_and_bypass_distinctions() -> None:
    ledger = _read("docs/security-audit-resolutions.md")
    sections = (_read("SECURITY.md"), ledger.split("## ", 1)[0], ledger.split("## Process notes", 1)[1])
    for section in sections:
        text = " ".join(section.split())
        for required in (
            "closure does not override a reproducible bypass or regression",
            "same already-fixed attack path",
            "verify and link the closure receipt",
            "newer revision, alternate attack path, or reproducible bypass",
            "reopen or create a linked finding",
            "revision or reproduction evidence is insufficient",
            "do not assume the report is stale",
        ):
            assert required in text.lower()
    residual = ledger.split("## Closed in v2.6.4:", 1)[1].split("\n## ", 1)[0]
    assert "https://github.com/pueo-labs/recon/releases/tag/v2.19.0" in residual
    assert "unreleased" not in residual.lower()


def test_traceability_records_current_mutation_gate() -> None:
    traceability = _read("docs/traceability-matrix.md")

    for required in (
        "Round 6",
        "91.35%",
        "655 killed",
        "62 survivors of 717",
        "88% floor",
    ):
        assert required in traceability

    assert "102 survivors of 1,083" not in traceability


def test_historical_v18_summary_does_not_link_unpublished_raw_results() -> None:
    summary = _read("validation/v1.8-validation-summary.md")
    normalized = " ".join(summary.split())

    for unpublished in (
        "v1.8-validation-results.json",
        "v1.8-validation-results-v2.json",
    ):
        assert unpublished not in summary

    for required in (
        "intentionally kept private",
        "cannot be independently reproduced from the public checkout",
        "does not reproduce this historical cohort",
    ):
        assert required in normalized


def test_math_docs_distinguish_semantic_baseline_from_current_review() -> None:
    version, release_date = _project_release()
    for path in ("docs/correlation.md", "docs/statistical-assurance.md"):
        text = _read(path)
        assert "Semantic baseline established for recon v2.4.0" in text
        review = re.search(rf"Reviewed against v{re.escape(version)} on\s+(\d{{4}}-\d{{2}}-\d{{2}})\.", text)
        assert review is not None
        # A later review of the same release is valid and should retain its
        # actual date, not be backdated to the release merely to pass a gate.
        assert date.fromisoformat(review.group(1)) >= date.fromisoformat(release_date)


@pytest.mark.parametrize("path", ["docs/correlation.md", "docs/statistical-assurance.md"])
def test_math_docs_record_cancelled_m365_design_and_compatible_default(path: str) -> None:
    text = _read(path)
    normalized = " ".join(text.split())

    assert "four-arm M365 study was cancelled before target collection on 2026-08-13" in normalized
    assert "2026-08-13-quality-arm-identifiability.md" in text
    assert "post-mortem" in text
    assert "structural-identifiability and dominance preflight" in normalized
    assert "new preregistration" in normalized
    assert "implicit v2 fusion default remains enabled and silent" in normalized
    assert "first statistical task is a paired" not in normalized
    assert "first task is one paired" not in normalized


def test_documented_current_catalog_counts_match_the_generated_catalog() -> None:
    """Docs that state the catalog's *current* size must agree with the catalog.

    Three documents each carried a different "current" count, all stale, because
    nothing tied the prose to the artifact. The frozen promotion-gate baseline in
    docs/roadmap.md is deliberately a fixed reference point and is not checked
    here; only claims about what the catalog holds today are.
    """
    catalog = json.loads(_read("src/recon_tool/data/fingerprints.generated.json"))
    entries = 0
    detections = 0
    dated = 0
    slugs: set[str] = set()
    for source in catalog["sources"]:
        for fingerprint in source.get("fingerprints", ()):
            entries += 1
            slugs.add(fingerprint["slug"])
            detections += len(fingerprint.get("detections", ()) or ())
            dated += sum(bool(rule.get("verified")) for rule in fingerprint.get("detections", ()) or ())

    assert entries == catalog["fingerprint_count"]
    assert detections == catalog["detection_count"]

    assert (
        f"The catalog currently holds {entries:,} entries across {len(slugs):,} unique slugs, "
        f"with {detections:,}\ndetections." in _read("docs/roadmap.md")
    )
    assert f"The catalog carries {entries:,} entries and {detections:,} detection rules" in _read(
        "docs/catalog-strategy.md"
    )
    assert f"The catalog has {entries:,} entries and {detections:,} detections." in _read("docs/strategic-gap-audit.md")
    share = f"{dated:,} of {detections:,} detections carry a `verified` date ({100 * dated / detections:.1f} percent)"
    for guide in ("docs/catalog-strategy.md", "docs/strategic-gap-audit.md"):
        assert share in " ".join(_read(guide).split())

    readme = _read("README.md")
    assert f"**{entries:,} vendor entries ({detections:,} rules)**" in readme
    assert f"{entries:,} vendor entries and {detections:,} rules" in readme

    pipeline_svg = _read("docs/assets/pipeline-overview.svg")
    assert f"{entries:,}-entry detection catalog" in pipeline_svg
    assert f"{entries:,} vendors, {detections:,} rules" in pipeline_svg


def test_batch_csv_documentation_matches_runtime_contract() -> None:
    operational_contract = _read("docs/operational-contract.md")
    normalized = " ".join(operational_contract.split())

    assert f"`{','.join(CSV_COLUMNS)}`" in operational_contract
    for required in (
        "A successful lookup leaves `error` empty.",
        "A failed lookup populates `domain` and `error`",
        "first character after leading whitespace or Unicode format characters",
        "recon prefixes the cell with a single quote",
        "successful observation fields and to failure domains and messages",
    ):
        assert required in normalized


def test_public_issue_forms_enforce_target_data_boundary() -> None:
    template_root = ROOT / ".github" / "ISSUE_TEMPLATE"
    assert not (template_root / "bug_report.md").exists()
    assert not (template_root / "fingerprint_request.md").exists()

    for filename in ("bug_report.yml", "fingerprint_request.yml"):
        raw = yaml.safe_load((template_root / filename).read_text(encoding="utf-8"))
        assert isinstance(raw, dict)
        body = raw.get("body")
        assert isinstance(body, list)
        acknowledgement = next(
            item for item in body if isinstance(item, dict) and item.get("id") == "public_data_acknowledgement"
        )
        options = acknowledgement["attributes"]["options"]
        assert options
        assert all(option.get("required") is True for option in options)

    bug_form = _read(".github/ISSUE_TEMPLATE/bug_report.yml")
    fingerprint_form = _read(".github/ISSUE_TEMPLATE/fingerprint_request.yml")
    assert "paste the full `--json --explain`" not in bug_form
    assert "Known customers" not in fingerprint_form
    assert "real customer or evaluated-target" in fingerprint_form
    assert "private non-security report" in _read("docs/data-handling-policy.md").lower()
    assert "Private Non-Security Target-Data Reports" in _read("SECURITY.md")
