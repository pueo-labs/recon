# recon

<!-- mcp-name: io.github.pueo-labs/recon -->

[![CI](https://github.com/pueo-labs/recon/actions/workflows/ci.yml/badge.svg)](https://github.com/pueo-labs/recon/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/recon-tool.svg?cacheSeconds=300)](https://pypi.org/project/recon-tool/)
[![Python](https://img.shields.io/pypi/pyversions/recon-tool.svg?cacheSeconds=300)](https://pypi.org/project/recon-tool/)
[![License](https://img.shields.io/pypi/l/recon-tool.svg?cacheSeconds=300)](https://github.com/pueo-labs/recon/blob/main/LICENSE)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/pueo-labs/recon/badge)](https://scorecard.dev/viewer/?uri=github.com/pueo-labs/recon)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15800/badge)](https://www.bestpractices.dev/projects/15800)

Point `recon` at any domain to map its **public email, identity, cloud, AI, and SaaS footprint** with zero API keys, zero credentials, and zero port scans. Run it as a fast terminal lookup, versioned automation JSON, tamper-evident review bundle, or local MCP server.

- **Evidence-first, never black-box guesses:** Matches public DNS, certificate transparency (CT), and unauthenticated identity metadata against **924 vendor entries (1,285 rules)** plus custom local YAML rules. Run `--explain` to trace any claim to raw records, and keep missing data explicitly "not observed" rather than guessed.
- **CLI, audit bundles, and AI agents in one package:** Ships a compact terminal panel, `--plain`, `--json` (versioned v2 schema), `--md`, `--csv`, `recon review` handoff bundles, schema `1.1` observation capsules, opt-in local SQLite run history, and a **26-tool local MCP server** across 8 agent clients.
- **Agent-safe by construction:** When launched via MCP, `recon` automatically isolates lookups to **caller-safe encrypted DNS-over-HTTPS** so an untrusted or prompt-injected agent cannot probe your host, VPN, or split-horizon internal DNS.

recon reports bounded observations about a queried domain namespace, not a complete inventory or a security verdict. A domain does not establish organizational boundaries, a public record can outlive a decommissioned service, and confidence reflects source corroboration rather than the probability of active use.

## See the Output

![Synthetic recon output in a modern Linux terminal](https://raw.githubusercontent.com/pueo-labs/recon/main/docs/assets/terminal-demo.svg)

**Synthetic illustration, generated, not captured.** The real formatter renders
a deterministic, no-network fixture for Example Industries Ltd. No real
organization is depicted, and no live lookup of reserved `example.com`
reproduces this fixture.

<!-- terminal-demo-transcript:start -->
<details>
<summary>Accessible text transcript</summary>

```text
demo@recon:~$ recon example.com    # synthetic fixture, not a captured run
6 sources: 5 matched, 1 no match
Example Industries Ltd (unverified)
example.com
Reserved name: results are public residue, not an organization.
──────────────────────────────────────────────────────────────────────────────
  Provider      Microsoft 365 + Proofpoint gateway
  Tenant        a1b2c3d4-e5f6-7890-abcd-ef1234567890 • NA
  Tenant domain example-industries.onmicrosoft.example.com
  Auth          Federated
  Confidence    ●●● High (3 sources)


Services
  Email            Microsoft 365, Proofpoint, DMARC reject, DKIM,
                   SPF strict, MTA-STS enforce
  Identity         Okta
  Cloud            Cloudflare (CDN/edge), AWS Route 53 (DNS)
  Security         Wiz Security
  AI               Anthropic (Claude)
  Data & Analytics Snowflake, Datadog
  Collaboration    Slack, Atlassian (Jira/Confluence), GitHub, Zoom
                   Evidence roles: --explain


High-signal related domains
  login.example.com, support.example.com, status.example.com

Insights
  Email security: observed controls: DMARC reject, DKIM, SPF strict, MTA-STS
  Federated identity observed; identity-vendor indicators: Okta

```

</details>
<!-- terminal-demo-transcript:end -->

**What `recon` answers in one command:**

| Question | Observed surfaces |
|---|---|
| Identity & tenancy | Microsoft 365 / Entra tenant ID and region, Google Workspace, federation state, IdP TXT/CNAME indicators |
| Email routing & controls | Mail gateways (Proofpoint, Mimecast, etc.), SPF strictness, DKIM selectors, DMARC policy/`rua`, MTA-STS mode |
| Cloud, AI & SaaS footprint | Authoritative DNS, CDN/edge CNAMEs, CAA issuers, AI/SaaS verification markers, and high-signal CT subdomains |
| Drift & audit handoffs | Cached baseline deltas (`recon delta`), signed/verifiable bundles (`recon review`, `recon capsule`), local SQLite history |

## Quick Start

### 1. Install

Python 3.15 is the default runtime; 3.11 through 3.15 are supported. Install with an isolated package manager, or use the standalone user installer:

```bash
# Recommended with an existing Python (uv or pipx isolate CLI + MCP dependencies cleanly)
uv tool install --python 3.15 recon-tool
# or: pipx install --python python3.15 recon-tool
# or in an active virtualenv: pip install recon-tool
```

<details>
<summary>Standalone installers (installs recon + Python for your user account)</summary>

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/pueo-labs/recon/main/scripts/install.sh | bash
```

**Windows (PowerShell):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/pueo-labs/recon/main/scripts/install.ps1 | iex"
```

</details>

Open a new terminal after standalone installation. For review-before-run scripts, updates, checksums, and recovery, see the [installation guide](https://github.com/pueo-labs/recon/blob/main/docs/getting-started.md#install-or-update).

### 2. Verify installation and resolver health

```bash
recon --version      # offline install check
recon doctor         # online connectivity, wildcard-DNS, and environment diagnostics
```

### 3. Review collection boundaries, then run your first lookup

| Mode | What leaves your machine |
|---|---|
| **Default passive lookup** | Public DNS queries visible to recursive and authoritative infrastructure, public CT logs, unauthenticated identity endpoints, and `MTA-STS` (the only default target-owned HTTP request). |
| **Explicit opt-in only** | `--direct-probes` adds Google CSE and BIMI certificate probes; `recon history` stores local SQLite run records; `recon ct-queue` runs bounded CertSpotter fallback batches. |
| **Never performed** | No port scanning, no application crawling, no credentials or paid API keys, and no hosted service or telemetry. |

Replace the placeholder domain to run your first lookup:

```bash
recon "<domain-you-want-to-review>"
```

Ordinary lookups may reuse the 24-hour local result cache (and indicate when cached); results with unavailable sources are never cached for reuse, and `--no-cache` bypasses both reads and writes. If `recon` warns that related domains may be wildcard artifacts, run `recon doctor`. See [first lookup and cache behavior](https://github.com/pueo-labs/recon/blob/main/docs/getting-started.md#first-lookup).

## Common Commands

Use `--explain` to inspect source statuses and raw evidence behind any claim. Use `recon review` when handing findings to a colleague or downstream agent; it bypasses the lookup cache and packages observations, gaps, and provenance together.

```bash
# Single-domain triage, accessibility, structured JSON, and review handoffs
recon example.com                      # compact panel
recon example.com --explain             # raw evidence, source status, and gaps
recon example.com --plain               # linear text for screen readers and grep
recon example.com --json                # versioned v2 structured JSON
recon review example.com                # fresh, evidence-linked review bundle

# Batch scans, drift checks, local history, and custom vendor rules
recon batch domains.txt --json          # analyze an operator-supplied domain list
recon delta example.com                # compare against cached baseline
recon capsule capture example.com       # capture schema 1.1 observation capsule
recon history list --domain example.com # query opt-in local SQLite history
recon fingerprints search okta          # inspect or scaffold custom YAML rules
recon update                           # upgrade via original package manager
```

Multi-domain commands (`batch`, comparison, and history diffs) report observed similarities and differences without inferring ownership or a corporate relationship. See the [evidence-first review workflow](https://github.com/pueo-labs/recon/blob/main/docs/defender-workflow.md), [batch and delta guide](https://github.com/pueo-labs/recon/blob/main/docs/getting-started.md#batch-and-delta), [observation capsules](https://github.com/pueo-labs/recon/blob/main/docs/observation-capsules.md), [local run history](https://github.com/pueo-labs/recon/blob/main/docs/local-run-history.md), and [custom fingerprints](https://github.com/pueo-labs/recon/blob/main/docs/fingerprints.md).

## Use with an Agent

The PyPI package installs the CLI and MCP runtime. Wire the local stdio server (**26 tools**, **no API keys**) into Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Kiro, Codex, or Gemini CLI:

```bash
recon mcp install --client=claude-desktop
recon mcp doctor
```

Restart your client and start with manual tool approvals. In MCP mode, `recon` enforces [caller-safe encrypted DNS-over-HTTPS isolation](https://github.com/pueo-labs/recon/blob/main/docs/mcp.md#dns-view-isolation) by default so connected agents never query internal or split-horizon resolvers, keeps missing signals explicitly "not observed", not "not used", and surfaces partial collection failures instead of guessing. Local execution is the default, and the project does not operate a hosted service.

Example prompts to try once connected:

```text
Inspect alpha.invalid using recon and report observed email security controls, identity indicators, and any unavailable sources.
Compare alpha.invalid and beta.invalid without inferring ownership or corporate affiliation.
```

**Machine-readable discovery for agents and tooling:**

- [docs/surface-inventory.json](https://github.com/pueo-labs/recon/blob/main/docs/surface-inventory.json) and [docs/cli-surface.md](https://github.com/pueo-labs/recon/blob/main/docs/cli-surface.md): generated discovery index of CLI commands, flags, MCP tools, and resources (non-runtime discovery context; see [docs/schema.md](https://github.com/pueo-labs/recon/blob/main/docs/schema.md)).
- [AGENTS.md](https://github.com/pueo-labs/recon/blob/main/AGENTS.md): operating rules, evidence boundaries, and verification gates for coding agents.
- [docs/mcp.md](https://github.com/pueo-labs/recon/blob/main/docs/mcp.md) and [agents/README.md](https://github.com/pueo-labs/recon/blob/main/agents/README.md): MCP setup, supported clients, tool contracts, skills, and plugins.

## How It Works

![recon observation and assurance pipeline](https://raw.githubusercontent.com/pueo-labs/recon/main/docs/assets/pipeline-overview.svg)

- **Deterministic observation catalog:** 924 vendor entries and 1,285 rules match normalized DNS, CT, and identity records cleanly with lookalike-resistant label and prefix boundaries, separating what was observed from what timed out or failed.
- **Exact nine-node Bayesian network (zero LLM in core):** Runs exact variable elimination to compute model-relative support intervals alongside the panel's corroboration-based **Confidence** tier; intervals quantify model support, not real-world probability.
- **Fail-closed claim governance:** Every default claim family (30/30) and score surface maps to explicit provenance contracts audited in CI.
- **Verifiable software supply chain:** Releases ship with reproducible builds, CycloneDX SBOMs, and GitHub/PyPI provenance attestations tracked alongside OpenSSF Best Practices.

Read [how recon works](https://github.com/pueo-labs/recon/blob/main/docs/how-it-works.md), [worked sensitivity examples](https://github.com/pueo-labs/recon/blob/main/docs/evidence-sensitivity.md), the [formal model](https://github.com/pueo-labs/recon/blob/main/docs/correlation.md), the [generated figure package](https://github.com/pueo-labs/recon/blob/main/docs/paper-figures.md), and [supply-chain verification](https://github.com/pueo-labs/recon/blob/main/docs/supply-chain.md).

## Integrations

| Integration | What it provides | Guide |
|---|---|---|
| **MCP server (8 clients)** | Native stdio installer and live handshake diagnostics (`recon mcp doctor`) | [MCP guide](https://github.com/pueo-labs/recon/blob/main/docs/mcp.md) |
| **Agent plugins and skills** | Marketplace Claude Code plugin, harness skills, and portable client configs | [Agents overview](https://github.com/pueo-labs/recon/blob/main/agents/README.md) |
| **SIEM and automation pipelines** | Splunk & Elastic ingest configs, NDJSON/CSV recipes, and batch schemas | [Examples](https://github.com/pueo-labs/recon/blob/main/examples/README.md), [SIEM](https://github.com/pueo-labs/recon/blob/main/examples/siem/README.md) |
| **Omarchy desktop shell** | Keyboard-first Quickshell inspector running `["recon", domain, "--json"]` with `Ctrl+D` delta view and zero daemons | [Omarchy plugin](https://github.com/pueo-labs/recon/blob/main/integrations/omarchy/README.md), [Linux guide](https://github.com/pueo-labs/recon/blob/main/docs/omarchy-and-linux.md) |

## Documentation

| Need | Guide |
|---|---|
| Install, update, uninstall, or troubleshoot | [Getting started](https://github.com/pueo-labs/recon/blob/main/docs/getting-started.md) |
| Find a command or flag | [CLI reference](https://github.com/pueo-labs/recon/blob/main/docs/cli-surface.md) |
| Build automation or hand off evidence | [JSON schema](https://github.com/pueo-labs/recon/blob/main/docs/schema.md), [review bundles](https://github.com/pueo-labs/recon/blob/main/docs/review-bundles.md), [observation capsules](https://github.com/pueo-labs/recon/blob/main/docs/observation-capsules.md) |
| Track longitudinal changes locally | [Local run history](https://github.com/pueo-labs/recon/blob/main/docs/local-run-history.md) |
| Understand results and their limits | [How it works](https://github.com/pueo-labs/recon/blob/main/docs/how-it-works.md), [limitations](https://github.com/pueo-labs/recon/blob/main/docs/limitations.md), [reporting observations](https://github.com/pueo-labs/recon/blob/main/docs/reporting-observations.md) |
| Extend detection rules locally | [Fingerprints](https://github.com/pueo-labs/recon/blob/main/docs/fingerprints.md) |
| Check plans and shipped changes | [Roadmap](https://github.com/pueo-labs/recon/blob/main/ROADMAP.md), [changelog](https://github.com/pueo-labs/recon/blob/main/CHANGELOG.md) |
| Find architecture, security, research, or release procedures | [Full documentation index](https://github.com/pueo-labs/recon/blob/main/docs/README.md) |

## Contributing and Support

Catalog corrections and documented vendor patterns are especially welcome. Start with [CONTRIBUTING.md](https://github.com/pueo-labs/recon/blob/main/CONTRIBUTING.md) for setup, tests, and style gates; coding agents should also follow [AGENTS.md](https://github.com/pueo-labs/recon/blob/main/AGENTS.md). For repeatable rule curation, use the harness-neutral [maintenance skill](https://github.com/pueo-labs/recon/blob/main/agents/maintainer/skills/recon-catalog-maintenance/SKILL.md).

Use [issues](https://github.com/pueo-labs/recon/issues) for bugs and feature requests. Keep public examples reserved and synthetic; never post evaluated company domains, tenant IDs, or per-domain rows. See [private non-security reporting](https://github.com/pueo-labs/recon/blob/main/docs/data-handling-policy.md#private-non-security-reports) and the [security policy](https://github.com/pueo-labs/recon/blob/main/SECURITY.md). Intended for [defensive use](https://github.com/pueo-labs/recon/blob/main/docs/legal.md).

## License

[Apache 2.0](https://github.com/pueo-labs/recon/blob/main/LICENSE).
