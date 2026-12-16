# CLI Surface

Generated from the live Typer command tree by `scripts/generate_surface_inventory.py`.
Do not edit by hand.

This is a derived maintainer and agent-author reference, not a stable runtime API contract.

## Command Index

- [`recon`](#recon)
- [`recon batch`](#recon-batch)
- [`recon cache`](#recon-cache)
- [`recon capsule`](#recon-capsule)
- [`recon ct-queue`](#recon-ct-queue)
- [`recon delta`](#recon-delta)
- [`recon discover`](#recon-discover)
- [`recon doctor`](#recon-doctor)
- [`recon fingerprints`](#recon-fingerprints)
- [`recon history`](#recon-history)
- [`recon lookup`](#recon-lookup)
- [`recon mcp`](#recon-mcp)
- [`recon review`](#recon-review)
- [`recon signals`](#recon-signals)
- [`recon update`](#recon-update)
- [`recon cache clear`](#recon-cache-clear)
- [`recon cache show`](#recon-cache-show)
- [`recon capsule capture`](#recon-capsule-capture)
- [`recon capsule compare`](#recon-capsule-compare)
- [`recon capsule replay`](#recon-capsule-replay)
- [`recon ct-queue add`](#recon-ct-queue-add)
- [`recon ct-queue clear`](#recon-ct-queue-clear)
- [`recon ct-queue run`](#recon-ct-queue-run)
- [`recon ct-queue status`](#recon-ct-queue-status)
- [`recon fingerprints check`](#recon-fingerprints-check)
- [`recon fingerprints list`](#recon-fingerprints-list)
- [`recon fingerprints new`](#recon-fingerprints-new)
- [`recon fingerprints search`](#recon-fingerprints-search)
- [`recon fingerprints show`](#recon-fingerprints-show)
- [`recon fingerprints test`](#recon-fingerprints-test)
- [`recon history compare`](#recon-history-compare)
- [`recon history delete`](#recon-history-delete)
- [`recon history export`](#recon-history-export)
- [`recon history import`](#recon-history-import)
- [`recon history list`](#recon-history-list)
- [`recon history prune`](#recon-history-prune)
- [`recon history show`](#recon-history-show)
- [`recon history status`](#recon-history-status)
- [`recon mcp doctor`](#recon-mcp-doctor)
- [`recon mcp install`](#recon-mcp-install)
- [`recon signals list`](#recon-signals-list)
- [`recon signals search`](#recon-signals-search)
- [`recon signals show`](#recon-signals-show)

<a id="recon"></a>
## `recon`

Kind: group
Summary: Passive domain intelligence from public sources. Start with recon DOMAIN; run recon with no arguments for examples.
Children: `batch`, `cache`, `capsule`, `ct-queue`, `delta`, `discover`, `doctor`, `fingerprints`, `history`, `lookup`, `mcp`, `review`, `signals`, `update`

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `version` | option | `-V`, `--version` | no | boolean |  |  |
| `debug` | option | `--debug` | no | boolean | false |  |
| `color` | option | `--color`, `--no-color` | no | boolean |  |  |
| `ascii_glyphs` | option | `--ascii` | no | boolean | false |  |
| `install_completion` | option | `--install-completion` | no | boolean |  |  |
| `show_completion` | option | `--show-completion` | no | boolean |  |  |

<a id="recon-batch"></a>
## `recon batch`

Kind: command
Summary: Look up multiple domains from a file.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `file` | argument | `file` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |
| `markdown` | option | `--md` | no | boolean | false |  |
| `csv_output` | option | `--csv` | no | boolean | false |  |
| `concurrency` | option | `--concurrency`, `-c` | no | integer | 5 |  |
| `timeout` | option | `--timeout`, `-t` | no | float | 120.0 |  |
| `include_unclassified` | option | `--include-unclassified` | no | boolean | false |  |
| `no_ct` | option | `--no-ct` | no | boolean | false |  |
| `ndjson` | option | `--ndjson` | no | boolean | false |  |
| `include_ecosystem` | option | `--include-ecosystem` | no | boolean | false |  |
| `fusion` | option | `--fusion`, `--no-fusion` | no | boolean | true |  |
| `summary` | option | `--summary` | no | boolean | false |  |
| `summary_schema` | option | `--summary-schema` | no | text | 2.1 |  |

<a id="recon-cache"></a>
## `recon cache`

Kind: group
Summary: Manage the certificate-transparency cache and the lookup result cache.
Children: `clear`, `show`

No parameters.

<a id="recon-capsule"></a>
## `recon capsule`

Kind: group
Summary: Capture, replay, and compare caller-owned observation capsules.
Children: `capture`, `compare`, `replay`

No parameters.

<a id="recon-ct-queue"></a>
## `recon ct-queue`

Kind: group
Summary: Manage opt-in resumable CertSpotter CT fallback batch queues.
Children: `add`, `clear`, `run`, `status`

No parameters.

<a id="recon-delta"></a>
## `recon delta`

Kind: command
Summary: Compare the current lookup against the last cached TenantInfo.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |
| `timeout` | option | `--timeout` | no | float | 120.0 |  |

<a id="recon-discover"></a>
## `recon discover`

Kind: command
Summary: Mine a single domain for fingerprint candidates in one shot.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | yes | text |  |  |
| `output` | option | `--output`, `-o` | no | text |  |  |
| `no_ct` | option | `--no-ct` | no | boolean | false |  |
| `timeout` | option | `--timeout`, `-t` | no | float | 120.0 |  |
| `keep_intra_org` | option | `--keep-intra-org` | no | boolean | false |  |
| `min_count` | option | `--min-count` | no | integer | 1 |  |

<a id="recon-doctor"></a>
## `recon doctor`

Kind: command
Summary: Check installation health and online source connectivity.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `fix` | option | `--fix` | no | boolean | false |  |
| `mcp` | option | `--mcp` | no | boolean | false |  |
| `client` | option | `--client` | no | text |  |  |
| `config_path` | option | `--config-path` | no | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-fingerprints"></a>
## `recon fingerprints`

Kind: group
Summary: Inspect the built-in fingerprint catalog.
Children: `check`, `list`, `new`, `search`, `show`, `test`

No parameters.

<a id="recon-history"></a>
## `recon history`

Kind: group
Summary: Manage opt-in local run history and offline capsule comparisons.
Children: `compare`, `delete`, `export`, `import`, `list`, `prune`, `show`, `status`

No parameters.

<a id="recon-lookup"></a>
## `recon lookup`

Kind: command
Summary: Look up a domain. This is the default command.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |
| `markdown` | option | `--md` | no | boolean | false |  |
| `plain` | option | `--plain` | no | boolean | false |  |
| `services` | option | `--services`, `-s` | no | boolean | false |  |
| `domains` | option | `--domains`, `-d` | no | boolean | false |  |
| `full` | option | `--full`, `-f` | no | boolean | false |  |
| `verbose` | option | `--verbose`, `-v` | no | boolean | false |  |
| `sources` | option | `--sources` | no | boolean | false |  |
| `timeout` | option | `--timeout`, `-t` | no | float | 120.0 |  |
| `posture` | option | `--posture`, `-p` | no | boolean | false |  |
| `compare` | option | `--compare` | no | text |  |  |
| `chain` | option | `--chain` | no | boolean | false |  |
| `depth` | option | `--depth` | no | integer | 1 |  |
| `no_cache` | option | `--no-cache` | no | boolean | false |  |
| `cache_ttl` | option | `--cache-ttl` | no | integer | 86400 |  |
| `exposure` | option | `--exposure` | no | boolean | false |  |
| `gaps` | option | `--gaps` | no | boolean | false |  |
| `explain` | option | `--explain` | no | boolean | false |  |
| `profile` | option | `--profile` | no | text |  |  |
| `confidence_mode` | option | `--confidence-mode` | no | text | hedged |  |
| `strict` | option | `--strict` | no | boolean | false |  |
| `fusion` | option | `--fusion`, `--no-fusion` | no | boolean | true |  |
| `explain_dag` | option | `--explain-dag` | no | boolean | false |  |
| `explain_dag_format` | option | `--explain-dag-format` | no | text | text |  |
| `include_unclassified` | option | `--include-unclassified` | no | boolean | false |  |
| `no_ct` | option | `--no-ct` | no | boolean | false |  |
| `direct_probes` | option | `--direct-probes` | no | boolean | false |  |
| `exact` | option | `--exact` | no | boolean | false |  |

<a id="recon-mcp"></a>
## `recon mcp`

Kind: group
Summary: MCP server commands: start the stdio server, install client config, run a self-check.
Children: `doctor`, `install`

No parameters.

<a id="recon-review"></a>
## `recon review`

Kind: command
Summary: Collect once and compose a deterministic evidence-linked review.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | yes | text |  |  |
| `output` | option | `--output`, `-o` | no | path |  |  |
| `no_ct` | option | `--no-ct` | no | boolean | false |  |
| `timeout` | option | `--timeout`, `-t` | no | float | 120.0 |  |
| `force` | option | `--force` | no | boolean | false |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-signals"></a>
## `recon signals`

Kind: group
Summary: Inspect the built-in signal catalog.
Children: `list`, `search`, `show`

No parameters.

<a id="recon-update"></a>
## `recon update`

Kind: command
Summary: Check for and install the latest recon release.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `check` | option | `--check` | no | boolean | false |  |

<a id="recon-cache-clear"></a>
## `recon cache clear`

Kind: command
Summary: Clear the certificate-transparency cache and the lookup result cache.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | no | text |  |  |
| `all_domains` | option | `--all` | no | boolean | false |  |
| `force` | option | `--force`, `-f` | no | boolean | false |  |
| `exact` | option | `--exact` | no | boolean | false |  |

<a id="recon-cache-show"></a>
## `recon cache show`

Kind: command
Summary: Show payload-free metadata for the result and CT cache layers.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | no | text |  |  |
| `exact` | option | `--exact` | no | boolean | false |  |
| `all_entries` | option | `--all` | no | boolean | false |  |

<a id="recon-capsule-capture"></a>
## `recon capsule capture`

Kind: command
Summary: Collect a domain and write a versioned, integrity-bound local capsule.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | argument | `domain` | yes | text |  |  |
| `output` | option | `--output`, `-o` | no | path |  |  |
| `no_ct` | option | `--no-ct` | no | boolean | false |  |
| `direct_probes` | option | `--direct-probes` | no | boolean | false |  |
| `timeout` | option | `--timeout`, `-t` | no | float | 120.0 |  |
| `vantage` | option | `--vantage` | no | text | caller-local |  |
| `force` | option | `--force` | no | boolean | false |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-capsule-compare"></a>
## `recon capsule compare`

Kind: command
Summary: Separate observation, collection, time, and interpretation changes.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `before` | argument | `before` | yes | path |  |  |
| `after` | argument | `after` | yes | path |  |  |
| `before_as_of` | option | `--before-as-of` | no | text |  |  |
| `after_as_of` | option | `--after-as-of` | no | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-capsule-replay"></a>
## `recon capsule replay`

Kind: command
Summary: Verify and replay a capsule through the current stable renderer.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `path` | argument | `path` | yes | path |  |  |
| `as_of` | option | `--as-of` | no | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-ct-queue-add"></a>
## `recon ct-queue add`

Kind: command
Summary: Admit operator-supplied domains into an opt-in local CertSpotter fallback queue.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domains_file` | argument | `domains_file` | yes | path |  |  |
| `queue` | option | `--queue`, `-q` | no | text | default |  |
| `max_per_day` | option | `--max-per-day` | no | integer | 10 |  |
| `max_per_hour` | option | `--max-per-hour` | no | integer | 4 |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-ct-queue-clear"></a>
## `recon ct-queue clear`

Kind: command
Summary: Delete one local CT fallback queue file.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `queue` | option | `--queue`, `-q` | no | text | default |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-ct-queue-run"></a>
## `recon ct-queue run`

Kind: command
Summary: Process eligible entries in a local CT fallback queue without daemon retries.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `queue` | option | `--queue`, `-q` | no | text | default |  |
| `max_requests` | option | `--max-requests` | no | integer |  |  |
| `quiet` | option | `--quiet` | no | boolean | false |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-ct-queue-status"></a>
## `recon ct-queue status`

Kind: command
Summary: Show durable progress, deferred windows, and provenance without network calls.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `queue` | option | `--queue`, `-q` | no | text | default |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-fingerprints-check"></a>
## `recon fingerprints check`

Kind: command
Summary: Validate fingerprint YAML files and flag duplicate slugs.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `path` | argument | `path` | no | text |  |  |
| `quiet` | option | `--quiet`, `-q` | no | boolean | false |  |

<a id="recon-fingerprints-list"></a>
## `recon fingerprints list`

Kind: command
Summary: List built-in fingerprints.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `category` | option | `--category`, `-c` | no | text |  |  |
| `detection_type` | option | `--type`, `-t` | no | text |  |  |
| `all_entries` | option | `--all`, `-a` | no | boolean | false |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-fingerprints-new"></a>
## `recon fingerprints new`

Kind: command
Summary: Scaffold a fingerprint and enforce slug, schema, and specificity checks.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `slug` | argument | `slug` | yes | text |  |  |
| `name` | option | `--name`, `-n` | yes | text |  |  |
| `category` | option | `--category`, `-c` | no | text | Misc |  |
| `detection_type` | option | `--type`, `-t` | no | text | txt |  |
| `pattern` | option | `--pattern`, `-p` | yes | text |  |  |
| `description` | option | `--description` | no | text |  |  |
| `reference` | option | `--reference` | no | text |  |  |
| `confidence` | option | `--confidence` | no | text | high |  |
| `output` | option | `--output`, `-o` | no | text |  |  |

<a id="recon-fingerprints-search"></a>
## `recon fingerprints search`

Kind: command
Summary: Search fingerprints by slug, name, category, or detection pattern.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `query` | argument | `query` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-fingerprints-show"></a>
## `recon fingerprints show`

Kind: command
Summary: Show the full definition of a single fingerprint.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `slug` | argument | `slug` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-fingerprints-test"></a>
## `recon fingerprints test`

Kind: command
Summary: Resolve a local corpus through live lookups and report fingerprint matches.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `slug` | argument | `slug` | yes | text |  |  |
| `corpus` | option | `--corpus` | no | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-compare"></a>
## `recon history compare`

Kind: command
Summary: Classify observation, collection, time, and interpretation differences offline.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `before_run_id` | argument | `before_run_id` | yes | text |  |  |
| `after_run_id` | argument | `after_run_id` | yes | text |  |  |
| `category` | option | `--category` | no | text |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-delete"></a>
## `recon history delete`

Kind: command
Summary: Remove one saved run and its indexed observation facts from the local store.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `run_id` | argument | `run_id` | yes | text |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-export"></a>
## `recon history export`

Kind: command
Summary: Write one saved run's verified capsule atomically to a local JSON file.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `run_id` | argument | `run_id` | yes | text |  |  |
| `output` | option | `--output`, `-o` | yes | path |  |  |
| `force` | option | `--force` | no | boolean | false |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-import"></a>
## `recon history import`

Kind: command
Summary: Verify integrity and idempotently store a caller-owned observation capsule.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `path` | argument | `path` | yes | path |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-list"></a>
## `recon history list`

Kind: command
Summary: List saved runs from the local SQLite history store chronologically.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `domain` | option | `--domain`, `-d` | no | text |  |  |
| `since` | option | `--since` | no | text |  |  |
| `until` | option | `--until` | no | text |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-prune"></a>
## `recon history prune`

Kind: command
Summary: Prune expired or excess runs and purge their indexed facts.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `max_runs` | option | `--max-runs` | no | integer |  |  |
| `max_age_days` | option | `--max-age-days` | no | integer |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-show"></a>
## `recon history show`

Kind: command
Summary: Display one saved run's receipt, versions, source states, and fact IDs.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `run_id` | argument | `run_id` | yes | text |  |  |
| `source_role` | option | `--source-role` | no | text |  |  |
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-history-status"></a>
## `recon history status`

Kind: command
Summary: Show opt-in recording settings, separate agent-read scope, and store counts.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `history_dir` | option | `--history-dir` | no | path |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-mcp-doctor"></a>
## `recon mcp doctor`

Kind: command
Summary: Check local MCP startup, discovery, tools, and JSON resources.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `launch_cwd` | option | `--launch-cwd` | no | text |  |  |

<a id="recon-mcp-install"></a>
## `recon mcp install`

Kind: command
Summary: Install the recon MCP server config into a client's config file.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `client` | option | `--client`, `-c` | yes | text |  |  |
| `scope` | option | `--scope`, `-s` | no | text | auto |  |
| `config_path` | option | `--config-path` | no | text |  |  |
| `force` | option | `--force` | no | boolean | false |  |
| `dry_run` | option | `--dry-run` | no | boolean | false |  |

<a id="recon-signals-list"></a>
## `recon signals list`

Kind: command
Summary: List reportable public signals, grouped by category.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `category` | option | `--category`, `-c` | no | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-signals-search"></a>
## `recon signals search`

Kind: command
Summary: Search signals by label, category, description, or candidate slug.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `query` | argument | `query` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |

<a id="recon-signals-show"></a>
## `recon signals show`

Kind: command
Summary: Show the public definition of a single reportable signal.

| Name | Kind | Tokens | Required | Type | Default | Choices |
|---|---|---|---|---|---|---|
| `name` | argument | `name` | yes | text |  |  |
| `json_output` | option | `--json` | no | boolean | false |  |
