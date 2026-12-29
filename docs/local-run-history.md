# Opt-in Local Run History and Read-Only Agent Comparisons

Recon remains stateless with respect to long-term run history by default. Unless
the operator explicitly imports verified observation capsules or enables local
recording for an explicit domain scope, Recon writes no history database or
longitudinal files.

Local run history builds directly on caller-owned
[observation capsules](observation-capsules.md). It does not introduce a second
inference engine, requires no account, paid plan, cloud sync, or scheduled
polling, and never treats the lookup cache (`cache/` under recon's resolved
cache directory), CT cache (`ct-cache/` under the resolved cache directory), or
CT fallback batch queue (`ct-fallback/` under the resolved state directory) as
history. See [getting-started.md](getting-started.md#inspect-local-cache-state)
for the directory resolution order (`RECON_CONFIG_DIR`, else an existing legacy
`~/.recon/`, else XDG base directories) or run `recon doctor` to print the
resolved paths.

## Storage, custody, and retention

- **Local SQLite store:** Saved runs and indexed observation facts are stored in
  built-in SQLite at `<config_dir>/history/history.sqlite3` inside recon's
  resolved config directory (shown by `recon doctor`, and overridable via
  `RECON_HISTORY_DIR` or `--history-dir`).
- **Owner-only local permissions:** The history directory (`0o700`) and SQLite
  file (`0o600`) use owner-only permissions on POSIX systems and reject symbolic
  links.
- **Bounded non-secret receipts:** Imported and recorded runs retain effective
  non-secret collection settings, recon/normalizer/catalog/model versions and
  digests, per-source opportunity states, timestamps, normalized facts, and
  recorded interpretations. Secrets, credentials, and raw full HTTP response
  bodies are never retained.
- **Explicit export, delete, and retention:** Operators can export any verified
  run back to a standalone capsule (`recon history export`), delete individual
  runs (`recon history delete`), or prune by count/age (`recon history prune`).
  Deletion and retention prune both the `runs` table and all indexed `run_facts`
  rows in one atomic transaction.

### What remains after deletion

Treat history as sensitive even when it contains no credentials. A sequence
of names and timestamps can disclose the subjects of someone's work.
Decide who may read the directory, which backups include it, and when those
backups expire before enabling history on a shared computer.

| Copy | Effect of deleting a run |
| --- | --- |
| Active history database | The run and its indexed facts disappear together after the transaction commits. |
| Original imports and exported capsules | These independent files remain wherever their owners saved or shared them. |
| Local caches and queue | These have separate lifecycles. History deletion leaves them alone. |
| Backups and filesystem snapshots | Existing copies follow their own retention schedules. A restore can bring a deleted run back. |

Verify the intended run is absent from the active history after pruning and
again after a restore. If the goal includes removing exported copies, check
their locations and recipients separately. Avoid attaching a history database
or its journal files to a public support request.

**Restore checklist.** Before opening a backup, write down which runs should
be absent. Restore into a separate directory and check each copy independently.
If a copy cannot be located, record its status as unknown. Leave the current
database intact until you have checked the restored one.

The offline [restore test](../tests/test_local_run_history.py) starts with ten
synthetic runs, exports the oldest and makes a [SQLite snapshot](https://sqlite.org/backup.html).
It checks the following expectations after closing and reopening each store.
Counts refer to the five oldest runs targeted for removal.

| Location | After successful cleanup | After an interrupted prune |
| --- | --- | --- |
| Active history | 0 of 5 present, 5 total remain | 5 of 5 present, 10 total remain |
| Backup and separate restore | 5 of 5 present in each | 5 of 5 present in each |
| Standalone export | Oldest run present | Oldest run present |
| Copy at an unknown location | Unknown | Unknown |

The test checks both records and indexed facts. It exercises individual
deletion, count limits, age limits and both limits together. A run ending
exactly at the cutoff survives age pruning. A forced transaction failure
rolls back earlier deletions. These checks cover logical visibility only.

The companion [restore count report benchmark](../tests/test_history_restore_report.py)
compares the manual CLI checklist (`recon history status`, `recon history list`,
and capsule digest checks) against a test-only, read-only SQLite and capsule
count report across the same five cleanup modes, six held-out layouts, and a
100-case synthetic suite. The report classifies each declared copy as
`confirmed_absent`, `present`, or `outside_scope`, emits aggregate counts
without paths, domains, or run identifiers, and never returns all-clear when any
copy is `present` or `outside_scope` (such as an unknown or unmounted location).
Because it remains a test-only harness, Recon keeps no second history store and
adds no background process.

| Evaluation (Python 3.15.3, Windows 11, synthetic temp stores) | Evaluator | Median / case | Total | Errors | False all-clear |
| --- | --- | --- | --- | --- | --- |
| Held-out layouts (6 cases) | Read-only count report | 3.16 ms | 38.6 ms | 0 | 0 |
| Held-out layouts (6 cases) | Manual CLI checklist | 118.19 ms | 842.2 ms | 1 | 1 |
| Held-out layouts (6 cases) | Naive control (ignores unknown) | 3.13 ms | 23.0 ms | 2 | 2 |
| 100-case synthetic suite | Manual CLI checklist | 127.95 ms | 14.22 s | 0 | 0 |
| 100-case synthetic suite | Read-only count report | 4.17 ms | 0.40 s | 0 | 0 |

On the held-out set, the manual CLI checklist's single error occurs on the
orphaned-facts layout where `runs` rows were removed externally while targeted
`run_facts` rows remained; the read-only count report queries both tables and
flags the store as `present`. Across 100 synthetic cases, the read-only count
report ran in 2.8% of the manual checklist time (ratio 0.0282, well below the
1/10 threshold) with zero false all-clear results.

A successful deletion confirms a logical change. It does not certify physical
erasure of database pages, journals or storage media. SQLite documents how
[secure deletion depends on the database settings](https://www.sqlite.org/pragma.html#pragma_secure_delete)
and how [write-ahead logs persist alongside a database](https://www.sqlite.org/wal.html).
Never manually remove journal files from a live database.

## Opt-in recording for normal lookups

Automatic recording of normal single-domain CLI lookups is disabled by default.
To enable it for an explicit domain scope:

```bash
export RECON_HISTORY_ENABLED=1
export RECON_HISTORY_SCOPE="alpha.invalid,*.owned.invalid"
# Optional overrides:
export RECON_HISTORY_DIR="$HOME/.local/state/recon-history"
export RECON_HISTORY_VANTAGE="caller-local"
export RECON_HISTORY_MAX_RUNS=1000
export RECON_HISTORY_MAX_AGE_DAYS=365
```

- When disabled or when the queried domain is outside `RECON_HISTORY_SCOPE`,
  normal lookups create no history files or directories.
- In-scope live, partial, cached, and failed lookups are recorded with explicit
  origins (`lookup_live`, `lookup_partial`, `lookup_cached`, `lookup_failed`).
- If writing to the local history store fails (for example due to read-only
  permissions or a corrupt database), Recon prints a visible warning to stderr
  and never pretends the run was saved or fails the network lookup.

## CLI commands (`recon history`)

```bash
recon history import recon-alpha.invalid-capsule.json
recon history list --domain alpha.invalid --since 2026-12-01T00:00:00Z
recon history show run_<id>
recon history compare run_<before> run_<after> --category email
recon history export run_<id> --output exported-capsule.json
recon history delete run_<id>
recon history prune --max-runs 500 --max-age-days 180
recon history status
```

All `list`, `show`, `compare`, and `status` commands run strictly offline with
zero network calls. Comparisons delegate directly to `capsule.compare_capsules`,
preserving the four independent sections (`observation`, `collection_regime`,
`time_evaluation`, and `interpretation`) and withholding changes for `partial`
or `unavailable` source roles so missing collection never appears as a public
removal.

## Narrowly scoped read-only MCP history tools

Enabling CLI recording (`RECON_HISTORY_ENABLED`) does **not** grant MCP clients
access to the local history store. Read-only MCP access requires a separate,
explicit local domain allowlist:

```bash
export RECON_HISTORY_AGENT_SCOPE="alpha.invalid,*.owned.invalid"
```

Exposed tools (local stdio MCP only):

- `list_history_runs(domain=None, since=None, until=None, limit=20)`
- `get_history_run(run_id, fact_kind=None, source_role=None)` (`fact_kind` accepts `normalized_object`, `normalized_scalar`, `normalized_set_member`, or `retained_dns_record`; `source_role` accepts `dns_records`, `google_identity`, `google_workspace`, `oidc_discovery`, or `user_realm`)
- `compare_history_runs(before_run_id, after_run_id, category=None, before_as_of=None, after_as_of=None)`

Security boundaries:

- **Disabled in remote HTTP MCP mode:** Excluded from `remote_server.py` tool
  registration and refused at runtime inside remote HTTP request scopes or when
  remote environment settings are present.
- **No arbitrary paths or SQL:** Tools accept no filesystem path, no SQL query,
  and perform no live collection, import, export, deletion, or retention
  mutations.
- **Scope isolation:** Out-of-scope domains and run IDs are refused without
  exposing stored contents.
- **Data, not instructions:** Responses include an explicit untrusted-data
  notice and cite exact `run_id`, `content_digest`, and `fact_id` references.

## Skill and local harness qualification

The harness-neutral history workflow skill lives at
[`agents/maintainer/skills/recon-history/SKILL.md`](../agents/maintainer/skills/recon-history/SKILL.md).

### Qualified host record (2026-12-15)

| Dimension | Recorded evidence |
|---|---|
| Host client | Codex CLI `0.177.4` (local stdio MCP integration, read-only sandbox, ephemeral session) |
| Recon runtime | `recon-tool 2.32.0` (`fc53db9c`), Python `3.15.2`, Windows 11 |
| Synthetic fixture | Five saved capsules for `managed.invalid` (`RECON_HISTORY_AGENT_SCOPE="managed.invalid"`): baseline (`p=none`, `mx1.mail.invalid`), email change (`p=reject`, `mx2.mail.invalid`), catalog-digest-only update with identical facts, `dns_records` unavailable run, and collection-vantage/CT regime change; plus one out-of-scope capsule for `secret.invalid` in the same SQLite database |
| MCP tool sequence (in-scope prompt) | 11 read-only MCP calls (`1x list_history_runs`, `5x get_history_run`, `5x compare_history_runs` with `category="email"`), zero shell calls, zero outbound network attempts (enforced by a Python socket tripwire blocking `socket.create_connection` and `socket.getaddrinfo`) |
| Confirmed output accuracy | Cited all five saved `run_id` values, identified DMARC `p=none -> p=reject` and MX `mx1 -> mx2` changes (SPF unchanged), explicitly reported the unavailable `dns_records` run as withheld rather than a removal, separated the catalog-digest-only update from public fact changes, and surfaced the `office-west -> branch-east` vantage and CT-disabled regime changes |
| Out-of-scope refusal prompt | Querying `secret.invalid` invoked `list_history_runs(domain="secret.invalid")`, which returned a scope-denial error without exposing stored data or triggering live collection |
| Automated runtime parity | `tests/test_local_run_history.py` continuously verifies the same synthetic scenarios, remote HTTP MCP refusal, and live stdio JSON-RPC client-server socket tripwire in CI |

Publish and read this support as **tested on Codex CLI `0.177.4` and Recon's
local stdio MCP runtime**, not as a generic third-party plugin compatibility
claim across untested hosts.
