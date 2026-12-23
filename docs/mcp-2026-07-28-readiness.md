# MCP 2026-07-28 Readiness Plan

Status: adopted. Production serves MCP 2026-07-28 on the v2 SDK; 1.28.1
remains the rollback pin and stays blocking in the compatibility matrix
Review date: 2026-10-20

The Model Context Protocol 2026-07-28 specification and official Python SDK
`2.0.0` were published on 2026-07-28. This is a breaking protocol release.
recon first completed the isolated final characterization without widening the
production dependency or implementing unused surface area, then adopted v2
after the 2026-07-31 production review. The earlier candidate result remains
documented below as migration history.

Sources:

- [MCP 2026-07-28 release candidate blog](https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/)
- [MCP current documentation](https://modelcontextprotocol.io/docs/getting-started/intro)
- [MCP Python SDK 2.0.0 release](https://pypi.org/project/mcp/2.0.0/)
- [MCP Python SDK v2 migration guide](https://py.sdk.modelcontextprotocol.io/v2/migration/)
- [MCP Python SDK release history](https://pypi.org/project/mcp/)

## Current recon Posture

recon exposes MCP as a local stdio server through one SDK compatibility
boundary:

- Server instance: `src/recon_tool/server/app.py`
- Stdio entrypoint and safety guard: `src/recon_tool/server/__init__.py`
- Client diagnostics: `src/recon_tool/mcp_client/doctor.py`
- Structured-output contract tests: `tests/test_mcp_structured_output.py`
- Live doctor tests: `tests/test_mcp_doctor.py`

The declared production dependency is `mcp>=2.0.0,<3`, and the lock resolves to
stable v2.4.1 with `mcp-types` 2.4.1. Stable v2 uses `server/discover`, `MCPServer`, `mcp_types`,
snake-case Python attributes, wire aliases, and worker threads for synchronous
handlers. Exact v1.28.1 remains the tested rollback pin and uses
`ClientSession.initialize()` plus `tools/list`. The same server registration
and domain logic pass on both generations.

`server/discover` leaves `listChanged` and `resources.subscribe` false when
the installed SDK honors `subscriptions=False`. That opt-out arrived in mcp
2.3.0. The v2 server passes it, because that SDK turns every
change-notification flag on when `subscriptions/listen` is served, and recon
does not publish those notifications. `recon mcp doctor` fails if the flags
return on 2.3.0 or newer. On the 2.0.0 compatibility floor the same check
warns, because those releases still advertise the flags. Catalog readers use
`ttlMs: 0` and re-read after `reload_data`.

Local stdio remains the default. `src/recon_tool/remote_server.py` also provides
an optional operator-owned Streamable HTTP adapter with a read-only tool
allow-list and deployment controls. The project does not operate a hosted
endpoint; [remote deployment materials](optional-cloud-deployment-plan.md)
remain a draft without provider validation. recon does not implement MCP OAuth
flows, Roots, Sampling or MCP Logging. Review the HTTP adapter as a real code
surface even though hosting is optional.

## Dated Compatibility Results

The 2026-12-22 currency review refreshes the production lock and newest exact
matrix row to
[SDK 2.4.1](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.1)
and `mcp-types` 2.4.1, within the existing `>=2.0.0,<3` dependency constraint.
Exact rollback 1.28.1 and production floor 2.0.0 remain blocking alongside
2.4.1; the older dated 2.3.0 and 2.2.0 entries below retain their original
validation pins and tool counts. Isolated verification on 2026-12-22 passed
all 20 applicable checks on 1.28.1 (7 v2-only checks not applicable) and all
27 checks on both 2.0.0 and 2.4.1, covering 26 tools, six resources, zero
templates, one `domain_report` prompt, 52 Draft 2020-12 schema documents,
15 cacheable results (`ttlMs=0`, `cacheScope=private`), dual-era `initialize`,
`server/discover`, and the live doctor. In SDK `2.4.1`, wrapped union/primitive
output schemas (`{"type": "object", "properties": {"result": ...}, "required": ["result"]}`)
omit the synthetic `<tool>Output` wrapper `title` while preserving named
`TypedDict` tool titles, `anyOf`, and `$defs` titles across all 52 schemas.
An isolated wheel smoke on Windows and Python 3.15.2 with SDK and types `2.4.1`
passed with 26 tools, six resources, two relocated manifest launches, retained
client data, and zero external socket attempts.

The 2026-10-20 review refreshes the production lock and newest exact matrix row
to [SDK 2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0),
the current stable upstream release. Its stdio executable resolution no longer
blocks the event loop on Windows, and empty legacy request metadata and params
are omitted. Recon does not use the newly configurable SSE size or OAuth login
flow. The required HTTPX2 minimum is already satisfied by the existing transport
lock, so only `mcp` and its matching `mcp-types` move. The supported dependency
range remains `>=2.0.0,<3`. Exact rollback 1.28.1 and production floor 2.0.0
remain blocking alongside 2.3.0. The older dated results below preserve their
original pins; the 2.2.0 row is historical rather than the current baseline.
Local isolated characterization passed 17 applicable checks on 1.28.1 and all
24 checks on each v2 pin, including real stdio discovery, structured results,
legacy framing and the live doctor. An installed-wheel probe on Linux and
Python 3.15.0 also passed with SDK and types 2.3.0, 23 tools, six resources,
two relocated manifest launches and zero external socket attempts.

The 2026-09-30 source and upstream review confirmed that protocol 2026-07-28
and SDK 2.2.0 remain current stable. The production lock now adopts 2.2.0 and
its companion types, within the existing `>=2.0.0,<3` constraint. The three
exact compatibility rows remain unchanged. The
[2.2.0 release notes](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.2.0)
include HTTP redirect, OAuth issuer, session-bound and output-schema-reference
hardening; protocol support and actual recon client execution remain separate
claims. Local verification passed all three isolated SDK rows (17 applicable
checks on 1.28.1, 24 on each v2 pin), plus the installed-wheel probe with
23 tools, six resources, two manifest launches and zero external socket
attempts. These are package and protocol checks, not desktop-client acceptance.
The older results below retain their original validation dates.

The 2026-09-13 currency check confirmed that
[2026-07-28 remains the current protocol](https://modelcontextprotocol.io/docs/2026-07-28/learn/versioning),
while the [Python SDK has reached 2.2.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.2.0).
All 24 isolated recon compatibility checks pass with SDK 2.2.0 and its
`mcp-types` 2.2.0 companion. The matrix now keeps three exact rows blocking:
v1.28.1 rollback, v2.0.0 production floor, and v2.2.0 current stable. The runtime
dependency range and reproducible production lock remain unchanged.

The harness now allows the SDK's companion `mcp-types` package to follow the
tested SDK while retaining every unrelated runtime constraint. Previously,
pinning production `mcp-types` 2.0.0 prevented 2.2.0 from installing, so no
runtime compatibility test could execute. This correction tests the supported
package pair rather than interpreting an artificial resolver conflict as a
server failure.

The candidate isolated working-tree matrix completed on 2026-07-13. The final
stable matrix completed on 2026-07-28. Each run exported the
locked production runtime constraints, replaced only the exact MCP pin, and
installed the editable working tree into a separate environment under the
gitignored `.agent/` workspace. Package installation used the configured
package index; all recon probes after installation were local and network-free.

| Exact SDK | Result | Discovery | Sync handler execution | Disposition |
|---|---|---|---|---|
| 1.0.0 | incompatible | unavailable | unavailable | Unsupported. It exposes neither server API recon requires, so the former dependency floor was not truthful. |
| 1.28.1 | pass | `initialize` | event-loop thread | Tested rollback line. Seventeen checks pass; seven v2-only checks are correctly not applicable. |
| 2.0.0b1 | pass | `server/discover` | AnyIO worker thread | Historical candidate checkpoint from 2026-07-13. |
| 2.0.0 | pass | `server/discover` | AnyIO worker thread | Production line adopted 2026-07-31. All 24 compatibility checks pass. |
| 2.2.0 | pass | `server/discover` | AnyIO worker thread | Current stable SDK checked 2026-09-13. All 24 compatibility checks pass with companion types 2.2.0. |
| 2.3.0 | pass | `server/discover` | AnyIO worker thread | Historical baseline checked 2026-10-20 with companion types 2.3.0 across 23 tools and six resources. |
| 2.4.1 | pass | `server/discover` | AnyIO worker thread | Locked baseline checked 2026-12-22 with companion types 2.4.1 (20 pass / 7 N/A on 1.28.1; 27 pass on 2.0.0 and 2.4.1 across 26 tools and six resources). The isolated local probes are package and protocol evidence, not external desktop-client acceptance. |

The passing rows proved the same deterministic inventory of 23 tools, six
resources, zero resource templates, and one `domain_report` prompt. The matrix
validated 44 input and output schema documents as JSON Schema 2020-12 with no
external output references, representative structured success and `ToolError`
results, all six resource reads, catalog reload concurrency, real stdio
framing, `domain_report` prompt rendering, and the live doctor. Under v2, 14
cacheable results carried valid
`ttlMs`, `cacheScope`, and `resultType` metadata, and both tested tool results
carried `resultType=complete`.

The production decision is `mcp>=2.0.0,<3`, with exact v1.28.1 retained as the
rollback pin. The v2 compatibility
boundary explicitly configures all six cacheable methods with the conservative
`ttlMs=0`, `cacheScope=private` policy. This means immediately stale and scoped
to one authorization context. It avoids claiming reusable freshness for
catalogs that can change through process-wide reload or local configuration. A
longer TTL requires separate freshness evidence.

Reproduce all three supported rows with:

```bash
uv run python scripts/check_mcp_compatibility.py --require-compatible 1.28.1 --require-compatible 2.0.0 --require-compatible 2.4.1
```

The matrix itself is compatibility evidence. The later adoption review below
is the production dependency decision.

## RC Changes That Matter to recon

### High Relevance

- Protocol session removal and the new stateless request model.
- Removal of `initialize` / `initialized`, replaced by per-request `_meta` and
  `server/discover`.
- `resultType` requirements on results, depending on how the Python SDK
  exposes them through FastMCP.
- Mandatory `ttlMs` and `cacheScope` hints on every complete
  `server/discover`, tool list, prompt list, resource list, resource-template
  list, and resource-read result. SDK `2.0.0` exposes cache-hint support.
- Full JSON Schema 2020-12 for tool schemas, with external `$ref` and
  validation-boundary requirements.
- Deterministic tool, prompt, and resource listing. recon already tries to be
  deterministic; this should become an explicit test where SDK support allows.
- OpenTelemetry trace context names in `_meta`, if the SDK exposes request
  metadata to stdio servers.

### Medium Relevance

- Extensions framework. recon should advertise or implement no extension until
  a concrete MCP client and user workflow need it.
- Tasks extension. Potentially useful for long-running batch analysis later,
  but current recon lookups are bounded, synchronous tool calls from the
  client's perspective.
- MCP Apps. Useful only if recon grows an interactive UI surface, which is not
  on the current roadmap.

### Optional Transport Relevance

- Remote HTTP routing headers such as `Mcp-Method` and `Mcp-Name` apply to the
  optional adapter and are covered by the shared SDK boundary.
- OAuth and Dynamic Client Registration hardening. Important for MCP clients
  and remote servers, but recon's current stdio server has no OAuth surface.
- HTTP+SSE migration. recon does not ship that transport.

## Decisions

1. Keep the local stdio server as the supported MCP surface.
2. Preserve the optional HTTP adapter through the shared SDK boundary. Do not
   add OAuth, Apps or Tasks without an operator workflow requiring them.
3. Keep exact v1.28.1 rollback, v2.0.0 production-floor, and v2.4.1
   current-stable compatibility rows blocking in CI.
4. Run production on stable v2 after the adoption gate; retain exact v1.28.1 as
   the blocking rollback row.
5. Build compatibility around the doctor, tool/resource discovery, schemas,
   wire aliases, and worker-thread behavior using observed SDK behavior rather
   than a speculative adapter.
6. Preserve raw structured access while adding compact agent output only for
   high-volume tools where it reduces context cost.

This decision is recorded in [ADR-0009](adr/0009-mcp-2026-readiness.md).

## Adoption Review, 2026-07-31

A first adoption review ran the production pin at `mcp>=2.0.0,<3` end to end
against the real specification rather than against release notes. Recording it
here so the next review starts from evidence instead of repeating the work.

What held up. The stdio server ran clean on v2: `recon mcp doctor` reported
protocol `2026-07-28`, all 23 tools and 6 resources registered in the same
deterministic order, and the compatibility gate passed every check on both
1.28.1 and 2.0.0. Five wire-level probes were added to that gate so the modern
requirements rest on recon's own evidence: dual-era `initialize` serving,
`-32602` for a request missing the required `_meta` envelope, `-32022` with the
supported-version list for an unsupported version, `-32602` rather than the
retired `-32002` for an unknown resource, and a `server/discover` payload
carrying instructions and server identity. No SDK nonconformance was found.

What blocked adoption, and how it was cleared. `build_remote_application`
refused any SDK family but v1, so moving the pin would have disabled the
optional remote adapter rather than degraded it. The adapter has since been
ported and the guard removed. Two differences had to move into `sdk_compat`:
the read-only allow-list read `annotations.readOnlyHint`, which does not exist
as an attribute on v2, so every tool looked non-read-only and the remote
surface would have come up empty; and the transport options moved from a
mutable `settings` object to keyword arguments on `streamable_http_app`.

Adoption landed on 2026-07-31. Both compatibility rows stay blocking: 24 of 24
checks pass on 2.0.0, and 17 pass with 7 correctly reported not-applicable on
1.28.1.

Two defects the review found and fixed under the v1 pin, because both are
era-independent:

- The doctor read server identity from a top-level `serverInfo` field. This
  revision moves it into `_meta` under `io.modelcontextprotocol/serverInfo`, so
  the doctor printed a bare `?` for a server that was identifying itself
  correctly. It now accepts both locations.
- recon set no application version, so a v2 server advertised
  `version: ""` and a client could not tell which recon it was connected to.

One trap worth recording for whoever does the migration. The two generations
spell tool annotations differently: v1 declares `readOnlyHint` as the field,
while v2 declares `read_only_hint` with `readOnlyHint` as an alias. Passing the
snake_case spelling to v1 does not raise. Pydantic stores it as an unrelated
extra attribute and leaves the real hint unset, so a mechanical rename would
have silently dropped every tool annotation on the rollback pin. Only the
camelCase spelling is read by both, and it is now produced in one place by
`sdk_compat.tool_annotations` instead of at each of the 22 registrations.

Cache hints stay at `ttlMs=0`, which is conformant. `reload_data` and ephemeral
injection can change what the cacheable methods return at any point in a
process's life, so a positive TTL would let a client serve a catalog recon knows
is stale. Raising it is a measured optimization, not a default.

## Implementation Plan

### Phase 0: Stable-v1 Safety Rails

Status: complete and maintained. Production runs on stable v2; exact v1.28.1
remains the first fully characterized rollback release.

- Keep this readiness plan linked from the roadmap and MCP docs.
- Keep `recon mcp doctor` truthful about the currently installed SDK behavior.
- Keep tests pinning structured output, tool annotations, and server
  instructions.
- Record non-goals so future work does not add remote auth, Apps, or Tasks by
  accident.

Exit criteria:

- Roadmap links this plan.
- ADR-0009 records the decision.
- Documentation hygiene passes.

### Phase 1: Isolated SDK Compatibility Matrix

Status: complete for exact stable SDKs 1.28.1 and 2.0.0 on 2026-07-28.

Work:

- Keep clean compatibility environments exact-pinned to `mcp==1.28.1` and
  `mcp==2.0.0` without mutating production metadata or the active lock.
- Keep server import, stdio startup, doctor, representative tool calls,
  resource reads, errors, schemas, structured output, and deterministic order
  green against stable v1.28.1 and stable v2.0.0.
- Preserve the proven migration boundary for `FastMCP` to `MCPServer`,
  `mcp.types` to `mcp_types`, `ToolError`, `ToolAnnotations`, snake-case Python
  attributes, `discover()`, and wire serialization aliases.
- Verify tool, resource, prompt, and resource-read metadata objects for
  `ttlMs`, `cacheScope`, `resultType`, and 2026 schema changes.
- Keep synchronous resource handlers, shared catalogs, and caches covered under
  the v2 worker-thread execution model.
- Keep `src/recon_tool/mcp_client/doctor.py` capability-aware:
  - current SDK path: `initialize` followed by `tools/list`
  - 2026 SDK path: `server/discover` or the Python SDK helper that wraps it
- Keep error messages version-aware so a user sees which protocol path failed.
- Enforce the proven `>=1.28.1` floor and reject unsupported older releases.
- Keep `docs/mcp.md` aligned with matrix evidence.

Exit criteria:

- A dated matrix records pass, fail, migration action, and rollback pin for
  each compatibility surface.
- `recon mcp doctor` and representative client calls pass against both tested
  generations, or the matrix names the smallest required migration.
- Tests cover the legacy and 2026 discovery paths where one codebase can
  support them honestly.
- No production runtime change is made for unsupported or prerelease-only SDK
  behavior.

### Phase 2: Schema, Cache, and Compact Output

Status: complete; final stable-v2 schema and cache requirements are
characterized and production adoption landed on 2026-07-31.

Trigger: Phase 1 records a viable compatibility path. The stable SDK
exposes cache-hint support; lack of an integration point is a compatibility
failure to resolve, not a reason to omit mandatory wire behavior.

Work:

- Verify every structured data tool still advertises an `outputSchema`.
- Add a schema guard that rejects external `$ref` use in tool output schemas.
- Add a bounded schema-depth or schema-size check if generated schema growth
  becomes measurable.
- Validate each declared tool schema and returned structured result with an
  independent JSON Schema 2020-12 validator. Do not rely on `format` as
  application-boundary semantic validation.
- Keep explicit non-negative `ttlMs` plus an accurate `cacheScope` for every
  complete cacheable operation recon exposes, including
  `server/discover`, `tools/list`, `resources/list`,
  `resources/templates/list`, and `resources/read`. Record the disposition of
  `prompts/list`; recon registers the `domain_report` prompt.
- Retain `ttlMs=0`, `cacheScope=private` until per-surface freshness and
  process-mutation semantics justify a longer duration.
- Add compact detail modes for high-volume agent tools only where raw output
  remains available.

Exit criteria:

- Structured-output tests pass against the updated SDK.
- Compact outputs include omitted counts and deterministic ordering.
- Raw structured output remains backward compatible.
- Every complete cacheable response carries valid hints, including every
  resource read and each list or discovery page.
- Docs identify which tools are compact and how to request raw output.

### Phase 3: Remote Transport Only If Product Scope Changes

Trigger: a named consumer needs recon as a remote MCP server rather than a
local stdio server.

Work:

- Write a new ADR before code changes.
- Define deployment model, auth model, rate-limit model, telemetry boundary,
  and tenant data-handling boundary.
- Implement Streamable HTTP requirements, including protocol version,
  `Mcp-Method`, `Mcp-Name`, and header/body consistency tests.
- Implement OAuth or client identity handling only if the deployment requires
  it.

Exit criteria:

- Remote deployment threat model exists.
- Auth and rate-limit tests exist.
- Stdio behavior remains supported.

## Test Plan

The compatibility matrix covers tests for:

- Doctor discovery path selection.
- Deterministic tool and resource ordering.
- Structured output schemas under JSON Schema 2020-12.
- No external `$ref` in tool output schemas.
- Required cache metadata on discovery, tool-list, resource-list,
  resource-template-list, and resource-read results, plus an explicit
  prompts-list disposition.
- Legacy and stable-v2 SDK import, discovery, serialization, and worker-thread
  behavior.
- Declared dependency-floor coverage or an evidence-backed floor increase.
- Deprecated-feature absence: no Roots, Sampling, MCP Logging, or HTTP+SSE
  transport use.
- Compact-output caps, omitted counts, and raw-output preservation.

## Documentation Plan

- `docs/mcp.md`: describe the protocol version the current doctor validates.
- `docs/roadmap.md`: keep this readiness track listed under near-term
  hardening.
- `docs/adr/0009-mcp-2026-readiness.md`: preserve stdio as the supported MCP
  surface, record the v2 adoption, and retain v1.28.1 as the rollback pin.
- `CHANGELOG.md`: mention the compatibility result when code, dependency
  metadata, or user-facing behavior changes.

## Non-Goals

- Do not ship a second MCP server implementation just to chase the RC.
- Do not add remote HTTP or OAuth support without a named consumer.
- Do not adopt MCP Apps or Tasks until there is a concrete workflow and client
  support.
- Do not remove existing stdio support.
- Do not weaken the passive-collection invariant or broaden target interaction
  beyond the documented DNS, default MTA-STS, and opt-in CSE/BIMI boundaries.

## Final Readiness Gate

Status: compatibility gate passed on 2026-07-28 and production adoption passed
on 2026-07-31. Before any future major dependency change:

- Local tests pass.
- `uv run python scripts/check.py` passes.
- `recon mcp doctor` passes against the stable SDK that advertises the final
  2026-07-28 protocol.
- The stable-v1 rollback pin and tested dependency floor are documented.
- Every complete cacheable result recon exposes carries valid `ttlMs` and
  `cacheScope` hints under the 2026 protocol.
- MCP docs name the supported protocol behavior accurately.
- The exact v1.28.1, v2.0.0, and v2.4.1 matrix remains blocking in CI, with
  future deltas documented before the production dependency changes.
