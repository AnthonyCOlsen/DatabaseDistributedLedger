# Step 4 | Shared UDDL MCP server and local telemetry

**Step 4 design direction.** The [current MCP adapter](../../tools/ai/uddl-mcp/README.md)
serves one configured database over stdio. Its [request handler](../../tools/ai/uddl-mcp/Program.cs)
returns `BUSY` when another query is in flight. The shared design below
leaves the current interface, Step 3 acceptance and peer synchronization
requirements unchanged.

## Hosting and responsibility

The operator can enable **one optional MCP server per computer**, initially
as a module inside the Ledger Service. Each AI client configures one local
endpoint for multiple registered databases. Coordinate module startup and
shutdown with Ledger, and allow the module to start and stop independently
while Ledger runs. Ledger can start and continue serving without MCP or
telemetry. Starting MCP need not open any databases.

Use narrow read-only internal interfaces for Ledger's registration list,
per-registration projection status, peer activity and other relevant operational
observations. The module can read these directly without maintaining another
registry or adding an IPC service. An observation describes what Ledger knows
at that time. It neither authorizes a query nor guarantees that a target is
still available. These interfaces give MCP no control over signing, publication,
replay or peer synchronization. A separate host remains a future option.

### Optional host and settings

Offer one self-contained `UDDL.DashboardHost` package per supported operating
system and architecture. It runs the same Ledger Service with independent
Dashboard, MCP and telemetry components. Keep the standard Ledger and CLI
usable without this package. Follow the existing
[host lifecycle and deployment rules](UDDL_STEP4_LEDGER_DASHBOARD.md#1-hosting-and-lifecycle).

| Package location | Contents |
| --- | --- |
| Host root | `UDDL.DashboardHost.exe` on Windows or `UDDL.DashboardHost` on Linux, with the managed and ASP.NET Core runtimes |
| `embedded/` | Matching platform-native MCP helper, UDDL reader and bridge |
| `telemetry/` | The [ordinary SQLite library](#sqlite-dependency-for-optional-telemetry) for this target |

Store telemetry data separately at
`<protected-service-state>/telemetry/telemetry.sqlite3` in the existing
installation-wide service state root. Use Kestrel, the existing JSON
facilities and the available MCP SDK where compatible.

Each component has its own optional file beside the selected service
registry. Append the indicated suffix to the registry filename.

| Component | Settings for `registry.json` | Default loopback URL |
| --- | --- | --- |
| Dashboard | `registry.json.dashboard.json` | `http://127.0.0.1:8787` |
| MCP | `registry.json.mcp.json` | `http://127.0.0.1:8788/mcp` |
| Telemetry | `registry.json.telemetry.json` | `http://127.0.0.1:4318/v1/traces` |

Use the Dashboard settings model for each file. Read `autostart` (boolean,
default `false`) at service startup and `port` (integer 1–65535) at each
activation. Missing files or fields use the corresponding defaults.
Invalid settings or an occupied port fail only the affected component.
Keep loopback binding in the host's network namespace. Never substitute
another port. Use [local management commands](Distributed_Ledger_Management_API_Specification.md#20-step-4-local-mcp-and-telemetry-management)
independently of the HTTP listeners.

## Routing and independent queries

Apply the [managed database filename rules](SQLite_Architecture_and_Implementation_Plan.md#managed-database-filenames) to the standalone adapter and the embedded server. Require the exact uppercase `.DLDB` suffix on the bound database path, including the existing file's actual name. Reject a mismatch without rewriting the path or substituting a similarly named target.

Discover registered databases as they become available. Each query explicitly
selects a physical registration. A filename, Ledger ID or shared signing
identity alone cannot distinguish copies. Resolve the selection against the
current registration and preserve the binding through execution. Refuse
missing, ambiguous or stale selections. If the selected target becomes
unavailable, report that outcome without redirecting the query.

Read-only SQL goes through the UDDL SQL Engine with its existing target
validation, admission, snapshot, replay and error handling. Preserve typed
results and query limits. Ledger retains authority over signed history and
projection. MCP never opens a managed database with upstream SQLite.
The [per-call helper](../../tools/ai/uddl-mcp/Query.cs) remains an
option. Embedding MCP requires neither persistent database connections nor
loading the SQL Engine into the Ledger process.

Bound work per registration and across the module. Provide enough total
capacity for independent queries to execute concurrently. A single busy
registration must not consume every slot or force unrelated work through
one global query gate. Preserve necessary coordination for shared state.
Report overload explicitly and keep each result and cancellation associated
with its own request.

## Lifecycle and failure handling

Contain recoverable startup and request errors within the affected component.
Bound concurrent work, memory and waiting time. Keep module work from holding
Ledger registration locks while waiting for clients or query helpers.
Ledger operations and ordinary MCP reads must not wait for telemetry writes.
When stopping MCP, stop accepting calls, drain or cancel work
within bounds and account for owned helpers. Do not report unresolved cleanup
as complete. Do not restart Ledger to handle an ordinary MCP failure.

An embedded module shares the process. A fatal crash or process-wide resource
exhaustion can interrupt Ledger too. Resource limits reduce that risk without
guaranteeing process isolation. Reconsider separate hosting if surviving those
faults independently becomes a requirement.

### Provisional operating limits

| Operation | Limit |
| --- | --- |
| MCP HTTP | 64 KiB request body, 1 MiB response, 8 concurrent requests, 20 seconds total per request |
| SQL queries | 2 concurrent across MCP, at most 1 per physical registration. Preserve smaller SQL result limits. |
| SQL helper | 15-second lifetime. Preserve the existing 2-second retirement limit. |
| OTLP HTTP | 10 seconds total per request. The batch and queue limits below still apply. |
| Each optional component | 4 seconds to confirm startup, 5 seconds to stop and drain |
| Local management | 16 seconds total per command |

The HTTP budget does not extend helper deadlines. On stop, close admission
and cancel outstanding work. The five seconds include any telemetry drain.
If cleanup is incomplete, report it and retain ownership. Do not start a
replacement until cleanup completes.

## Local telemetry

Use a central, ordinary upstream SQLite database in the installation-wide
Ledger data area, separate from each database's support directory. For
example, adding `ABC.DLDB` does not create a telemetry store in `ABC/`.
Telemetry stays local and outside signed history, replay and peer replication.
MCP and telemetry observations remain independent of [diagnostic event levels](UDDL_EVENT_LOG_CONTRACT.md). Never populate them from diagnostic log contents or use them as substitutes for enabled synchronous appends. Telemetry loss and an enabled diagnostic logging failure retain their separate failure rules. Product recovery is independent of both.

Users decide whether to configure their agents to export OpenTelemetry data
and are responsible for what they send. MCP observations describe tool calls.
Agent measurements such as token use are available only where the client
supplies them. Report only supported associations between calls and agent
activity. Missing values are unknown. Repeated calls alone do not establish
a retry. Keep reporting calls separate from the query workload they measure.
Telemetry availability must not gate Ledger operations or ordinary MCP reads.

UDDL does not automatically configure agents or enable their exports.
[OpenTelemetry context](https://opentelemetry.io/docs/concepts/context-propagation/)
can cross process boundaries when propagated. [OTLP](https://opentelemetry.io/docs/specs/otlp/)
transports telemetry. Sharing a process cannot supply missing token counts
or establish a link between unrelated observations.

### SQLite dependency for optional telemetry

Build ordinary SQLite 3.54.1 separately for each target from the repository’s
[pristine upstream baseline](../upstream/SQLITE_PROVENANCE.md#original-upstream-baseline),
tag `sqlite/upstream-3.54.1`, commit `cc0dd4aa2103947dfc019d8e8103c298906ccf36`.
Name the library `uddl_telemetry_sqlite3.dll` on Windows and
`libuddl_telemetry_sqlite3.so` on Linux. For Docker, use the native build
for the container’s operating system and architecture. Record the source,
target architecture and artifact hash with the applicable notices.

Resolve the library’s explicit package-relative location to an absolute
path and bind telemetry calls to that library. Never fall back to a generic
SQLite library name or the UDDL fork. Open only the separate telemetry
store through this binding, never a managed `.DLDB`. No additional system
SQLite or OpenTelemetry Collector installation is required.

The shared measurement semantics and provisional limits apply across
platforms. Qualify Windows first and each other environment separately.

## Shared MCP and telemetry contract

The same endpoints, tool schemas, measurement semantics and provisional
limits apply on Windows, Linux and other supported platforms. Existing
platform-specific hosting, transport and deployment requirements remain
unchanged. Qualification is reported separately for each environment.

Offer one shared loopback MCP Streamable HTTP endpoint at `/mcp` in the
optional Ledger module. Keep the standalone stdio interface unchanged.
`uddl_databases` returns current choices with opaque registration selectors.
`uddl_query` requires `registration` plus the existing `sql` and typed
`parameters`. Bind the selector to one physical registration lifetime.

Users may direct Codex CLI trace exports to a separately optional loopback
OTLP/HTTP JSON receiver at `/v1/traces`. Use the same Ledger installation,
without a separate Collector. Both components default off. Either may run
alone. Ledger and ordinary queries never wait for telemetry or reporting.

Record each observed `uddl_query` once at the server with completion time,
elapsed milliseconds, outcome and any resolved registration. Exclude
discovery, reporting, Dashboard reads and non-MCP tools from that count.
A client span can corroborate a call but cannot add another server call.

From agent exports extract only timestamps, opaque source and correlation IDs,
outcome, duration, supplied input, cached input, output and total token
counts, and explicit retry counts. Never persist or log raw exports, prompts,
SQL, arguments, results, account data, credentials, database paths or labels
in telemetry. Count each distinct model response once. Cached input is part
of input. Compare turn totals separately. Join only through actual shared
identifiers. Never apportion turn usage across calls or registrations.

**Windows compatibility evidence — Export38.** Codex CLI 0.180.0-alpha.5.1 exported
two OTLP/HTTP JSON trace batches containing 922 spans. The largest batch
was 1,223,166 bytes. Three model responses accounted for 24,479 input
tokens, including 22,861 cached, and 84 output tokens. The resulting
24,563 total matched the independent turn summary. One failed MCP query
was correlated. Independent review confirmed these measurements and cleanup.
Successful database querying, per-call token and retry attribution, and
production capacity remain unverified.
Export38 did not test Linux or Docker environments.

**Provisional limits.** Accept one trace batch at a time, at most
4 MiB of JSON. Parse incrementally. Queue at most 1,024 compact observations
without blocking producers. One background writer commits up to 100 records
at a time or flushes after one second. Retain at most 24 hours or 100,000
records, whichever expires first. Allow five seconds for telemetry drain.
Report rejection, known losses, shortened coverage and incomplete shutdown.
Production capacity remains unmeasured.

`uddl_telemetry` returns one read-only aggregate for the trailing
`window_minutes` (integer 1–60, default 60), optionally filtered by
`registration` and/or an opaque `agent` identifier. Return UTC bounds,
as-of time, coverage, known drops, query counts by outcome, total query
duration in milliseconds, response count and the supplied usage fields
above. Apply filters only to demonstrably associated observations. Return
null for unknowns and zero only for measured zero. Identify partial results
and distinguish disabled, unsupported, unavailable and stale sources.
Dashboard reads the same summaries directly, outside the MCP workload.

## Proposed acceptance checks

- Register independent `North/ABC.DLDB` and `South/ABC.DLDB` with distinct
  typed values. Through one shared endpoint, hold a North read open after
  it starts. From another client, require South to return its own typed
  rows **before North completes**. Release North and verify its own rows.
- During a replay that blocks new reads on North, require a fresh North
  query to report unavailability. Verify that South still returns its own
  rows. Keep both client configurations unchanged and reject silent fallback.
- Check disabled MCP, failed module startup, slow clients, overload and
  shutdown with work in flight. Verify independent Ledger operations continue
  through recoverable failures. With telemetry unavailable, verify ordinary
  MCP reads still succeed. With agent measurements absent, verify that their
  values remain unknown.

- With one real configured agent, discover and query a synthetic target,
  verify its typed result, then call `uddl_telemetry`. Reconcile the same
  completed interval with server calls, exported response usage and
  independent turn totals. Check Dashboard agrees without adding calls.
  Verify duplicate exports do not double-count, missing attribution stays
  unknown and receiver loss is visible while ordinary reads continue.

This first demonstration does not qualify production capacity or replace
the concurrent routing and lifecycle checks above. Other clients, budget
changes and scope additions require Owner approval. Additional dependencies,
product publication, production packaging, installation, distribution and
release remain subject to separate Owner approval.

The optional [UDDL Ledger Dashboard](UDDL_STEP4_LEDGER_DASHBOARD.md) shares
read-only operational observations with MCP. Neither module requires the
other. The dashboard can display available telemetry through a separate
read-only reporting interface without generating MCP tool calls.
