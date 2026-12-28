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

## Local telemetry

Use a central, ordinary upstream SQLite database in the installation-wide
Ledger data area, separate from each database's support directory. For
example, adding `ABC.DLDB` does not create a telemetry store in `ABC/`.
Telemetry stays local and outside signed history, replay and peer replication.
Existing UDDL event logging and recovery obligations continue unchanged.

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

## Proposed sequence for review

1. Use Codex CLI as the first interoperability example. Establish which
   measurements can be associated with a turn and a tool call.
2. Support concurrent clients on a shared local endpoint. MCP Streamable
   HTTP is a candidate. The existing client-launched stdio arrangement
   alone does not provide one shared process.
3. Expose registered targets and carry an explicit selection on each
   read-only query. Candidate tools are `uddl_databases` and `uddl_query`.
4. Evaluate a local OpenTelemetry Collector receiving OTLP from configured
   clients and the server.
5. Connect local ingestion to the shared upstream SQLite store.
6. Expose read-only summaries through a proposed `uddl_telemetry` tool.
7. Check concurrent routing, measurement accuracy and independent operation
   when a target or telemetry is unavailable.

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

The shared transport, registration selector, tool schemas, resource and
shutdown limits, packaging and telemetry ingestion remain open for Owner
review. Other client trials remain future possibilities.
Any scope addition requires explicit Owner approval.

The optional [UDDL Ledger Dashboard](UDDL_STEP4_LEDGER_DASHBOARD.md) shares
read-only operational observations with MCP. Neither module requires the
other. The dashboard can display available telemetry through a separate
read-only reporting interface without generating MCP tool calls.
