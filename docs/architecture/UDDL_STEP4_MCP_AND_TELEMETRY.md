# Step 4 | Shared UDDL MCP server and local telemetry

**Planned for Part 4 (Step 4), after Part 3 testing and repairs wrap up.**
The [current MCP adapter](../../tools/ai/uddl-mcp/README.md) uses a local
stdio session with one configured database. This plan leaves that interface,
Step 3 acceptance and the separate Step 4 peer synchronization work unchanged.

## Agreed direction

An operator can enable **one optional UDDL MCP server per computer**. It
starts and stops in coordination with the Ledger Service. Ledger continues
to operate when MCP is absent, stopped or unavailable. Each AI client sets
up one connection to the shared server and can use it across multiple
registered `.DLDB` databases. Multiple clients can work concurrently.

The server makes registered databases discoverable as they become available.
Each query identifies its intended database unambiguously, even when two
registrations have the same filename. If the target becomes unavailable,
report that outcome to the caller. Never silently select another database.
Independent databases can remain available.

Read-only queries go through the UDDL SQL Engine and its normal admission,
snapshot and replay rules. Ledger retains authority over signed history and
projection. MCP does not open a managed database with upstream SQLite.
Coordinating server startup does not require opening every database at boot.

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

For example, two agents can query different registered databases through
one server. When one database enters a replay state that blocks new reads,
its query reports unavailability. The other agent can still query its
independent database. Both clients keep the same server configuration.

The transport, discovery mechanism, tool schemas, packaging and ingestion
details remain open for Owner review. Codex CLI is the first test client.
Other client trials and optional dashboards are future possibilities only.
Any scope addition requires explicit Owner approval.
