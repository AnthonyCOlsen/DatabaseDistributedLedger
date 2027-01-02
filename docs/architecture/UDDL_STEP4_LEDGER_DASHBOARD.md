# Step 4 | Optional UDDL Ledger Dashboard

**Step 4 design approved December 26, 2026.** The optional dashboard lets an operator follow a block from local creation or peer receipt through durable publication and projection. It shows what this Ledger Service has observed and where evidence is missing. The initial scope is a local, read-only browser view with live activity and bounded recent history. Implementation and qualification remain future work.

## 1. Hosting and lifecycle

A single optional dashboard inside the Ledger Service covers all its physical database registrations. Dashboard, MCP and telemetry can each run without the other two. The service runs unattended. The operator opens a browser in an interactive session. A Windows service or Linux daemon never launches a browser or needs an interactive desktop. Closing a tab releases that viewer's resources while Ledger keeps running.

Serve packaged HTML, CSS, JavaScript and other local assets from a separate ASP.NET Core Kestrel endpoint. The browser needs no Internet access. Use read-only JSON snapshots and server-sent events (SSE). Make the port configurable. `http://localhost:8787` is an example. Use the four local [Dashboard management commands](Distributed_Ledger_Management_API_Specification.md#19-step-4-local-dashboard-management) to control delivery and report its state, effective URL and failures even when the page cannot load. The dashboard-capable host keeps a dedicated service-wide control channel available independently of the web listener and database registrations. The browser remains read-only.

**Dashboard settings.** On Windows and Linux, the dashboard-capable host reads one optional, service-wide JSON file beside the selected Ledger Service registry. Append `.dashboard.json` to the registry filename. For `registry.json`, the operator edits `registry.json.dashboard.json` using existing OS permissions. Environment variables do not override these settings. A missing file uses both defaults. An omitted field uses its own default.

| Field | Default | When it takes effect |
| --- | --- | --- |
| `port` (integer 1 through 65535) | `8787` | At the next Dashboard activation, including a restart of delivery. Editing the file leaves a running listener unchanged. |
| `autostart` (boolean) | `false` | At the next Ledger Service startup. An explicit Dashboard `start` or `restart` still works with autostart off. |

If the file is unreadable or invalid, keep Ledger running and report the Dashboard failure through `ledgerctl service dashboard status`. Do not substitute defaults for invalid settings. Dashboard commands never create or rewrite this file.

**Local access.** Keep the dashboard disabled unless selected. Bind explicitly to loopback and never widen the listener after a bind failure. A browser must be able to reach loopback in the listener's network namespace. In Docker, a host browser and a container usually have different loopbacks. Publishing a port alone does not make a container's loopback listener reachable from the host. Headless operation needs no viewer. Access across network namespaces, remote viewing and administrative controls require separate decisions. The dashboard makes no firewall or OS account changes.

Package the dashboard separately from the dependencies required for normal Ledger and CLI startup. Both must work without web assets or an ASP.NET Core runtime.

**Optional service host.** The [self-contained host](UDDL_STEP4_MCP_AND_TELEMETRY.md#optional-host-and-settings) runs the same Ledger implementation as the standard host and bundles the required web runtime for each supported platform. Dashboard, MCP and telemetry each have their own settings, listener and lifecycle. This avoids a machine-wide ASP.NET Core installation, but increases package size and makes the distributor responsible for shipping runtime updates. The standard Ledger and CLI packages remain unchanged.

Adding or removing dashboard capability may require one normal Ledger Service restart per switch. Validate the target package and runtime compatibility before stopping the current host. If validation fails, report the failure and leave the current host running. Retain the standard host for operator-directed recovery. Never switch hosts automatically or allow two hosts to own the same installation. Both hosts preserve existing authorization and recovery rules. Once the dashboard-capable host is running, starting, stopping or restarting the dashboard leaves Ledger running.

**Fresh Windows demo installation only.** The [Windows installation verifier](../../build/installation/windows/Install-EventLog.ps1) currently accepts `ledgerctl.exe` or `dotnet.exe` with `ledgerctl.dll` for service dispatch. The optional package needs one additional entry point, the protected absolute path to `UDDL.DashboardHost.exe` followed by exactly `service dispatch --registry ABS`, where `ABS` is the selected absolute registry path. Only the Dashboard host supplies the web module. Keep provisioning and management with `ledgerctl`. Preserve the existing service identity, permissions, event logging and deployment checks.

Before provisioning, refuse any pre-existing `UDDLLedgerService` or occupied installation receipt storage. Run this demo service as `LocalService`. Record the exact command, account, registry and storage association at installation. Verify that association before launch and check the running service against it. An in-place host change needs a separate transition decision. Do not rename binaries, swap the service command after verification or change the account or state root to force an update.

The module owns its listener, workers and subscriptions. It can start and stop independently. On stop, refuse new viewers, unsubscribe, drain or cancel within bounds, and release owned resources. Report incomplete cleanup accurately. A missing module, unavailable port, malformed dashboard setting or slow client must leave Ledger, its normal endpoints and other optional components operational. The embedded design shares process-wide crashes and resource exhaustion.

## 2. Passive observations and registration selection

Use the narrow read-only operational interfaces described in [Shared MCP and local telemetry](UDDL_STEP4_MCP_AND_TELEMETRY.md). As work happens, each owner makes bounded, immutable summaries available. Keep dashboard delivery queues and resource budgets independent of MCP. Manual refresh reads the latest summaries. Where an observation is unavailable, show the reason if known.

The existing advisory status path can inventory and verify history and request reconciliation. Do not invoke it to render or refresh a page. Do not query MCP, open a managed database, scan block folders, tail log files or launch a CLI. A viewer never obtains a database lease, activates an application context, changes configuration, signs, exports, triggers recovery, settles custody, connects to peers, submits SQL or retries work.

**Display scope.** Other local clients able to reach the listener can also request the view, including the selected block’s stored values. Limit responses to operational summaries, distinguishable registration labels, abbreviated block references and the observations below. Filter and inspect these summaries locally. Keep database paths out of dashboard responses except for the local labels and selected Database panel below. Only the selected block detail in §3 may show decoded event fields, including row values or any recorded SQL and parameters. Exclude raw payloads, credentials and unrestricted diagnostics. Keep the [Event Log Contract](UDDL_EVENT_LOG_CONTRACT.md) exclusions unchanged. This display boundary changes neither what agents send nor what telemetry stores.

The [Technical Design §§0.4–0.5](Database_Distributed_Ledger_Technical_Design.md) and [Management API §§0.5–0.6](Distributed_Ledger_Management_API_Specification.md) continue to govern. Ordinary database-targeted IPC calls, including status, still require the explicit database path, exact Ledger ID and request-bound database proof. Browser selection, loopback or a previous session cannot supply that proof. The dashboard cannot proxy those calls or receive private keys. UDDL adds no user or account check.

Select the physical registration, even when North and South both contain `ABC.DLDB` and share the same Ledger ID. Disambiguate their labels. Keep the selection tied to that registration and its lifetime. Removal, re-registration or replacement of a target invalidates stale selections and queued observations for that target. A shared signer or instance GUID cannot uniquely select a location. Preserve Ledger's canonical physical binding and treatment of aliases. A change of projection generation updates the image shown for the same registration. Never redirect to a healthy sibling.

**Registration labels.** Start with the registered target's filename and remove exactly one final uppercase `.DLDB` under the [managed database filename rules](SQLite_Architecture_and_Implementation_Plan.md#managed-database-filenames). Preserve the original stem. A fallback label cannot make an invalid target eligible. For example, `sample.DLDB` appears as `sample` and `sales.2026.DLDB` as `sales.2026`. Derive labels inside Ledger from the current registration snapshot, even before a projector creates the file. A label says nothing about file existence or read readiness.

For colliding labels, prepend one enclosing folder at a time only to those still tied. Stop for each registration at its shortest unique suffix. For example, show `North/ABC` and `South/ABC`. If two targets end in `North/ABC`, add the next folder to those two. Recompute labels on membership changes without changing the selected registration. Preserve the spelling of the registered components. For label collisions, follow the existing UDDL path comparison rules. On Windows compare case-insensitively and recognize both `\` and `/` as separators. On Linux compare case-sensitively and split only on `/`. Show the root, including a Windows drive or UNC server and share, only if needed to resolve a remaining collision. This can reveal the entire location except the extension. Existing registration and alias rules still apply. Never admit a duplicate physical path on the strength of a different label or Ledger ID.

**Local display exceptions.** Anyone who can reach the local viewer can select a registration and see its label and full registered path. Keep the exact Ledger ID, physical binding and key material internal. Do not send labels or paths to peers, telemetry, exports or external logs. Escape labels for JSON and render them as plain text. If a name is missing, empty, unsafe or cannot be distinguished within the existing 128-character limit, fall back to a unique feed-local label such as `Registration 1`. Keep the opaque selection key independent of the label.

**Selected Database panel.** Show the full canonical registered `.DLDB` path as plain text only for the current selection. Escape it for JSON. Use the existing registration snapshot without additional database calls or scans. Keep paths out of other panels and unselected records except for the minimum labels above. Clear the path immediately on deselection, switch or invalidation. Discard late updates for the previous selection.

## 3. Views and evidence

### Overview layout

Keep the primary signals on one screen at desktop width. The top strip stays machine-wide. The registration selector scopes the paired activity and projection panes, activity table, detail pane and projection strip below it. Keep the scope visible when switching views. On smaller screens, stack the same panels and keep drilldown available.

**No registration selected.** Keep the selector, machine-wide strip and global diagnostics visible. Show one “Choose a registration” prompt. Hide activity, projection, recent blocks, selected block details and the read gate. A cleared or invalidated selection returns to this state. Never combine registrations to fill the empty panels.

**Illustrative layout only.** All names, figures and traces below are fictional. Live views use measured observations only.

```text
UDDL Ledger Dashboard                                                     Service running
MACHINE    Registrations 5    Retained blocks 128,492    Live peers 37    MCP calls 24/h
------------------------------------------------------------------------------------------
Overview     | North/ABC [select]            Live    Updated 14:32:10    Age 1s  [Refresh]
Databases    | BLOCK ACTIVITY / 60s                   | PROJECTION / 60s
Blocks       | Blocks published in the last minute  12 | Applied   ▁▃▅▇▃▂▅▇▆▃▂▅   16 events/s
Projection   | Received  ▂▅▇▃▂▂▃▅▆▂▃▅▆▂▁▂   7 blocks/s | Pending   Age 3  Authority 1  Dependencies 2
Peers        | Verified  ▂▂▃▅▇▁▂▅▆▂▃▅▆▂▁▃   6 blocks/s | Ready     8,731 applied events
Network      |----------------------------------------+-----------------------------------
MCP          | RECENT BLOCKS                         [Filter] [Pause scrolling]   Drops 0
Telemetry    | Observed   Block       Origin    Kind     Block state     Projection
Diagnostics  | 14:32:08   7A3F..82D1  Local     INSERT   Durable         Applied
             | 14:32:09   9B21..C419  Peer 12   UPDATE   Durable         Unknown
             | 14:32:10   4E7A..A137  Peer 04   Unknown  Validating      Unknown
             | Selected block > origin, type, sizes, verification and timeline
             | READS OPEN    Generation 49C2..    Checkpoint B11D..    Last apply 14:32:09
```

Select a row to see its available details without losing the feed position. Show event kind, verification and authority results, timing and byte size when observed. Distinguish event time from local observation time. Show delays only for correlated observations on comparable clocks. Label every chart with units, scope and time window. Draw gaps for missing intervals. Show stale, offline and unknown in words even when using color. Count physical copies as such in machine totals. Do not imply those totals count unique network history. When available, show peer connections and transfers from this service's viewpoint and replay stages alongside measured progress.

**Block Explorer history.** Keep a bounded recent window of observed block metadata. Show its coverage, gaps and known drops. A live feed follows observation order. Filter or page the recent window without scanning storage. If an owner supplies inventory-backed recent pages, bind each cursor to the selected registration, filter and stable inventory revision. Use canonical history order for those pages. On late history or revision change, invalidate the cursor and reload the view. If no stable revision is available, show only the bounded observed window. Unrestricted history search, general payload inspection and a new persistent index remain deferred.

**Selected block detail.** Keep the **Kind** column concise. When the operator selects a recent block, show the stored operation and the applicable table, row and column identifiers, schema definitions and typed values from its validated signed event. Use only bounded, in-memory observations supplied by the owning component for that exact block and registration lifetime. Clear the detail when the selection changes or expires. Mark missing detail as **Unavailable** and shortened values as **Truncated**. Keep the view local and read-only, with no history scan, SQL execution or new persistent storage.

Under [Technical Design §6.1](Database_Distributed_Ledger_Technical_Design.md), Protocol 1.03 records the effects of a mutation. An update includes only changed fields. A delete identifies the table and row. These events do not preserve the original statement or its bindings. Show original SQL or bound parameters only if explicitly stored in the event. Never reconstruct a statement, predicate or parameter list from the stored values.

### Page contents

| View | What the operator should see |
| --- | --- |
| Overview | Service state, uptime, registration availability, the selected registration’s rolling publication count and separately labeled rates with their measurement windows. Distinguish installed, enabled, running, unavailable and unknown where applicable. Show partial coverage for missing sources. |
| Block explorer | A bounded recent list of locally created and received blocks. For each observation show time, abbreviated reference, origin, kind and processing outcome where established. Select a row for its decoded detail, filter or pause scrolling locally. Keep full correlation keys internally. Show transient validation only where the source supplies that observation. Never retain unresolved input bytes for display. |
| Projection and replay | Current read gate and reason, projector availability, current generation and checkpoint, pending categories, replay phase, known progress and historical result. Show unavailable information explicitly. |
| Peers and network | Separate candidates, live services and confirmed offers for the selected ledger. Distinguish the last inventory comparison from observed transfers and repair. No inference of remote topology or worldwide completeness. Follow the [peer proposal §§3, 5–6](UDDL_STEP4_PEER_DISCOVERY_AND_SYNC.md). |
| MCP and AI telemetry | Distinguish observed tool calls from client-supplied measurements. Show tokens only when supplied and attributed reliably. Repeated calls alone do not establish retries. Use a bounded read-only reporting interface over the separate local upstream SQLite telemetry store. Keep historical reports separate from the live feed. Dashboard reads must not inflate the workload measured. Users alone configure agent exports. Distinguish disabled, unsupported, unavailable, stale, unknown and measured zero. |
| Diagnostics | Component state, bounded failure categories, last successful observation and gaps in display coverage. Distinguish a detached viewer from a stopped service and a dashboard failure from a Ledger failure. |

**Telemetry summaries.** Use the same read-only aggregates as [`uddl_telemetry`](UDDL_STEP4_MCP_AND_TELEMETRY.md#shared-mcp-and-telemetry-contract). Run indexed aggregation asynchronously with bounded results. While viewed, refresh at most once per second per requested scope and share its latest immutable summary across viewers. Synchronous capture reads only that summary. It never waits on database I/O, materializes the retained observations or calls MCP. Preserve coverage, freshness and missing values.

### Reading a block's timeline

A received block can fail validation. Signing alone does not establish durable publication. An acknowledgment sent by Ledger may never reach the client. Recognizing an existing durable block during recovery is not a new creation. Correlate observations using the original physical registration and exact block or event identity. Use request ID, ordinal, generation and checkpoint only where the source establishes those relationships. Never match on a shortened identifier, arrival order or timestamp alone.

**Blocks published in the last minute.** For the selected registration, show the integer count of fresh local durable publications over the latest 60 complete measured seconds. Advance the window once per second and show the observation time. A publication in the current partial second enters the count when that second ends. The count never resets at a clock-minute boundary.

Count each publication once, when the owning worker confirms durability. A lost reply does not erase it. A duplicate, readback or reconciliation adds no new publication. Evicting a row from the recent table does not reduce the count. Show **Warming up** while a complete window is forming and **Unavailable** when measurement is unavailable. Show zero only for a fully measured minute with no publications. Show gaps in worker coverage and known drops separately from browser delivery gaps.

Received, Verified and Applied remain separately labeled rates where measured. Show unavailable or unknown where evidence is missing. Separate creation and verification rates require observations of those operations.

A projection checkpoint can cover many events. Show an individual effect as **applied** or **omitted** only with verified evidence for that event and generation. Otherwise show the known block state and an **unknown** projection outcome. Preserve the distinction between historical signing authority, projection dependencies, mandatory logging, recovery settlement and read admission.

A projection checkpoint records logical progress. SQLite checkpoints WAL pages separately. An ordinary append can advance the projection within a generation while a previously admitted reader still sees its older snapshot. Replay can change both the generation and the disposition of earlier events. Label prior outcomes as historical.

Follow [Management API §§12.1.3 and 13.5](Distributed_Ledger_Management_API_Specification.md). A ready database can have pending work. Age, authority and dependency counts may overlap. The retained block count includes archived history. Applied events do not imply a contiguous block prefix. Never subtract these counts to calculate backlog or a synchronization percentage.

Report replay progress against a known finite cut. Show a percentage only with comparable processed and total counts and a positive total. Otherwise show the known counts and phase. When the read gate is closed, the current generation, applied checkpoint and applied count are unavailable. Keep any last completed generation separate. A successful diagnostic request does not establish readiness.

## 4. Keeping a live view accurate

1. Start with a bounded snapshot identifying the current service run, registration lifetime, snapshot revision, observation time and feed position. Distinguish feed restarts even within one service run. Preserve exact 64-bit integers through JSON and browser rendering, including counts above JavaScript’s safe integer range. Carry each source's freshness separately when observations span different times.
2. Deliver subsequent changes in bounded batches. Cover the interval between snapshot capture and subscription or indicate a gap. Sequence updates within each feed lifetime and deduplicate overlapping deliveries. Prevent late responses from overwriting newer state. Discard observations for superseded selections and lifetimes. Treat unresolved reordering as a gap. A feed position orders display updates only. It cannot establish canonical order, signing authority or a recovery checkpoint.
3. On loss, overflow, an expired position or a changed feed lifetime, mark the view stale until a fresh owner snapshot arrives. Show a gap even if its size is unknown. Refresh from a new snapshot, retire old callbacks and retain a visible indication of incomplete history. A fresh snapshot restores current state only. A silent or disconnected feed must not keep showing a live indicator indefinitely. An open tab can retain its last observations as stale when Ledger stops. There is no separate persistent offline dashboard.
4. Keep the recent window in memory. Bound total bytes, items, viewers, per-viewer backlog and work. A slow tab can lose updates or be disconnected. The next successful observation must report any resulting gap, even if the loss notice itself could not be queued. Pausing the display must not create unlimited buffering.

Avoid extrapolating workload rates from an incomplete sample. Never wait for a viewer or buffer space on a Ledger worker. Keep browser delivery and serialization off signing, publication, projection, recovery and enabled logging paths. Never hold a Ledger lock while waiting on a viewer. No routine dashboard history writes or extra persistence barriers. Disabled modules need no dashboard buffers. The [Event Log Contract §§3, 5–7 and 9.1](UDDL_EVENT_LOG_CONTRACT.md) remains in force, including synchronous capture of enabled events, failure reporting and the separate Step 4 local IPC logging work. Dashboard observations are independent of event levels and never read diagnostic contents. A dropped dashboard notice can never count as a captured event or alter a business result.

## 5. Acceptance scenarios

- **Hosting and lifecycle.** Exercise Windows service and console hosting, Linux service and headless operation, and a container client in the same network namespace. Verify offline assets, loopback-only binding and no automatic desktop launch. Disable each optional component in turn. Check absent dashboard dependencies, invalid settings, an occupied port, stop under load, bounded drain and restart. Verify the failure is visible outside the page and Ledger and any enabled MCP service continue through recoverable dashboard failures.
- **Registration labels.** Check a target before file creation, repeated parent names, case and separator differences, distinct roots, long names and markup. Verify that labels in snapshots and live updates show only the necessary suffix as plain text. Add and remove a sibling, then replace the original. Verify only the selected Database panel shows the full registered path and clears it on a switch, deselection or invalidation. A stale selection must never follow a reused label.
- **Selection and detail.** With no selection, verify the single prompt, hidden registration panels and visible global information. Select a recent schema or row event and compare its displayed fields with the signed event. Check unavailable and truncated details and confirm that no SQL or parameters are inferred. Clearing, switching or losing the registration must remove the previous detail without showing an aggregate.
- **Selection and snapshots.** Register North and South with the same basename and Ledger ID and distinct typed rows. Include permitted shared identity, aliases, withdrawal, re-registration and late updates. Switch targets during delivery. Verify labels and counts stay with their selected target. Confirm data isolation using independent SQL clients. While North replays, require South to remain responsive without fallback. During ordinary WAL projection, use independent SQL Engine clients to confirm a retained reader finishes its three-row snapshot and a fresh evaluation sees six typed rows in the same generation. The dashboard itself never queries the projected rows.
- **Evidence and recovery.** Observe durable publication ahead of projection, duplicate reconciliation, a lost reply, omitted effects and a changed generation. Check original replay, ticket and settlement identities through a clean restart. Exercise late authority changes across a cutoff and stale inventory cursors where paging is supported. Verify a closed gate has no current checkpoint or generation, an offline projector stays offline, and missing correlations remain unknown.
- **Live delivery.** Interleave snapshot and subscription. Delay a response, duplicate or reorder updates, expire a cursor, fill a small buffer, lose the gap notice, pause a viewer, exceed capacity and reconnect across a restart. Require visible staleness, independent progress for another viewer and refreshed state without claiming uninterrupted history.
- **Rolling publication count.** Publish seven blocks across a clock-minute boundary. Verify that the count reaches seven and stays there until the first publication’s second leaves the window. Verify that each remaining publication ages out with its second. Publish more than 16 blocks within a minute and verify that recent-table eviction leaves the count intact. Check warm-up, incomplete coverage, measured zero and duplicate suppression. Verify the browser shows **Blocks published in the last minute** with the exact integer and no `/s` suffix.
- **Presentation.** Check overlapping categories, integers above the browser's safe range, unknown replay totals, an unreachable candidate, a connected service with no ledger and a confirmed ledger peer. Exercise disabled, unsupported, unavailable and stale telemetry, unattributed tokens and a measured zero. Verify gaps and partial coverage are visible, refreshing the dashboard cannot create MCP workload and unavailable panels leave others usable.
- **Cost.** Compare the same workload with the dashboard absent, disabled, idle, actively viewed and overloaded. Measure commit latency, replay throughput, memory, disk activity and dropped updates. Check for extra database opens, history scans, persistent writes, unintended control calls, blocked Ledger workers and interference with MCP or mandatory logging.

A buffer of 1,000 summaries and four display updates per second are examples only. Set concrete limits, batch intervals and performance budgets after measurement and review. These are planned acceptance checks. This design records no runtime or platform qualification. The two deferred Windows ordinary WAL interruption cases remain outside the scoped Step 3 results.

### Optional Windows projection demo using the installed service

Use the normal installed Ledger Service route and its registered endpoints with the optional Dashboard-capable host. Use an opt-in `RegisteredWindowsWal` package. Match the native SQL reader and separate projector to the same build. Verify the projector image against its descriptor and the digest pinned in the managed components used for provisioning and hosting. Keep ordinary package defaults unchanged. Service startup alone cannot establish projection availability. If the projector is absent or incompatible, report it and leave unsupported observations unavailable.

Use fresh protected synthetic data and verify the original registration, service identity, client spool and physical target. Preserve existing authentication, OS permissions and service controls. Refuse conflicts or mismatches without redirecting to another installation or profile. Never stop or replace an unrelated service. Open the reported loopback URL in the operator's browser. The Dashboard only observes activity.

Verify publication against signed history and projection against the projector and read gate. Use the independent retained and fresh SQL readers described above. During replay, show the closed gate and distinguish historical samples from current progress. Confirm the new generation, checkpoint and actual SQL results after reopening before claiming recovery.

Stop clients and drain owned work before stopping the demo service through its normal controls. Keep Dashboard stop separate from service stop. On explicit operator request, verify ownership and stopped state, remove only this demo service through normal Windows service management and confirm removal. A pending deletion is incomplete. Preserve the database, identity, history, recovery files and other demo data unless deletion is separately authorized. This scenario describes qualification requirements and makes no claim of an installed or tested package.

## 6. Backlog | Optional HTTPS

The Dashboard continues to use HTTP on IPv4 loopback (`127.0.0.1`). HTTPS is a possible future enhancement with no implementation commitment or effect on current qualification.

A future TLS option could use a suitable local certificate selected by the operator or, on request, generate and persist a self-signed certificate with subject alternative names matching the addresses or hostnames used by the browser. The operator would manage browser and OS trust. HTTP fallback would require explicit opt-in and be limited to loopback. Any remote binding would require separate approval and must never silently downgrade to HTTP.
