# Step 3 implementation guide

**Step 3 is complete within the scope the Owner accepted on 2026-12-24.** The [acceptance record](../qa/QA_TEST_PLAN.md#33-step-3-acceptance) identifies the tested revisions and the two deferred Windows WAL append interruption cases.

Use this guide for integration maintenance and regression review. The UDDL SQL Engine applies authenticated events and records progress in one transaction under Ledger’s control. Ordinary commits update the live projection through SQLite WAL. Full replay builds a private replacement, then drains and replaces the old image. These paths have distinct recovery boundaries. Section 7 records the end-to-end acceptance and publication-progress criteria.

For authorized maintenance, follow [AGENTS.md](../../AGENTS.md), including applicable nested instructions and [CONTRIBUTING.md](../../CONTRIBUTING.md). Record the starting revision and qualification platform. Use existing dependencies and supported native SQLite APIs. Step 4 peer networking, new public APIs/PRAGMAs, changes to signed Protocol 1.03 and unrelated product policies are outside this implementation scope.

## Read first

| Document | Controlling material |
| --- | --- |
| [Technical Design](../architecture/Database_Distributed_Ledger_Technical_Design.md) | Sections 0.1-0.5 and 4-10: publication/custody, identity, canonical order, event grammar, conflict semantics, projection and recovery. |
| [Management API specification](../architecture/Distributed_Ledger_Management_API_Specification.md#121-step-3-replay-and-public-interface-implementation-contract) | Section 12.1 is the selected public configuration, CLI, JSON, native error and lifecycle contract. Sections 0.1-0.6 and 5 preserve authentication, request recovery and publication/projection distinctions. |
| [SQLite implementation plan](../architecture/SQLite_Architecture_and_Implementation_Plan.md#191-step-3-implementation-contract-and-engineering-qualification) | Sections 3-7, 9, 12 and 19-19.2: official-storage protection, phase scope, atomic progress, STAT rotation, timing, application context and missing-file bootstrap. |
| [Diagnostic event log contract](../architecture/UDDL_EVENT_LOG_CONTRACT.md) | Preserve the applicable version's guarantees. Proposed [section 3](../architecture/UDDL_EVENT_LOG_CONTRACT.md#3-os-accepted-append-backpressure-and-public-failure) requires one synchronous OS-accepted append rule and immediate independent readability for all events in both components. Protected locations, bounded backpressure, caller-visible failure, retention, qualified absence checks and underlying product durability remain in force. |
| [Repository layout](REPOSITORY_LAYOUT.md) and [Step 2 implementation guide](UDDL_STEP2_IMPLEMENTATION_GUIDE.md) | Locate build/test entry points and existing native interception, custody and service paths. The Step 2 guide is a dated source snapshot, not current runtime qualification. |
| [QA Test Plan](../qa/QA_TEST_PLAN.md) and [existing QA plans](../qa/plans/) | Extend applicable coverage and preserve scenario identifiers and historical evidence. Planned cases are not passing results. |

Resolve a genuine conflict against the owning specification and Owner decision before changing behavior. In particular, use API section 12.1's selected contract rather than historical proposal labels or an implementation-specific fixture. Authorization to implement is distinct from review, publication, merge and milestone acceptance.

## 1. Establish the existing integration boundaries

Trace the current checkout's native open/prepare/step path, routing of authenticated database requests, frozen-intent custody, signed publication and projection/readiness refusal when diagnosing a regression. Use the current repository layout rather than old source paths in historical reports.

Preserve explicit per-call database path, request-bound database-key proof, Ledger ID and original identity/genesis/destination binding. Rely on the operator-secured machine for local IPC as specified in Management API section 0.6. For local peer identity, rely only on built-in OS and upstream SQLite checks where applicable. Neither side adds a UDDL peer identity test. Preserve exclusive local binding, normal/test isolation and canonical authority validation. Do not make a working projector depend on an unrelated client application or a usable SQL handle that reconstruction itself must first make available.

The application initiates the local duplex connection and authenticates each database context on connect and reconnect. Projection requires an available authenticated application/projector context; ledger block maintenance continues independently while the application is offline. Notifications on the existing connection are bounded, correlated advisory hints, not proof of authority, durability or completed projection. Reconcile backlog on startup/reconnect and periodically so missed notifications cannot stall eligible work. Keep one official writer per validated physical target across multiple application contexts and aliases; independent databases and locations may progress independently. See API sections 0.5-0.6 and SQLite Plan section 19.2.

## 2. Derive state from authenticated retained history

Reuse the existing Protocol 1.03 decoding, pinned-genesis binding, signed-byte integrity and canonical historical authorization. A validated authorized block must be durably retained before it can affect official relational state. Neither a filename, status cache, notification nor current file presence proves authenticity or durability.

Apply eligible schema and row events in ascending order by:

```text
(timestamp_utc_ms, raw block_guid, raw signer_public_key)
```

Use the exact raw-byte comparison and signed values from the specifications, not receipt order or formatted identifiers. Apply the approved SQLite-native value grammar and stable table/column/row GUID mappings. Preserve rename identity, delete-wins behavior, missing-dependency reconsideration, and authenticated corrective-event rules. Normal projection/replay does not echo events into new ledger blocks or invent unsigned schema/value repairs. Technical Design sections 4 and 6-8 own these semantics.

Technical Design section 0.2 also governs partial applicability and deletion-based obsolescence. Partially applicable frozen events retain their exact bytes; project valid independent survivors and report omissions separately from publication. Step 3 owns the complete coherent-evidence detector and durable request/event-specific <code>obsolete&#8212;not published</code> disposition for wholly obsolete unsigned frozen events. Do not infer suppression from absence, stale projection or uncertain history, and do not confuse this with already published history reclassified after authority revocation. Preserve custody and the unchanged pre-selection rule. Network-dependent integration belongs to Step 4.

## 3. Apply changes and progress as one consistent result

Only the trusted projector may initialize or change the official `.DLDB` and related storage. Provisional application SQL cannot gain that authority. Capture logical events, not internal helper calls or incidental catalog writes; retain the existing internal-function/context restrictions.

Commit each projection checkpoint and its relational changes in the same SQLite transaction, together with the corresponding stable GUID mapping and history cut. Recover without omitting or double-applying effects. A checkpoint identifies the actual applied state, not an assumed contiguous prefix of all stored blocks. `.STAT` is regenerable advisory information, never the authority for whether SQLite changes committed. See SQLite Plan sections 6-7/12 and API sections 12.1.3/12.1.5.

Preserve the projection-age rules in SQLite Plan section 19:

- `projection_delay_seconds` is an integer in 0..2,592,000 inclusive, default 60.
- The age gate passes when `signed_timestamp_utc_ms <= current_UTC_ms - projection_delay_seconds * 1000`; equality qualifies and arithmetic must not overflow. Signature, authority, dependency and consistency gates still apply.
- Reevaluate unprojected local blocks after configuration changes and periodically, preferably about once per second, permitting a lower frequency on slower machines. This is not an exact visibility deadline.
- Delay only relational projection, not validation, authorization, retention or otherwise eligible publication. Age-pending blocks alone do not close admission to a consistent generation.
- Use actual system UTC in production. Simulated/injectable projection time is internal automated-test machinery only; it cannot affect signing, authorization, signed timestamps/history or production behavior. No public clock setting is added. .NET `TimeProvider` is an optional technique.
- A delay increase or backward UTC movement alone does not undo committed projection. Authenticated history changes may still require replay.

## 4. Complete the native SQL-to-ledger-to-projection path

Step 3 must integrate with supported application SQL, not only process imported or pre-existing blocks. Preserve this sequence:

1. An authenticated native open admits a valid consistent projection generation. Supported SQL reads it; supported mutations evaluate in isolated provisional storage.
2. Step 2 captures retained logical effects under native transaction/savepoint/error semantics and freezes the original request, exact payloads and stable event GUIDs.
3. The existing Ledger Service validates authority and preserves custody/publication evidence. Irreversible preparation P is distinct from checkpoint-confirmed acceptance A; P cannot sign before A.
4. Option A ordinary successful COMMIT requires successful native completion and authenticated durable publication of every required block at the validated transaction destination. Persisting an intent or projecting a row is not that receipt. Do not turn multi-event publication into an assumed group-atomic ledger append: partial or uncertain outcomes remain observable and recoverable.
5. The projector independently applies eligible authenticated history. A later fresh authenticated SQL read and matching checkpoint/status establish the resulting relational state. COMMIT does not wait for projection; copies maintained at other locations do not delay or retroactively alter the originating COMMIT.

Preserve true no-effect completion, supported implicit completion, explicit COMMIT, rollback/savepoints and reset/finalize behavior. Unread RETURNING rows are not cancellation. Possible submission, P and A survive disconnect/cleanup under their distinct rules; reconcile the original request without rerunning SQL, replacing keys/GUIDs or re-signing retained blocks. See Technical Design sections 0.1/9 and API sections 0.1-0.3/5.

## 5. Implement replay, retirement and missing-file recovery

Late-arriving authenticated history that changes already projected state triggers automatic full replay from the pinned genesis and relevant retained history, in canonical order through a finite validated cut. Initial Step 3 does not substitute a selective-replay optimization. Apply the same rule to authenticated history received through the existing block-import path.

For full replay, preserve original request/destination/custody evidence, gate affected admission, fence old image users, and follow the existing STAT-to-DELn rotation and cleanup rules. Account for active statements, caches, WAL/rollback journals, interrupted transactions and deferred close. Do not replace/reclaim an image while old native users can still access it. Validate image, checkpoint, GUID map and history cut together before declaring readiness; intervening relevant history may require reconciliation. A finite cut need not claim complete remote history or an empty backlog.

### Existing public SQLite entry points

Use the existing native SQLite APIs:

- Open a connection: `sqlite3_open_v2`.
- Prepare a statement: `sqlite3_prepare_v2` or `sqlite3_prepare_v3`.
- Execute a statement and consume results: `sqlite3_step`.
- Inspect native errors: `sqlite3_errcode` and `sqlite3_errmsg`.
- Perform normal cleanup: `sqlite3_finalize`, then `sqlite3_close` or `sqlite3_close_v2` as applicable.

These entry points retain their existing semantics, subject to the [Management API section 12.1.4 native replay and connection-lifecycle contract](../architecture/Distributed_Ledger_Management_API_Specification.md#1214-native-replay-and-connection-lifecycle), including error precedence, handle validity and deferred destruction. This list introduces no new API or behavior.

Use API section 12.1.4's complete error precedence and lifecycle table, including:

| Situation | Required behavior |
| --- | --- |
| New open/prepare admission during active replay without a consistent generation | `SQLITE_BUSY` (5), `REPLAY_IN_PROGRESS`; no usable partial image or database-dependent VM execution. Optional bounded replay waiting is unselected; do not invent it. |
| Invalidated connection or unstepped statement | Permanently retired; `SQLITE_ABORT` / `REPLAY_CONNECTION_RETIRED` at the specified boundary. Close/reopen and reprepare; no transparent rebinding or automatic SQL retry. |
| Affected active incomplete reader | Safely interrupt with `SQLITE_INTERRUPT` / `REPLAY_ABORTED`; callers discard incomplete results. |
| Unsubmitted transaction versus possible submission/P/A | Interrupt/retire local work under native semantics, but roll back only confirmed unsubmitted provisional effects. Preserve and reconcile original custody independently. |
| Failed replay | Keep affected admission closed, preserve underlying native faults and `REPLAY_FAILED` diagnostics, and require successful reconstruction/validation before fresh admission. |

This is a navigation summary, not a replacement for the table: prerequisites without active replay, already observed native faults, retired handles and custody have distinct mappings. Preserve `sqlite3_close` BUSY/live-handle behavior, `close_v2` deferred destruction, actual autocommit and separate original/native-final/publication/cleanup outcomes. Neither a successful close_v2 nor a later ready generation makes an old handle reusable.

On normal authenticated open of a registered known path with a genuinely missing `.DLDB`, validate original identity/key/support, Ledger ID, pinned genesis, destination and required history, then let the trusted projector reconstruct. Distinguish absence from access denial, corruption, locks, storage faults and identity mismatch. Preserve/reconcile sidecars; do not overwrite unrelated files, generate a new identity or expose a header-only/empty placeholder as ready. Keep the application/projector context viable independently of refused or retired SQL handles. SQLite Plan section 19.2 and API section 12.1 govern bootstrap and recovery; no separate discovery interface is required.

During replay or failure, independently safe ledger maintenance, authenticated ingestion, prompt authority processing, diagnostics and authorized recovery may continue. Unresolved shared facts block every dependent operation. Persist actionable replay reasons/outcomes; restart must validate actual image/progress and retained replay evidence rather than infer success from file existence or STAT.

## 6. Implement the selected public interfaces

Use [Management API section 12.1](../architecture/Distributed_Ledger_Management_API_Specification.md#121-step-3-replay-and-public-interface-implementation-contract) as the single schema authority, including exact required fields, enums, null/unknown semantics, versions, error groups and correlation/target validation. Do not copy an incompatible schema from an example or add required fields.

Under `ledgerctl --instance-root ABS`, support:

```text
config get
config set --name NAME --value DECIMAL_UINT
status
instance replay --replay-id UUID
status --replay-id UUID
block import --input ABS
```

The last command is the existing import contract, not a new v2 command. Apply projection and automatic replay to its authenticated retained history; import success does not mean projection success.

Follow section 12.1.1's strict `instance.config.json` v2 persistence/migration: missing/v1 reads retain bytes and supply the effective default; explicit successful writes preserve unrelated settings; corrupt or unsupported files refuse rather than reset; durability precedes successful acknowledgment. Update configuration serialization, authenticated request/reply validation and recovery/reset handling coherently.

Expose coherent status for generation/checkpoint, age evaluation, pending age/authority/dependencies, read gate, projector availability, replay progress and failure/recovery. Unknown is not zero; historical completion is not current readiness. Manual replay is local and does not require master-signing authority, but retains per-call proof and binding. A durable replay-request acknowledgment is not reconstruction completion; preserve replay-ID idempotence and query terminal outcomes without rerunning them. No public clock control, extra PRAGMA, new SQLite function or application listener is needed.

Private notification framing/backpressure remains engineering qualification. Request/event projection and omission reporting remains required, but its selectors and bounded serialization are not frozen by section 12.1.3. Surface that interface-completion dependency for scoped review rather than silently omitting it or inventing a public API. Do not reopen unrelated deferred release/restore policies.

## 7. End-to-end acceptance

At completion, supported Step 2 and Step 3 behavior must work together: user-facing SQLite calls evaluate the supported mutation, the Ledger Service durably publishes its required authenticated blocks, and the projector applies eligible outcomes so a fresh authenticated query returns the expected state.

Representative observations include:

- Supported table/column schema changes and row INSERT/UPDATE/DELETE, preserving stable identity and native value semantics.
- Multiple supported statements in one explicit transaction followed by one COMMIT, checking the retained effective outcomes rather than assuming one event per SQL statement.
- A clean rollback before possible submission: no mutation publication and no resulting official projection change.
- Full replay and missing-file recovery, followed by close/reopen/reprepare and a fresh query of the reconstructed state under the canonical history rules.

**Publication progress:** An otherwise valid multi-statement COMMIT must continue toward completion while the Ledger is making acknowledged durable publication progress through its finite frozen required event set and applicable per-operation limits are respected. Transaction-wide elapsed time alone must not abandon that progressing publication sequence. This does not authorize unlimited waits or disable independent resource, operation, cancellation, authority or recovery limits.

Successful COMMIT requires authenticated durable publication of every required effective row outcome and any required schema events. After eligibility and successful projection, each retained effective row outcome must be reflected once in the resulting state, as determined by canonical history and the approved conflict rules. A fresh authenticated query must confirm that state. This is not a promise that superseded intermediate values remain visible.

This does not promise group-atomic ledger publication. Failure or uncertainty must preserve the actual published subset, original request, exact frozen bytes and custody evidence. Recovery must not automatically resubmit SQL or duplicate signatures. A clean rollback assertion applies only when no possible submission or irreversible custody exists. The existing Option A completeness and recovery rules remain controlling alongside this publication-progress requirement.

## 8. Qualify observable behavior and hand off

Use synthetic data, the matching native library/managed service and supported public interfaces. Identify the actual binaries, revision, platform, protected routing and target used; an accidentally loaded stock library or unrelated service cannot establish UDDL behavior. Follow repository build/test entry points and existing platform protections. Use existing dependencies; do not require a new package for test timing.

Extend applicable Developer/independent QA coverage and report these observations separately:

- End-to-end supported schema creation and row mutation through native SQL, correct signed publication/custody, eligible projection, then exact values/types from a fresh authenticated SELECT. An import-only or seeded-history test does not cover the native mutation path.
- Native rollback/savepoints, error completion, partial/uncertain publication, original-request recovery and no duplicate signing. Observe the actual required block set and results; do not impose an invented row-count, transaction-size or latency target.
- Canonical ordering, late-history full replay, missing schema/entity dependencies, stable GUIDs, partial omissions and coherent obsolete disposition under the owning rules.
- Delay boundaries including equality/zero/maximum, strict configuration migration and failure, post-change/periodic progress, production-clock separation and age-pending consistent reads.
- Missing-file reconstruction; application offline/startup/reconnect; missed notifications; multiple targets and multiple applications without competing official writers.
- Public status/CLI schemas and native admission/retirement/reader/transaction results, including failure and restart. Correlate observations to the same target, generation and request.
- Exercise the [test-only replay hold](../architecture/SQLite_Architecture_and_Implementation_Plan.md#193-test-only-replay-hold) on a fresh authenticated target. Correlate the native result with the [admission record](../architecture/UDDL_EVENT_LOG_CONTRACT.md#7-replay-admission-and-generation-evidence) before accepting the observation. Check cancellation, disconnect, timeout and production exclusion separately.
- Interruption before/after projection-and-checkpoint commit, STAT rotation and WAL/journal recovery; no partial image exposed as ready, no lost authenticated history or custody. Keep component checks distinct from installed/native, platform and durability qualification.

Use status/checkpoints and finite observer deadlines rather than arbitrary sleeps as proof of completion. A test deadline limits the test; it does not create a product response-time guarantee. Report failed, deferred and unrun cases honestly, with exact commands and evidence. Preserve historical Step 1 acceptance and Step 2 qualifications; passing a component or demonstration does not establish full Step 3 acceptance.

Return the scoped candidate, changed files, build/runtime prerequisites, verification results and remaining conflicts/dependencies. Independent QA and Security examine the same candidate before reviewed delivery/publication. Owner merge, milestone acceptance and release gates remain separate.

### 8.1 Isolated Linux test installation

**Owner decision (2026-12-12).** This profile applies only to Step 3 implementation and acceptance on a fresh, isolated offline Linux installation. Production deployment, Step 2 qualification and Step 4 remain unchanged.

**Package.** Before building, the trusted runner reads the optional repository-root `uddl-installation.json` as data. Use the following defaults only if the file is absent.

```json
{
  "version": 1,
  "ledgerctl": "ledgerctl.dll",
  "sqlite": "libsqlite3.so",
  "service_state_binding": "REGISTRY_PARENT"
}
```

If present, require a regular file without link traversal, at most 4,096 bytes, containing one strict UTF-8 JSON object without BOM. Require exactly the four keys shown, integer version `1`, two path strings and the literal binding above. Reject duplicate or unknown keys, nulls, comments and unsupported values. The file cannot supply commands, scripts, arguments, environment settings, secrets, permissions or installation roots.

Use the `ledgerctl` Release output (`src/ledgerctl/bin/Release/net10.0/` by default) as the package root. Stage the matching native fork, runtime assets, dependencies and metadata before sealing the package. `ledgerctl` selects the managed entry assembly for `dotnet`. `sqlite` selects the native library to load by absolute path.

Resolve both paths relative to the package root. Use case-sensitive, slash-separated paths with nonempty components matching `[A-Za-z0-9._-]+`. Reject `.`, `..`, absolute paths, links including symlinked ancestors, nonregular files and any escape from the protected package. Verify installed artifact hashes against the sealed build. Never search for substitutes.

**Provisioning.** The runner selects and protects the service account, endpoint, deployment directory, host state and database location. For `P/ABC.DLDB`, keep all SQL Engine files for that database except the main image under `P/ABC/`. Verify that the Ledger Service maintains the database's blocks and status under `P/ABC/BLK/` and `P/ABC/STAT/` as specified in [SQLite Plan section 11.1](../architecture/SQLite_Architecture_and_Implementation_Plan.md#111-per-database-file-layout). Preserve separate protected storage for the service request store, independent checkpoints and client recovery files. The test does not require these operational stores inside `P/ABC/`. `STATE` and `DEPLOYMENT` retain their shared installation roles.

**Installation commands.** The optional `uddl-projector-setup.json` remains separate and cannot change these bindings or replace the receipt. Run the existing commands under the provisioned service identity. Substitute absolute paths for the assembly (`CLI`), protected input registry (`INPUT`), host-state directory (`STATE`) and deployment directory (`DEPLOYMENT`).

```text
dotnet CLI service provision --registry INPUT
dotnet CLI service registry-publish --input INPUT --output STATE/registry.json
```

Verify both results and the new registry. For this profile only, `REGISTRY_PARENT` explicitly binds the service to `STATE`, the parent of the published registry. Use only `STATE/eventlog/` for service logs and the validated database support directory's `eventlog/` for fork logs. Before launch, the trusted provisioner must durably publish the protected [installation receipt](../architecture/UDDL_EVENT_LOG_CONTRACT.md#11-mandatory-installer-to-collector-receipt) at `DEPLOYMENT/uddl-eventlog-installation.v1.json`. The runner independently verifies it against the chosen configuration. Registry placement or a manifest alone cannot prove the binding.

**Startup.** Use the existing foreground command for the [combined startup gate](../architecture/UDDL_EVENT_LOG_CONTRACT.md#81-combined-startup-acceptance-gate).

```text
dotnet CLI service run --registry STATE/registry.json
```

Protect and retain the effective account, executable and library hashes, exact arguments and environment, registry, receipt and collection paths. Independently verify launch and collection against those inputs and recheck the binding at the end. Preserve authentication, filesystem and access checks. The build must work without a private installer, marker or association file. Require HOST PASS before starting the fork and opening the known authenticated target. Keep the gate's deadlines, observations and stop rules.

Fail installation for an invalid supplied manifest, missing required output from a correctly executed build or demonstrated product incompatibility. Report a verified runner error or unestablished fixture or collection binding as BLOCKED/INCONCLUSIVE for the affected observation. Preserve the cause and stop dependent checks. Apply the gate's own verdict rules once installation is qualified.

## Maintaining this guide

Keep this maintenance checklist aligned with the owning specifications as reviewed decisions and implementation progress change. Record as-built behavior and exact qualification evidence separately from requirements. Preserve historical results and identify unrun cases explicitly.
