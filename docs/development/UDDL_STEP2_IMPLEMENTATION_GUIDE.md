# Step 2 implementation guide

Developer-owned as-built snapshot, 2026-12-06, at `bfe3792aa098136dbafe9fe861d41b9ca6048532`. This source map is not runtime acceptance. The [Technical Design](../architecture/Database_Distributed_Ledger_Technical_Design.md), [Management API](../architecture/Distributed_Ledger_Management_API_Specification.md) and [SQLite Plan](../architecture/SQLite_Architecture_and_Implementation_Plan.md) remain normative. See [Step 1](UDDL_STEP1_IMPLEMENTATION_GUIDE.md).

## History and current boundary

The [snapshot](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/tree/bfe3792aa098136dbafe9fe861d41b9ca6048532) includes earlier work:

| History | Contribution |
| --- | --- |
| PRs 6-13, starting `9526cf4f143a7fa79e5fe2f4998e8872aabd7f16` | Bounded native fixture, transactions/savepoints, replica rejection and DML/DDL. |
| PRs 14-19; staging `e4bfcf8dff20e490a3f938a719a21af10da4ea17` | Immutable intents, authenticated progress, stored-publication recovery and native lifecycle. |
| PRs 20-22 | Storage/function/trigger guards, subsequently refined. |
| PR 31: `bfe8ef65011e960d0319db3665f9a22c6d277e9c` | General capture, service/client, custody/recovery, shared locations and replacement integration; explicitly merged with independent QA pending. |
| PRs 32-35 | Documentation/overview changes only in this comparison. PR 35 endpoint/trust refinements are not implemented. |

UDDL targets managed `.DLDB`; ordinary file-backed `.db` opens remain refused. `MutationService.ReadBarrier` returns `PROJECTION_NOT_INSTALLED` or `PROJECTION_REPLAY_REQUIRED`. The diagram is a conditional code path, not end-to-end SQL success evidence.

## Actual call path

```mermaid
flowchart TD
    O["main.c: openDatabase / uddlNativeLoad"] --> B["MutationNativeBridge: Open / Capture"]
    B --> I["MutationInstalledClient / MutationClientConnection"]
    G["prepare.c / vdbeapi.c: prepare / step admission"] --> R["sqlite3UddlReadBarrier"]
    R --> RB["MutationService.ReadBarrier: projection refusal"]
    E["Admitted provisional VDBE/B-tree effects"] --> T["uddl.c: trace / identity map / BuildCommitBatch"]
    T --> V["vdbeaux.c: uddlCommitBeforePager"]
    V --> N["main.c: sqlite3UddlCaptureSubmit"]
    N --> B
    I --> F["MutationClientSpool / FrozenIntent"]
    F --> Q["MutationClientRequest: Submit / Lookup / Resume"]
    Q --> PC["MutationPipeClient + DatabaseProof"]
    PC --> PS["MutationPipeServer / MutationHost.Session"]
    PS --> S["MutationService: Prepare / ResumeRetained"]
    S --> J["MutationJournal + Credential + Checkpoints"]
    S --> P["MutationPublication: PublishMutationEvent"]
    P --> A["AuthorizationReplay / BlockCodec / Signing"]
    P --> D["DurableFiles: write / flush / namespace publication"]
    D --> H["MutationHistory: retained original"]
    H --> J
    J --> X["MutationPipeResults / ClientEvidence: exact coverage"]
    X --> V
```

`main.c` hosts managed code through nethost/hostfxr without proprietary application initialization. Managed open reads the official projection through a read-only handle into private memory. The private image may be writable for provisional operations, subject to admission gates; it grants no projector authority.

Capture freezes retained logical effects with table/column/row/block GUIDs, not helper invocations. Savepoints, rollback and native completion determine surviving changes. RETURNING reset/finalize preserves native completion and errors. Uncertainty resumes the original request without SQL re-execution.

The client persists frozen intent/possible submission. Calls prove target/operation/request/payload; the host acquires a stable context. Registration/epoch and canonical authority remain separate.

`MutationJournal.Prepare` confirms preparation; `ConfirmAcceptance` reconfirms intent/receipts/head and independent checkpoint before granting internal acceptance. `ResumeRetained` matches original signed bytes. Completion requires every required block durably published at its original destination. Head bytes, transport success, scratch commit and other locations do not suffice. `ReadPublishedEvent` releases each confirmed active event independently of whole-request completion.

## Managed file inventory

Under [src/UserDimensions.Ledger](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/tree/bfe3792aa098136dbafe9fe861d41b9ca6048532/src/UserDimensions.Ledger); listed Mutation*, LedgerServiceManagement and WindowsLedgerService files were added in PR 31.

| Files | Role |
| --- | --- |
| `MutationNativeBridge.cs`, `MutationNativeRequest.cs` | Native ABI/handles; retained-only recovery cannot reconstruct lost native completion facts. |
| `MutationInstalledClient.cs`, `MutationClientConnection.cs` | Target/service SID resolution, proof-key ownership, capture/reconnect. |
| `MutationClientSetup.cs`, `MutationClientAdministration.cs` | Bound spool setup and client provisioning/discovery commands. |
| `MutationClientSpool.cs`, `FrozenIntentStore.cs` | Request ownership, immutable staging, submission/native diagnostics; earlier FrozenIntent reused. |
| `MutationClientRequest.cs` | Correlated completion, Submit/Lookup/Resume/Cancel and native/publication result separation. |
| `MutationPipeClient.cs`, `MutationPipeServer.cs` | Local duplex pipe, endpoint/peer checks, bounded exchange/dispatch. |
| `MutationPipeProtocol.cs`, `MutationPipeResults.cs` | Frames and typed target/request/event reply checks. |
| `MutationDatabaseProof.cs` | Content-bound single-use challenges and original-key call proofs. |
| `MutationHost.cs`, `MutationIdentityOwnership.cs` | Stable contexts, owner-thread scheduling and shared identity leases. |
| `MutationRegistry.cs`, `MutationAdmissionCatalog.cs`, `MutationCatalogSetup.cs` | Protected configuration, retained location catalog and initial provisioning. |
| `MutationServiceAdministration.cs`, `LedgerServiceManagement.cs`, `WindowsLedgerService.cs` | Provision/recover dispatch, foreground run and SCM lifecycle. |
| `MutationService.cs`, `MutationRegistrations.cs` | Owned custody/discovery/read-barrier operations and authenticated database registration/epoch. |
| `MutationCredential.cs` | Separate journal secret, explicit readback and service-identity DPAPI reopen; no silent regeneration. |
| `MutationServiceStorage.cs`, `MutationServiceStorage.Location.cs`, `MutationServiceStorage.Recovery.cs`, `MutationLocation.cs` | Protected roots/original bindings, location/recovery selection and projection absence. |
| `MutationJournal.cs`, `MutationJournalPayload.cs`, `MutationJournalAllocation.cs`, `MutationJournalCompletion.cs` | Authenticated intent/head/progress, payload reconciliation, slot allocation and completion-preserving payload retirement. |
| `MutationCheckpoints.cs`, `MutationCheckpointCompaction.cs` | Independent staged/committed freshness witnesses and bounded compaction. |
| `MutationPublication.cs`, `MutationPublicationValidation.cs` | Exact originals, authority rechecks, signing/publication and event validation. |
| `MutationHistory.cs`, `MutationHistoricalPublication.cs`, `MutationImportRecovery.cs` | History/candidate custody, prior publication reconciliation and retained import completion. |
| `MutationSharedHistory.cs`, `MutationServiceSharedHistory.cs` | Known shared history and independent per-location maintenance. |
| `MutationSharedOwnership.cs`, `MutationServiceOwnership.cs` | Request/business/block claims and original-destination checks. |
| `MutationLegacyRouting.cs`, `MutationAdvisoryStatus.cs` | Registered legacy routing and finite advisory status, not reusable signing permission. |
| `MutationHistoryInput.cs`, `MutationHistoryRequests.cs`, `MutationHistoryExport.cs`, `MutationGenesisRecovery.cs` | Bounded inputs, owned import/classification/export and pinned-genesis recovery. |
| `MutationConfigurationRequests.cs` | Correlated service-owned configuration read/update. |
| `MutationConsentInput.cs`, `MutationClientConsent.cs`, `MutationConsentStore.cs`, `MutationConsentService.cs` | Typed consent, client correlation, durable consent custody and owned countersigning. |
| `MutationRecoveryOwnership.cs`, `MutationRecoveryInspection.cs` | Exclusive offline ownership and bounded recovery/reset inspection. |
| `MutationRecoveryArtifactInspection.cs`, `MutationRetainedHistoryInspection.cs` | Candidate/journal correspondence and authenticated retained-history inspection. |
| `MutationResetAdministration.cs`, `MutationResetOriginal.cs`, `MutationResetMapping.cs` | Reset phase entry, original configuration and exact replacement mapping. |
| `MutationJournalResetFence.cs`, `MutationJournalResetAbandonment.cs`, `MutationConsentReset.cs` | Request execution/consent fences and accounted abandonment; preserve published originals. |
| `MutationResetActivation.cs`, `MutationResetInstallation.cs`, `MutationResetFiles.cs` | Retain activation inputs; install/read back only the matching bounded generation. |
| `MutationResetRoutes.cs`, `MutationRetainedGenerations.cs` | Validated route selection and retained original-request ownership. |
| `LedgerInstance.cs`, `Management.cs`, `Persistence.cs` | Modified Step 1 ownership/routing/management and persistence confirmation; see Step 1 guide. |

Inherited Protocol/Authorization/RevocationConsent remain unchanged. Journals/frames do not redefine Protocol 1.03. SQL cannot grant/revoke authority; consent is not publication.

## Native fork inventory

Under [third_party/sqlite/src](../../third_party/sqlite/src/), including earlier guards:

| Files | Changed responsibility |
| --- | --- |
| `main.c` | Managed open/host loading, projection copy, read barrier, CaptureSubmit/NativeControl, request diagnostics/close; general file-backed open/control refusal. |
| `uddl.c` | New traces/images/GUID map; BuildDmlBatch/BuildCommitBatch, schema planning and frozen-image checks. |
| `vdbe.c`, `btree.c` | Actual mutation outcomes and savepoint/transaction trace boundaries; B-tree storage guard. |
| `vdbeaux.c`, `vdbeapi.c`, `legacy.c` | Commit-before-pager, frozen steps, reset/finalize/step and sqlite3_exec completion/error ownership. |
| `build.c`, `alter.c` | Schema capture, nested helper origins and unsupported-shape rejection. |
| `update.c` | Preserve UPDATE identity via evaluated new-rowid register on its physical delete. |
| `func.c` | Central aUddlFunctionRule registry, exact implementation binding, sqlite3UddlFunctionAllowed. |
| `resolve.c`, `expr.c`, `vdbemem.c`, `prepare.c` | Function restrictions across resolve/codegen/evaluation; schema/readiness/error gates. |
| `trigger.c`, `attach.c` | User-trigger rejection; exact private memory-reopen exception, not general ATTACH. |
| `vdbeblob.c` | Native managed BLOB ownership/read barrier/write tracing; legacy fixture writable-BLOB refusal. |
| `backup.c`, `memdb.c` | Managed backup-destination/deserialization refusal and source/serialization gates. |
| `analyze.c`, `vacuum.c`, `vtab.c`, `loadext.c` | Unsupported managed operations, virtual tables and extension/auto-extension rejection. |
| `os.c`, `os_win.c`, `os_unix.c` | Lower file-backed storage/open/delete guards. |
| `mutex_w32.c` | Mutex-depth accounting across managed calls. |
| `sqliteInt.h`, `vdbe.h`, `vdbeInt.h` | Internal trace/connection/VM state and compiler-origin declarations. |
| `sqlite.h.in` | Native request-control structures/constants and reconciliation/diagnostics contract. |

The registry separates direct effects from schema rewrites: rename/drop/quotefix return text. substr/length/printf/like require exact internal origins/definitions; application calls remain denied. Rejections use SQLite errors/log callbacks where implemented. No stored-procedure engine was added.

`third_party/sqlite/Makefile.msc`, `main.mk`, `tool/mksqlite3c.tcl` select/include native support. Headers/opcodes/amalgamation are generated. Unchanged parser/pager/WAL code is context, not a projector.

## Packaging and earlier fixtures

[Build-Step2Package.ps1](../../build/Build-Step2Package.ps1): `UDDL_NATIVE=1`, native/managed/nethost package, x64 checks and hashes. Requires existing toolchain/host pack/locked restore. No installation/start; manifest: compile/link only, tests NOT_RUN, implementationComplete=false.

`src/UserDimensions.Ledger/UserDimensions.Ledger.csproj` emits runtime configuration/copies dependencies. `src/ledgerctl/Program.cs` adds service dispatch. `src/ledgerctl/ledgerctl.csproj` excludes `Step2aCommand.cs`; the test project links that historical synthetic fixture.

Earlier `IntentProgressJournal.cs`/`StoredPublicationRecovery.cs` are not current MutationJournal custody; that older journal lacks independent freshness. `FrozenIntentStore.cs` is reused. [Developer tests](../../tests/UserDimensions.Ledger.Tests/): `FrozenIntentStoreTests.cs`, `IntentProgressJournalTests.cs`, `FixtureStoredPublication.cs`, `Program.cs`, project. QA/upstream fixtures are verification assets, not current-product pass evidence.

## Gaps and qualification

- Pipe: `uddl-ledger-service-v1`. `MutationInstalledClient.ServicePrincipal` obtains expected identity from SCM; `MutationPipeClient.ValidatePeer` checks the endpoint. Foreground run retains this dependency. PR 35 trust/configuration/test overrides are unimplemented.
- Automatic setup requires validated identity/protected catalog roots. Returning locations are revalidated, not permanently blacklisted. Master status needs canonical authority; shared history is not destination durability.
- Step 3 supplies qualified projection/progress/invalidation evidence; accepted COMMIT must not wait for projection. Wholly obsolete frozen-event detection/disposition is deferred to Step 3, network cases to Step 4. Preserve originals.
- Checkpoint separation does not prove freshness if every copy is rolled back. Windows/DPAPI and flush/rename implementations are source facts, not hardware or cross-platform qualification.
- [SQLite modification log](../upstream/SQLITE_MODIFICATIONS.md) records earlier guards/product scope but lacks the full PR 31 capture/bridge/allowlist inventory. Updating it is a separate documentation follow-up.
- [Acceptance plan](../qa/plans/QA_STEP2_DESIGN_ACCEPTANCE_PLAN.md) and [fault matrix](../qa/plans/QA_STEP2_BYPASS_AND_FAULT_MATRIX.md) are not pass receipts. Host/native/package, concurrency, restart/replacement need candidate-specific evidence.

Source/report inspection only; no builds, tests, service/platform execution or Mermaid rendering. No Step 2 runtime acceptance or Steps 3/4 implementation claim.
