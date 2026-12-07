# Step 1 implementation guide

Developer guide, 2026-12-06. The [Technical Design](../architecture/Database_Distributed_Ledger_Technical_Design.md), [Management API](../architecture/Distributed_Ledger_Management_API_Specification.md) and [SQLite Plan](../architecture/SQLite_Architecture_and_Implementation_Plan.md) remain normative.

## Revision boundaries

- Accepted Step 1: `fbb38781faa29eb5cead9de3dcda0e760b63c7a1`.
- Verified maintenance successor: `83cbcb5ec7933d1d83cb61a9712353c169ba7788`; acceptance history is unchanged.
- Current snapshot: `bfe3792aa098136dbafe9fe861d41b9ca6048532`, including later Step 2 integration.

[Existing diagrams](STEP1_IMPLEMENTATION_DIAGRAMS.md) complement this guide; [Step 2](UDDL_STEP2_IMPLEMENTATION_GUIDE.md) covers later routing.

## Accepted implementation

```mermaid
flowchart TD
    CLI["ledgerctl/Program.cs"] --> M["Management.cs: Run / Execute"]
    M --> L["LedgerInstance.cs: Open / Import / PublishCore"]
    L --> P["Protocol.cs: EventCodec / BlockCodec / Signing"]
    L --> A["Authorization.cs: AuthorizationReplay.Evaluate"]
    L --> C["RevocationConsent.cs: Parse / CheckInterval"]
    L --> I["Persistence.cs: identity, binding, leases"]
    L --> D["Persistence.cs: DurableFiles.Publish / Move"]
    D --> B["Retained BLK / XBLK files"]
    B --> V["LedgerInstance.cs: Inventory / Reclassify"]
    V --> A
```

Publication validates binding/event inputs and retained history, creates and signs a candidate, then checks candidate-specific canonical authorization before import/persistence. Matching retained originals follow the existing-publication path. Import/Join verify existing bytes; InitializeLedger creates genesis. SQL, projection and networking were outside Step 1.

Core files are under [src/UserDimensions.Ledger](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/tree/bfe3792aa098136dbafe9fe861d41b9ca6048532/src/UserDimensions.Ledger):

| File | Role |
| --- | --- |
| `Protocol.cs` | `EventCodec/BlockCodec`, bounded values/GUIDs, hashes, signatures, compression and errors. |
| `Authorization.cs` | `AuthorizationReplay.Evaluate`: canonical authority, prerequisites and classification. |
| `RevocationConsent.cs` | Exact countersignature roles/binding and consent time interval. |
| `Persistence.cs` | `Paths/StrictJson`, identity/binding/leases and `DurableFiles` write/flush/rename. |
| `LedgerInstance.cs` | Initialization, join, inventory/reclassification, import/publication, recovery/export; `Ddlb` transport encoding. |
| `Management.cs` | CLI arguments, JSON/error envelopes, bounded import batches and status diagnostics. |
| `AssemblyInfo.cs` | Internal visibility to Developer tests. |
| `UserDimensions.Ledger.csproj`, `packages.lock.json` | Library and locked cryptography/compression dependencies. |

[ledgerctl](../../src/ledgerctl/) contains `Program.cs`, `ledgerctl.csproj` and its lock file. Root `Directory.Build.props`, `global.json`, `UserDimensions.Ledger.slnx`: settings/SDK/solution. [Build](../../scripts/build.ps1) and [Developer acceptance runner](../../scripts/run-native-acceptance.ps1) are tooling, not acceptance receipts.

## Maintenance versus later behavioral changes

Accepted change: `MissingGenesisTests.cs` and inventory enforce incomplete-history status for absent pinned genesis.

Maintenance only reformatted `Inventory`/`Status`, clarified a comment and removed imports. See the [integration record](../archive/development/STEP1_FOLLOWUP_INTEGRATION_20261118.md) and [review](../archive/development/STEP1_MAINTAINABILITY_REVIEW_20261118.md); archived paths remain historical.

Unchanged accepted blobs: `Protocol.cs`, `Authorization.cs`, `RevocationConsent.cs`, `AssemblyInfo.cs`. Later Step 2 changes:

- `LedgerInstance.cs`: acquisition-failure cleanup, owned/routed instances, retained-publication recognition and service delegation.
- `Management.cs`: service-aware status/import. Legacy healthy `Snapshot` may reclassify filenames; it is not a pure read.
- `Persistence.cs`: exact file/namespace confirmation and reserved-directory publication.
- Library/CLI projects and entry point: native runtime hosting, service dispatch and fixture exclusion.

QA-017 does not qualify those later changes.

## Verification assets and limits

[Developer tests](../../tests/UserDimensions.Ledger.Tests/) include `Program.cs` dispatch; `IntegrationTests.cs`, `IdentityTests.cs`, `AdversarialTests.cs`, `CompressionInteropTests.cs`, `ProcessTests.cs`; and historical `Arch014Tests.cs`, `Qa010ResolutionTests.cs`, `Qa014ResolutionTests.cs`, `PreSigningRecoveryTests.cs`, `MissingGenesisTests.cs`. Project/lock files define the harness.

[QA-017](../qa/reports/qa017/QA017_REPORT.md) records 53 candidate cases, 6 source checks, 76 reference checks and zero-warning/error baseline/successor builds for its exact Windows maintenance candidate. These were not rerun; not all local raw receipts were retrieved.

Step 1 imported pristine SQLite without runtime integration; upstream source/tests/tools are grouped [provenance](../upstream/SQLITE_PROVENANCE.md), retaining [notices](../../THIRD_PARTY_NOTICES.txt). Fork changes belong to Step 2.

Source/inventory/report inspection only; no builds, tests, service execution or Mermaid rendering. Historical durability evidence does not qualify hardware power loss or Linux/macOS. Projection/peer repair remain later phases.
