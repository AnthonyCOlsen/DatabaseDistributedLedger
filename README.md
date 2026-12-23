![UDDL Header Image](docs/diagrams/UDDL_Header.png)

# Database Distributed Ledger

**Created and directed by Anthony Charles Olsen, developed with AI assistance.** · [MIT license](LICENSE)

**UDDL records database changes as signed blocks and makes the resulting data queryable with SQL.**
An authorized master can publish changes offline. A replica can verify signed
history and rebuild its own SQLite database without permission to sign new blocks.

When an application writes through the UDDL SQL Engine, the engine captures
the proposed changes and submits them to the Ledger Service. A successful
COMMIT confirms durable publication. The Ledger Service’s Projector applies eligible events in
canonical order, recording the data and its progress in one SQLite transaction.
Queries read a snapshot of the resulting `.DLDB` file, so a published change
may become visible later. **The signed history is the source of truth.**

[Current status](#current-status) · [How we work](#how-uddl-is-developed) · [Query with MCP](#query-with-mcp) · [Run tests](#run-tests) · [Triage a result](#triage-a-result) · [Architecture](#system-architecture) · [Contributor guides](#developer-implementation-guides)

## Current status

**2026-12-21** · [Source through PR #76](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/tree/f53f751dfe3f1a736d0c7472037e20bea15bc0f0)

| Component | What works and what remains open | Evidence |
| --- | --- | --- |
| Standalone signed ledger · Step 1 | Accepted on Windows 11 on 2026-11-18 for the recorded revision. A later Windows fix distinguishes an absent service from an inconclusive status check. | [QA-016](docs/qa/reports/qa016/QA016_REPORT.md) · [Windows regression](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/76) |
| SQLite interception · Step 2 | Implemented in the maintained SQLite fork. Installed Linux tests matched committed changes to signed blocks and acknowledgments. Formal acceptance remains separate. | [Implementation guide](docs/development/UDDL_STEP2_IMPLEMENTATION_GUIDE.md) · [Publication checks](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/74) |
| WAL projection and replay · Step 3 | The standard Linux package uses SQLite write-ahead logging (WAL). Fresh installs demonstrated restart and replay of one database while another stayed readable. Full Step 3 acceptance remains open. | [Linux package](build/installation/package-linux.sh) · [Installed checks](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/74) |
| Peer synchronization · Step 4 | Planned. Today, operators can transfer signed blocks by export and import. Automatic peer discovery, reconciliation and repair are future work. | [SQLite plan](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md) |
| Read-only MCP adapter | Optional local integration tested on Linux x64 with an existing projection and synthetic data. Windows support and production deployment remain unverified. | [Adapter guide](tools/ai/uddl-mcp/README.md) · [Fixture results](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/74) |
| Shared MCP and telemetry · Step 4 | Planned after Step 3 testing and repairs. One optional server per computer serves multiple clients and registered databases. | [Part 4 plan](docs/architecture/UDDL_STEP4_MCP_AND_TELEMETRY.md) |

The installed WAL tests covered fresh installations with separate service and reader
accounts. [PR #73](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/73)
describes the limits on existing installations and shared accounts. The
Windows checks in [PR #76](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/76)
covered the managed standalone regression suite. Windows WAL and MCP still
need separate qualification.

**If a COMMIT times out, check the original request before attempting another
write.** The [Step 3 preview](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/62)
recorded partial publication during a large transaction. A client error alone
cannot tell you how much was published.

## How UDDL is developed

Anthony Charles Olsen (Tony Olsen) owns the architecture decisions, authorizes
work, reviews changes and controls final merges. Dot coordinates Codex agents with separate
responsibilities for design, implementation, independent QA and security review. These
roles describe [how the project is developed](docs/operations/UDDL_HUMAN_GOVERNED_DEVELOPMENT_OVERVIEW.md).
Running UDDL does not require the development agents.

## Query with MCP

The optional C#/.NET 10 [Model Context Protocol server](tools/ai/uddl-mcp/README.md)
communicates with a local client over standard input and output. Its single
tool, `uddl_query`, uses a native C helper to open one operator-configured
projection through the UDDL SQL Engine's read-only SQLite API. It accepts a
single bounded `SELECT` with typed parameters. It exposes no network listener
or write tool.

For a provisioned Linux x64 installation, configure the UDDL library, its
digest and a healthy database as described in the [setup guide](tools/ai/uddl-mcp/README.md#build-and-run).
With the synthetic `samples` table in place, call `uddl_query` with these arguments.

```json
{"sql":"SELECT i,t,v FROM samples WHERE i>=? ORDER BY i","parameters":[{"type":"INTEGER","value":"1"}]}
```

The JSON result preserves column order and SQLite value types. The server
returns up to 100 rows, flags truncation and limits the native helper to 15
seconds including database admission. It also bounds result size. The
[architecture diagram](docs/diagrams/UDDL_Complete_System_Architecture.png)
shows both the MCP and application paths.

## Run tests

Follow the [test setup](tests/README.md#prepare-once) for Python 3.11+, the
.NET SDK and the LangGraph dependencies. From the repository root, run

```sh
python tests/run.py
```

The [runner](tests/run.py) reports the platform's Developer regressions and
synthetic LangGraph tests separately. [Installed Linux startup, publication
and replay](tests/DeveloperTests/installed/README.md), [installed MCP tests](tools/ai/uddl-mcp/README.md#checks)
and [independent QA](docs/qa/README.md) have separate procedures.

[PR #74](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/pull/74)
reports the combined suite and installed MCP checks on `32127d30`. After the
OPEN diagnostic changed, the focused two-database test passed twice on
`ba109f35`. The broader suites were not rerun on that final tree.

## Triage a result

The optional [Python LangGraph workflow](scripts/c1-triage/README.md) reads a
saved test summary offline. It uses deterministic rules without an LLM and
returns a JSON outcome, reason and suggested action. It never retries a
transaction or changes the test verdict.

```sh
python scripts/c1-triage/triage.py --case scripts/c1-triage/examples/interrupted.json
```

In this [synthetic example](scripts/c1-triage/examples/interrupted.json), the
successful COMMIT finish belongs to a different attempt. The original attempt
still lacks a matching finish. The [workflow](scripts/c1-triage/workflow.md)
returns `INCONCLUSIVE` with reason `missing_boundary` and recommends
`reconcile_saved_evidence`.

## System Architecture

![UDDL Complete System Architecture](docs/diagrams/UDDL_Complete_System_Architecture.png)

Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Complete_System_Architecture.drawio).

The overview shows the Linux x64 implementation and the planned peer network.
The detailed diagrams below illustrate individual flows. Some retain earlier
phase labels. Use [current status](#current-status) for implementation evidence
and the [authoritative documents](#authoritative-documents) for behavior.

**Database write and read lifecycle:** [View the lifecycle diagram](docs/diagrams/UDDL_Database_Write_Read_Lifecycle.png) — the SQL Engine submits proposed changes to Ledger. The Projector directs the SQLite writer, and readers use committed snapshots. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Database_Write_Read_Lifecycle.drawio).

**Multi-master synchronization (planned Step 4):** [View diagram](docs/diagrams/UDDL_Multi_Master_Synchronization.png) — offline masters, peer block exchange, TREE.HASH comparison, independent validation and eventual convergence. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Multi_Master_Synchronization.drawio).

**Ledger authorization lifecycle:** [View diagram](docs/diagrams/UDDL_Ledger_Authorization_Lifecycle.png) — genesis establishes the first master, grants add authority, two-signature revocations remove it, and late-arriving historical blocks can change local authorization classifications. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Ledger_Authorization_Lifecycle.drawio).

**Block validation and storage lifecycle:** [View diagram](docs/diagrams/UDDL_Block_Validation_Storage_Lifecycle.png) — in-memory validation, canonical batch admission, durable `.BLK` storage, later `.XBLK` archival, and recovery boundaries. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Block_Validation_Storage_Lifecycle.drawio).

**Filesystem and identity structure:** [View diagram](docs/diagrams/UDDL_Filesystem_Identity_Structure.png) — the database, its support directory, signing identity, active `.BLK` files and local-only `.XBLK` archives. The `.STAT` files are advisory. Peer inventory reconciliation is planned. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Filesystem_Identity_Structure.drawio).

**Recovery and database replay:** [View diagram](docs/diagrams/UDDL_Recovery_Database_Replay.png) — replay rebuilds a private projection from verified history. Access to the affected database closes during full replay. Independent safe work can continue. Peer-assisted repair is planned for Step 4. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Recovery_Database_Replay.drawio).

**Signed block binary structure:** [View diagram](docs/diagrams/UDDL_Signed_Block_Binary_Structure.png) — exact Protocol 1.03 header offsets, Genesis, event/value tags, Ed25519 signing, two-timestamp revocation and DDLB transport. Editable diagram source: [diagrams.net (.drawio)](docs/diagrams/UDDL_Signed_Block_Binary_Structure.drawio).

## Step 3 implementation entry point

Start with the [Step 3 implementation guide](docs/development/UDDL_STEP3_IMPLEMENTATION_GUIDE.md) for the implementation sequence, end-to-end integration checklist and links to controlling contracts.

**Owner decision, 2026-12-10:** An Owner-issued standalone Step 3 task may proceed in its isolated public checkout under the scoped authorization in [AGENTS.md](AGENTS.md#owner-authorized-standalone-step-3-task-2026-12-10), without private Coordinator access. That decision concerns implementation authorization. Acceptance requires separate evidence. Step 4 peer networking remains outside scope.

Read the [Technical Design](docs/architecture/Database_Distributed_Ledger_Technical_Design.md) for signed history, canonical ordering and relational semantics; [Management API §12.1](docs/architecture/Distributed_Ledger_Management_API_Specification.md#121-step-3-replay-and-public-interface-implementation-contract) for the selected CLI/configuration/JSON/native-error contract; and [SQLite Plan §§19.1–19.2](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md#191-step-3-implementation-contract-and-engineering-qualification) for projector integration, lifecycle and qualification. See the [event log contract](docs/architecture/UDDL_EVENT_LOG_CONTRACT.md) for required diagnostic records and their interpretation.

## Project milestone and acceptance record — 2026-11-18

| Field | Accepted record |
| --- | --- |
| **Step 1 status** | **ACCEPTED AND CLOSED** — Standalone Signed Ledger |
| **Accepted production commit** | `fbb38781faa29eb5cead9de3dcda0e760b63c7a1` |
| **Independent QA evidence commit** | `70d4d77888bdf869925da7193d8ca44e01d93dd7` |
| **QA-016 final** | **READY** — 52 candidate PASS, 6 source PASS, 76 reference PASS, 0 failures/blockers; 331 validated receipts |
| **Formal dispositions** | Architect **READY**; Developer **READY**; QA **READY**; Owner **ACCEPTED**; Security **READY** (final formal disposition; no outstanding Step 1 Security issues) |
| **Initial qualification scope** | Windows 11; Linux/macOS portability remains required by design, not yet independently qualified |
| **Next phase at Step 1 closeout (2026-11-18)** | **Step 2 — Native SQLite SQL Interception** was ready for planning and required separate implementation authorization. See the current project status above. |

**Accepted qualifications, not unexecuted blockers:** FI-07/FI-15 use Owner-approved observable pre/post/ERROR replacement checks (11 PASS, 0 FAIL reported in QA-012); their original unobservable OS-internal checkpoints remain **REPLACED/UNEXECUTED**, never retroactively marked PASS. `FI09-LIVE-RESULT-SNAPSHOT` is **NOT OBSERVED — OWNER-APPROVED EQUIVALENT EVIDENCE** using the accepted paired observations; no invented literal-snapshot PASS. These results do not establish actual physical-power-loss durability or qualification of other operating systems. Automatic recovery of missing/corrupted signed history from peers is **Step 4**, not a Step 1 acceptance condition. Preserve all historical QA reports and their limitations; the accepted SHA and QA evidence SHA above are the exact milestone baseline for later regressions.

**Security closure record:** At the time of Owner acceptance, the formal Security disposition was still pending; Security subsequently issued final **READY** for the same accepted production commit. Step 1 is now **ACCEPTED AND CLOSED** with Architect, Developer, QA, Security and Owner responsibilities complete. That Step 1 decision did not itself authorize Step 2 implementation.

## Documentation ownership and maintenance

To prevent duplicate or conflicting "latest override" paragraphs, keep **one normative location** for each contract: the [Technical Design](docs/architecture/Database_Distributed_Ledger_Technical_Design.md) owns signed bytes, authorization and canonical replay; the [Management API](docs/architecture/Distributed_Ledger_Management_API_Specification.md) owns CLI/JSON/errors; the [SQLite Plan](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md) owns filesystem/VFS/SQLite integration and qualification. This README is an overview, **not** a second protocol specification. Update the operative section in place when an Owner approval supersedes it; retain historical context only when clearly labeled historical. Cross-references do not weaken authoritative technical requirements.

## Repository navigation

[Documentation index](docs/README.md) · [Repository layout and commands](docs/development/REPOSITORY_LAYOUT.md) · [Independent QA](tests/IndependentQA/README.md) · [QA plans and reports](docs/qa/README.md) · [How UDDL is developed](docs/operations/UDDL_HUMAN_GOVERNED_DEVELOPMENT_OVERVIEW.md)

`src/sqlite/` is an intentionally maintained, modifiable fork. Its
original imported baseline remains identifiable through Git provenance and
`sqlite/upstream-3.54.1`; the working fork may be modified, reorganized or
reformatted when justified by approved UDDL development. Preserve applicable
notices and document downstream changes. See the
[fork policy](CONTRIBUTING.md#sqlite-fork-policy).

## Authoritative documents

- [Technical design](docs/architecture/Database_Distributed_Ledger_Technical_Design.md) — Owner-approved 1.03 signed envelope and five-class value/event schema, genesis/authorization, canonical order, replay, conflicts.
- [SQLite architecture and implementation plan](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md) — native SQL interception, identity, files, replay, projection and phases.
- [Management API specification](docs/architecture/Distributed_Ledger_Management_API_Specification.md) — management commands, JSON and error conventions, recovery, replay and durability.
- [MIT license](LICENSE) — original project license; preserve SQLite upstream public-domain provenance and all third-party notices.

Existing `.docx` files are **historical and not synchronized** with current Markdown documents.

## Developer implementation guides

- [Step 2 SQL interception](docs/development/UDDL_STEP2_IMPLEMENTATION_GUIDE.md) and [Step 3 projection and replay](#step-3-implementation-entry-point) cover the path from provisional SQL changes to a readable database.
- [Step 1 implementation diagrams](docs/development/STEP1_IMPLEMENTATION_DIAGRAMS.md) — source-backed code organization, publication/import, identity/trust, authorization, storage and recovery. Distinguishes accepted baseline `fbb3878` from its QA-verified, Owner-authorized maintenance successor `83cbcb5` and separates implemented behavior from later phases; this is not a second protocol specification.
- [Step 1 follow-up integration record](docs/archive/development/STEP1_FOLLOWUP_INTEGRATION_20261118.md) — maintenance authorization, QA-017 evidence and preservation of the original accepted milestone.

## Identity and storage

```text
ABC.DLDB                              # SQLite derived projection; absent in ledger-only Phase 1
ABC/                                  # support folder derived from database basename
    instance.identity.json            # approved Version 2; stable instance GUID, 32-byte ledger ID + exact genesis SHA-512 pin
    signing-key.v1.json               # Version 1 AES-256-GCM-obfuscated Ed25519 seed
    instance.config.json              # optional resource limits and projection settings
    BLK/YYYY/YYYYMM/YYYYMMDD/         # validated raw signed blocks, exact bytes
    BLK/OUTOFRANGE/                   # timestamp outside UTC calendar years 0001–9999
    eventlog/                         # SQL Engine event records for this database
    STAT/                             # disposable local statuses; mirrors BLK hierarchy
    DEL1/                             # temporary retired STAT tree during replay cleanup
```

The Ledger Service keeps its own logs under its provisioned service state root.
The [configuration contract](docs/architecture/Distributed_Ledger_Management_API_Specification.md#1211-configuration-and-migration)
explains how existing v1 limits carry forward and when a settings write
creates the v2 file. Projection delay defaults to 60 seconds and accepts
whole seconds from 0 through 2,592,000 (30 days).

**No `.DLID` file.** Identity/ledger binding survives `.DLDB` deletion. **Owner-approved:** ledger ID is the exact 32-byte original genesis Ed25519 public key; genesis must carry the same signer key, verify its self-signature and match the locally pinned SHA-512 of its entire signed bytes. No second hash or independently generated ledger UUID is used. Every explicitly initialized master/replica has a persistent signing key. SEC-002 uses a publicly embedded AES wrapping key for **obfuscation, not confidentiality**; no password, hardware, platform keystore or human unlock required in normal operation. Recover the original identity if its signing key is lost. The [Management API](docs/architecture/Distributed_Ledger_Management_API_Specification.md) defines the operations available during recovery.

The current approved signed block version is two bytes `01 03` for **1.03** (`0x0103`) with a full 32-byte genesis signer public key as ledger ID (163-byte header; 227-byte empty genesis). Owner-approved REAL behavior: native SQLite NaN originates as SQL NULL; signed REAL NaN encodings are invalid, infinities are valid, and signed negative-zero bits are retained in block bytes (even if projection normalizes them). Only five SQLite storage value classes are transmitted: NULL, INTEGER, REAL, TEXT and BLOB; **no special DECIMAL, DATETIME, BOOLEAN or GUID value tags**. SQLite declared column type text and affinity are preserved within the supported SQL/schema subset. Immutable internal GUID identities remain. Canonical history order is `(timestamp_utc_ms, block_guid, signer_public_key)`; `DDLB` transport-container version 1 remains unchanged. Ed25519 signing remains unchanged; the revocation-consent message is the approved exact 165-byte `DDL-REVOKE-v3` grammar.

## Approved Phase 1 CLI and lifecycle

`ledgerctl --instance-root ABS COMMAND ...` exposes `instance init/status/recover`, `ledger init/join/recover-genesis`, `key backup/restore`, `block publish/import/get/export`, **`master countersign-revocation`**, `config get/set`, and consolidated `status`. Key-only original-instance recovery requires explicit `--confirm-unbound-initialization`; a missing config uses defaults and present corrupted config fails closed. One JSON response per finite command; exit groups 0 success, 2 invalid input, 3 partial import, 4 state/authority/recovery, 5 resources/time, 6 I/O/internal. New identity creation is explicit, initialization crash recovery uses `ledger recover-genesis`, and genesis binding requires a ledger ID and trusted entire-genesis SHA-512. The **Owner-approved local Version 2 `instance.identity.json` schema is normative** (Version 1 is historical). `block publish` can sign non-genesis events before any SQLite projector exists; ambiguous multi-ledger retrieval/export requires an explicit ledger selection. Signed timestamps beyond years 0001–9999 use the deterministic `OUTOFRANGE/T<sign-biased-16-hex>-<block-guid>-<sha512>.BLK` format.

## Delivery order

The first three steps run locally. The planned fourth step adds peer exchange
and periodic inventory reconciliation. Only active `.BLK` files are eligible
for propagation. A local `.XBLK` archive must first be reauthorized and restored
to active history. The peer protocol and exact `TREE.HASH` format remain open.
See [current status](#current-status) for implementation evidence.

## Active requirements and historical decisions

**Signed protocol 1.03.** The genesis-bound ledger ID is the original master's 32-byte Ed25519 public key; every instance pins the full signed-genesis SHA-512. Signed header **163 bytes**; empty genesis **227 bytes**. A and B produce the two separately authenticated UTC timestamps in the 165-byte `DDL-REVOKE-v3` A-consent, 229-byte signed consent package and 137-byte B-signed event, with a signed-time difference from **0 through 900000 ms**. No caller-supplied block publication timestamps. See [Technical Design §§5–6](docs/architecture/Database_Distributed_Ledger_Technical_Design.md) for authoritative bytes.

**Phase 1 retention/recovery:** Validate **new incoming** protocol, signature, ledger/genesis binding and historical authority in bounded memory before any filesystem write. Reject unresolved/unauthorized new blocks without persistence. Preserve local `.XBLK` **only for previously accepted `.BLK` history** later invalidated by earlier authorization evidence; no direct-to-archive duplicate-GUID arbitration. Different incoming bytes reusing a retained GUID fail `BLOCK_GUID_CONFLICT` without overwriting anything; identical retained bytes are idempotent. `disputed_count=0` and `opaque_count=0`. First-time `ledger join --genesis-file` verifies raw genesis against independently provided ledger ID/full SHA-512 in memory before binding. Interrupted join recovery preserves the replica's own signing identity. Explicit local publication GUID retries return original successful metadata only while the matching block is active; if it was later archived as `.XBLK`, return `BLOCK_ARCHIVED` (exit 4, no mutation) with original metadata and current archived status. Revocation validity depends on the two signed timestamps, not filesystem completion. Required grants must be durable before dependent batch items. The exact result/error contracts are in [Management API §§13–17](docs/architecture/Distributed_Ledger_Management_API_Specification.md).

**Independent format versions.** The signed protocol, identity manifest (v2),
signing key file (v1), instance configuration (v1 or v2) and DDLB export
container (v1) evolve separately. Protocol 1.01 used a 16-byte ledger UUID.
Protocol 1.02 introduced the 32-byte public-key ledger ID and `DDL-REVOKE-v2`.
Neither historical format is valid as an active 1.03 block. Tests of those
versions do not certify 1.03.

**Canonical batch imports:** The Step 1 importer validates a bounded batch in memory, sorts valid candidate blocks by `(timestamp_utc_ms, block_guid, signer_public_key)` **before** evaluating historical signing authority, then durably accepts eligible blocks with grants persisted before their dependents. Results remain in original input order; independently accepted partial results are reported truthfully. Late arrivals can still require full replay. See Management API §13.4 for the normative sequence.

## Signed-block integrity and recovery phase boundaries — QA-013 (2026-11-17)

**Step 1:** Detect corrupted or demonstrably missing **previously accepted** `.BLK` history on relevant verification paths. Never authenticate, export, relay or later project corrupted bytes as valid. Preserve good signed history, original Ed25519 identity, pinned genesis and diagnostic evidence; the affected ledger enters diagnostic/recovery restrictions as necessary. `RECOVERY_REQUIRED` distinguishes ledger-history faults (`LEDGER_HISTORY_CORRUPT` / `LEDGER_HISTORY_INCOMPLETE` reason) from signing-key loss. There is **no Step 1 requirement to fetch or automatically repair blocks**. QA-013 reported 22 candidate and 12 independent reference integrity checks passing; those results alone did not establish acceptance, which was subsequently granted by the Owner on 2026-11-18 after QA-016. They do not establish physical power-loss durability.

**Step 3:** After missing history is restored, a complete deterministic SQLite replay may be required to reconstruct the derived database; targeted rollback remains a future optimization. **Planned Step 4.** Peer synchronization will seek missing/corrupt blocks and independently verify recovered signed bytes, trusted ledger/genesis and canonical authorization before retention. Without a valid replacement, do not claim complete authoritative history. Tests of corrupted genesis recovery and archived `.XBLK` recovery are future coverage and must not be confused with required Step 1 automatic peer repair. Technical Design §10, Management API §13.5 and SQLite Plan §§6–7 own the details.

## Cross-platform portability — Owner directive (2026-11-17)

The portability directive calls for consistent ledger semantics across
platforms and platform-specific handling of locking, durable publication and
atomic replacement. Windows 11 was the initial Step 1 acceptance platform.
The Linux results above cover specific builds and fixtures. Broader Linux
and macOS qualification remains separate. See the [SQLite plan](docs/architecture/SQLite_Architecture_and_Implementation_Plan.md)
for qualification requirements.

## Attribution and license

Project Owner: **Anthony Charles Olsen (Tony Olsen)** ([LinkedIn Profile](https://www.linkedin.com/in/anthonycolsen/)). OpenAI ChatGPT and Codex
have assisted with architecture, implementation, testing, documentation and
review. AI tools are acknowledged as tools, not legal copyright holders or
independent human contributors. See [Contributing](CONTRIBUTING.md) for coding
standards and human/AI attribution practices.

Original UDDL contributions owned by Anthony Charles Olsen are provided under
the [MIT license](LICENSE). This attribution does not claim ownership of upstream
public-domain SQLite or others' contributions. Preserve applicable per-file
licenses, [third-party notices](THIRD_PARTY_NOTICES.txt) and
[SQLite provenance](docs/upstream/SQLITE_PROVENANCE.md).
