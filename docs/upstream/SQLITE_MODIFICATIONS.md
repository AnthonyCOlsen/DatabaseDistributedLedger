# UserDimensions SQLite modifications

Administrative maintenance record for the permanent downstream SQLite fork.
Original project documentation is MIT-licensed; upstream notices remain intact.

## Initial baseline

SQLite 3.54.1 was imported pristine on 2026-11-07.
Baseline commit: `cc0dd4aa2103947dfc019d8e8103c298906ccf36`.
Annotated tag: `sqlite/upstream-3.54.1`.

**No ledger-specific modifications have yet been made.** No custom signature,
.DLDB behavior, .BLK storage, parser/pager/B-tree/WAL/VFS changes or feature
omissions are part of the baseline. The root Git attributes rule preserves
bytes and does not change the engine. Provenance and baseline verification
are recorded in [SQLITE_PROVENANCE.md](SQLITE_PROVENANCE.md).

## Required future entry format

For each significant downstream modification, record:

- Date, assignment or issue identifier, and responsible reviewer.
- Purpose and rationale, affected upstream files and components.
- Full downstream Git commit identifiers.
- Native API, file format, SQL behavior, portability and compatibility effects.
- Durability, security, performance and upstream-porting considerations.
- Regression test names/commands, configuration and actual results; identify
  failures, skips and limitations rather than claiming unperformed tests pass.
- Related upstream fix-log entry, if applicable.

Keep modifications focused and avoid unrelated reformatting. Edit canonical
source rather than hand-editing generated amalgamations. Preserve the original
baseline and notices. Follow project ownership and approval rules; this record
does not authorize architecture changes or additional implementation work.

## Modification entries

None at import.

### 2026-12-05 — Owner clarification of product scope

UDDL does not operate on traditional SQLite-format `.db` files. Native API
compatibility applies to supported managed `.DLDB` operations. The dated entries
below retain their original implementation scope and test receipts. Their
"temporary" guard wording does not promise future ordinary-format support;
future guard replacement concerns supported managed operations and permitted
internal storage, not a route into traditional databases. Source TODO comments
are not product authorization.

Non-UDDL build results remain independent reference controls, not UDDL acceptance
or a required alternate product. Preserve upstream tests and classify reuse,
managed adaptations, phase deferrals and permanent scope exclusions under
[SQLite Plan §13](../architecture/SQLite_Architecture_and_Implementation_Plan.md#13-upstream-sqlite-and-ledger-test-classification--owner-approved-policy).
This clarification changes no source code or historical result and does not
claim implementation completion or test execution.

### 2026-11-30 — Temporary strict storage safeguard

Owner requested blocking unsupported native mutation paths and explicitly chose
rejection of file-backed SQLite operations in UDDL-enabled builds, except the
existing read-only projection-to-memory loader. This entry describes that
intentional temporary compatibility restriction, not completion of Step 2.
Base: `4d865917d114a71c106c3ac697f6f6e94afbdf73`; see this entry's introducing
commit for the exact downstream candidate.

- Enabled by the existing `SQLITE_ENABLE_UDDL_STEP2A` build definition. Builds
  without that definition retain ordinary SQLite behavior.
- `main.c` rejects ordinary file-backed opens (including empty-name temporary
  opens) and keeps provisional temporary storage in memory. The existing
  `.DLDB` loader still uses a read-only OS handle and copies into owned memory.
- `btree.c` and `os.c` reject physical database, ATTACH/VACUUM destination,
  journal/WAL/recovery and temporary spill opens before filesystem callbacks.
  Only the exact built-in memory VFS object is admitted, not a caller's name or
  memory flag. Cleanup deletion also fails before the callback.
- `os_win.c` and `os_unix.c` reject direct built-in VFS opens and deletes.
  No physical handles are granted for subsequent writes, truncation or mapping.
- Managed backup destinations (`backup.c`), writable BLOBs (`vdbeblob.c`),
  replacement deserialization (`memdb.c`) and public file controls (`main.c`)
  return explicit authorization errors. Internal configuring-state memory load
  remains possible. Dynamic and automatic extensions (`loadext.c`) are refused.
- `UDDL-TODO` comments identify future routing/authorization work. These are
  executable error guards, not marker-only protection. Native C returns
  `SQLITE_CANTOPEN`, `SQLITE_AUTH` or `SQLITE_IOERR_DELETE`; bindings may surface
  them as exceptions. Reset/finalize/close retain their cleanup semantics.

The existing managed SQL allowlist is retained; unsupported SQL is already
rejected there. Pure in-memory functions, triggers and transactions are not
universally disabled and scratch success is not ledger publication. The guard
is not a sandbox for arbitrary host code, user callbacks or custom native code
performing OS operations themselves. It does not authorize a projector or
introduce ledger signing, registration, protocol or recovery policy changes.

Validation and portability:

- Independent Developer and Security source reviews found a memory-VFS loader
  exception necessary at the B-tree boundary; it was corrected before testing.
- Canonical source regenerated with the repository's unmodified Makefile.msc
  and bundled jimsh0. MSVC x64 compiled both UDDL and non-UDDL configurations.
  Installed Windows SDK include/library directories were supplied only to the
  build processes; no system settings or installed software changed.
- Native public-API regression source and reproducible commands are in
  `tests/UserDimensions.Ledger.Tests/NativeStorageGuard/`. Runtime results are
  recorded below.
- Unmodified `nmake ... devtest` was attempted and stopped before any upstream
  test ran: `tclsh` is not installed/on PATH. This is NOT an upstream-suite PASS.
  Linux/macOS UDDL operation and hardware power-loss behavior are not qualified.

Runtime receipt (Windows x64, 2026-11-30):

- Guarded binary: **109 assertions, zero failures, exit 0**. Real projection
  loader and provisional BEGIN/INSERT/ROLLBACK passed; no service COMMIT was
  attempted. Denied filesystem and managed alternate operations returned the
  expected errors; synthetic source bytes and sidecar absence were preserved.
- Non-UDDL control: **38 assertions, zero failures, exit 0**, including memory
  backup/deserialization and ordinary file/WAL transactions and readback.
- Both binaries linked the same freshly generated source, with
  `SQLITE_ENABLE_API_ARMOR`; only the guarded engine defined
  `SQLITE_ENABLE_UDDL_STEP2A`. QA feedback added fresh managed handles for each SQL denial and positive observer controls before the final runs.
- Ignored local evidence: `artifacts/native-storage-guard-20261130/`, including
  compiler/generation logs, `strict-r2.log`, `control-r2.log`, `devtest.log`, exact
  executables and retained disposable fixtures. No fixtures or generated code
  are committed. Endpoint checks and delegated VFS counters are not a claim of
  exhaustive OS tracing. Existing service publication acceptance was not rerun.

### 2026-12-01 — Reject SQL function calls in UDDL-enabled builds

Owner-directed follow-up to the temporary storage guard, base
60c719d389ab6012252c56499982212649e6981f. Application-defined and built-in SQL
functions are now intentionally unavailable under SQLITE_ENABLE_UDDL_STEP2A.
This is a newer implementation restriction than the earlier built-in support
description; non-UDDL builds retain normal behavior.

- resolve.c rejects function expressions before optimization, covering inline,
  scalar, aggregate and window expressions. expr.c also rejects default/schema
  function expressions before code generation.
- build.c rejects table-valued syntax and implicit eponymous function tables
  before module constructors, and preserves AUTH for late compiler errors.
- vdbe.c blocks runtime function callbacks; vdbemem.c blocks STAT4 preparation
  evaluation. Existing error, halt and memory-cleanup paths remain in use.
- attach.c exposes only an internal exact-object predicate for the private
  memory-reopen primitive. vdbe.c requires that identity AND internal
  reopenMemdb state. This retains projection loading and memory deserialization
  without admitting SQL function names or user-defined callbacks.
- prepare.c logs managed-whitelist rejection, including calls denied before
  function resolution. sqliteInt.h shares the fixed diagnostic.
- SQLITE_AUTH and a diagnostic are returned to native callers. Error events
  use sqlite3_log and the Owner-selected SQLITE_CONFIG_LOG callback. A host
  must configure and persist its own log sink; no new log file or public API
  is introduced. Parser/VM diagnostics may emit additional events.
- Function registration and xDestroy cleanup are unchanged. CAST/arithmetic
  are operators, not rejected callbacks. Function-backed LIKE/GLOB, JSON
  expressions and timestamp keywords are unavailable, as are ALTER operations
  requiring internal SQL helpers. This does not add a trigger-wide prohibition.

MSVC x64 guarded/control builds with API_ARMOR and STAT4 succeeded. Focused
public-native tests passed 102 guarded-function, 78 ordinary-function, 115
guarded-storage and 39 ordinary-storage checks. Guarded application callback
count was zero; configured logging received rejection events. Independent
source/Security and QA review covered implementation and test receipts.
The initial default-expression error mismatch was corrected in the compiler
without weakening assertions. Full upstream devtest was attempted but could
not run without tclsh. No Linux, service publication, production log persistence,
or hardware qualification is claimed. See NativeStorageGuard/README.md for
commands, retained local evidence and compatibility details.

### 2026-12-02 - Reject user triggers throughout UDDL builds

Feature-branch follow-up at base 351217f52a99f944bf173fe68dc3eb5020e4f2df.
This closes the global trigger restriction gap; it does not complete general
Step 2 mutation capture or promote the fixture publication bridge to production.

- trigger.c rejects CREATE TRIGGER (including TEMP and schema initialization),
  DROP TRIGGER and named user-trigger program generation with SQLITE_AUTH and
  `UDDL: SQL triggers are unsupported` through sqlite3_log. Existing parse-input
  cleanup remains in use. Internal RETURNING and foreign-key action machinery
  are not user-defined triggers and retain their existing paths.
- prepare.c preserves AUTH and its diagnostic for unsupported stored schemas,
  rather than reporting corruption. The first refusal remains sticky across
  subsequent callbacks; schema-error suppression cannot load a partial schema
  after that refusal, even if a later scan error changes the enclosing result.
- Non-UDDL builds are unchanged. No public API, signed protocol, publisher,
  projector, official-file write permission or function policy is added.

Regenerated canonical sources and built guarded/ordinary engines with MSVC x64,
API_ARMOR and STAT4. The existing local regression harnesses passed all 491
assertions: guarded functions/features 141, ordinary features 140, guarded
storage 171 and ordinary storage 39; each exited 0. The five trigger definitions
that previously returned success now fail and log rejection. Developer runs do
not replace the separately requested QA-Tester coverage. Stored-schema refusal,
DROP variants and positive RETURNING/foreign-key cases still need focused QA.
No new test code was authored for this feature-branch change.

Build and run receipts are retained under the ignored local directory
artifacts/step2-native-completion-20261202 (generation-r3.log, *-compile-r3.log,
*-link-r3.log and *-r3.log/*.exit). Upstream devtest was attempted and exited 2
before executing tests because tclsh is unavailable. It is not a passing
upstream result. No tool installation, antivirus exclusion or security-setting
change was made. Full Step 2 service/native integration remains unfinished:
production registration, stable entity binding, general effect capture and
restartable multi-event custody must precede removal of the fixture guards.

## Exact managed main filename (2026-12-28, PR #253 filename contract)

The private source candidate changes the managed open in `src/main.c` and the
registered WAL path check in `src/sqliteInt.h`. Case-insensitive recognition
continues to route spelling variants to refusal. Admission requires an exact
final `.DLDB` with a nonempty stem. Registered readers and projectors check the
stored main entry through an open handle. Ordinary SQLite paths, private
stages, the database header and Ledger identity keep their existing semantics.
Validation is source review only. Dedicated casing execution tests were deferred
by the Owner. No integration commit or runtime result is recorded here.
