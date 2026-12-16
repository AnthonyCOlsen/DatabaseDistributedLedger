# Temporary native storage guard regression

Developer-owned public-C-API regression for SQLITE_ENABLE_UDDL_STEP2A.
This is a synthetic storage-boundary check, not ledger publication or production
acceptance. The harness never calls managed COMMIT or a service endpoint.

The executable accepts exactly one new, absolute local fixture directory with
an existing parent, and refuses an existing destination. Use a disposable
directory under the ignored artifacts tree. Each run keeps its fixtures.
Do not point this program at an official instance or existing data.

## Build and run

Use an existing Visual Studio x64 Native Tools Command Prompt. The cl, link,
and nmake tools must resolve from that environment. Set REPO to the checkout
and BUILD to a new isolated build directory. The example uses cmd syntax.
Do not overwrite a previous evidence directory. Replace the timestamp token.

    set "REPO=C:\AnthonyO\32GB_HOME\Development\UserDimensions.DatabaseDistributedLedger"
    set "BUILD=%REPO%\artifacts\native-storage-guard-YYYYMMDD-HHMMSS"
    mkdir "%BUILD%"
    cd /d "%BUILD%"
    nmake /f "%REPO%\src\sqlite\Makefile.msc" TOP="%REPO%\src\sqlite" sqlite3.c
    cl /nologo /W3 /O2 /I"%BUILD%" /DSQLITE_ENABLE_UDDL_STEP2A /DEXPECT_UDDL "%REPO%\tests\UserDimensions.Ledger.Tests\NativeStorageGuard\storage-guard.c" sqlite3.c /Fe:guard-uddl.exe
    guard-uddl.exe "%BUILD%\strict-fixture"
    cl /nologo /W3 /O2 /I"%BUILD%" "%REPO%\tests\UserDimensions.Ledger.Tests\NativeStorageGuard\storage-guard.c" sqlite3.c /Fe:guard-control.exe
    guard-control.exe "%BUILD%\ordinary-fixture"

Check each command's exit code before continuing; stop on failure. Generation
builds its bundled Jim interpreter if needed. Upstream devtest additionally
requires full Tcl headers/libraries and a Tcl interpreter; Jim is not a
substitute. Run that suite with upstream tests unchanged and record unavailable
prerequisites rather than calling it a pass.

Expected exits: 0 all assertions passed, 1 failed assertion, 2 invalid/nonfresh
fixture root. Output identifies SQLite version/source ID, actual/expected
native return codes, individual assertions and a summary. Compile/run both
configurations against the exact same generated amalgamation.
No harness execution is implied by this README.

## Coverage and limits

- Strict build: plain, read-only, create, UTF-16 and URI disk opens fail.
  Existing fixture bytes stay exact and absent destinations stay absent.
- ATTACH and VACUUM-to-disk attempts fail from a memory connection. A registered
  delegating VFS counts downstream open/delete calls, which must stay zero.
- Direct built-in VFS open/delete fail before producing a usable file handle.
- Automatic/dynamic extension loading fails without executing a callback.
- The real synthetic .DLDB loader succeeds into memory. Managed backup
  destination, writable BLOB, deserialize and public file-control calls fail.
  BEGIN, one bound INSERT and ROLLBACK retain the existing provisional path.
  Unsupported SQL fails and fixture bytes/sidecars stay unchanged.
- Both builds: memory transactions, savepoint rollback, writable memory BLOB,
  memory backup and memory deserialization remain usable. Their success is
  never represented as ledger publication.
- Non-UDDL build: ordinary file transaction, WAL write, close and read-only
  reopen succeed. The strict policy intentionally does not apply to that build.

This harness does not qualify service COMMIT/signing, publication durability,
power loss, Linux UDDL builds, every SQLite configuration, or arbitrary host
code outside SQLite. Endpoint byte comparison does not prove absence of all
transient OS effects. Callback counters establish only the observed VFS
boundary; they are not OS tracing. Existing publication and upstream regression
suites remain separate obligations.

## Recorded Windows execution

On 2026-11-30, MSVC 19.51 x64 built the generated source with /MT /W3 /Od
and SQLITE_ENABLE_API_ARMOR. The guarded engine additionally defined
SQLITE_ENABLE_UDDL_STEP2A; only its harness defined EXPECT_UDDL.
The guarded run passed 109 assertions; the non-UDDL run passed 38, both exit 0.
Upstream devtest was attempted but could not start because tclsh was missing.

The installed vcvars64 environment omitted its already-installed Windows SDK.
For that build only, these existing directories were appended to the process
INCLUDE and LIB variables after vcvars64 ran (no machine settings changed):

- INCLUDE: Windows Kits/10/Include/10.0.26100.0/{ucrt,shared,um}
- LIB: Windows Kits/10/Lib/10.0.26100.0/{ucrt/x64,um/x64}

Those directories are beneath C:/Program Files (x86). Verify the SDK version
and files on the executing machine; do not assume these paths exist elsewhere.
Generation and both compilations then exited 0. Logs and fixtures are retained
locally under artifacts/native-storage-guard-20261130.

## Function-call restriction (2026-12-01)

The Owner subsequently disabled application-defined and built-in SQL function
calls in UDDL-enabled builds. Scalar, inline, aggregate, window and table-valued
calls return SQLITE_AUTH with "UDDL: SQL functions are unsupported".
Managed pre-parser rejections retain "unsupported managed SQL".
Both routes emit SQLite error-log callbacks. The host must configure
SQLITE_CONFIG_LOG before SQLite initialization to receive those events.
SQLite does not create a persistent exception log itself; this test host writes
received events to the explicitly supplied fresh disposable log file.

Registration APIs and destructor cleanup remain available, but registered
functions cannot be invoked by SQL. Literal arithmetic, CAST and other
non-function operators remain supported. LIKE/GLOB, CURRENT_TIMESTAMP and
other function-backed syntax are rejected. ALTER helpers and ordinary SQL
ATTACH/DETACH also become unsupported. The sole internal function-opcode
exception is exact private memory-attach identity while SQLite is internally
reopening a deserialized memory database. A matching SQL name cannot use it.

After generating sqlite3.c as above, run these additional cmd commands. Use
fresh log filenames and stop after any nonzero exit:

    cl /nologo /MT /W3 /Od /I"%BUILD%" /DSQLITE_ENABLE_API_ARMOR /DSQLITE_ENABLE_STAT4 /DSQLITE_ENABLE_UDDL_STEP2A /DEXPECT_UDDL "%REPO%\tests\UserDimensions.Ledger.Tests\NativeStorageGuard\function-guard.c" sqlite3.c /Fe:function-uddl.exe
    function-uddl.exe "%BUILD%\exceptions-uddl.log"
    cl /nologo /MT /W3 /Od /I"%BUILD%" /DSQLITE_ENABLE_API_ARMOR /DSQLITE_ENABLE_STAT4 "%REPO%\tests\UserDimensions.Ledger.Tests\NativeStorageGuard\function-guard.c" sqlite3.c /Fe:function-control.exe
    function-control.exe "%BUILD%\exceptions-control.log"

Also rebuild and rerun storage-guard.c against these same engine options.
Its positive controls now use function-free literals/EXISTS, preserving the
original storage assertions. ATTACH/VACUUM are rejected earlier with AUTH.
The harness additionally verifies managed pre-parser log delivery.

Recorded Windows x64 outcomes:
- Function UDDL: 102 checks, zero failures; 57 matching rejection-log events,
  zero application-function callback invocations.
- Function ordinary control: 78 checks, zero failures; 22 callbacks observed,
  zero function-rejection events.
- Storage UDDL: 115 checks, zero failures.
- Storage ordinary control: 39 checks, zero failures.

The initial function run found two default-expression error-code mismatches.
The compiler was corrected to preserve AUTH; assertions were not weakened.
Final receipts are function-uddl-r2.log, storage-uddl-r2.log,
function-control.log and storage-control.log under the ignored
artifacts/native-function-guard-20261201 directory. Fresh exception-log files,
generated sources and binaries remain there. No official data or service
COMMIT/signing was used. Upstream devtest was attempted again and remained
unavailable because tclsh is absent. This is not exhaustive SQLite or platform
qualification; STAT4 was compiled, but no complete STAT4 workload suite was run.
Callback log delivery does not certify a production log sink.

## Additional Windows regression checks

Run both variants of the function and storage harnesses above with API armor
and STAT4 enabled. Link advapi32.lib for Windows builds that need it. The
recorded counts above predate the following cases.

- The function harness also exercises legacy UTF-8 and UTF-16 prepare calls.
  It checks that the UDDL build rejects five trigger forms with SQLITE_AUTH
  and a trigger diagnostic. The ordinary build must fire each trigger exactly
  once. Both builds reject unsupported procedure and function definitions.
- The storage harness checks managed SQL refusals on fresh handles, including
  trigger DDL, procedure syntax, scalar, aggregate, window and table-valued
  function calls. It checks the managed diagnostic and the projection bytes.

### Ordinary CLI reopen

From the same fresh build directory in the x64 tools prompt, build an ordinary
shell without SQLITE_ENABLE_UDDL_STEP2A. Record its SHA-256 before testing.

    nmake /f "%REPO%\src\sqlite\Makefile.msc" TOP="%REPO%\src\sqlite" sqlite3.c shell.c
    cl /nologo /MT /W3 /Od /I. /DSQLITE_ENABLE_API_ARMOR /DSQLITE_ENABLE_STAT4 shell.c sqlite3.c advapi32.lib /Fe:sqlite3.exe
    certutil -hashfile "%BUILD%\sqlite3.exe" SHA256

Replace SHA256_FROM_BUILD with the 64 hexadecimal digits from that build.

    pwsh -NoProfile -NonInteractive -File "%REPO%\tests\UserDimensions.Ledger.Tests\NativeStorageGuard\run-ordinary-reopen.ps1" -SqliteExe "%BUILD%\sqlite3.exe" -ExpectedSha256 SHA256_FROM_BUILD

The script checks the executable digest before launch, commits a single row
and opens the same database read-only in a second process. It requires exactly
one output line matching integer|7. It keeps the disposable database, process
receipts and output in a unique temporary directory and prints its path.
