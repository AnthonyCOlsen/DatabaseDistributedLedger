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
    nmake /f "%REPO%\third_party\sqlite\Makefile.msc" TOP="%REPO%\third_party\sqlite" sqlite3.c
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
The guarded run passed 109 assertions; the non-UDDL run passed 33, both exit 0.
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
