# Windows projection readiness tests

Run these component tests in a fresh Windows x64 checkout. They use disposable
fixtures under the repository's `local` directory and synthetic IPC. The native
helper embeds the checkout's SQLite amalgamation and substitutes a test bridge.
Keep this DLL in the test output only. These checks do not exercise an installed
Ledger service.

## Build

Use an x64 Visual Studio Native Tools command prompt at the repository root.
Use the SDK selected by `global.json`, the locked NuGet dependencies, and the
usual SQLite build tools. Stop on any nonzero exit. Start with a new build
directory and no existing control DLL in the test output.

```bat
set "REPO=%CD%"
set "BUILD=%REPO%\artifacts\push"
set "TESTS=%REPO%\tests\UserDimensions.Ledger.Tests"
set "BIN=%TESTS%\bin\Release\net10.0"
mkdir "%BUILD%"
dotnet restore "%TESTS%" --locked-mode
dotnet build "%TESTS%" -c Release --no-restore
cd /d "%BUILD%"
nmake /f "%REPO%\src\sqlite\Makefile.msc" TOP="%REPO%\src\sqlite" PLATFORM=x64 UDDL_NATIVE=1 USE_CRT_DLL=0 USE_RC=0 OPTIMIZATIONS=0 sqlite3.c sqlite3.dll
cl /nologo /LD /MT /Od /I. /DSQLITE_ENABLE_UDDL_STEP2A=1 /DSQLITE_ENABLE_UDDL_NATIVE=1 "%REPO%\tests\native\ProjectionPushControls.c" advapi32.lib /Fe:ProjectionPushControls.dll
dumpbin /exports ProjectionPushControls.dll
copy /-Y ProjectionPushControls.dll "%BIN%\ProjectionPushControls.dll"
fc /b ProjectionPushControls.dll "%BIN%\ProjectionPushControls.dll"
cd /d "%REPO%"
```

Verify the `ProjectionControl` and `TestImage` exports and identical DLL
bytes. Compile the helper as one translation unit. It includes `sqlite3.c`
directly for access to internal test state.

## Run

```bat
dotnet "%BIN%\UserDimensions.Ledger.Tests.dll" --projection-push
dotnet "%BIN%\UserDimensions.Ledger.Tests.dll" --projection-push-native
dotnet "%BIN%\UserDimensions.Ledger.Tests.dll" --projection-push
```

Check the named results as well as exit codes. An unsupported platform or
unrecognized selector can run the default suite. The managed runs currently
report 22 passes each, including `history-retire` and `fresh-replay`. The
repeat checks the refusal and disconnect ordering again. The native run
reports nine passes for `idle`, `unstepped`, `cursor`, `lost`, `advance`,
`deferred`, `nomem-reset`, `nomem-finalize` and `history-swap`. Require zero failures on every run.

Each memory case limits only its private SQLite heap during the second step
of a read. It requires an actual NOMEM before fencing the reader. A separate
denied prepare must observe retirement before reset or direct finalize returns
the original NOMEM. Check the transaction, statement and fence through close.
These cases do not simulate disk errors, capacity loss or a new fault in cleanup.
