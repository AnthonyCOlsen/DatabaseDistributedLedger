# Native write fault precedence

`NativeWriteFaults.c` is a standalone component test for the bundled Windows
native fork. The baseline uses the three typed rows in
`tests/DeveloperTests/installed/client.c`. It accepts no database path and
makes no Ledger request. No signing, service receipt, installed projection,
physical disk failure or cross-process recovery is covered here.

## Compile separately

Use the x64 Native Tools environment and generate `sqlite3.c` from the same
checkout as described in [the native build instructions](README.md#build).
From that fresh build directory, with `REPO` set to the root, compile the
unmodified amalgamation as part of the test translation unit.

```bat
cl /nologo /MT /Od /I. /DSQLITE_ENABLE_UDDL_STEP2A=1 /DSQLITE_ENABLE_UDDL_NATIVE=1 /FAs /FaNativeWriteFaults.asm "%REPO%\tests\native\NativeWriteFaults.c" advapi32.lib /Fe:NativeWriteFaults.exe
dumpbin /headers NativeWriteFaults.exe
dumpbin /imports NativeWriteFaults.exe
```

Require a clean x64 build with no external SQLite dependency. Keep this
executable outside the package. Compiling the callback does not prove it ran.

## Acceptance

After review, run each case in its own process from the test output directory.
Use PowerShell and stop on the first failure.

```powershell
foreach ($fault in 'ok','ioerr','full') {
    foreach ($edge in 'step-reset','step-finalize','unread-reset','unread-finalize') {
        $result = & .\NativeWriteFaults.exe $fault $edge
        $exitCode = $LASTEXITCODE
        $result
        if ($exitCode -ne 0 -or @($result)[-1] -cne "PASS $fault $edge PRIVATE_MEMDB NO_PUBLICATION") {
            throw "Native fault test failed for $fault $edge"
        }
    }
}
```

Each case binds one two-row INSERT with RETURNING. The step cases consume
both rows and stop at the terminal step. The unread cases fetch just one row
and let reset or finalize finish the write. A reset leaves the original
statement idle and finalization destroys it. No case steps a failed or reset
statement again. A result of -1 in the summary means the call was skipped.

| Mode | Required evidence |
| --- | --- |
| ok | Successful commit, five typed rows, allocation beyond the small cap |
| ioerr | One injected SQLite pager fault at phase-one point 400, zero page writes, primary and extended 10 |
| full | No injected fault, actual store grows from 8 to 16 KiB, fifth 4 KiB write reaches the limit violation, primary and extended 13 |

The callback installation must return its own probe value. Exactly one
point 400 must occur during the selected operation. Read-only observations
bind it to the main writable deserialized memdb with an in-memory journal,
no spills, no page-count exhaustion and a write larger than four pages.
In the pinned fork, `pager_write_pagelist` counts each attempted write,
including the failing call. `memdbWrite` calls `memdbEnlarge` when the
allocation would be exceeded. The test requires a resizable, unmapped store,
a successful allocation increase to the configured cap and rollback to the
original bytes. A generic FULL code alone is insufficient.

For failures, the first completing API and any reset or direct finalization
of the failed statement must retain the native result. Finalization after
reset must succeed separately. Require autocommit with no outstanding
transaction, no live statement, exact original image and three typed rows,
successful close and shutdown. Any missing observation fails the case.
