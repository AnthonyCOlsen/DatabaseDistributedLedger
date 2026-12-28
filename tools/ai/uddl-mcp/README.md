# UDDL read-only MCP proof

Private x64 stdio adapter for an already provisioned, healthy, authenticated
UDDL projection. It does not provision a database, expose a network listener or
change clients' settings. Run only as the ordinary authorized application user
with a trusted package and a trusted local MCP client. A query can read all
accessible main tables. Do not send results to an external model without approval.

Set `UDDL_DATABASE` to the absolute path of a managed file whose name ends in the exact uppercase `.DLDB`, including on Windows. Check the file's actual spelling before use. The adapter requires this suffix in the configured path. See the [managed database filename rules](../../../docs/architecture/SQLite_Architecture_and_Implementation_Plan.md#managed-database-filenames) for existing files with other spellings.

For the planned multi-client, multi-database service, see the
[Step 4 MCP and telemetry design](../../../docs/architecture/UDDL_STEP4_MCP_AND_TELEMETRY.md).

## Linux build and run

From this directory in the pinned checkout, set WORK to a fresh private build
directory and PACKAGE to the trusted installed UDDL package directory. Use .NET
10 and GCC 13. Verify package provenance and the native digest independently.

```sh
export DOTNET_CLI_HOME="$WORK/home" NUGET_PACKAGES="$WORK/packages"
export NUGET_HTTP_CACHE_PATH="$WORK/http" DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet restore --locked-mode --artifacts-path "$WORK/out" --source https://api.nuget.org/v3/index.json
dotnet publish -c Release --artifacts-path "$WORK/out" --no-restore -o "$WORK/server"
gcc-13 -Wall -Wextra -Werror -I"$PACKAGE" read.c -ldl -o "$WORK/server/uddl-read"
```

Use the example JSON as a template only. Fill the three environment variables
from trusted operator configuration. Supply absolute canonical paths with no
symlinks. Keep the package, its parents, the database location, the adapter and
the process environment protected against substitution for the whole session.
The SHA-256 pin is for the installed libsqlite3-uddl.so, never a stock SQLite.
The adapter rechecks the file digest for each request. The fork performs its
normal managed admission. A native helper per call lets the fork own .NET
hosting and closes its handle before returning results. Audit logging and
normal service housekeeping may still write files.

## Demo

Start the configured stdio server, initialize MCP and list tools. Call
`uddl_query` with the following arguments on the synthetic samples fixture.

```json
{"sql":"SELECT i,t,v FROM samples WHERE i>=? ORDER BY i","parameters":[{"type":"INTEGER","value":"1"}]}
```

The text result is JSON with ordered `columns` (name and nullable declaredType),
positional `rows`, and `truncated`. Duplicate aliases remain distinct.
Cells use the same representation as parameters. SQL NULL is JSON null.
INTEGER is canonical signed 64-bit decimal text. REAL is a finite JSON number.
TEXT is UTF-8. BLOB is standard padded base64. Empty text and empty blobs
remain distinct. Embedded NUL is refused in SQL and text parameters.

Send one read-only query with anonymous ? slots. The pinned UDDL engine
parses the original SQL, including leading comments, and determines supported
syntax and functions. The authorizer permits only SELECT, direct reads of
non-sqlite_ main tables and direct function calls subject to engine policy.
Indirect access through views or triggers, virtual tables, named bindings
and non-whitespace after a terminator remain excluded. Read-only OPEN,
main and prepared-statement checks are mandatory. No fallback.

Common table expression (CTE) compatibility is unverified. The engine can
report a CTE name in the same authorizer field used for views and triggers.
The adapter rejects any such origin, so even a read-only WITH query may be
refused. For predictable results, use direct table reads.

One in-flight query. Each line is limited to 65,536 bytes excluding LF
(oversize ends the transport). SQL and each value are limited to 8,192 bytes
(base64 characters for blobs), 32 parameters, 32,768 encoded request bytes,
32 columns, SQLite length 65,536, expression depth 50, four compound terms,
20,000 compiled opcodes, approximately two million VM instructions and a
15-second child execution deadline including admission. Deadline cancellation
may terminate the helper. Normal disposal remains the preferred close.
Up to 100 rows, with a 101st row indicating truncation. Native output over
131,072 bytes or result JSON over 262,144 bytes fails without partial results.

The client receives fixed error codes. Native diagnostic text stays private.

- INVALID_REQUEST covers adapter input checks such as an empty SQL string,
  an embedded NUL or an oversized request. SQL syntax is checked by the engine.
- REFUSED covers adapter policy denials, including a rejected authorizer
  action, extra statements or mismatched bindings. The engine's explicit
  unsupported-function refusal also maps to REFUSED. This code alone cannot
  identify which layer rejected a query.
- QUERY_FAILED covers ordinary engine SQL errors such as invalid syntax.
  BUSY covers a busy adapter or a busy or locked database. UNAVAILABLE can
  indicate a closed runtime gate, failed admission or other native failure.
- LIMIT covers the execution budget and oversized results. Native interruption
  without a local progress cutoff maps to INTERRUPTED.

## Windows x64 package and component checks

The [installed Windows Server 2025 x64 check](https://github.com/AnthonyCOlsen/DatabaseDistributedLedger/actions/runs/51699870332/job/159818442157)
verified live typed reads and write refusal with synthetic data. See the
[Step 3 acceptance record](../../../docs/qa/QA_TEST_PLAN.md#33-step-3-acceptance) for qualification limits.

In the same x64 developer shell
as the verified registered WAL build, run
`./build-windows-package.ps1 -WalRoot <build-root> -ReaderSha256 <verified-reader-digest> -OutputRoot <fresh-absolute-directory>`.
Use the independently verified registered pair and its original build receipt.
Keep the resulting server folder separate from the WAL package. Independently
retain the SHA-256 of `mcp-package.json` and verify its complete file inventory
before launching `dotnet <server>/Uddl.Mcp.dll`. Protect the package and its
parent directories. Set UDDL_LIBRARY to the installed sqlite3.dll,
UDDL_LIBRARY_SHA256 to its approved digest and UDDL_DATABASE to the absolute
local .DLDB path. The helper and reader digests are embedded in the managed
assembly. A build without these pins returns UNAVAILABLE for Windows queries.

From an x64 Visual Studio developer PowerShell, run
`./tests/windows-native.ps1 -SqliteInclude <absolute-header-directory> -OutputRoot <fresh-absolute-directory>`
to build native policy diagnostics and a test package with an impossible
library size pin. Add `-BuildOnly` to compile and link both targets without
running them. The default also runs diagnostics and expects exit code 4
from the package with no arguments. Missing arguments alone would produce
the same code, so this smoke test cannot establish package identity or live
query support. Neither mode needs a database or loads a SQLite module.
The separate `build-windows-components.ps1` check requires the locked managed
packages and their analyzers.

## Checks

`python3 -Iu tests/stdio.py offline "$WORK/server/Uddl.Mcp.dll"` exercises
MCP without a database. The separately reviewed Linux test runs the same
client in fixture mode only against synthetic installed data, with DOTNET_ROOT
set. It compares the typed rows with the native probe's expected rows and
checks positional values, refusals and limits. The outer fixture must verify
the same checkpoint and signed originals across both clients, publication
and final cleanup. The offline test alone does not establish adapter parity.
