# Run UDDL tests

From the repository root, use Python 3.11+ in the environment containing the
[C1 tool dependencies](../scripts/c1-triage/requirements.txt).

```sh
python tests/run.py
```

The command runs both current checks in sequence and prints separate results.
It tries the second check even if the first fails. A successful combined run
covers this platform's Developer regressions and the synthetic LangGraph tests.
It does not certify another platform, an installed system or independent QA.

## Prepare once

- **Windows** needs PowerShell (7 preferred, Windows PowerShell fallback).
- **Linux** needs Bash. Use the documented Ubuntu 24.04 environment, a short
  user-owned local ext4 checkout and parent directories protected from writes
  by others for the Unix socket fixture.
- **Both** need the SDK selected by [global.json](../global.json) and locked
  packages. The existing build performs NuGet restore. For offline work, set
  `RestoreSources` to an existing local feed with all locked packages and
  `NuGetAudit=false` for that shell. See [build prerequisites](../docs/development/REPOSITORY_LAYOUT.md#build-and-test).
- The runner installs nothing. Use an existing virtual environment or follow
  the [C1 setup](../scripts/c1-triage/README.md#run-locally) explicitly.
  If that environment is in the tool directory, from the root you can run
  `.\scripts\c1-triage\.venv\Scripts\python.exe tests/run.py` on Windows or
  `scripts/c1-triage/.venv/bin/python tests/run.py` on Linux. The original
  Developer commands below do not require LangGraph.

## What runs

| Check | Authoritative command | Scope |
| --- | --- | --- |
| Windows Developer | [`pwsh -NoProfile -File ./scripts/test.ps1`](../scripts/test.ps1) | Locked Release build and default Developer regressions |
| Linux Developer | [`bash scripts/test-linux.sh`](../scripts/test-linux.sh) | Default regressions, local persistence and service, intent journal, frozen store and event log |
| LangGraph synthetic | [`python -B -m unittest -v test_triage`](../scripts/c1-triage/test_triage.py) from `scripts/c1-triage` | Offline classifier, diagram and CLI checks against synthetic summaries |

The runner selects one Developer row by OS. Its scripts retain ownership of
the build, fixtures, output and verdict. Preserve test evidence under
`artifacts/` and `local/qa/` locally. The synthetic row checks the triage tool.
It never launches a C1 workload or changes a product verdict.

**Exit codes.** Zero requires both suites to exit successfully and report
positive completion evidence. A failed child takes precedence and the first
failing exit code is propagated (signal termination maps to 1). Missing
prerequisites, unsupported platforms, skipped required tests or absent completion
evidence return 2 when no child failed. A child can also return 2, so read
the two result lines. A restore or build failure can leave tests unexecuted.

The Developer suite explicitly labels its 7-Zip encoder check optional.
If unavailable, the runner shows **PASS WITH OPTIONAL SKIP** for an otherwise
successful Developer run and lists the missing check. All other skips make
the corresponding required suite incomplete.

## Separate procedures

The combined command reports these as **NOT RUN**. They need separate
environments, pinned inputs or operator decisions.

- [Historical independent QA](../docs/qa/README.md#historical-independent-qa)
  keeps its harness in [`tests/IndependentQA/`](IndependentQA/README.md) and
  uses [test-historical-qa.ps1](../scripts/test-historical-qa.ps1) with its
  separate pinned clean checkout, Python dependencies and explicit run context.
  Windows filesystem acceptance requires ordinary PowerShell outside Codex.
  [Native evidence capture](../scripts/run-native-acceptance.ps1) wraps
  Developer checks and does not grant independent acceptance.
- Windows x64 [projection readiness](native/README.md) and
  [storage guard](UserDimensions.Ledger.Tests/NativeStorageGuard/README.md)
  require Visual Studio Native Tools, SQLite builds and fresh fixtures.
  For projection, verify the named managed, native and repeated managed cases.
- Linux [installed startup, publication and replay](DeveloperTests/installed/README.md)
  use `bash tests/DeveloperTests/installed/run-linux.sh "$IMAGE" MODE`, once
  per mode, with a trusted local Docker image and disposable volumes. They
  test committed HEAD. Other [targeted Linux controls](DeveloperTests/) need
  their own fixtures. No live, benchmark or deployment checks run implicitly.
