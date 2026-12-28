# Hands-on Windows Dashboard demo

Use the regular console host and one new synthetic Ledger. You can inspect the live page while the test client publishes a small signed workload. The test executable supplies the same authenticated management calls used by the Ledger client and an explicit private spool. It never accepts a database or registry from the operator.

## Before you start

Use a dedicated interactive Windows x64 PowerShell 7.2+ terminal, a trusted clean checkout of the reviewed merge, local NTFS storage under LocalAppData and a non-elevated account. Check for a supported x64 SDK (10.0.403 through 10.0.499 or 11.0.101) and the .NET 10 runtime. The host build also validates its pinned Windows runtime packs. An installed dotnet launcher alone is insufficient.

The regular endpoints are machine-wide. Reserve this machine for the demo. Do not use an installed Ledger, another local host, a disposable test host, a shared or production machine, or a browser with port forwarding. Do not start other Ledger clients or services during the session. Local users may reach this HTTP loopback viewer. If a service is installed, either pipe is occupied or inaccessible, or port 8787 is busy, stop here and resolve the conflict separately. Never stop an existing service to make space.

## Build from the repository root

These commands use NuGet.org for restore. Only use an approved package source. For an offline build replace `-NuGetOrg` with `-OfflineCache <absolute-populated-package-cache>` and supply an approved local source to restore.

```powershell
$ErrorActionPreference = 'Stop'
dotnet --list-sdks
dotnet --list-runtimes
$stage = Join-Path $env:LOCALAPPDATA ('UDDL-Dashboard-stage-' + [guid]::NewGuid().ToString('N'))
Write-Host "New build directory $stage"
& ./build/Build-DashboardHost.ps1 -Stage $stage -NuGetOrg
if (!$?) { throw 'Host build failed' }
$project = './tests/UserDimensions.Ledger.Tests/UserDimensions.Ledger.Tests.csproj'
dotnet restore $project --locked-mode --source https://api.nuget.org/v3/index.json
if ($LASTEXITCODE) { throw 'Restore failed' }
dotnet build $project -c Release --no-restore
if ($LASTEXITCODE) { throw 'Client build failed' }
& ./tests/UserDimensions.Ledger.Tests/bin/Release/net10.0/UserDimensions.Ledger.Tests.exe --dashboard-demo $stage
```

Use only the stage you just built. The adjacent manifest detects accidental differences, but cannot establish the origin of a supplied executable. Do not pipe or redirect the interactive command.

## Observe and generate activity

1. The demo initializes a fresh original identity, service and checkpoint roots, client spool and single-registration registry. It uses the test assembly's internal setup helpers and the real `service registry-publish` command. It starts `UDDL.DashboardHost.exe service run --registry <absolute-registry>` as a child in this console. The adjacent `registry.json.dashboard.json` has autostart off. The demo calls Dashboard status, start and status over the child-owned control pipe.
2. Wait for the URL and host PID. In a second terminal check `Get-NetTCPConnection -LocalPort 8787 -State Listen | Select-Object LocalAddress,OwningProcess`. Proceed only for a single 127.0.0.1 listener with the displayed PID. Open `http://127.0.0.1:8787/` in a private browser window. Look for one registration, select it and watch observation time and delivery sequence. Refresh the page to take another snapshot.
3. Press **R** in the demo console for an authenticated advisory status sample. Press **W** once to publish a table definition and eight integer row events about two seconds apart. Each publication requires signed block readback matching the original identity, request, event and hash. Compare the nine console confirmations and another **R** sample. There are at most ten status reads, each with a 15-second cancellation budget, and one burst. The product's 30-second cancellation budget per pipe exchange is unchanged. Work has a 19-minute cancellation budget within a 20-minute total, reserving time for one original-request lookup. These are cooperative deadlines. Local filesystem work and the manual shutdown prompt are separate. Wait for the burst to finish before stopping.
4. The page reports registration and delivery freshness. Delivery sequence can advance without writes. It is not a block counter. Membership can stay unchanged while events are published. This build does not install a projector or execute SQL. Applied history needs a matching available projection. Expect unavailable metrics where unsupported, including block rates, peer, AI and MCP activity. The console readbacks are the evidence for this workload.

## If the burst stops

The console reports the event and stage before the drain prompt. A lost reply can coexist with a durable write. For an uncertain submission the client can reconnect once and look up only the same frozen request. It never prepares another write after failure. Even a durable lookup does not count as signed readback. A pending or unknown result may change as the host drains. Preserve the session and never repeat W. The ordinary one-time continuation after a confirmed eligible pending response remains unchanged.

For isolated offline controls after building, use the same test executable with `--dashboard-demo --check-budget` instead of the stage argument form. This exercises successful return, cancellation before submission, lost reply, inconclusive status, wrong identity, failed lookup and total expiry without launching a host.

## Stop and retain evidence locally

Close the demo tab. Press **Q** to stop the Dashboard and verify inactive status. When prompted press **Ctrl+C** once in the dedicated console to request normal Ledger drain. Wait for the stopped confirmation and zero exit. If startup or a command fails, follow the same drain prompt if present. On any error, unexpected exit or missing confirmation, preserve the session, check the specific child and endpoints, and do not retry writes, delete data or issue a global stop.

The private session printed at startup contains synthetic keys, logs and retained requests. Do not share it. Nothing is automatically deleted. After confirmed shutdown you may remove just that new demo directory and the separate new stage after inspecting both paths. A subsequent demo always creates new state. No service installation, machine configuration or viewer setting outside the session is needed.
