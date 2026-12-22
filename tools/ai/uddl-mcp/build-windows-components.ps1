#Requires -Version 7.0
# Build/test only. No runtime helper, service, configured database, or installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputRoot,
    [Parameter(Mandatory)][string]$SqliteInclude,
    [Parameter(Mandatory)][string]$NugetCache,
    [Parameter(Mandatory)][string]$PythonExe
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'Run in the Windows x64 Visual Studio developer PowerShell.'
}
foreach ($path in @($OutputRoot,$SqliteInclude,$NugetCache,$PythonExe)) {
    if (![IO.Path]::IsPathFullyQualified($path)) { throw 'Supply absolute local paths.' }
}
if ((Test-Path -LiteralPath $OutputRoot) -or
    !(Test-Path -LiteralPath (Join-Path $SqliteInclude 'sqlite3.h') -PathType Leaf) -or
    !(Test-Path -LiteralPath $NugetCache -PathType Container) -or
    !(Test-Path -LiteralPath $PythonExe -PathType Leaf)) { throw 'Expected fresh output and existing offline inputs.' }
$cl = (Get-Command cl.exe -CommandType Application).Source
$dotnet = (Get-Command dotnet.exe -CommandType Application).Source
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:NUGET_PACKAGES = $NugetCache
$bin = Join-Path $OutputRoot 'offline-managed'
$exe = Join-Path $OutputRoot 'diagnostics.exe'
New-Item -ItemType Directory -Path $OutputRoot | Out-Null
# Resolve the SDK under the repository global.json even for external output roots.
Push-Location -LiteralPath $PSScriptRoot
try {
    $project = Join-Path $PSScriptRoot 'Uddl.Mcp.csproj'
    & $dotnet restore $project --locked-mode --source $NugetCache -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw 'Offline locked restore failed.' }
    & $dotnet build $project -c Release --no-restore --disable-build-servers --output $bin
    if ($LASTEXITCODE -ne 0) { throw 'Managed build failed.' }
    Set-Location -LiteralPath $OutputRoot
    & $cl /nologo /TC /std:c11 /W4 /WX "/I$SqliteInclude" (Join-Path $PSScriptRoot 'tests/diagnostics.c') "/Fe$exe"
    if ($LASTEXITCODE -ne 0) { throw 'Native diagnostics build failed.' }
    & $exe
    if ($LASTEXITCODE -ne 0) { throw "Native diagnostics failed at line $LASTEXITCODE." }
    & $PythonExe -IB (Join-Path $PSScriptRoot 'tests/stdio.py') offline (Join-Path $bin 'Uddl.Mcp.dll')
    if ($LASTEXITCODE -ne 0) { throw 'Offline MCP stdio test failed.' }
    $names = @('diagnostics.exe','offline-managed/Uddl.Mcp.dll')
    $names | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath (Join-Path $OutputRoot $_)).Hash
        "$hash  $_"
    } | Set-Content -LiteralPath (Join-Path $OutputRoot 'component-sha256.txt') -Encoding ascii
    'PASS Windows build-only MCP components (no query runtime or database).'
}
finally {
    Pop-Location
}
