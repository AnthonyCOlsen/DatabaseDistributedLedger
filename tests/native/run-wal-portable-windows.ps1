# Run from a Visual Studio x64 Native Tools PowerShell prompt.
# Requires a generated SQLite header/amalgamation in NativeBuildDirectory.
# Tests private components with fakes/disposable ordinary files only.
# This neither builds nor enables a registered Windows WAL runtime.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$NativeBuildDirectory
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$native = (Resolve-Path -LiteralPath $NativeBuildDirectory).Path
if (!(Test-Path -LiteralPath (Join-Path $native 'sqlite3.h') -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $native 'sqlite3.c') -PathType Leaf)) {
    throw 'Choose a generated SQLite build directory containing sqlite3.h and sqlite3.c.'
}
$null = Get-Command cl.exe -ErrorAction Stop
$component = Join-Path $root 'src/UserDimensions.Ledger/NativeInterop'
$out = Join-Path $root ('artifacts/wal-portable-windows-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $out
function Assert-Exit([string]$Description) {
    if ($LASTEXITCODE -ne 0) { throw "$Description failed (exit $LASTEXITCODE)." }
}
Push-Location -LiteralPath $out
try {
    & cl.exe /nologo /TC /W4 /WX "/I$native" "/I$component" /Fo:session.obj /Fe:session.exe (
        Join-Path $PSScriptRoot 'WalSessionSetupControls.c')
    Assert-Exit 'WAL session controls build'
    & (Join-Path $out 'session.exe')
    Assert-Exit 'WAL session controls'

    & cl.exe /nologo /TC /W4 /WX "/I$component" /Fo:file-facts.obj /Fe:file-facts.exe (
        Join-Path $PSScriptRoot 'WalWindowsFileFactsControls.c')
    Assert-Exit 'Windows file facts build'
    & (Join-Path $out 'file-facts.exe') (
        Join-Path $out 'fixture-main.tmp') (Join-Path $out 'fixture-wal.tmp') (Join-Path $out 'fixture-shm.tmp')
    Assert-Exit 'Windows file facts controls'
    foreach ($leaf in @('fixture-main.tmp','fixture-wal.tmp','fixture-shm.tmp')) {
        if (Test-Path -LiteralPath (Join-Path $out $leaf)) {
            throw "Disposable fixture still exists: $leaf"
        }
    }

    # Compile against the real generated amalgamation, but never link/call
    # this object. The existing Linux registered writer owns entry-point
    # admission; these compilation checks do not exercise that boundary.
    @'
#include "sqlite3.c"
#include "RegisteredWalPages.inc"
#include "RegisteredWalSession.inc"
#include "RegisteredWalWindowsPager.inc"
'@ | Set-Content -LiteralPath (Join-Path $out 'real-compile.c') -Encoding ascii
    & cl.exe /nologo /TC /c /DSQLITE_ENABLE_UDDL_STEP2A=1 /DSQLITE_ENABLE_UDDL_NATIVE=1 (
        "/I$native") ("/I$component") /Fo:real-compile.obj real-compile.c
    Assert-Exit 'Real amalgamation compile-only'
    Write-Host "Portable Windows WAL component controls: PASS"
    Write-Host "Build evidence: $out"
} finally {
    Pop-Location
}
