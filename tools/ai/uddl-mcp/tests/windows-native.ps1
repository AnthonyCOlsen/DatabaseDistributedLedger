#Requires -Version 7.0
# Standalone native checks. Never use a real package pin or load a module.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SqliteInclude,
    [Parameter(Mandatory)][string]$OutputRoot,
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'Run in the Windows x64 Visual Studio developer PowerShell.'
}
if (![IO.Path]::IsPathFullyQualified($OutputRoot) -or
    ![IO.Path]::IsPathFullyQualified($SqliteInclude) -or
    (Test-Path -LiteralPath $OutputRoot) -or
    !(Test-Path -LiteralPath (Join-Path $SqliteInclude 'sqlite3.h') -PathType Leaf)) {
    throw 'Expected fresh output and existing SQLite header in absolute paths.'
}
$cl = (Get-Command cl.exe -CommandType Application).Source
$source = Split-Path -Parent $PSScriptRoot
if (Test-Path -LiteralPath (Join-Path $source 'package_pin.h')) {
    throw 'Unexpected local package pin.'
}
New-Item -ItemType Directory -Path $OutputRoot | Out-Null
Push-Location -LiteralPath $OutputRoot
try {
    @(
        'static const BYTE expectedLibrarySha256[32] = {0};'
        'static const LONGLONG expectedLibraryBytes = -1;'
    ) | Set-Content -LiteralPath 'package_pin.h' -Encoding ascii
    $flags = @('/nologo','/TC','/std:c11','/W4','/WX',"/I$OutputRoot","/I$SqliteInclude")
    & $cl @flags (Join-Path $PSScriptRoot 'diagnostics.c') /Fediagnostics.exe
    if ($LASTEXITCODE -ne 0) { throw 'Native diagnostics build failed.' }
    & $cl @flags (Join-Path $source 'win_package.c') /Feclosed-gate.exe /link bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw 'Native package build failed.' }
    if ($BuildOnly) {
        'Built Windows x64 native diagnostics and test package. No runtime checks performed.'
        return
    }
    & ./diagnostics.exe
    if ($LASTEXITCODE -ne 0) { throw "Native diagnostics failed at line $LASTEXITCODE." }
    & ./closed-gate.exe
    if ($LASTEXITCODE -ne 4) { throw 'Expected unavailable package.' }
    'PASS Windows x64 package entry returned UNAVAILABLE with no arguments.'
}
finally {
    Pop-Location
}
