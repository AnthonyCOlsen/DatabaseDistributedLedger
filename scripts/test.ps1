[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' }
              elseif ($IsWindows) { 'pwsh.exe' }
              else { 'pwsh' }
$engine = Join-Path $PSHOME $engineName

try {
    & $engine -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'build.ps1') -Test
    $developerExit = $LASTEXITCODE
    if ($developerExit -eq 0) {
        Write-Output 'Developer build and regressions: PASS'
    } else {
        Write-Output "Developer build or regressions: FAILED (exit $developerExit)"
    }
} finally {
    Write-Output 'Independent historical QA: NOT RUN'
}
exit $developerExit
