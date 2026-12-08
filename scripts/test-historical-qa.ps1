[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HistoricalCheckout,
    [Parameter(Mandatory)][string]$PythonExe,
    [Parameter(Mandatory)][ValidateSet('CodexSandboxPreflight', 'OrdinaryWindowsPowerShell')][string]$RunContext
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$approvedRevision = '6b8fbcb5e1380cc4367b2b8722e78aaee0e3b055'
$repo = (Resolve-Path -LiteralPath $HistoricalCheckout).ProviderPath
$revision = & git -C $repo rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $revision -ne $approvedRevision) {
    throw "Independent historical QA: NOT RUN. Use a separate checkout at $approvedRevision."
}
$prefix = & git -C $repo rev-parse --show-prefix
if ($LASTEXITCODE -ne 0 -or $prefix) {
    throw 'Independent historical QA: NOT RUN. Supply the historical checkout root.'
}
$changes = & git -C $repo status --porcelain
if ($LASTEXITCODE -ne 0 -or $changes) {
    throw 'Independent historical QA: NOT RUN. The historical checkout must be clean.'
}
$python = (Resolve-Path -LiteralPath $PythonExe).ProviderPath
if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Independent historical QA: NOT RUN. Supply an existing Python executable.'
}
$dotnet = (Get-Command dotnet -CommandType Application | Select-Object -First 1).Source
$engineName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' }
              elseif ($IsWindows) { 'pwsh.exe' }
              else { 'pwsh' }
$engine = Join-Path $PSHOME $engineName
$evidence = Join-Path $repo ('local/qa/historical-' + [guid]::NewGuid().ToString('N'))

Push-Location -LiteralPath $repo
try {
    & $engine -NoProfile -NonInteractive -File (Join-Path $repo 'scripts/build.ps1')
    $buildExit = $LASTEXITCODE
    if ($buildExit -ne 0) {
        Write-Output "Independent historical QA: NOT RUN. Historical build failed (exit $buildExit)."
        exit $buildExit
    }

    & $python -B (Join-Path $repo 'tests/IndependentQA/suites/run_current.py') --repo $repo `
        --candidate (Join-Path $repo 'artifacts/build/bin/ledgerctl/release/ledgerctl.dll') `
        --dotnet $dotnet --evidence $evidence --context $RunContext
    $qaExit = $LASTEXITCODE
    Write-Output "Independent historical QA evidence: $evidence (exit $qaExit)"
    exit $qaExit
} finally {
    Pop-Location
}
