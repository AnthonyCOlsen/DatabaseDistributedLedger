# Static controls against an existing isolated build. No execution or modification of the payload.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
$verify = Join-Path $PSScriptRoot '../../build/Test-DashboardPayload.ps1'
$receipt = Get-Content -LiteralPath "$Stage/host-manifest.json" -Raw
function Assert-Rejected([scriptblock]$Change, [string]$Expected) {
    $sample = $receipt | ConvertFrom-Json -AsHashtable
    & $Change $sample
    try { & $verify -Directory "$Stage/out" -Receipt $sample }
    catch {
        if ($_.Exception.Message -cne $Expected) { throw }
        Write-Output "PASS rejected $Expected"
        return
    }
    throw "Accepted invalid receipt ($Expected)"
}
& $verify -Directory "$Stage/out" -Receipt ($receipt | ConvertFrom-Json -AsHashtable)
Assert-Rejected { param($s) $s.rid = 'linux-x64' } 'Unsupported receipt'
Assert-Rejected { param($s) $s.version = '10.0.14' } 'Unsupported receipt'
Assert-Rejected { param($s) $s.files.Remove('hostfxr.dll') } 'Inventory count'
Assert-Rejected { param($s) $s.files['unexpected.dll'] = '00' } 'Inventory count'
Assert-Rejected { param($s) $s.files['UDDL.DashboardHost.exe'] = '00' } 'Payload mismatch'
Assert-Rejected { param($s) $s.runtimeFiles['coreclr.dll'] = '00' } 'Runtime asset mismatch'
Assert-Rejected { param($s) $s.runtimeFiles.Remove('Microsoft.AspNetCore.Server.Kestrel.Core.dll') } 'Runtime asset mismatch'
if (($receipt | ConvertFrom-Json -AsHashtable).Contains('companions')) {
    Assert-Rejected { param($s) $s.Remove('companions') } 'Inventory count'
    Assert-Rejected { param($s) $s.companions.Remove('embedded/nethost.dll') } 'Invalid companion inventory'
    Assert-Rejected { param($s) $s.companions['embedded/sqlite3.dll'] = '00' } 'Companion mismatch'
    Assert-Rejected { param($s) $s.companions['telemetry/uddl_telemetry_sqlite3.dll'] = '00' } 'Companion mismatch'
}
