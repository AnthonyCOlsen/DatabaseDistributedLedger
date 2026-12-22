# Private prerequisite report only. No service control, privilege or storage changes.
# Run from an independently pinned source checkout. No parameters or alternate commands.
$ErrorActionPreference = 'Stop'
'INSTALLED HOLD CLIENT NOT_RUN SERVICE NOT_RUN'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { 'HOLD WINDOWS_X64_REQUIRED'; exit 1 }
"POWERSHELL_VERSION $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor).$($PSVersionTable.PSVersion.Patch)"
$slot = 'UNKNOWN'
try {
    $matchesFound = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='UDDLLedgerService'" -Property Name -OperationTimeoutSec 15)
    $slot = if ($matchesFound.Count -eq 0) { 'TRUE' } else { 'FALSE' }
} catch { $slot = 'UNKNOWN' }
"SERVICE_QUERY_NO_MATCH $slot"
$machine = $key = $null
$runtime = 'UNKNOWN'
try {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry32')
    $key = $machine.OpenSubKey('SOFTWARE\dotnet\Setup\InstalledVersions\x64', $false)
    $runtime = 'FALSE'
    if ($key -and $key.GetValueKind('InstallLocation') -eq 'String') {
        $location = $key.GetValue('InstallLocation')
        if ($location -notmatch '^[A-Za-z]:\\') { throw 'UNKNOWN_ROOT' }
        $count = 0
        foreach ($entry in @(@('host\fxr','hostfxr.dll'),@('shared\Microsoft.NETCore.App','coreclr.dll'))) {
            $items = @(Get-ChildItem -Directory -LiteralPath (Join-Path $location $entry[0]) | Where-Object {
                $_.Name -match '^10\.0\.\d+$' -and
                (Test-Path -LiteralPath (Join-Path $_.FullName $entry[1]) -PathType Leaf)
            })
            if ($items.Count) { $count++ }
        }
        if ($count -eq 2) { $runtime = 'TRUE' }
    }
} catch { $runtime = 'UNKNOWN' }
finally {
    if ($key) { $key.Dispose() }
    if ($machine) { $machine.Dispose() }
}
"REGISTERED_DOTNET_10_X64_CANDIDATES $runtime"
'IDENTITY UNKNOWN STORAGE UNKNOWN OWNERSHIP UNKNOWN COLLECTOR UNKNOWN'
try {
    $python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $report = @(& $python -I -B (Join-Path $PSScriptRoot 'openssl_verifier.py') --metadata 2>$null)
    $rc = $LASTEXITCODE
    foreach ($line in $report) {
        if ($rc -ne 0 -and $line -cmatch '\ATOOL_DIAGNOSTIC DISCOVERY RC_(?:NO_RESULT|ZERO|ONE|OTHER) OUT_(?:UNKNOWN|EMPTY|VERSION|VERIFIED|REJECTED|OTHER) ERR_(?:UNKNOWN|EMPTY|SIGNATURE|PROVIDER|CONFIG|OPEN|LOAD|WARNING|ERROR|OTHER)\z') {
            $line
        }
        if ($line -cmatch '^(?:PYTHON_VERSION \d+\.\d+\.\d+|OPENSSL_VERSION 3\.\d+\.\d+|HOLD (?:PYTHON_VERSION|TOOL_PATH|TOOL_ABSENT|TOOL_CHANGED|VERSION_UNCONFIRMED|TOOL_TIMEOUT|UNEXPECTED_TOOL_DIAGNOSTIC|VERIFIER_OR_SCRATCH_UNAVAILABLE)|PUBLIC_VECTOR NOT_RUN)$') {
            $line
        }
    }
    if ($rc -ne 0 -or !($report -cmatch '^OPENSSL_VERSION 3\.\d+\.\d+$') -or
        !($report -cmatch '^PYTHON_VERSION \d+\.\d+\.\d+$') -or
        $report -cnotcontains 'PUBLIC_VECTOR NOT_RUN') { throw 'TOOL_STATUS_UNKNOWN' }
} catch { 'HOLD TOOL_METADATA_INCOMPLETE'; exit 1 }
