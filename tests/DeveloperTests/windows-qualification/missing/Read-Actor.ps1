[CmdletBinding()]param([Parameter(Mandatory)][int]$Actor,[Parameter(Mandatory)][int]$ParentId)
$ErrorActionPreference='Stop'
try {
    if ($Actor -le 0 -or $ParentId -le 0 -or $env:UDDL_TEST_RELEASE -cne 'REVIEWED_LOCAL_SERVICE_ONCE') {throw 'scope'}
    $item=Get-Process -Id $Actor -ErrorAction Stop
    try {
        $stamp=$item.StartTime.ToUniversalTime().Ticks
        $exe=$item.MainModule.FileName
        $cim=Get-CimInstance Win32_Process -Filter ("ProcessId="+$Actor) -OperationTimeoutSec 5
        if ($item.HasExited -or $cim.ProcessId -ne $Actor -or $cim.ParentProcessId -ne $ParentId -or
            $cim.ExecutablePath -ine $exe -or $item.StartTime.ToUniversalTime().Ticks -ne $stamp) {throw 'actor'}
        # Only the observer's redirected private pipe. No console or uploaded output.
        [ordered]@{pid=$Actor;started=$stamp;exe=$exe;line=$cim.CommandLine}|ConvertTo-Json -Compress
    } finally { $item.Dispose() }
} catch {exit 1}
