# Private pipe to runner.py only. No machine inventory or public telemetry.
[CmdletBinding()]param([Parameter(Mandatory)][int]$Actor,[Parameter(Mandatory)][string]$Expected,
    [Parameter(Mandatory)][string]$Ledger)
$ErrorActionPreference='Stop'
try {
    if ($env:UDDL_TEST_RELEASE -cne 'REVIEWED_LOCAL_SERVICE_ONCE' -or $Actor -le 0) {throw 'scope'}
    $p=Get-Process -Id $Actor -ErrorAction Stop
    $stamp=$p.StartTime.ToUniversalTime().Ticks
    if ($p.HasExited -or $p.MainModule.FileName -ine $Expected) {throw 'incarnation'}
    $modules=@($p.Modules | ForEach-Object FileName)
    # Native modules are distinct from the CLR's managed assembly list.
    $probe=Join-Path $env:RUNNER_TEMP 'snapshot-compile\ClrRundown.exe'
    $pin=$env:RUNDOWN_PIN
    if (!$pin -or (Get-FileHash $probe).Hash -cne $pin -or
        [IO.Path]::GetFileName($Ledger) -cne 'UserDimensions.Ledger.dll') {throw 'collector pin'}
    $verdict=@(& $probe $Actor $Ledger 2>&1)
    if ($LASTEXITCODE -ne 0 -or $verdict.Count -ne 1 -or $verdict[0] -cne 'CLR_LEDGER_MATCH' -or
        (Get-FileHash $probe).Hash -cne $pin) {throw 'managed evidence'}
    $again=Get-Process -Id $Actor -ErrorAction Stop
    if ($p.HasExited -or $stamp -ne $again.StartTime.ToUniversalTime().Ticks -or
        $again.MainModule.FileName -ine $Expected) {throw 'lost process'}
    [ordered]@{pid=$Actor;started=$stamp;modules=$modules;clr=$verdict[0];ledger=$Ledger}|ConvertTo-Json -Compress
} catch {exit 1}
