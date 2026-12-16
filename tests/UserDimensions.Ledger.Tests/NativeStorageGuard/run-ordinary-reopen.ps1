#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SqliteExe,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string]$ExpectedSha256
)

$ErrorActionPreference = 'Stop'
if (![IO.Path]::IsPathFullyQualified($SqliteExe)) {
    throw 'Supply the absolute path from the ordinary SQLite build receipt.'
}
$exe = Get-Item -LiteralPath $SqliteExe
if ($exe.PSIsContainer -or $exe.Name -ine 'sqlite3.exe') {
    throw 'Expected sqlite3.exe.'
}
$hash = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash
if ($hash -ine $ExpectedSha256) { throw 'SQLite executable digest mismatch.' }

$batch = Join-Path ([IO.Path]::GetTempPath()) ("uddl-reopen-" + [guid]::NewGuid().ToString("N"))
# Refuse an existing evidence directory. Keep partial results on failure.
$null = New-Item -ItemType Directory -Path $batch -ErrorAction Stop
$db = Join-Path $batch 'ordinary-control.db'
$receipt = Join-Path $batch 'commands.jsonl'

function Invoke-Sqlite([string]$Stage, [string[]]$Argv) {
    $info = [Diagnostics.ProcessStartInfo]::new($exe.FullName)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $batch
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Argv) { $info.ArgumentList.Add($argument) }

    $command = [ordered]@{ stage = $Stage; exe = $exe.FullName; sha256 = $hash; argv = $Argv }
    $command | ConvertTo-Json -Compress | Add-Content -LiteralPath $receipt
    $process = [Diagnostics.Process]::Start($info)
    $result = [ordered]@{
        stage = $Stage; pid = $process.Id; timedOut = $false
        exitConfirmed = $false; nativeExit = $null; cleanupExit = $null
    }
    try {
        try {
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if ($process.WaitForExit(10000)) {
                $result.exitConfirmed = $true
                $result.nativeExit = $process.ExitCode
            } else {
                $result.timedOut = $true
            }
        } finally {
            try {
                if (!$result.exitConfirmed) {
                    # Use the original process handle and only terminate this CLI.
                    try { if (!$process.HasExited) { $process.Kill() } }
                    finally {
                        $result.exitConfirmed = $process.WaitForExit(3000)
                        if ($result.exitConfirmed) { $result.cleanupExit = $process.ExitCode }
                    }
                }
            } finally {
                $result | ConvertTo-Json -Compress | Add-Content -LiteralPath $receipt
            }
        }
        if (!$result.exitConfirmed) { throw "$Stage PID $($result.pid) termination unconfirmed." }
        if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 2000)) {
            throw "$Stage output capture incomplete. See commands.jsonl for process outcome."
        }
        [IO.File]::WriteAllText((Join-Path $batch "$Stage.stdout.txt"), $stdout.Result)
        [IO.File]::WriteAllText((Join-Path $batch "$Stage.stderr.txt"), $stderr.Result)
        if ($result.timedOut) { throw "$Stage timed out. Cleanup exit=$($result.cleanupExit)." }
        Write-Host "$Stage native exit=$($result.nativeExit)"
        if ($result.nativeExit -ne 0) { throw "$Stage failed. See $Stage.stderr.txt." }
    } finally {
        $process.Dispose()
    }
}

try {
    $common = @('-batch', '-bail', '-init', 'NUL', '-noheader', '-list')
    $writeSql = 'CREATE TABLE t(v); BEGIN; INSERT INTO t VALUES(7); COMMIT;'
    Invoke-Sqlite 'write' ($common + @($db, $writeSql))
    $readSql = "SELECT typeof(v) || '|' || quote(v) FROM t;"
    Invoke-Sqlite 'reopen' ($common + @('-readonly', $db, $readSql))
    $rows = @(Get-Content -LiteralPath (Join-Path $batch 'reopen.stdout.txt'))
    if ($rows.Count -ne 1 -or $rows[0] -cne 'integer|7') {
        throw "Expected exactly one integer|7 row. Observed $($rows.Count) output lines."
    }
    $verdict = "PASS matched row=$($rows[0])"
    $exitCode = 0
} catch {
    $verdict = "FAIL $($_.Exception.Message)"
    $exitCode = 1
}
Set-Content -LiteralPath (Join-Path $batch 'verdict.txt') -Value $verdict
Write-Output "$verdict | evidence=$batch"
exit $exitCode
