# Load only inside the already authorized, separately supervised coordinator.
# Policy.ps1 is RP03's installed-runtime policy. overlay\policy.ps1 is a
# separate lower-case fixture dependency and must not overwrite Policy.ps1.
function Assert-Registered03($authority,[string]$stage) {
    $fresh=Get-RPInstalled
    $authority.MatchRegistered($fresh)
    $rows=$authority.ActualRows()
    Check-Fact ($stage -cin 'B','D' -and $rows.Length -eq 4)
    for($i=0;$i -lt 4;$i++){
        Confirm-RPObservation $fresh $rows[$i] ($i -eq 0 -or ($stage -ceq 'D' -and $i -eq 1))
    }
}
function Read-Buffered03($authority,$original,[byte[]]$packet,[byte[]]$timing) {
    Assert-Registered03 $authority B
    $r=Join-Buffered05 $original $packet $timing
    Check-Fact ($r -is [Collections.IDictionary] -and $r.roles.Count -eq 6)
    # Strip only the PowerShell wrappers, never coerce observed types.
    $r.roles=[object[]]@($r.roles|ForEach-Object { ,([object[]]@($_|ForEach-Object {$_.PSObject.BaseObject})) })
    $r
}
function Assert-DStreams03($authority,$timeline){
    Assert-Registered03 $authority D
    Check-Fact ($timeline.Count -eq 5)
    foreach($i in 2,3){
        $times=$authority.Ends03($i)
        $row=$timeline[$i]
        Check-Fact ($times.Length -eq 4 -and $row.outEOF -is [long] -and $row.errEOF -is [long] -and
            $row.outEOF -eq $times[0] -and $row.errEOF -eq $times[1] -and
            $row.exited -eq $times[2] -and $row.closed -eq $times[3])
    }
}
