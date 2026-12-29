# Custodian only. All arguments from the same authenticated, frozen stage.
function Read-BufferedB($hz,$start,$inner,$outer,$samples,$timeline,[byte[]]$raw,[byte[]]$err,
                        $lastRead,$outEnd,$errEnd,$plan,$observations){
 $part='B'
 $body=Confirm-BufferedStage B $hz $start $inner $outer $samples $timeline $null $null $raw $err $lastRead $outEnd $errEnd $null
 Check-Fact ($observations.Count -eq 4)
 foreach($i in 0,1,2,3){
  $j=@(1,3,4,5)[$i]
  Require-ExactD $observations[$i].row $outer[$j]
  Confirm-RPObservation $plan $observations[$i] ($i -eq 0)
 }
 $ids=@($outer|ForEach-Object {$_.Split('|')[1]})
 $lines=@("WORKER_OWNED pid=$($ids[1]) atomic=1 member=1 sole=1 suspended=1",
          'LAUNCH_BEGIN',"LAUNCH_OWNED pid=$($ids[2])",'LAUNCH_FOUR_ENDS_AND_PINS',
          'LAUNCH_EXIT_4_EOF','LAUNCH_CLOSED_16')
 foreach($i in 0,1,2){
  $mode=@(0,3,4)[$i]
  $lines+="ROLE_OWNED mode=$mode pid=$($ids[3+$i])"
  $lines+="ROLE_VERIFIED mode=$mode cached=1 closed=3"
 }
 $lines+='PROOF_COMPLETE'
 $lines+='JOB active=0 total=5 limit_terminated=0 worker=0 clean=1'
 Require-ExactD ([Text.Encoding]::Latin1.GetString($body).Replace("`r`n","`n")) (($lines -join "`n")+"`n")
 # Exact Observer03 projection suffix, already validated once by Confirm-BufferedStage.
 $roles=for($i=0;$i -lt $timeline.Count;$i++){
  $t=$timeline[$i]
  $id=$t.row.Split('|')
  $stdout=if($i -eq 1){$timeline[0].outEOF}else{$t.outEOF}
  ,@($id[0].Split(':')[0],[long]$id[1],[long]$id[2],$t.created,$t.exited,$stdout)
 }
 $d=@{}
 if($part -ceq 'D'){
  foreach($k in $binding.records.Keys){$d[$k]=$binding.records[$k].tick}
  $d.armed,$d.authorized,$d.checked,$d.allowFinish=$query
  $d.stderrEOF=$timeline[4].errEOF
  $d.closed=$timeline[4].closed
  $d.writerFinished=$timeline[3].finished
  $d.drained=$timeline[2].drained
  $d.wrapperClosed=$timeline[0].closed
 }
 @{roles=$roles;ticks=$d;arm=$start[0];creator=$start[1]}
}
