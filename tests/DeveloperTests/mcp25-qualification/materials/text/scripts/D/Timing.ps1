# Called inside the independent verifier using the same frozen, authenticated facts.
function Read-ObserverTiming($part,$hz,$start,$inner,$outer,$samples,$timeline,$query,$grant,$binding,$buffer=$null,$writerAlive=$null){
 if($part -ceq 'D'){Require-ExactD $binding.profile 'D_BEHAVIORAL_V2'}
 if($part -ceq 'D'){
  Check-Fact ($buffer.raw -is [byte[]] -and $buffer.err -is [byte[]])
  $body=Confirm-BufferedStage D $hz $start $inner $outer $samples $timeline $query $grant $buffer.raw $buffer.err $buffer.lastRead $buffer.outEnd $buffer.errEnd $binding
  Check-Fact ($body.Length -gt 0)
 }else{Confirm-LinkedStage $part $hz $start $inner $outer $samples $timeline $query $grant $binding}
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
  foreach($k in "preCall","awaited","postCall"){$d[$k]=$binding.samples[$k]}
  $d.closed=$timeline[4].closed
  Check-Fact ($writerAlive -is [long] -and $query[3] -lt $writerAlive -and $writerAlive -lt $timeline[3].finished)
  Confirm-Span $hz @($query[0],$writerAlive) 15000
  $d.writerAlive=$writerAlive
  $d.writerFinished=$timeline[3].finished
  $d.drained=$timeline[2].drained
  $d.wrapperClosed=$timeline[0].closed
 }
 @{roles=$roles;ticks=$d;arm=$start[0];creator=$start[1]}
}
