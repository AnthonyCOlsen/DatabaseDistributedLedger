Set-StrictMode -Version Latest
function Check-Fact([bool]$ok){if(!$ok){throw 'HOLD'}}
# All inputs except the offered ticket come from the isolated witness.
# The key and witness state never enter the wrapper or the workflow environment.
function Get-StageTicket($key,$context,$part,$release,$previous,$facts){
 Check-Fact ($key -is [byte[]] -and $key.Length -eq 32 -and [Convert]::ToHexString($key) -cnotmatch '^0+$')
 Check-Fact ($part -is [string] -and $release -is [string] -and $part -cmatch '\A[BCD]\z' -and $release -cmatch '\A[a-f0-9]{32}\z' -and $release -cnotmatch '^0+$')
 foreach($v in $context,$previous,$facts){
  Check-Fact ($v -is [string] -and $v -cmatch '\A[A-F0-9]{64}\z' -and $v -cnotmatch '^0+$')
 }
 $msg="HOSTED02|$context|$part|$release|$previous|$facts"
 [Convert]::ToHexString([Security.Cryptography.HMACSHA256]::HashData($key,[Text.Encoding]::ASCII.GetBytes($msg)))
}
function Confirm-StageTicket($key,$context,$part,$release,$previous,$facts,$ticket){
 $expected=Get-StageTicket $key $context $part $release $previous $facts
 Check-Fact ($ticket -is [string] -and $ticket -cmatch '\A[A-F0-9]{64}\z')
 Check-Fact ([Security.Cryptography.CryptographicOperations]::FixedTimeEquals([Convert]::FromHexString($expected),[Convert]::FromHexString($ticket)))
}
function Confirm-Census($part,$outer,$first,$last,$roles,[bool]$causal=$false){
 $map=@{B='worker:0 helper:4 probe0:0 probe3:0 probe4:0';C='supervisor:0 owner:0 writer:0';D='supervisor:0 owner:0 writer:0 helper:0'}
 Check-Fact ($part -is [string] -and $part -cmatch '\A[BCD]\z' -and $outer -is [bool])
 $wanted=$map[$part].Split(' ')
 if($outer){$wanted=@('wrapper:0')+$wanted}
 Check-Fact ($roles -is [array] -and $roles.Count -eq $wanted.Count)
 $ids=@{}
 for($i=0;$i -lt $roles.Count;$i++){
  $r=$roles[$i]
  Check-Fact ($r -is [string] -and $r -cmatch '\A([a-z0-9]+:[04])\|([1-9][0-9]{0,9})\|([1-9][0-9]{0,18})\|(EOF_OUT\|EOF_ERR|SHARED_OUT\|SHARED_ERR|PRODUCT_OUT\|PRODUCT_REPORT)\|CLOSED\z')
  Check-Fact ($Matches[1] -ceq $wanted[$i] -and [uint64]$Matches[2] -le [uint32]::MaxValue -and [uint64]$Matches[3] -le [int64]::MaxValue -and !$ids.ContainsKey($Matches[2]))
  $shared=$wanted[$i] -cin 'worker:0','supervisor:0'
  Check-Fact (($Matches[4] -ceq 'SHARED_OUT|SHARED_ERR') -eq $shared)
  Check-Fact (($Matches[4] -ceq 'PRODUCT_OUT|PRODUCT_REPORT') -eq ($causal -and $part -ceq 'D' -and $wanted[$i] -ceq 'helper:0'))
  $ids.Add($Matches[2],1)
 }
 foreach($obs in $first,$last){Check-Fact ($obs -is [string] -and [string]::Equals($obs,"OK|48|$($wanted.Count)|0|0",[StringComparison]::Ordinal))}
}
function Confirm-CloseTrace($conn,$correlation,$generation,$events){
 Check-Fact ($conn -is [long] -and $conn -eq 1L -and [BitConverter]::IsLittleEndian)
 foreach($g in $correlation,$generation){Check-Fact ($g -is [guid] -and $g -ne [guid]::Empty)}
 $pair=[Convert]::ToHexString([byte[]]($correlation.ToByteArray($true)+$generation.ToByteArray($true)))
 $id=[Convert]::ToHexString([BitConverter]::GetBytes($conn))
 $release="5544444C4E41303112000000"+$id+('00'*8)+'20000000'+$pair
 $close="5544444C4E4130310A000000"+$id+('00'*8)+'380000005544444C434C5331'+$pair+'07000000'+('00'*12)
 $reply='5544444C4E523031'+('00'*12)+$id+('00'*28)+'434F4E4E454354494F4E5F434C4F534544'+('00'*63)
 $w=@('PINNED_ACK_50',$release,$close,'DISPOSED_AND_COPIED',$reply,('5544444C454E4431'+$pair),'RETIRE_51','EXIT_0','REPORT_EOF','CLOSED','SLOT_RELEASED','CURRENT')
 Check-Fact ($events -is [array] -and $events.Count -eq $w.Count)
 for($i=0;$i -lt $w.Count;$i++){Check-Fact ($events[$i] -is [string] -and [string]::Equals($events[$i],$w[$i],[StringComparison]::Ordinal))}
}
function Confirm-Cleanup($before,$after,$owned,$removed){
 Check-Fact ($before.Count -eq 8 -and $after.Count -eq 8 -and $owned.Count -eq 6 -and $removed.Count -eq 6)
 $seen=@{}
 foreach($k in 'root','registryParent','databaseParent','serviceParent','checkpointsParent','local','app','requests'){
  $v=$before[$k]
  Check-Fact ($v -is [string] -and $v -cmatch '\A(?![A-F0-9]{8}0{16})[A-F0-9]{40}\z' -and $v -cnotmatch '^0+$' -and $after[$k] -is [string] -and [string]::Equals($after[$k],$v,[StringComparison]::Ordinal) -and !$seen.ContainsKey($v.Substring(0,24)))
  $seen.Add($v.Substring(0,24),1)
 }
 foreach($k in 'registry','north','service','checkpoints','spool','reservation'){
  $v=$owned[$k]
  Check-Fact ($v -is [string] -and $v -cmatch '\A(?![A-F0-9]{8}0{16})[A-F0-9]{40}\z' -and $v -cnotmatch '^0+$' -and $removed[$k] -is [string] -and [string]::Equals($removed[$k],"ABSENT_BEFORE|OWNED|$v|ABSENT_AFTER",[StringComparison]::Ordinal) -and !$seen.ContainsKey($v.Substring(0,24)))
  $seen.Add($v.Substring(0,24),1)
 }
}
# Witness-private, single serialized consumer. A failed claim poisons this chain.
# Independent durable allocation outside the worker is a mandatory prior step.
function Take-Stage($state,$part,$release,$facts,$offered){
 Check-Fact ($state.busy -is [bool] -and !$state.busy)
 $state.busy=$true
 $i=$state.index
 Check-Fact ($i -in 0,1,2 -and $part -ceq @('B','C','D')[$i])
 Check-Fact ($state.releases.Count -eq 3 -and [string]::Equals($state.releases[$i],$release,[StringComparison]::Ordinal) -and ($state.releases|Sort-Object -Unique).Count -eq 3)
 Confirm-StageTicket $state.key $state.ctx $part $release $state.previous $facts $offered
 $state.previous=$offered;$state.index=$i+1
 $state.busy=$false
}
# Ordered observer QPC samples. Python-style unbounded products via BigInteger.
function Confirm-Span($hz,$ticks,$ms){
 Check-Fact ($hz -is [long] -and $hz -gt 0 -and $ms -is [int] -and $ms -gt 0)
 $prior=0L
 foreach($sample in $ticks){
  Check-Fact ($sample -is [long] -and $sample -ge $prior -and $sample -gt 0)
  $prior=$sample
 }
 Check-Fact (([bigint]$prior-$ticks[0])*1000 -lt [bigint]$hz*$ms)
}
function Confirm-Startup($part,$hz,$ticks){
 # arm, creator thread start, published suspended, joined, verified, resume, exit, closed
 Check-Fact ($part -is [string] -and $part -cmatch '\A[BCD]\z' -and $ticks.Count -eq 8)
 $limit=if($part -ceq 'B'){50000}else{210000}
 Confirm-Span $hz $ticks $limit
}
function Confirm-TypedWindow($hz,$ticks){
 # outer timer, typed authorization, typed checked, finish observed
 Check-Fact ($ticks.Count -eq 4 -and $ticks[0] -lt $ticks[1])
 Confirm-Span $hz $ticks 15000
}

# Receive distinct canonical inner and outer rows. Timeline is captured
# independently by the witness and keyed by exact process handle identity.
function Confirm-LinkedStage($part,$hz,$start,$inner,$outer,$samples,$timeline,$query,$grant,$binding){
 Confirm-Startup $part $hz $start
 Check-Fact ($samples -is [array] -and $samples.Count -eq 4)
 $causal=$part -ceq 'D' -and $null -ne $binding -and [string]::Equals($binding.profile,'D_BEHAVIORAL_V2',[StringComparison]::Ordinal)
 Confirm-Census $part $false $samples[0] $samples[1] $inner $causal
 Confirm-Census $part $true $samples[2] $samples[3] $outer $causal
 Check-Fact ($timeline -is [array] -and $timeline.Count -eq $outer.Count)
 for($j=0;$j -lt $outer.Count;$j++){
  $t=$timeline[$j]
  if($j){Check-Fact ([string]::Equals($inner[$j-1],$outer[$j],[StringComparison]::Ordinal))}
  Check-Fact ($t.row -is [string] -and [string]::Equals($t.row,$outer[$j],[StringComparison]::Ordinal))
  Check-Fact ($t.image -is [string] -and $t.image -cmatch '\A(?![A-F0-9]{8}0{16})[A-F0-9]{40}\z' -and $t.image -cnotmatch '^0+$' -and
    $t.pinned -is [string] -and [string]::Equals($t.image,$t.pinned,[StringComparison]::Ordinal))
  foreach($tick in $t.created,$t.exited,$t.closed){Check-Fact ($tick -is [long] -and $tick -gt 0)}
  Check-Fact ($t.created -lt $t.exited -and $t.exited -le $t.closed)
  if($j -eq 1 -or ($causal -and $j -eq 4)){
   Check-Fact ($null -eq $t.outEOF -and $null -eq $t.errEOF)
  }else{
   foreach($e in $t.outEOF,$t.errEOF){Check-Fact ($e -is [long] -and $t.created -lt $e -and $e -le $t.closed)}
  }
  if($j){
   $prior=$timeline[$j-1]
   Check-Fact ($prior.created -lt $t.created -and [long]($outer[$j-1].Split('|')[2]) -le [long]($outer[$j].Split('|')[2]))
   if($part -ceq 'B' -and $j -gt 2){ Check-Fact ($prior.closed -lt $t.created) }
   else{ Check-Fact ($t.closed -lt $prior.exited) }
  }
 }
 $wrap=$timeline[0]
 Check-Fact ($start[0] -lt $start[1] -and $start[1] -le $wrap.created -and $wrap.created -le $start[2] -and
   $start[5] -lt $timeline[1].created -and $wrap.exited -eq $start[6] -and $wrap.closed -le $start[7])
 $super=$timeline[1]
 # QPC time of final validated record, followed by actual EOF observation.
 # The wrapper shares both write handles with the managed worker.
 # jobRecord is the wrapper QPC immediately after successful JOB fflush.
 # jobReceived is the last buffered byte of the terminal clock trailer.
 foreach($v in $wrap.jobBegin,$wrap.jobRecord,$wrap.jobReceived){Check-Fact ($v -is [long])}
 Check-Fact ($super.closed -lt $wrap.jobBegin -and $wrap.jobBegin -le $wrap.jobRecord -and
    $wrap.jobRecord -lt $wrap.exited -and $wrap.jobRecord -le $wrap.jobReceived -and
    $wrap.jobReceived -lt $wrap.outEOF -and $wrap.jobRecord -lt $wrap.errEOF)
 if($part -cne 'B'){
  Confirm-Span $hz @($wrap.created,$wrap.exited) 200000
  Confirm-Span $hz @($super.created,$super.exited) 195000
  $owner=$timeline[2];$writer=$timeline[3]
  foreach($v in $owner.drained,$writer.finished,$super.finalRecord){Check-Fact ($v -is [long])}
  Check-Fact ($writer.created -lt $writer.finished -and $writer.finished -lt $writer.outEOF -and
     $writer.outEOF -le $writer.errEOF -and $writer.closed -lt $owner.drained -and
     $owner.drained -lt $owner.outEOF -and $owner.outEOF -le $owner.errEOF -and
     $owner.closed -lt $super.finalRecord -and $super.finalRecord -lt $super.exited)
 }
 if($part -ceq 'B'){
  foreach($j in 2..5){
   Check-Fact ($timeline[$j].closed -lt $timeline[1].exited)
   Confirm-Span $hz @($timeline[$j].created,$timeline[$j].closed) 15000
  }
  Confirm-Span $hz @($timeline[1].created,$timeline[1].closed) 45000
 }
 if($part -ceq 'D'){
  Confirm-TypedWindow $hz $query
  $child=$timeline[4]
  Check-Fact ($timeline[3].created -lt $query[0] -and $query[1] -lt $child.created -and
    $child.closed -lt $query[2] -and $query[2] -lt $query[3] -and $query[3] -lt $writer.finished -and $query[3] -lt $writer.exited)
  Check-Fact ($null -ne $binding)
  if([string]::Equals($binding.profile,'D_BEHAVIORAL_V2',[StringComparison]::Ordinal)){
   Confirm-BehavioralD $binding $grant $hz $timeline $query
   return
  }
  Require-ExactD $binding.profile 'FRAME_ATTESTATION'
  Check-Fact ($grant -is [hashtable] -and $grant.Count -eq 6)
  foreach($name in 'profile','conn','correlation','generation','events','times'){
   Check-Fact ([Array]::IndexOf([object[]]@($grant.Keys),$name) -ge 0)
  }
  Check-Fact ($grant.profile -is [string] -and [string]::Equals($grant.profile,'FRAME_ATTESTATION',[StringComparison]::Ordinal))
  Confirm-CloseTrace $grant.conn $grant.correlation $grant.generation $grant.events
  Check-Fact ($grant.times -is [array] -and $grant.times.Count -eq 12)
  $prev=$child.created
  foreach($n in $grant.times){Check-Fact ($n -is [long] -and $n -gt $prev);$prev=$n}
  Check-Fact ($grant.times[7] -eq $child.exited -and $grant.times[8] -eq $child.errEOF -and
   $grant.times[9] -eq $child.closed -and $child.outEOF -lt $grant.times[0] -and $prev -lt $query[2])
 }else{Check-Fact ($null -eq $query -and $null -eq $grant)}
}
function Confirm-PhysicalSet($pre,$post,$owned,$gone,$baseline,$observed){
 Confirm-Cleanup $pre $post $owned $gone
 foreach($pair in @(@($pre,$baseline),@($owned,$observed))){
  Check-Fact ($pair[0].Count -eq $pair[1].Count)
  foreach($k in $pair[0].Keys){
   Check-Fact ($pair[1][$k] -is [string] -and [string]::Equals($pair[0][$k],$pair[1][$k],[StringComparison]::Ordinal))
  }
 }
}

# Called after read-end retirement and before handing the original bytes to
# the strict stage transcript verifier. Preserve and sign the full raw capture.
function Read-JobTrailer([byte[]]$raw,$wrapper,$hz){
 Check-Fact ($raw.Length -gt 0 -and $raw.Length -le 8192 -and $hz -is [long] -and $hz -gt 0)
 $text=[Text.Encoding]::Latin1.GetString($raw)
 Check-Fact ($text -cmatch '\A([\s\S]*\r?\nJOB active=0 total=[345] limit_terminated=0 worker=0 clean=1\r?\n)JOB_CLOCK ([1-9][0-9]{0,18}) ([1-9][0-9]{0,18}) ([1-9][0-9]{0,18})\r?\n\z')
 $body=$Matches[1]
 Check-Fact (!$body.Contains('JOB_CLOCK') -and [long]$Matches[2] -eq $wrapper.jobBegin -and
  [long]$Matches[3] -eq $wrapper.jobRecord -and [long]$Matches[4] -eq $hz)
 return ,([Text.Encoding]::Latin1.GetBytes($body))
}

# Only bounded raw witness data; never infer JOB write time from read completion.
function Read-Inner08([byte[]]$raw,$samples){
 Check-Fact ($raw.Length -gt 0 -and $raw.Length -le 8192 -and $samples.Count -eq 4)
 $text=[Text.Encoding]::Latin1.GetString($raw)
 $m=[regex]::Match($text,'\A([\s\S]*?\n)INNER08 0 1 0 (48) (4) (0) (0)\r?\nINNER08 1 1 0 (48) (4) (0) (0)\r?\n(JOB active=[^\n]*\nJOB_CLOCK [^\n]*\n)\z')
 Check-Fact ($m.Success -and !$m.Groups[1].Value.Contains('INNER08'))
 for($i=0;$i -lt 2;$i++){
  $j=2+4*$i
  $actual='OK|'+($m.Groups[$j].Value)+'|'+($m.Groups[($j+1)].Value)+'|'+($m.Groups[($j+2)].Value)+'|'+($m.Groups[($j+3)].Value)
  Check-Fact ($samples[$i] -is [string] -and [string]::Equals($actual,$samples[$i],[StringComparison]::Ordinal))
 }
 return ,([Text.Encoding]::Latin1.GetBytes($m.Groups[1].Value+$m.Groups[10].Value))
}
function Confirm-BufferedStage($part,$hz,$start,$inner,$outer,$samples,$timeline,$query,$grant,
                              [byte[]]$raw,[byte[]]$err,$lastRead,$outEnd,$errEnd,$binding){
 Check-Fact ($null -ne $err -and $err.Length -eq 0)
 $wrapper=$timeline[0]
 Check-Fact ($lastRead -is [long] -and $outEnd -is [long] -and $errEnd -is [long] -and
    $lastRead -eq $wrapper.jobReceived -and $outEnd -eq $wrapper.outEOF -and $errEnd -eq $wrapper.errEOF)
 Confirm-LinkedStage $part $hz $start $inner $outer $samples $timeline $query $grant $binding
 if([string]::Equals($part,'D',[StringComparison]::Ordinal)){$raw=Read-Inner08 $raw $samples}
 $body=Read-JobTrailer $raw $wrapper $hz
 $line="JOB active=0 total=$($inner.Count) limit_terminated=0 worker=0 clean=1"
 Check-Fact ([Text.Encoding]::Latin1.GetString($body).TrimEnd([char]13,[char]10).EndsWith($line,[StringComparison]::Ordinal))
 # Only the original transcript for the mandatory stage-specific verifier.
 return ,$body
}

function Require-ExactD($v,$s){
 Check-Fact ($v -is [string] -and [string]::Equals($v,$s,[StringComparison]::Ordinal))
}
function D-Shape($record,$names){
 Check-Fact ($record -is [Collections.Specialized.OrderedDictionary] -and $record.Count -eq $names.Count)
 $i=0
 foreach($k in $record.Keys){Require-ExactD $k $names[$i];$i++}
}
function D-Hash($values){
 $stream=[IO.MemoryStream]::new()
 try{
  foreach($v in $values){
   Check-Fact ($v -is [string] -and $v -cmatch '\A[!-~]{1,4096}\z')
   $b=[Text.Encoding]::ASCII.GetBytes($v)
   $stream.Write([BitConverter]::GetBytes([int]$b.Length));$stream.Write($b)
  }
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream.ToArray()))
 }finally{$stream.Dispose()}
}
# Inputs are isolated witness state, never a worker report. No live adapter provisioned.
function Confirm-BehavioralD($binding,$evidence,$hz,$timeline,$query){
 D-Shape $binding @('profile','allocation','runBoot','previousC','north','pins','measured','records','cleanup','verified','samples')
 Require-ExactD $binding.profile 'D_BEHAVIORAL_V2'
 $names='role','before','after','call','callback','return','retirement','delivery','stale','cleanup'
 D-Shape $evidence (@('profile','bindingDigest')+@($names|ForEach-Object {$_+'Ref'}))
 Require-ExactD $evidence.profile $binding.profile
 $pins=$binding.pins
 D-Shape $pins @('typedSource','northSource','supervisorSource','typedOwner','supervisor','helper','runtimePolicyV2','runtimeObservation','fixtureInventory','package')
 Require-ExactD $pins.typedSource 'C59A3BCD35022FD3F32B318C42C1A47A01A2A8B3428F8A2B899B68CE7642C0F0'
 Require-ExactD $pins.northSource '9C642B0803BCCBC52D98B99E5A24D2EDC243FB83ED66FE85B59E6C1766DFAA85'
 Require-ExactD $pins.supervisorSource 'C4BAA7E49AB4AFCD642D6735098B5F26BC9365D9324A8004AFC70B82F4C56FD2'
 Require-ExactD $pins.runtimePolicyV2 'C38502B3B82F191BB66BADA5E6AC19CDF82A66BB62ACE3DF316AF8978C9971AB'
 Require-ExactD $pins.fixtureInventory '15607F7EAB0161B57ECE71D20A471437473E48F51FF316BB43C1C392250086D4'
 D-Shape $binding.measured @($pins.Keys)
 foreach($k in $pins.Keys){Require-ExactD $binding.measured[$k] $pins[$k]}
 $context=@($binding.allocation,$binding.runBoot,$binding.previousC,$binding.north)+@($pins.Values)
 foreach($v in $context){Check-Fact ($v -is [string] -and $v -cmatch '\A[A-F0-9]{64}\z' -and $v -cnotmatch '^0+$')}
 $digest=D-Hash (@($binding.profile)+$context)
 Require-ExactD $evidence.bindingDigest $digest
 $r=$binding.records
 D-Shape $r $names
 $child=$timeline[4]
 D-Shape $binding.verified $names
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 $prev=0L
 foreach($n in $names){
  $row=$r[$n]
  D-Shape $row @('tick','north','value','rawDigest')
  Check-Fact ($row.tick -is [long] -and $row.tick -gt 0 -and $row.rawDigest -is [string] -and $row.rawDigest -cmatch '\A[A-F0-9]{64}\z' -and $row.rawDigest -cnotmatch '^0+$')
  Check-Fact ($seen.Add($row.rawDigest))
  Require-ExactD $row.north $binding.north
  $ref=D-Hash @($digest,$n,[string]$row.tick,$row.north,$row.value,$row.rawDigest)
  Require-ExactD $evidence[$n+'Ref'] $ref
  # Independent resolver index produced from retained raw observations only.
  Require-ExactD $binding.verified[$n] $ref
 }
 # Authenticated normalized owner fields. The only physical close clock here is
 # for the external observation handle. Do not assign it to an internal stream.
 $s=$binding.samples
 D-Shape $s @('preCall','awaited','postCall','calls','occupied','released','finalSlots','guards')
 foreach($k in 'calls','occupied','released','finalSlots'){
  $expected=if($k -cin 'calls','occupied'){1}else{0}
  Check-Fact ($s[$k] -is [long] -and $s[$k] -eq $expected)
 }
 Require-ExactD $s.guards 'CURRENT|UNCANCELLED|CONSUMED|OLD_DENIED_BOTH|FRESH_ORIGINAL'
 Check-Fact ($null -eq $child.outEOF -and $null -eq $child.errEOF -and
    $child.exited -le $child.closed -and $child.closed -lt $query[2])
 foreach($t in @($timeline[3].created,$r.before.tick,$query[0],$query[1],$s.preCall,$r.call.tick,$child.created,$r.role.tick,$r.callback.tick,$child.exited,$s.awaited,$r.retirement.tick,$r.return.tick,$r.delivery.tick,$r.stale.tick,$s.postCall,$query[2],$query[3],$timeline[2].drained,$r.after.tick,$r.cleanup.tick)){
  Check-Fact ($t -is [long] -and $t -gt $prev);$prev=$t
 }
 Check-Fact ($r.cleanup.tick -gt $timeline[0].closed)
 Require-ExactD $r.role.value "$($child.row)|$($child.image)|$($timeline[2].row)|$($pins.helper)"
 foreach($side in 'before','after'){Require-ExactD $r[$side].value 'ORIGINAL|SIGNED_3|SCHEMA|ACK_COVERED|CHECKPOINT|GENERATION|ADMITTED_CUT|ROUTE_UNCHANGED'}
 foreach($n in 'call','callback','return'){
  $v=$r[$n].value
  Check-Fact ($v -is [string] -and $v -cmatch '\A[0-9A-F]+\z')
  if($n -ceq 'call'){$len=110;$want='D51AE1B45974C403E66DFB07593E77F6030B01DFA6AB37ED4B772EC94D425766'}
  else{$len=180;$want='3B91B51F790D894DE097A7082D8AD43A3021C39CDE2F90835E67047BA1A5CE13'}
  Check-Fact ($v.Length -eq $len)
  Require-ExactD ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Convert]::FromHexString($v)))) $want
 }
 $observed=D-Hash @($s.Values|ForEach-Object {[string]$_})
 Require-ExactD $r.retirement.value "EXIT0|PRODUCT_VALIDATED|SLOTS1_TO_0|$observed"
 Require-ExactD $r.delivery.value 'CALL1|MEMBER_CALLBACK1|RETURN1|CURRENT|CAN_RETURN|UNCANCELLED|CONSUMED'
 Require-ExactD $r.stale.value 'DETACHED|DISTINCT_ACTIVATION|COUNT1|OLD_MEMBER00|OLD_CAN_RETURN00|NO_SECOND_CALL'
 $c=$binding.cleanup
 D-Shape $c @('pre','post','owned','gone','baseline','observed')
 Confirm-PhysicalSet $c.pre $c.post $c.owned $c.gone $c.baseline $c.observed
 Require-ExactD $r.cleanup.value 'NORMAL|DRAINED|RETIRED'
}

# Invoke after common buffered checks, before ticket consumption. The immutable
# external context already commits to profile, package, allocation and releases.
function Get-BehavioralFacts($state,$baseFacts,$binding,$evidence,$hz,$timeline,$query){
 Check-Fact ($state.index -eq 2 -and !$state.busy)
 Require-ExactD $state.profile 'D_BEHAVIORAL_V2'
 Require-ExactD $binding.allocation $state.allocation
 Require-ExactD $binding.runBoot $state.runBoot
 Require-ExactD $binding.previousC $state.previous
 Require-ExactD $evidence.bindingDigest $state.boundD
 Check-Fact ($baseFacts -is [string] -and $baseFacts -cmatch '\A[A-F0-9]{64}\z' -and $baseFacts -cnotmatch '^0+$')
 Confirm-TypedWindow $hz $query
 Confirm-BehavioralD $binding $evidence $hz $timeline $query
 D-Hash (@('STAGE_D',$state.ctx,$state.releases[2],$baseFacts)+@($evidence.Values))
}
