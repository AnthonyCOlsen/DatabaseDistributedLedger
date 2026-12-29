# Called once by the custodian with the frozen, authenticated observation.
# No alternate query ticks, re-open by path, duplicate decoding or ticket.
function D03-Sha([byte[]]$b){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b))}
function D03-RoleDigest($b,$roleRef){
 D-Hash @('D03',$roleRef,(D03-Sha $b.selection),(D03-Sha $b.observed),(D03-Sha $b.header),(D03-Sha $b.locked))
}
function Join-D03($b,$plan,$hz,$start,$inner,$outer,$samples,$timeline,$grant,$binding,$buffer){
 D-Shape $b @('selection','observed','header','locked')
 D-Shape $plan @('release','profile','target','roleRef','retained','allocation','runBoot','previousC','north')
 foreach($keyName in 'allocation','runBoot','previousC','north'){Require-ExactD $binding[$keyName] $plan[$keyName]}
 Check-Fact ($plan.release -is [string] -and $plan.release -cmatch '\A[0-9a-f]{32}\z' -and $plan.release -cnotmatch '^0+$')
 Check-Fact ([BitConverter]::IsLittleEndian -and $hz -is [long] -and $hz -gt 0)
 foreach($k in $b.Keys){Check-Fact ($b[$k] -is [byte[]])}
 Check-Fact ($b.selection.Length -eq 88 -and $b.observed.Length -eq 88 -and $b.header.Length -eq 104 -and
    $b.locked.Length -gt 0 -and $b.locked.Length -le 262144 -and $buffer.raw -is [byte[]])
 Check-Fact ($plan.roleRef -is [string] -and $plan.roleRef -cmatch '\A[A-F0-9]{64}\z' -and $plan.roleRef -cnotmatch '^0+$')
 Require-ExactD $binding.records.role.rawDigest (D03-RoleDigest $b $plan.roleRef)
 $query=@(for($i=0;$i -lt 4;$i++){[BitConverter]::ToInt64($b.header,8*$i)})
 Check-Fact ([BitConverter]::ToInt64($b.header,32) -eq $hz -and [BitConverter]::ToInt64($b.header,40) -eq $b.locked.Length)
 $alive=[BitConverter]::ToInt64($b.header,80)
 $writer=$timeline[3].row.Split('|')
 Require-ExactD $writer[1] ([string][BitConverter]::ToInt64($b.header,88))
 Require-ExactD $writer[2] ([string][BitConverter]::ToInt64($b.header,96))
 $digest=D03-Sha $b.locked
 Require-ExactD ([Convert]::ToHexString($b.header,48,32)) $digest
 $lines=[Text.Encoding]::Latin1.GetString($buffer.raw) -split '\r?\n'
 $markers=@($lines|Where-Object {$_.StartsWith('DRAIN_DIGEST_',[StringComparison]::Ordinal)})
 Check-Fact ($markers.Count -eq 1)
 Require-ExactD $markers[0] ('DRAIN_DIGEST_'+$digest)
 $original=[ordered]@{
  target=[Convert]::ToHexString($b.selection,0,32).ToLowerInvariant()
  activation=[guid]::new([byte[]]$b.selection[32..47]).ToString('D')
  hostRun=[guid]::new([byte[]]$b.selection[48..63]).ToString('D')
  feed=[guid]::new([byte[]]$b.selection[64..79]).ToString('D')
  ordinal=[BitConverter]::ToInt64($b.selection,80)
 }
 Require-ExactD $original.target $plan.target
 $options=[Text.Json.JsonDocumentOptions]::new()
 $options.AllowDuplicateProperties=$false
 try{
 $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($b.locked),$options)
 try{
  $root=$doc.RootElement
  foreach($k in 'release','target','profile'){Require-ExactD $root.GetProperty($k).GetString() $plan[$k]}
  Check-Fact ($root.GetProperty('cleanShutdown').GetBoolean())
  function FieldsD03($node,[bool]$top){
   $out=[ordered]@{}
   foreach($field in $node.EnumerateObject()){
    Check-Fact (!$out.Contains($field.Name))
    if($top -and $field.Name -ceq 'observed'){$value=FieldsD03 $field.Value $false}
    elseif($field.Value.ValueKind -eq [Text.Json.JsonValueKind]::String){$value=$field.Value.GetString()}
    else{$value=$field.Value.GetInt64()}
    $out.Add($field.Name,$value)
   }
   $out
  }
  $slice=FieldsD03 ($root.GetProperty('typed')) $true
 }finally{$doc.Dispose()}
 }catch{throw 'HOLD'}
 $obs=@(for($i=0;$i -lt 11;$i++){[BitConverter]::ToInt64($b.observed,8*$i)})
 foreach($i in 0..7){Check-Fact ($obs[$i] -gt 0)}
 $h=$timeline[4]
 $id=$h.row.Split('|')
 $superId=$timeline[1].row.Split('|')
 $parent=$timeline[2].row.Split('|')
 foreach($i in 0,1){
  Require-ExactD $id[$i+1] ([string]$obs[$i])
  Require-ExactD $superId[$i+1] ([string]$obs[$i+9])
  Require-ExactD $parent[$i+1] ([string]$obs[$i+2])
 }
 Check-Fact ($plan.retained -is [long] -and $obs[5] -eq $plan.retained -and
   $obs[4] -eq $h.created -and $obs[5] -ge $binding.records.role.tick -and
   $obs[5] -lt $binding.records.callback.tick -and $obs[6] -eq $h.exited -and
   $obs[7] -eq $h.closed -and $obs[8] -eq 0)
 Check-Fact ($binding.Contains('samples') -and $null -eq $binding.samples)
 $joined=[ordered]@{}
 foreach($keyName in $binding.Keys){$joined[$keyName]=$binding[$keyName]}
 $joined.samples=Resolve-OwnerD $slice $original $binding.records $hz
 $projection=Read-ObserverTiming D $hz $start $inner $outer $samples $timeline $query $grant $joined $buffer $alive
 [ordered]@{linked=$projection;binding=$joined;query=$query}
}

# Coordinator only. state.previous is the verified C ticket. cHead is the
# confirmed C journal head. Both identities must survive into the D append.
function Resolve-D03Commit($state,$cHead,$release,$baseFacts,$grant,$hz,$timeline,$joined,$offered){
 Check-Fact ($cHead -is [string] -and $cHead -cmatch '\A[A-F0-9]{64}\z' -and $cHead -cnotmatch '^0+$')
 Require-ExactD $state.releases[2] $release
 $prior=$state.previous
 Check-Fact ($cHead -cne $prior -and $offered -cne $prior -and $offered -cne $cHead)
 $facts=Get-BehavioralFacts $state $baseFacts $joined.binding $grant $hz $timeline $joined.query
 Take-Stage $state D $release $facts $offered
 D-Hash @('D03',$state.ctx,$state.allocation,$state.runBoot,$release,$cHead,$prior,$facts,$offered)
}
# Timely local call on the retained stage proxy. The authenticated site supplies
# the single frozen capture and independent verification. No new journal or key.
function Submit-D05($link,$site,$state,$plan,$hz,$start,$inner,$outer,$timeline,$grant,$binding){
 $writing=$false
 try{
  $cHead=$link.CHead
  Require-ExactD $state.previous $plan.previousC
  Require-ExactD $state.allocation $plan.allocation
  Require-ExactD $state.runBoot $plan.runBoot
  Check-Fact ($state.index -eq 2 -and !$state.busy -and $plan.retained -is [long])
  $data=$link.Take($state.ctx,$state.previous,$state.allocation,$state.runBoot,$plan.retained,$plan.release)
  Check-Fact ($data -is [byte[][]] -and $data.Length -eq 9 -and $data[8] -is [byte[]] -and $data[8].Length -eq 0)
  $b=[ordered]@{selection=$data[0];observed=$data[1];header=$data[2];locked=$data[3]}
  $buffer=@{raw=$data[4];err=$data[8].Clone();lastRead=[BitConverter]::ToInt64($data[5],0)
            outEnd=[BitConverter]::ToInt64($data[6],0);errEnd=[BitConverter]::ToInt64($data[7],0)}
  # Extract the two original observations, never a pair synthesized from JOB.
  # Read-Inner08 in the original policy checks the full transcript and trailer.
  $text=[Text.Encoding]::Latin1.GetString($buffer.raw)
  $innerCalls=[regex]::Matches($text,'(?m)^INNER08 [01] 1 0 ([0-9]+ [0-9]+ [0-9]+ [0-9]+)\r?$')
  Check-Fact ($innerCalls.Count -eq 2)
  $samples=@(foreach($row in $innerCalls){'OK|'+$row.Groups[1].Value.Replace(' ','|')})
  $samples+=@($link.Outer())
  Assert-DStreams03 $link.Authority $timeline
  $joined=Join-D03 $b $plan $hz $start $inner $outer $samples $timeline $grant $binding $buffer
  $ticket=$site.CheckAndRetainD($joined,$cHead)
  Require-ExactD $state.previous $plan.previousC
  $value=Resolve-D03Commit $state $cHead $plan.release $ticket.baseFacts $grant $hz $timeline $joined $ticket.offered
  Check-Fact ($state.index -eq 3 -and !$state.busy)
  Require-ExactD $state.previous $ticket.offered
  $writing=$true
  $proposal=$link.CommitD($value,$ticket.offered)
  Check-Fact ($proposal -is [byte[]] -and $proposal.Length -eq 32)
  return ,$proposal
 }catch{
  if(!$writing){
   try{
    $first=$site.RetainFirstFailureD()
    Check-Fact ($first -is [byte[]] -and $first.Length -eq 32)
    $link.RetainFirst($first)
   }catch{$link.Uncertain();throw}
  }else{$link.Uncertain()}
  # BParent owns the sole adverse append. Once a write could have begun,
  # it vetoes progression and never reconstructs ACK from the journal.
  throw
 }
}

# The only trusted parent-side callback pair. Projection inputs are resolved
# on demand after the challenge, never pre-supplied fixture observations.
function New-D07Policy($site,$state){
 $submit=[Func[object,byte[]]]({
  param($link)
  try{
   $cut=$site.FreezeD07($link.Authority,$link.Prefix(),$link.CHead)
   $proposal=Submit-D05 $link $site $state $cut.plan $cut.hz $cut.start $cut.inner $cut.outer $cut.timeline $cut.grant $cut.binding
   Check-Fact ($proposal -is [byte[]] -and $proposal.Length -eq 32)
   return ,$proposal
  }catch{throw}
 }.GetNewClosure())
 $rejected=[Action[byte[]]]({
  param([byte[]]$head)
  $site.RetainRejectedHeadD($head)
 }.GetNewClosure())
 [pscustomobject]@{Submit=$submit;Rejected=$rejected}
}
