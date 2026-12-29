# Witness only. Read the bounded, locked drained receipt with duplicate names
# disallowed before normalization. "original" comes from the retained selection,
# never from the owner document itself. No new grant or second clock here.
function Resolve-OwnerD($typed,$original,$records,$hz) {
 D-Shape $typed @('before','preCall','postCall','hz','observed')
 D-Shape $original @('target','activation','hostRun','feed','ordinal')
 $x=$typed.observed
 D-Shape $x ('profile target activation replacement hostRun feed ordinal input callbackBytes returnedBytes calls occupied released finalSlots call callback awaited retirement returned delivery stale guards'.Split(' '))
 Require-ExactD $x.profile 'D_BEHAVIORAL_V2'
 Check-Fact ($x.target -is [string] -and $x.target -cmatch '\A[a-f0-9]{64}\z' -and $x.target -cnotmatch '^0+$')
 foreach($k in 'target','activation','hostRun','feed'){Require-ExactD $x[$k] $original[$k]}
 foreach($k in 'activation','replacement','hostRun','feed'){
  Check-Fact ($x[$k] -is [string] -and $x[$k] -cmatch '\A[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -and [guid]$x[$k] -ne [guid]::Empty)
 }
 Check-Fact ($x.activation -cne $x.replacement -and $x.ordinal -is [long] -and $original.ordinal -is [long] -and
    $x.ordinal -gt 0 -and $original.ordinal -eq $x.ordinal -and $typed.hz -is [long] -and $typed.hz -eq $hz)
 Check-Fact ($typed.before -is [long] -and $typed.before -eq $records.before.tick)
 foreach($k in 'call','callback','retirement','return','delivery','stale'){
  $name=if($k -ceq 'return'){'returned'}else{$k}
  Check-Fact ($x[$name] -is [long] -and $x[$name] -eq $records[$k].tick)
 }
 Require-ExactD $x.input $records.call.value
 Require-ExactD $x.callbackBytes $records.callback.value
 Require-ExactD $x.returnedBytes $records.return.value
 # Confirm-BehavioralD checks these exact fields and their bound summary.
 [ordered]@{preCall=$typed.preCall;awaited=$x.awaited;postCall=$typed.postCall;calls=$x.calls;occupied=$x.occupied;released=$x.released;finalSlots=$x.finalSlots;guards=$x.guards}
}
