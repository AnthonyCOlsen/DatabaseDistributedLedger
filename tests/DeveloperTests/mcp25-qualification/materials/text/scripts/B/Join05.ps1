# Trusted coordinator only. Call once with the independently decoded original
# HQ and runtime records. No normalizing or constructing missing observations.
function Join-Buffered05($facts,[byte[]]$packet,[byte[]]$timing) {
 Check-Fact ($timing.Length -eq 168 -and $facts.timeline.Count -eq 6)
 $startup=@(for($i=0;$i -lt 8;$i++){[BitConverter]::ToInt64($timing,8*$i)})
 # Keep the frozen original layout. Validate any already decoded boundary,
 # never fill it from the IOCP notification time or replace a conflict.
 Check-Fact ($facts.start.Count -eq 8 -and $facts.samples.Count -eq 4)
 for($i=0;$i -lt 8;$i++){Check-Fact ($facts.start[$i] -is [long] -and $facts.start[$i] -eq $startup[$i])}
 for($i=0;$i -lt 6;$i++){
  $end=if($i){[BitConverter]::ToInt64($timing,64+8*($i-1))}else{$startup[6]}
  $closed=if($i){[BitConverter]::ToInt64($timing,104+8*($i-1))}else{$startup[7]}
  Check-Fact ($facts.timeline[$i].exited -is [long] -and $facts.timeline[$i].closed -is [long] -and $facts.timeline[$i].exited -eq $end -and $facts.timeline[$i].closed -eq $closed)
 }
 foreach($i in 0,1){
  $offset=144+12*$i
  $word=[BitConverter]::ToUInt32($timing,$offset)
  Check-Fact (($word -shr 24) -eq 1)
  $len=($word -shr 8) -band 65535
  $total=$word -band 255
  $active=[BitConverter]::ToUInt32($timing,$offset+4)
  $terminated=[BitConverter]::ToUInt32($timing,$offset+8)
  Require-ExactD $facts.samples[$i] "OK|$len|$total|$active|$terminated"
 }
 Check-Fact ($packet.Length -gt 24 -and $packet.Length -le 8216)
 Check-Fact ($facts.raw -is [byte[]] -and $facts.err -is [byte[]])
 Check-Fact ($facts.raw.Length -eq $packet.Length-24)
 Require-ExactD ([Convert]::ToHexString($facts.raw)) ([Convert]::ToHexString($packet,24,$packet.Length-24))
 foreach($pair in @(@('lastRead',0),@('outEnd',8),@('errEnd',16))){
  $value=$facts[$pair[0]]
  Check-Fact ($value -is [long] -and $value -gt 0 -and $value -eq [BitConverter]::ToInt64($packet,$pair[1]))
 }
 Read-BufferedB $facts.hz $facts.start $facts.inner $facts.outer $facts.samples $facts.timeline $facts.raw $facts.err $facts.lastRead $facts.outEnd $facts.errEnd $facts.plan $facts.observations
}
