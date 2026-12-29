# Imported only into the independent coordinator's private runspace.
# Reuse installed/Policy.ps1, D/policy.ps1 and the original D07 join.
function One-Frame05($rows,$kind,$role) {
 $a=@($rows | Where-Object {$_.Kind.ToString() -ceq $kind -and $_.Role -eq $role})
 Check-Fact ($a.Count -eq 1)
 $a[0]
}
function Numbers05([byte[]]$bytes,[int]$count){
 Check-Fact ([BitConverter]::IsLittleEndian -and $bytes.Length -eq 8*$count)
 for($k=0;$k -lt $count;$k++){[BitConverter]::ToInt64($bytes,8*$k)}
}
function Line05([string[]]$lines,[string]$label,[int]$count){
 $a=@($lines|Where-Object {$_.StartsWith($label,[StringComparison]::Ordinal)})
 Check-Fact ($a.Count -eq 1)
 $v=$a[0].Split(' ')
 Check-Fact ($v.Length -eq 1+$count -and $v[0] -ceq $label)
 for($k=1;$k -le $count;$k++){
  Check-Fact ($v[$k] -cmatch '\A[1-9][0-9]{0,18}\z')
  [long]$v[$k]
 }
}
function Read-Cut05($part,$rows,$roles,$ends,$obs){
 $isD=$part -ceq 'D'
 Check-Fact (($isD -and $roles.Count -eq 5) -or ($part -ceq 'C' -and $roles.Count -eq 4))
 $hz=[Diagnostics.Stopwatch]::Frequency
 $clock=One-Frame05 $rows Offered 6
 $start=[long[]]@(Numbers05 $clock.Data.ToArray() 8)
 $buffers=@($rows|Where-Object {$_.Kind.ToString() -ceq 'Buffered'})
 Check-Fact ($buffers.Count -eq 1)
 $packet=$buffers[0].Data.ToArray()
 Check-Fact ($packet.Length -gt 24 -and $packet.Length -le 8216)
 $ticks=@(Numbers05 ([byte[]]$packet[0..23]) 3)
 $raw=[byte[]]$packet[24..($packet.Length-1)]
 $text=[Text.Encoding]::Latin1.GetString($raw)
 $lines=$text -split '\r?\n'
 $cut=@(Line05 $lines CUT05 5)
 $worker=@(Line05 $lines WORKER05 3)
 $job=@(Line05 $lines JOB_CLOCK 3)
 $sig=@($lines|Where-Object {$_.StartsWith('DRAIN_DIGEST_',[StringComparison]::Ordinal)})
 Check-Fact ($sig.Count -eq 1 -and $sig[0] -cmatch '\ADRAIN_DIGEST_[A-F0-9]{64}\z')
 Check-Fact ($cut[4] -eq $hz -and $job[2] -eq $hz -and $worker[0] -eq $roles[1].pid -and
   $cut[1] -lt $cut[2] -and $cut[2] -lt $cut[3] -and $cut[3] -lt $worker[1] -and
   $worker[1] -le $worker[2] -and $worker[2] -lt $job[0] -and $start[7] -le $clock.Observed -and
   $ticks[1] -le $buffers[0].Observed -and $ticks[2] -le $buffers[0].Observed)
 if(!$isD){
  $e=@(Line05 $lines ENDS05 12)
  $ends=@{}
  foreach($i in 2,3){
   $k=6*($i-2)
   Check-Fact ($e[$k] -eq $roles[$i].pid -and $e[$k+1] -eq $roles[$i].birth)
   $ends[$i]=$e[($k+2)..($k+5)]
   Check-Fact ($roles[$i].saved -lt $e[$k+2] -and $e[$k+2] -le $e[$k+3] -and
     $e[$k+3] -le $e[$k+4] -and $e[$k+4] -le $e[$k+5])
  }
 }
 $names='wrapper','supervisor','owner','writer','helper'
 $timeline=@(for($i=0;$i -lt $roles.Count;$i++){
  $r=$roles[$i]
  $stream=switch($i){1{'SHARED_OUT|SHARED_ERR'}4{'PRODUCT_OUT|PRODUCT_REPORT'}default{'EOF_OUT|EOF_ERR'}}
  $t=[ordered]@{row=("$($names[$i]):0|$($r.pid)|$($r.birth)|$stream|CLOSED");image=$r.image;pinned=$r.pinned
   created=$r.created;outEOF=$null;errEOF=$null;exited=$null;closed=$null}
  switch($i){
   0{$t.jobBegin=$job[0];$t.jobRecord=$job[1];$t.jobReceived=$ticks[0];$t.outEOF=$ticks[1];$t.errEOF=$ticks[2]
     $t.exited=$start[6];$t.closed=$start[7]}
   1{$t.finalRecord=$cut[3];$t.exited=$worker[1];$t.closed=$worker[2]}
   2{$t.drained=$cut[1];$t.outEOF,$t.errEOF,$t.exited,$t.closed=$ends[2]}
   3{$t.finished=$cut[0];$t.outEOF,$t.errEOF,$t.exited,$t.closed=$ends[3]}
   4{$t.exited=$obs[6];$t.closed=$obs[7]}
  }
  Check-Fact ($r.saved -ge $r.created -and $r.saved -lt $t.exited)
  $t
 })
 $outer=@($timeline|ForEach-Object {$_.row})
 $mac=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
 try{
  foreach($r in $rows){$mac.AppendData([Convert]::FromHexString($r.Mac))}
  $prefix=[Convert]::ToHexString($mac.GetHashAndReset())
 }finally{$mac.Dispose()}
 [ordered]@{hz=$hz;start=$start;inner=$outer[1..($outer.Count-1)];outer=$outer;timeline=$timeline
  after=$cut[2];raw=$raw;prefix=$prefix;drain=$sig[0].Substring(13);last=$ticks[0];outEnd=$ticks[1];errEnd=$ticks[2]}
}

function Measure-Gone05($self,$cut){
 # Only consumes the independent cleanup auditor's *completed* evidence.
 # Never perform removal or open the product database from the policy.
 $report=& $self.audit $self.stage $self.release $self.head $cut.drain $cut.prefix
 D-Shape $report @('stage','release','head','drain','prefix','north','cleanup','completed','receipt')
 foreach($key in 'stage','release','head','north'){Require-ExactD $report[$key] $self[$key]}
 Require-ExactD $report.drain $cut.drain
 Require-ExactD $report.prefix $cut.prefix
 $cl=$report.cleanup
 D-Shape $cl @('pre','post','owned','gone','baseline','observed')
 Confirm-PhysicalSet $cl.pre $cl.post $cl.owned $cl.gone $cl.baseline $cl.observed
 Check-Fact ($report.completed -is [long] -and $cut.timeline[0].closed -lt $report.completed -and
  $report.completed -le [Diagnostics.Stopwatch]::GetTimestamp() -and $report.receipt -is [byte[]] -and
  $report.receipt.Length -gt 0 -and $report.receipt.Length -le 65536)
 $values=@('CLEANUP05',$report.stage,$report.release,$report.head,$report.drain,$report.prefix,$report.north,
  [string]$report.completed,(D03-Sha $report.receipt))
 foreach($key in $cl.Keys){foreach($id in @($cl[$key].Keys|Sort-Object -CaseSensitive)){$values+=@($key,$id,$cl[$key][$id])}}
 $self.physical=$report
 $self.cleanupRef=D-Hash $values
}
function Freeze-D05($self,$authority,$rows,$head){
 Check-Fact (!$self.used -and [object]::ReferenceEquals($authority,$self.original))
 $self.used=$true
 $s=$self.state
 Require-ExactD $head $self.head
 Require-ExactD $s.previous $self.previous
 Check-Fact ($s.index -eq 2 -and !$s.busy)
 $r=$authority.Roles05($rows,$head,$s.allocation,$s.runBoot,$self.release)
 Check-Fact ($null -eq $self.target)
 $self.target=$self.reader07.TargetFor07($authority)
 Check-Fact ($self.target -cmatch '\A[a-f0-9]{64}\z')
 $sel=One-Frame05 $rows Selection 2
 $helper=One-Frame05 $rows HelperExit 4
 $drain=One-Frame05 $rows Drained 1
 $o=@(Numbers05 $helper.Data.ToArray() 11)
 $b0=$drain.Data.ToArray()
 Check-Fact ($b0.Length -gt 104 -and $b0.Length -le 262248)
 $b=[ordered]@{selection=$sel.Data.ToArray();observed=$helper.Data.ToArray()
   header=[byte[]]$b0[0..103];locked=[byte[]]$b0[104..($b0.Length-1)]}
 $ends=@{2=$authority.Ends03(2);3=$authority.Ends03(3)}
 $x=Read-Cut05 D $rows $r $ends $o
 Require-ExactD (D03-Sha $b.locked) $x.drain
 $plan=[ordered]@{release=$self.release;profile=$self.profile;target=$self.target;roleRef=$r[4].id;retained=$o[5]
  allocation=$s.allocation;runBoot=$s.runBoot;previousC=$self.previous;north=$self.north}
 $typed=([Text.UTF8Encoding]::new($false,$true).GetString($b.locked) | ConvertFrom-Json -AsHashtable -DateKind String -Depth 12).typed
 # Join-D03 still performs duplicate-free strict field parsing on the SAME
 # locked bytes and validates the original selection and all actual QPCs.
 $z=$typed.observed
 $sample=@($typed.preCall,$z.awaited,$typed.postCall,$z.calls,$z.occupied,$z.released,$z.finalSlots,$z.guards)
 $summary=D-Hash @($sample|ForEach-Object {[string]$_})
 $facts='ORIGINAL|SIGNED_3|SCHEMA|ACK_COVERED|CHECKPOINT|GENERATION|ADMITTED_CUT|ROUTE_UNCHANGED'
 $t=$x.timeline
 $pins=$self.pins
 $measured=& $self.measure $authority $head $x.prefix
 D-Shape $measured @($pins.Keys)
 foreach($k in $pins.Keys){Require-ExactD $measured[$k] $pins[$k]}
 $profile='D_BEHAVIORAL_V2'
 $digest=D-Hash (@($profile,$s.allocation,$s.runBoot,$self.previous,$self.north)+@($pins.Values))
 Require-ExactD $digest $s.boundD
 Measure-Gone05 $self $x
 $records=[ordered]@{}
 $refs=[ordered]@{}
 $grant=[ordered]@{profile=$profile;bindingDigest=$digest}
 function Keep05($name,$tick,$value,$source){
  Check-Fact ($tick -is [long] -and $tick -gt 0 -and $value -is [string])
  $raw=if($name -ceq 'role'){D03-RoleDigest $b $plan.roleRef}else{D-Hash @('ORIGINAL05',$name,$x.prefix,$source,[string]$tick,$value)}
  $records.Add($name,[ordered]@{tick=$tick;north=$self.north;value=$value;rawDigest=$raw})
  $ref=D-Hash @($digest,$name,[string]$tick,$self.north,$value,$raw)
  $refs.Add($name,$ref);$grant.Add($name+'Ref',$ref)
 }
 Keep05 role $o[5] "$($t[4].row)|$($t[4].image)|$($t[2].row)|$($pins.helper)" $helper.Mac
 Keep05 before $typed.before $facts $drain.Mac
 Keep05 after $x.after $facts $x.drain
 Keep05 call $z.call $z.input $drain.Mac
 Keep05 callback $z.callback $z.callbackBytes $drain.Mac
 Keep05 return $z.returned $z.returnedBytes $drain.Mac
 Keep05 retirement $z.retirement "EXIT0|PRODUCT_VALIDATED|SLOTS1_TO_0|$summary" $helper.Mac
 Keep05 delivery $z.delivery 'CALL1|MEMBER_CALLBACK1|RETURN1|CURRENT|CAN_RETURN|UNCANCELLED|CONSUMED' $drain.Mac
 Keep05 stale $z.stale 'DETACHED|DISTINCT_ACTIVATION|COUNT1|OLD_MEMBER00|OLD_CAN_RETURN00|NO_SECOND_CALL' $drain.Mac
 Keep05 cleanup $self.physical.completed 'NORMAL|DRAINED|RETIRED' $self.cleanupRef
 $binding=[ordered]@{profile=$profile;allocation=$s.allocation;runBoot=$s.runBoot;previousC=$s.previous;north=$self.north
   pins=$pins;measured=$measured;records=$records;cleanup=$self.physical.cleanup;verified=$refs;samples=$null}
 $x.Add('binding',$binding);$x.Add('grant',$grant);$x.Add('plan',$plan)
 $self.cut=$x
 $x
}

function New-Site05($state,$authority,$previousHead,$frozen,[scriptblock]$measure,[scriptblock]$cleanup,$reader07){
 # Construct only from the coordinator's pre-armed C or D binder. A counted
 # process never supplies the pinned plan, runtime resolver or cleanup reader.
 $part=$frozen.stage
 Check-Fact ($null -ne $reader07 -and $null -eq $frozen.PSObject.Properties['target'] -and
    (!($frozen -is [Collections.IDictionary]) -or !$frozen.Contains('target')))
 Check-Fact ($part -cin 'C','D' -and !$state.busy -and
   (($part -ceq 'C' -and $state.index -eq 1) -or ($part -ceq 'D' -and $state.index -eq 2)))
 Require-ExactD $state.releases[$state.index] $frozen.release
 Require-ExactD $state.allocation $frozen.allocation
 Require-ExactD $state.runBoot $frozen.runBoot
 Check-Fact ($previousHead -cmatch '\A[A-F0-9]{64}\z' -and $previousHead -cne $state.previous -and
  $null -ne $measure -and $null -ne $cleanup -and $null -ne $authority)
 $pins=[ordered]@{}
 foreach($k in $frozen.pins.Keys){$pins.Add($k,$frozen.pins[$k])}
 if($part -ceq 'D'){
  # The C ticket does not exist before confirmed C. Resolve it only now
  # against the previously frozen D inputs, never using worker claims.
  Require-ExactD $state.profile 'D_BEHAVIORAL_V2'
  $bound=D-Hash (@($state.profile,$state.allocation,$state.runBoot,$state.previous,$frozen.north)+@($pins.Values))
  if($null -eq $state.boundD){$state.boundD=$bound}
  Require-ExactD $state.boundD $bound
 }
 $site=[pscustomobject]@{state=$state;original=$authority;measure=$measure;audit=$cleanup;head=$previousHead
    stage=$part;release=$frozen.release;north=$frozen.north;target=$null;reader07=$reader07;profile=$frozen.profile
    pins=$pins;previous=$state.previous;used=$false;issued=$false;rejected=$null;failure=$null
    cut=$null;physical=$null;cleanupRef=$null}
 if($part -ceq 'C'){return $site}
 $site|Add-Member ScriptMethod FreezeD07 {
   param($a,$rows,$head)
   Freeze-D05 $this $a $rows $head
 }
 $site|Add-Member ScriptMethod CheckAndRetainD {
   param($joined,$head)
   $x=$this.cut;$s=$this.state
   Check-Fact ($this.used -and !$this.issued -and $null -eq $this.failure -and
    [object]::ReferenceEquals($x.binding.records,$joined.binding.records) -and
    [object]::ReferenceEquals($x.binding.cleanup,$joined.binding.cleanup))
   $this.issued=$true
   Require-ExactD $head $this.head
   Require-ExactD $s.previous $this.previous
   $base=D-Hash @('D05',$head,$this.previous,$x.prefix,$x.drain,(D03-Sha $x.raw),$this.cleanupRef)
   # Resolve-D03Commit still owns Get-BehavioralFacts, Take-Stage and the
   # sole D policy transition. Reuse exactly the HMAC input there.
   $facts=D-Hash (@('STAGE_D',$s.ctx,$s.releases[2],$base)+@($x.grant.Values))
   $offer=Get-StageTicket $s.key $s.ctx D $this.release $this.previous $facts
   [pscustomobject]@{baseFacts=$base;offered=$offer}
 }
 $site|Add-Member ScriptMethod RetainFirstFailureD {
   if($null -eq $this.failure){
    $this.failure=D-Hash @('FIRST_POLICY_REJECTION05',$this.head,$this.release,$this.previous,
       [string][Diagnostics.Stopwatch]::GetTimestamp())
   }
   return ,([Convert]::FromHexString($this.failure))
 }
 $site|Add-Member ScriptMethod RetainRejectedHeadD {
   param([byte[]]$head)
   Check-Fact ($null -eq $this.rejected -and $head.Length -eq 32)
   $this.rejected=[Convert]::ToHexString($head)
   Check-Fact ($this.rejected -cne $this.head)
 }
 $site
}

# Only the original C supervisor's checked reader issues the runtime/physical
# projection. The actor and prefix are tied to the mapping by C05, not a file.
function Submit-C05($site,$link){
 $s=$site.state
 Check-Fact (!$site.used -and $site.stage -ceq 'C' -and $s.index -eq 1 -and !$s.busy -and
    [object]::ReferenceEquals($link.Authority,$site.original))
 $site.used=$true
 Require-ExactD $link.BHead $site.head
 Require-ExactD $s.previous $site.previous
 $rows=$link.Prefix()
 $a=& $site.measure $link.Authority $site.head $rows
 Check-Fact ($null -eq $site.target)
 $site.target=$site.reader07.Target
 Check-Fact ($site.target -cmatch '\A[a-f0-9]{64}\z')
 D-Shape $a @('roles','registered','runtime','measured','drain','release','target','profile','north','head','scope')
 foreach($k in 'head','release','target','profile','north'){Require-ExactD $a[$k] $site[$k]}
 Require-ExactD $a.scope $link.Scope
 D-Shape $a.measured @($site.pins.Keys)
 foreach($k in $site.pins.Keys){Require-ExactD $a.measured[$k] $site.pins[$k]}
 Check-Fact ($a.runtime.Count -eq 3 -and $a.roles.Count -eq 4)
 $fresh=Get-RPInstalled
 foreach($k in 'root','architecture','fxr','framework','policyPath','corePath','fxrPath','muxer'){
  Require-ExactD $a.registered[$k] $fresh[$k]
 }
 foreach($i in 0..2){Confirm-RPObservation $fresh $a.runtime[$i] ($i -ne 2)}
 foreach($i in 0..3){
  $start=One-Frame05 $rows Started $i
  $saved=One-Frame05 $rows Retained $i
  $role=$a.roles[$i]
  $data=$start.Data.ToArray()
  Check-Fact ($role.pid -eq [BitConverter]::ToInt64($data,0) -and $role.birth -eq [BitConverter]::ToInt64($data,16) -and
    $role.created -eq [BitConverter]::ToInt64($data,32) -and $role.saved -eq [BitConverter]::ToInt64($saved.Data.ToArray(),0))
 }
 $x=Read-Cut05 C $rows $a.roles $null $null
 Require-ExactD $x.drain $a.drain
 $text=[Text.Encoding]::Latin1.GetString($x.raw)
 $match=[regex]::Match($text,'\A([\s\S]+?\n)INNER08 0 1 0 (48 3 0 0)\r?\nINNER08 1 1 0 (48 3 0 0)\r?\n(JOB active=[^\n]+\nJOB_CLOCK [^\n]+\n)\z')
 Check-Fact ($match.Success -and !$match.Groups[1].Value.Contains('INNER08'))
 $samples=@('OK|'+$match.Groups[2].Value.Replace(' ','|'))+@('OK|'+$match.Groups[3].Value.Replace(' ','|'))+@($link.Outer())
 $body=[Text.Encoding]::Latin1.GetBytes($match.Groups[1].Value+$match.Groups[4].Value)
 $null=Confirm-BufferedStage C $x.hz $x.start $x.inner $x.outer $samples $x.timeline $null $null $body ([byte[]]::new(0)) $x.last $x.outEnd $x.errEnd $null
 Measure-Gone05 $site $x
 $site.cut=$x
 $facts=D-Hash (@('C05',$link.Scope,$link.Challenge,$site.head,$x.prefix,$x.drain,$site.cleanupRef,(D03-Sha $x.raw))+
    @($a.measured.Values)+@($a.roles|ForEach-Object {$_.id}))
 $ticket=Get-StageTicket $s.key $s.ctx C $site.release $s.previous $facts
 Take-Stage $s C $site.release $facts $ticket
 $site.issued=$true
 return ,($link.Commit($s.ctx,$ticket,$facts))
}
function New-C05Policy($site){
 [Func[object,byte[]]]({param($link) Submit-C05 $site $link}.GetNewClosure())
}

# Private supervisor runspace only. Source all signed policy functions first.
# No counted process passes executable cleanup code, evidence paths or hashes.
function New-MeasuredSite06($state,$authority,[string]$previousHead,$frozen,$physical,
    [Action[object[]]]$retireOwned) {
    Check-Fact ($null -ne $physical -and $null -ne $retireOwned)
    foreach($k in 'stage','release','profile','north'){
        Require-ExactD $physical.$k $frozen.$k
    }
    Require-ExactD $physical.Head $previousHead
    if($physical.Stage -ceq 'D'){
        $measure={
            param($actor,$head,$prefix)
            Check-Fact ([object]::ReferenceEquals($actor,$authority))
            $actor.MatchRegistered((Get-RPInstalled))
            return $physical.Measured06($head,$prefix)
        }.GetNewClosure()
    }else{
        $measure={
            param($actor,$head,$rows)
            Check-Fact ([object]::ReferenceEquals($actor,$authority))
            $roles=$actor.Roles06([object[]]$rows,$head,$physical)
            return [ordered]@{
                roles=$roles;registered=$actor.Registry06();runtime=$actor.Modules06()
                measured=$physical.Measured06($head,$null);drain=$physical.Drain
                release=$physical.Release;target=$physical.Target;profile=$physical.Profile
                north=$physical.North;head=$physical.Head;scope=$actor.Scope
            }
        }.GetNewClosure()
    }
    $audit={
        param($stage,$release,$head,$drain,$prefix)
        $items=$physical.ReleaseForCleanup06($stage,$release,$head,$drain,$prefix)
        Check-Fact ($items.Count -eq 6)
        # Pre-existing independently reviewed disposable custodian only.
        # An exception or a missed deadline leaves this spent. Its return
        # supplies no evidence. Reopen and compare from the authority itself.
        $retireOwned.Invoke([object[]]$items)
        return $physical.ConfirmGone06()
    }.GetNewClosure()
    New-Site05 $state $authority $previousHead $frozen $measure $audit $physical
}
