[CmdletBinding()]
param([switch]$Child,[string]$Src,[string]$wd,[string]$Sid)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$pin='77ef987cd68bd9457548fe940da30ad3725c394b'
$gh='9b6c001a8e2518d7df96e43ac7050cb3d4d7bc703189055bc3c60819607a9b9e872c25f15c5ea84a5d2e950dc5b53c1f68187877c5b74a9d821fe8fbc01d05df'
$svc='UDDLLedgerService'
$utf=New-Object Text.UTF8Encoding($false)
function Need([bool]$ok,[string]$why){if(-not $ok){throw $why}}
function Json([string]$p,$v){[IO.File]::WriteAllText($p,(($v|ConvertTo-Json -Depth 15 -Compress)+[char]10),$utf)}
function Plain([string]$p){
$p=[IO.Path]::GetFullPath($p)
while($p){
if(Test-Path -LiteralPath $p){Need (((Get-Item -LiteralPath $p -Force).Attributes -band 1024) -eq 0) 'REPARSE'}
$p=[IO.Path]::GetDirectoryName($p)
}
}
function Snap([string]$p){
Plain $p
Need (Test-Path -LiteralPath $p -PathType Container) 'MISSING_ROOT'
$r=@(Get-ChildItem -LiteralPath $p -Recurse -Force|Sort-Object FullName|ForEach-Object{
Need (($_.Attributes -band 1024) -eq 0) 'REPARSE'
$n=$_.FullName.Substring($p.Length)
if($_.PSIsContainer){"D|$n"}else{"F|$n|$($_.Length)|$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)"}
})
return ($r -join '|')
}
function Empty([string]$p){
Need (Test-Path -LiteralPath $p -PathType Container) 'MISSING_INVENTORY'
Need (@(Get-ChildItem -LiteralPath $p -Force).Count -eq 0) 'NONEMPTY'
}
function Ctl([string[]]$a){
$err=if($Child){"$wd\client\cli.stderr"}else{"$wd\logs\cli.stderr"}
$o=& "$wd\bin\ledgerctl.exe" @a 2>$err
Need ($LASTEXITCODE -eq 0) 'CLI_EXIT'
$r=($o -join [char]10)|ConvertFrom-Json
Need ($r.ok -eq $true) 'CLI_RECEIPT'
return $r
}
function Genesis{
$b=@(Get-ChildItem "$wd\data\db" -Recurse -File -Force|Where-Object{$_.Extension -in '.BLK','.XBLK'})
Need ($b.Count -eq 1) 'BLOCK_COUNT'
Need ($b[0].Extension -ceq '.BLK' -and $b[0].Length -eq 227) 'GENESIS_FRAME'
Need ((Get-FileHash $b[0].FullName -Algorithm SHA512).Hash.ToLowerInvariant() -ceq $gh) 'GENESIS_HASH'
}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$wp=New-Object Security.Principal.WindowsPrincipal($id)
$admin=$wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($Child){
$code=2;$phase='client-token'
$r=[ordered]@{ok=$false;calls=0;non_admin=$false}
try{
Need ([Environment]::Is64BitProcess -and -not $admin -and $id.User.Value -ceq $Sid) 'CLIENT_TOKEN'
$r.non_admin=$true
Plain $wd
$local=[Environment]::GetFolderPath('LocalApplicationData')
$profilePath=[Environment]::GetFolderPath('UserProfile')
Need ($local.StartsWith($profilePath+'\',[StringComparison]::OrdinalIgnoreCase)) 'PROFILE_PATH'
Plain $local
Need ([IO.Path]::GetPathRoot($local) -ceq [IO.Path]::GetPathRoot($wd)) 'PROFILE_VOLUME'
Need ((Get-Acl -LiteralPath $profilePath).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $Sid) 'PROFILE_OWNER'
$phase='client-provision'
Need (-not(Test-Path -LiteralPath "$local\UDDL")) 'OLD_CLIENT_STATE'
$s=Ctl @('service','client-provision','--database',"$wd\data\db.DLDB")
Need ($s.operation -ceq 'service.client-provision' -and $s.outcome -ceq 'provisioned_and_read_back' -and $s.submission -ceq 'not_started') 'SETUP_RECEIPT'
$spools=@(Get-ChildItem "$local\UDDL\ClientRequests" -Directory -Force)
Need ($spools.Count -eq 1) 'SPOOL_COUNT'
Empty ($spools[0].FullName+'\intents');Empty ($spools[0].FullName+'\transmissions')
$before=Snap "$local\UDDL"
$phase='discovery';$code=1;$r.calls=1
Json "$wd\client\receipt.json" $r
$d=Ctl @('service','request-discover','--database',"$wd\data\db.DLDB")
Need ($d.operation -ceq 'service.request-discover' -and $d.code -ceq 'RETRIEVED') 'DISCOVERY_CODE'
Need ($d.local_references_observed -eq $true -and $d.service_retrieved -eq $true) 'UNKNOWN_INVENTORY'
Need ($null -ne $d.local_request_ids -and $null -ne $d.service_requests) 'NULL_INVENTORY'
Need (@($d.local_request_ids).Count -eq 0 -and @($d.service_requests).Count -eq 0) 'REQUESTS'
Need ($d.publication -ceq 'not_implied' -and $d.next -ceq 'lookup_original_request') 'DISCOVERY_CONTRACT'
Need ([Guid]::Parse($d.correlation) -ne [Guid]::Empty) 'CORRELATION'
Need ((Snap "$local\UDDL") -ceq $before) 'CLIENT_CHANGED'
$r.ok=$true;$r.local_count=0;$r.service_count=0
$r.code=$d.code;$r.correlation=$d.correlation;$r.client_unchanged=$true;$code=0
}catch{$r.error_type=$_.Exception.GetType().FullName}
finally{$r.phase=$phase;try{Json "$wd\client\receipt.json" $r}catch{$code=2}}
exit $code
}
function FD([string]$p,[string]$owner,[string]$client,[bool]$write){
[void][IO.Directory]::CreateDirectory($p)
$a=New-Object Security.AccessControl.DirectorySecurity
$a.SetAccessRuleProtection($true,$false)
foreach($s in @('S-1-5-18','S-1-5-32-544')){
$rule=New-Object Security.AccessControl.FileSystemAccessRule(
([Security.Principal.SecurityIdentifier]$s),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
[void]$a.AddAccessRule($rule)
}
if($client){
$rights=if($write){'FullControl'}else{'ReadAndExecute'}
$rule=New-Object Security.AccessControl.FileSystemAccessRule(
([Security.Principal.SecurityIdentifier]$client),$rights,'ContainerInherit,ObjectInherit','None','Allow')
[void]$a.AddAccessRule($rule)
}
Set-Acl -LiteralPath $p -AclObject $a
& icacls.exe $p /setowner "*$owner" /q|Out-Null
Need ($LASTEXITCODE -eq 0) 'OWNER_SET'
Need ((Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $owner) 'OWNER_READBACK'
}
function SCM([string[]]$a){& sc.exe @a|Out-Null;Need ($LASTEXITCODE -eq 0) 'SCM_COMMAND'}
function State([string]$want){
$end=[DateTime]::UtcNow.AddSeconds(60)
do{
$s=Get-CimInstance Win32_Service -Filter "Name='$svc'"
Need ($null -ne $s) 'SERVICE_MISSING'
if($s.State -eq $want){return $s}
if($want -eq 'Running' -and $s.State -eq 'Stopped'){throw 'SERVICE_FAILED'}
Start-Sleep -Milliseconds 250
}while([DateTime]::UtcNow -lt $end)
throw 'SCM_TIMEOUT'
}
function Stop-ChildTree{
if($null -ne $script:proc){
$script:proc.Refresh()
if(-not $script:proc.HasExited){
& taskkill.exe /PID $script:proc.Id /T /F|Out-Null
Need ($LASTEXITCODE -eq 0) 'TREE_KILL_FAILED'
Need ($script:proc.WaitForExit(10000)) 'TREE_EXIT_TIMEOUT'
}
$script:proc.Refresh();$script:r.child_exit_code=$script:proc.ExitCode
$script:proc.Dispose();$script:proc=$null
}
}
$phase='preflight';$code=2;$madeUser=$false;$madeSvc=$false;$clean=$true;$proc=$null
$r=[ordered]@{source=$pin;result='INCONCLUSIVE';calls=$null;qualification='Windows Server smoke only'}
$out=$env:UDDL_SMOKE_RECEIPT
try{
Need ($env:GITHUB_ACTIONS -ceq 'true' -and $env:GITHUB_REPOSITORY -ceq 'AnthonyCOlsen/DatabaseDistributedLedger') 'GUEST_ONLY'
Need ($env:GITHUB_EVENT_NAME -ceq 'push' -and $env:GITHUB_REF -ceq 'refs/heads/qa/step2-managed-discovery-smoke') 'BRANCH'
Need ($admin -and [Environment]::Is64BitProcess -and $out) 'HOST_PREREQUISITES'
Need (-not(Test-Path -LiteralPath $out)) 'OLD_RECEIPT'
Need ($null -eq (Get-Service $svc -ErrorAction SilentlyContinue)) 'EXISTING_SERVICE'
foreach($cmd in @('dotnet.exe','git.exe','sc.exe','icacls.exe','taskkill.exe','New-LocalUser','Get-CimInstance')){
[void](Get-Command $cmd -ErrorAction Stop)
}
$Src=(Resolve-Path -LiteralPath $Src).Path;Plain $Src
$head=& git.exe -C $Src rev-parse HEAD
Need ($LASTEXITCODE -eq 0 -and $head -ceq $pin) 'SOURCE_PIN'
$dirty=@(& git.exe -C $Src status --porcelain --untracked-files=no)
Need ($LASTEXITCODE -eq 0 -and $dirty.Count -eq 0) 'DIRTY_SOURCE'
Push-Location $Src
try{$sdk=& dotnet.exe --version;Need ($LASTEXITCODE -eq 0 -and $sdk -ceq '10.0.403') 'SDK'}
finally{Pop-Location}
$drive=New-Object IO.DriveInfo("$env:SystemDrive\")
Need ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -ceq 'NTFS') 'NTFS'
$os=Get-CimInstance Win32_OperatingSystem
$r.os=$os.Caption;$r.os_version=$os.Version;$r.os_build=$os.BuildNumber
$r.filesystem=$drive.DriveFormat;$r.sdk=$sdk
$wd="$env:SystemDrive\2026-12-05-UDDL-smoke-$([Guid]::NewGuid().ToString('N'))"
Need (-not(Test-Path -LiteralPath $wd)) 'OLD_ROOT';Plain $wd
$name='uddl'+[Guid]::NewGuid().ToString('N').Substring(0,12)
$rnd=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try{$rng.GetBytes($rnd)}finally{$rng.Dispose()}
$pw=ConvertTo-SecureString ('Ud9!'+[Convert]::ToBase64String($rnd)) -AsPlainText -Force
[Array]::Clear($rnd,0,$rnd.Length)
$user=New-LocalUser -Name $name -Password $pw -Description 'Disposable UDDL smoke'
$madeUser=$true;$Sid=$user.SID.Value
Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-545') -Member $user
$admins=Get-LocalGroup -SID 'S-1-5-32-544'
Need (@(Get-LocalGroupMember $admins|Where-Object{$_.SID.Value -eq $Sid}).Count -eq 0) 'ADMIN_MEMBER'
$cred=New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$name",$pw)
FD $wd $id.User.Value $Sid $false
FD "$wd\client" $Sid $Sid $true
FD "$wd\private" 'S-1-5-18' '' $false
[void][IO.Directory]::CreateDirectory("$wd\data")
[void][IO.Directory]::CreateDirectory("$wd\logs")
$phase='build';$proj="$Src\src\ledgerctl\ledgerctl.csproj"
Push-Location $Src
try{
& dotnet.exe restore $proj --locked-mode;Need ($LASTEXITCODE -eq 0) 'RESTORE'
& dotnet.exe publish $proj --no-restore -c Release -p:PlatformTarget=x64 -o "$wd\bin"
Need ($LASTEXITCODE -eq 0) 'BUILD'
}finally{Pop-Location}
Need (Test-Path "$wd\bin\ledgerctl.exe") 'APPHOST'
$r.ledgerctl_sha256=(Get-FileHash "$wd\bin\ledgerctl.exe" -Algorithm SHA256).Hash
$r.ledger_dll_sha256=(Get-FileHash "$wd\bin\UserDimensions.Ledger.dll" -Algorithm SHA256).Hash
Copy-Item -LiteralPath $PSCommandPath -Destination "$wd\bin\smoke.ps1"
$phase='fixture'
$f=Get-Content "$Src\tests\IndependentQA\fixtures\QA010_FIXTURES_103.json" -Raw|ConvertFrom-Json
$g=@($f.vectors|Where-Object{$_.name -ceq 'genesis'});Need ($g.Count -eq 1) 'GENESIS_VECTOR'
$bytes=[Convert]::FromBase64String($g[0].raw_b64);Need ($bytes.Length -eq 227) 'GENESIS_LENGTH'
$sha=[Security.Cryptography.SHA512]::Create()
try{$h=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
Need ($h -ceq $gh -and $g[0].sha512 -ceq $gh) 'FIXTURE_HASH'
[IO.File]::WriteAllBytes("$wd\genesis.bin",$bytes)
$file=[IO.File]::Open("$wd\data\db.DLDB",[IO.FileMode]::CreateNew);$file.Dispose()
$null=Ctl @('--instance-root',"$wd\data\db",'instance','init')
$null=Ctl @('--instance-root',"$wd\data\db",'ledger','join','--ledger-id',$f.ledger_id_hex,'--genesis-sha512',$gh,'--genesis-file',"$wd\genesis.bin")
Genesis
$m=Get-Content "$wd\data\db\instance.identity.json" -Raw|ConvertFrom-Json
Need ($m.ledger_binding.genesis_sha512 -ceq $gh) 'BINDING'
$reg="$wd\private\registry.json"
Json $reg @{
format='UDDL-SERVICE-REGISTRY';version=1;registry_id=[Guid]::NewGuid().ToString('D');service_principal='S-1-5-18'
databases=@(@{target=@{
database_path="$wd\data\db.DLDB";instance_root="$wd\data\db";instance_id=$m.instance_guid
signer=$m.public_key_hex;ledger_id=$m.ledger_binding.ledger_id_hex;genesis_hash=$m.ledger_binding.genesis_sha512
};service_root="$wd\private\service";checkpoint_root="$wd\private\checkpoint"})
}
& icacls.exe $reg /setowner '*S-1-5-18' /q|Out-Null;Need ($LASTEXITCODE -eq 0) 'REGISTRY_OWNER'
Need ((Get-Acl $reg).GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq 'S-1-5-18') 'REGISTRY_OWNER_READBACK'
$phase='provision'
$binary='"'+$wd+'\bin\ledgerctl.exe" service dispatch-provision --registry "'+$reg+'"'
SCM @('create',$svc,'binPath=',$binary,'start=','demand','obj=','LocalSystem','type=','own');$madeSvc=$true
SCM @('start',$svc);$done=State 'Stopped'
Need ($done.ExitCode -eq 0 -and $done.ServiceSpecificExitCode -eq 0) 'PROVISION_EXIT'
Need (Test-Path "$wd\private\service\journal-credential.v1") 'PROVISION_MISSING'
Need (Test-Path "$wd\private\checkpoint" -PathType Container) 'CHECKPOINT_MISSING'
$phase='start'
$binary='"'+$wd+'\bin\ledgerctl.exe" service dispatch --registry "'+$reg+'"'
SCM @('config',$svc,'binPath=',$binary);SCM @('start',$svc);$run=State 'Running'
Need ($run.StartName -ceq 'LocalSystem') 'SERVICE_ACCOUNT'
Genesis;Empty "$wd\private\service\requests"
$before=Snap "$wd\data"
$phase='client'
$clientArgs='-NoLogo -NoProfile -NonInteractive -File "'+$wd+'\bin\smoke.ps1" -Child -wd "'+$wd+'" -Sid "'+$Sid+'"'
$start=@{
FilePath="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe";ArgumentList=$clientArgs
Credential=$cred;LoadUserProfile=$true;WorkingDirectory="$wd\client";PassThru=$true
RedirectStandardOutput="$wd\client\stdout";RedirectStandardError="$wd\client\stderr"
}
$proc=Start-Process @start
if(-not $proc.WaitForExit(90000)){Stop-ChildTree;throw 'CLIENT_TIMEOUT'}
$proc.Refresh();$childExit=$proc.ExitCode;$r.child_exit_code=$childExit;$proc.Dispose();$proc=$null
$d=Get-Content "$wd\client\receipt.json" -Raw|ConvertFrom-Json
$r.calls=$d.calls
if($d.calls -eq 1){$code=1}
Need ($childExit -eq 0 -and $d.ok -and $d.non_admin -and $d.calls -eq 1) 'CLIENT_FAILED'
$phase='invariance'
Genesis;Empty "$wd\private\service\requests"
Need ((Snap "$wd\data") -ceq $before) 'RETAINED_BYTES_CHANGED'
$r.non_admin=$d.non_admin;$r.local_count=$d.local_count;$r.service_count=$d.service_count
$r.discovery_code=$d.code;$r.correlation=$d.correlation;$r.client_unchanged=$d.client_unchanged
$r.retained_unchanged=$true;$r.genesis_sha512=$gh;$r.blocks_before=1;$r.blocks_after=1
$r.result='PASS';$code=0
}catch{
$r.error_type=$_.Exception.GetType().FullName
$r.result=if($code -eq 1){'FAIL'}else{'INCONCLUSIVE'}
}finally{
$r.phase=$phase
if($wd -and (Test-Path "$wd\client\receipt.json")){
try{$observed=Get-Content "$wd\client\receipt.json" -Raw|ConvertFrom-Json;$r.calls=$observed.calls;$r.client_phase=$observed.phase}catch{}
}
try{Stop-ChildTree}catch{$clean=$false}
$r.service_stop_verified=$false;$r.service_delete_requested=$false;$r.account_removed=$false
$r.service_exit_code=$null;$r.service_specific_exit_code=$null
if($madeSvc){
try{
if((Get-Service $svc).Status -ne 'Stopped'){SCM @('stop',$svc)}
$finalService=State 'Stopped'
$r.service_exit_code=$finalService.ExitCode
$r.service_specific_exit_code=$finalService.ServiceSpecificExitCode
Need ($null -ne $r.service_exit_code -and $null -ne $r.service_specific_exit_code) 'MISSING_STOP_STATUS'
Need ($r.service_exit_code -eq 0 -and $r.service_specific_exit_code -eq 0) 'SERVICE_STOP_FAILED'
$r.service_stop_verified=$true
}catch{$clean=$false}
try{SCM @('delete',$svc);$r.service_delete_requested=$true}catch{$clean=$false}
}
if($madeUser){try{Remove-LocalUser -Name $name;$r.account_removed=$true}catch{$clean=$false}}
if($code -eq 0 -and $clean){try{
Need ($wd -match '^[A-Za-z]:\\2026-12-05-UDDL-smoke-[0-9a-f]{32}$') 'CLEANUP_PATH'
Remove-Item -LiteralPath $wd -Recurse -Force
}catch{$clean=$false}}
$r.cleanup_complete=$clean
$r.cleanup_scope='script_owned_service_account_and_success_fixture_only'
$r.profile_removal='not_attempted'
$r.hosted_vm_disposal='pending_platform_teardown_not_verified'
if(-not $clean){$r.result='INCONCLUSIVE';$code=2}
try{Json $out $r;Write-Output ($r|ConvertTo-Json -Depth 15 -Compress)}catch{$code=2}
}
exit $code
