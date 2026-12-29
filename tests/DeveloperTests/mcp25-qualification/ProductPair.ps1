# Review source only. Product compilation belongs in the owned build job.
if($env:MCP25_BUILD -cne 'BOUND' -or $env:MCP25_LAYOUT_SHA256 -cnotmatch '\A[A-F0-9]{64}\z'){throw 'HOLD DISABLED SOURCE'}
$env:SOURCE_A="$env:RUNNER_TEMP\mcp25-source-A"
$env:SOURCE_B="$env:RUNNER_TEMP\mcp25-source-B"
Set-Location -LiteralPath $env:SOURCE_A
function Read-Pinned($file,$pin){
  if((Get-FileHash -LiteralPath $file).Hash -cne $pin){throw 'HOLD SOURCE'}
  [IO.File]::ReadAllText($file)
}
function Once($s,$token,$replacement){
  if($s.IndexOf($token,[StringComparison]::Ordinal) -lt 0 -or $s.IndexOf($token,[StringComparison]::Ordinal) -ne $s.LastIndexOf($token,[StringComparison]::Ordinal)){throw 'HOLD SOURCE'}
  $s.Replace($token,$replacement)
}
function Prepare-Pair($folder){
  $cmd=Read-Pinned "$folder\build\native.cmd" 'B6B940D6501BF443E04818D6737F939A31DA66DBE615F968FEF13BFEDA6EF3E4'
  $link='link.exe /NODEFAULTLIB:msvcrt /DEBUG /NOLOGO /MACHINE:x64 /DLL /DEF:sqlite3.def'
  $check=@'
if exist sqlite3.pdb (
 echo PRELINK_PDB_PRESENT
 exit /b 78
)
echo PRELINK_PDB_ABSENT
'@
  Once $cmd $link ($check+[Environment]::NewLine+$link)
}
# Static source-to-reference comparison only. Never run a produced executable.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$src=$env:SOURCE_A
$f="$src\tests\DeveloperTests\mcp-hosted"
$sdk="$env:ProgramFiles\dotnet"
$exe="$sdk\dotnet.exe"
function Require([bool]$ok){if(!$ok){throw 'HOLD'}}
function SHA([string]$file){(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash}
function Native([string]$mode){
  if($mode -ceq 'pair'){
    $job="$v\pair.cmd"
    Require (!(Test-Path $job))
    [IO.File]::WriteAllText($job,(Prepare-Pair $f),[Text.Encoding]::ASCII)
    & $job pair *> "$v\pair.log"
    $status=$LASTEXITCODE
    $markers=@(Get-Content "$v\pair.log"|Where-Object {$_ -cmatch '\APRELINK_PDB_(ABSENT|PRESENT)\z'})
    Require ($markers.Count -eq 1)
    if($markers[0] -cne 'PRELINK_PDB_ABSENT'){Write-Host 'PRELINK_PDB_PRESENT';throw 'HOLD'}
    Write-Host 'PRELINK_PDB_ABSENT'
    Require ($status -eq 0)
  }else{
    & "$f\build\native.cmd" $mode *> "$v\$mode.log"
  }
  Require ($LASTEXITCODE -eq 0)
  Require (!(Select-String -Path "$v\$mode.log" -Pattern 'warning D\d+|warning LNK\d+'))
}
function Build([string]$project,[string]$name,[string[]]$props){
  $projectDir=Split-Path -Parent (Resolve-Path -LiteralPath $project).Path
  Push-Location -LiteralPath $projectDir
  try {Require ((& $exe --version) -ceq '10.0.405' -and $LASTEXITCODE -eq 0)} finally {Pop-Location}
  $flags=@('--artifacts-path',"$b\$name", '--disable-build-servers','-p:NuGetAudit=true','-p:Deterministic=true',"-p:PathMap=$src=X:\src%2C$b=X:\out")+$props
  & $exe restore $project --locked-mode @flags *> "$v\$name.restore"
  Require ($LASTEXITCODE -eq 0)
  & $exe build $project -c Release --no-restore @flags *> "$v\$name.build"
  Require ($LASTEXITCODE -eq 0)
}
# Build-only environment measured by windows-toolchain-inventory run 52208290156.
# Keep the original Q03 manifest authoritative for every live operation.
function Build-HostPin([string]$file,[string]$original){
  if($file -ceq 'C:\Program Files\dotnet\dotnet.exe'){
    Require ($original -ceq '918CD72751776DB91AE11360944A7A559235320D243751321ED04BCAA390A962')
    return '64A0B49BE5CCE1C90C1D980FC195EB851BE503FC6C66A314DF5CCFD06308B0CD'
  }
  return $original
}
function Check-BuildEnvironment {
  $manifest="$f\proof\runtime.txt"
  Require ((SHA $manifest) -ceq '69DDC3F2912962E9A149C4EE4579331A07B664828BAD1BBFE88651096A2E8FCF')
  $list=Get-Content -LiteralPath $manifest
  Require ($list.Count -eq 191)
  $buildManifest="$f\build\runtime-340.sha256"
  Require ((SHA $buildManifest) -ceq '642D18DCECA47162704F60E103C74183789F375C08FEE070680C96E2B006910D')
  $buildPins=@(Get-Content -LiteralPath $buildManifest)
  Require ($buildPins.Count -eq 191)
  $ordinal=0
  $changes=0
  foreach($line in $list){
    $hash,$file=$line -split '  ',2
    $pin=Build-HostPin $file $hash
    Require ($buildPins[$ordinal] -ceq "$pin  $file")
    $ordinal++
    if($pin -cne $hash){$changes++}
    Require ((SHA $file) -ceq $pin)
  }
  Require ($changes -eq 1)
  Write-Host 'BUILD_ONLY HOST_PIN_DISTINCT ORIGINAL_Q03_NOT_QUALIFIED'
  $tools="$env:VSROOT\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64"
  $kit="${env:ProgramFiles(x86)}\Windows Kits\10"
  $checks=@{
    "$sdk\sdk\10.0.405\dotnet.dll"='BA8C6BE097A3C96E5A21F8762C314D22D42B045373712CEF1C1CC3D57EBCE40C'
    "$sdk\packs\Microsoft.NETCore.App.Host.win-x64\10.0.16\runtimes\win-x64\native\nethost.dll"='8228F72D09036FEAE3F7FA5D07B9B214955A5CE347F5473B2C6E362F3720D408'
    "$env:VSROOT\Common7\Tools\VsDevCmd.bat"='A7815E85D636828E5CF70FE4235B11FCB41750896A4D2D60756B43BACAF4F0B2'
    "$tools\c1.dll"='AFC642F7F1F8AA0B872CE021AD5539689425F2B6A8338BDF017063D069EA1F14'
    "$tools\c1xx.dll"='B81DEE743AF12F5447D091B132A15613E3AB28AEAE69B3C16C708101A7926691'
    "$tools\c2.dll"='EDEC5BD39CD78CF31137E7A387F94753DC69B5A1ED5A16725A61AA1BFBE67580'
    "$kit\Include\10.0.26100.0\um\Windows.h"='B337D661D03A4ABEFB7B86A2742CE1AD5D19B57CD8B858BD13E7BBCC1DBEEAAA'
    "$kit\Lib\10.0.26100.0\um\x64\kernel32.lib"='842F5CE7AD8CF5AAB7491B791E7968D2BE510AE93F4019D3311797289399D221'
    "$kit\bin\10.0.26100.0\x64\rc.exe"='9E2EE68DA28B3318F50A9F1008D64567A9B402BDA384A007A9B71A3F16BD011B'
  }
  foreach($tool in 'cl','link','nmake','dumpbin','lib'){
    $checks.Add("$tools\$tool.exe",(Get-Content "$f\build\$tool.sha256" -Raw).Trim())
  }
  Require ($checks.Count -eq 14)
  foreach($item in $checks.GetEnumerator()){Require ((SHA $item.Key) -ceq $item.Value)}
  foreach($pair in @(@('host\fxr','11.0.1'),@('shared\Microsoft.NETCore.App','10.0.16'))){
    foreach($dir in Get-ChildItem "$sdk\$($pair[0])" -Directory){
      Require ($dir.Name -match '^\d+\.\d+\.\d+$')
      if($pair[0] -eq 'host\fxr' -or $dir.Name.StartsWith('10.0.')){Require ([version]$dir.Name -le [version]$pair[1])}
    }
  }
}
function Compare-Stage($folder,$manifest,$count,$label){
  $prefix=switch -CaseSensitive ($label){
    'PACKAGE' {'app\'}
    'PROOF' {'stage\'}
    'NORTH' {'stage\'}
    'WRAPPER' {''}
    default {throw 'label'}
  }
  $lines=@(Get-Content -LiteralPath $manifest)
  $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  $actualFiles=@(Get-ChildItem -LiteralPath $folder -Recurse -Force)
  foreach($item in $actualFiles){
    Require (!($item.Attributes -band [IO.FileAttributes]::ReparsePoint))
    if(!$item.PSIsContainer){Require ($paths.Add([IO.Path]::GetRelativePath($folder,$item.FullName)))}
  }
  Require ($paths.Count -eq $count -and $lines.Count -eq $count)
  $index=0
  foreach($line in $lines){
    Require ($line -cmatch '\A([0-9A-F]{64})  ([A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+)*)\z')
    $expected=$Matches[1]
    $name=$Matches[2]
    Require ($name.StartsWith($prefix,[StringComparison]::Ordinal))
    $relative=$name.Substring($prefix.Length)
    if($label -ceq 'PACKAGE'){Require (!$relative.StartsWith('app\',[StringComparison]::OrdinalIgnoreCase))}
    Require ($paths.Remove($relative))
    $actual=SHA "$folder\$relative"
    $index++
    [pscustomobject]@{Set=$label;Index=$index;Path=$relative;Digest=$actual;Reference=$expected;Same=($actual -ceq $expected)}
  }
  Require (!$paths.Count)
}
function Make-Set([string]$b,[string]$src){
  $f="$src\tests\DeveloperTests\mcp-hosted"
  $env:BUILD_SOURCE=$src
  Set-Location $src
  Check-BuildEnvironment
  $env:BUILD_HOME=$b
  $env:NUGET_PACKAGES="$b\packages"
  $env:DOTNET_CLI_HOME="$b\home"
  $env:NUGET_HTTP_CACHE_PATH="$b\http-cache"
  $v="$b\review"
  $ordinary="$b\ordinary"
  $embedded="$b\embedded"
  $bundle="$b\bundle"
  $eb="$bundle\embedded"
  Require (!(Test-Path $b))
  New-Item -ItemType Directory -Path $b,$v,$ordinary,$embedded,$eb|Out-Null
  Require ((SHA "$f\north\client.c") -ceq 'C93E9F4FC83A0DC0C1C4DCC6F27749C5EB48161F0BEAE9A7F16B44DEBDA61D42')
  Require ((SHA "$f\north\snapshot.c") -ceq '0CD88CBFE7BFEEED2E50AFD558F2B1997F44E0E9B9FCF9E6ADE2F747DDF0F0C5')
  $phase='ORDINARY'
  Require ((& $exe --version) -ceq '10.0.405' -and $LASTEXITCODE -eq 0)
  . "$f\build\exports.ps1"
  Set-Location $ordinary
  [IO.File]::WriteAllLines("$ordinary\projector.def",[string[]](@('EXPORTS')+@(Get-ProjectorApi)),[Text.Encoding]::ASCII)
  Require ($env:GENERATORS -ceq 'APPROVED_BUILD_TOOLS_ONLY')
  $g="$b\generation"
  Require (!(Test-Path $g))
  New-Item -ItemType Directory -Path $g|Out-Null
  Push-Location $g
  try{
    Native generate
    $present=[int](Test-Path -LiteralPath "$g\sqlite3.pdb")
    Write-Host "GENERATOR_PDB $present"
    foreach($name in 'sqlite3.h','sqlite3.def','sqlite3.c'){
      $file=Get-Item -LiteralPath "$g\$name"
      Require (!$file.PSIsContainer -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint))
    }
    Require ((SHA sqlite3.h) -ceq 'D247F3B57CA2EAFDEAF8DED8A696E448B2B02EFF691BEC78C7D0547A2A43C52A')
    Require ((SHA sqlite3.def) -ceq '75E5904C3B5A0FA29126F599DCE539070A3EF292ACCE5DB94D42AEFBBDDA914E')
    Require ((SHA sqlite3.c) -ceq '17FF4795C22BCAC801CF28EAB8942EC81401662F09FEA8B8ED7AF2643A65A45B')
    Require (@(Get-ChildItem -Force -LiteralPath $ordinary).Count -eq 1 -and (Test-Path "$ordinary\projector.def"))
    foreach($name in 'sqlite3.h','sqlite3.def','sqlite3.c'){
      [IO.File]::Copy("$g\$name","$ordinary\$name",$false)
    }
  }finally{Pop-Location}
  Require ((SHA sqlite3.h) -ceq 'D247F3B57CA2EAFDEAF8DED8A696E448B2B02EFF691BEC78C7D0547A2A43C52A')
  Require ((SHA sqlite3.def) -ceq '75E5904C3B5A0FA29126F599DCE539070A3EF292ACCE5DB94D42AEFBBDDA914E')
  Require ((SHA sqlite3.c) -ceq '17FF4795C22BCAC801CF28EAB8942EC81401662F09FEA8B8ED7AF2643A65A45B')
  $rsp=(Get-Content "$f\build\common.rsp.in" -Raw).Replace('%GITHUB_WORKSPACE%',$src)
  $rsp | Set-Content "$ordinary\common.rsp" -Encoding ascii
  Copy-Item "$ordinary\common.rsp" $embedded
  Native pair
  $projector=(SHA sqlite3.projector.dll).ToLowerInvariant()
  $wal=@('-p:UddlWindowsWalCompileOnly=true',"-p:UddlWindowsProjectorSha256=$projector")
  Set-Location $src
  $phase='BRIDGE'
  $project='src\UserDimensions.Ledger\UserDimensions.Ledger.csproj'
  Build $project bridge ($wal+'-p:UddlEmbeddedMcpBridge=true')
  . "$f\build\mvid.ps1"
  Set-Location $embedded
  Copy-Item "$ordinary\sqlite3.c","$ordinary\sqlite3.h","$ordinary\sqlite3.def","$v\pin.h","$f\proof\harness.c" .
  $phase='READER'
  Native reader
  foreach($dir in $ordinary,$embedded){
    $names=@(Get-Content "$dir\exports.txt"|ForEach-Object {
      if($_ -cmatch '^\s+(\d+) +[0-9A-F]+ +[0-9A-F]{8}\s+(\w+)'){"$($Matches[1]) $($Matches[2])"}
    })
    Require ($names.Count -eq 300 -and !(Compare-Object (Get-Content "$f\build\api.txt") $names -CaseSensitive -SyncWindow 0))
  }
  $h=SHA sqlite3.dll
  "static const BYTE expectedLibrarySha256[32] = {$([Convert]::FromHexString($h) -join ',')};","static const LONGLONG expectedLibraryBytes = $((Get-Item sqlite3.dll).Length);"|Set-Content package_pin.h -Encoding ascii
  $phase='FIXTURES'
  New-Item -ItemType Directory -Path retained,"$b\installed"|Out-Null
  Copy-Item "$f\north\client.c" "$b\installed"
  Copy-Item "$f\north\snapshot.c" retained
  Native fixtures
  $bridge="$b\bridge\bin\UserDimensions.Ledger\release"
  $managed=@('BouncyCastle.Cryptography.dll','SharpCompress.dll','UserDimensions.Ledger.deps.json','UserDimensions.Ledger.dll','UserDimensions.Ledger.runtimeconfig.json')
  foreach($name in $managed){Copy-Item "$bridge\$name" $eb}
  Copy-Item "$sdk\packs\Microsoft.NETCore.App.Host.win-x64\10.0.16\runtimes\win-x64\native\nethost.dll","$src\LICENSE","$src\THIRD_PARTY_NOTICES.txt","$embedded\sqlite3.dll","$embedded\uddl-embedded-read.exe" $eb
  $phase='METADATA'
  $pins=[xml](Get-Content "$f\build\pins.targets" -Raw)
  $map=@{Helper='uddl-embedded-read.exe';Reader='sqlite3.dll';Bridge='UserDimensions.Ledger.dll';NetHost='nethost.dll';Crypto='BouncyCastle.Cryptography.dll';Compress='SharpCompress.dll';Deps='UserDimensions.Ledger.deps.json';RuntimeConfig='UserDimensions.Ledger.runtimeconfig.json'}
  foreach($item in $pins.Project.ItemGroup.AssemblyMetadata){
    $leaf=$map[$item.Include.Substring(7,$item.Include.Length-13)]
    Require (!!$leaf)
    $item.Value=(SHA "$eb\$leaf").ToLowerInvariant()
  }
  $pins.Save("$v\pins.targets")
  Set-Location $src
  Build 'tests\UserDimensions.Ledger.Tests\UserDimensions.Ledger.Tests.csproj' pinned ($wal+"-p:CustomAfterMicrosoftCommonTargets=$v\pins.targets")
  Copy-Item "$src\LICENSE","$src\THIRD_PARTY_NOTICES.txt" $bundle
  foreach($name in $managed){
    if($name.EndsWith('.json')){Copy-Item "$eb\$name" $bundle}
    else{Copy-Item "$b\pinned\bin\UserDimensions.Ledger.Tests\release\$name" $bundle}
  }
  . "$f\build\metadata.ps1"
  foreach($test in @(@('sqlite3.dll',$id.ToByteArray()),@('uddl-embedded-read.exe',[Convert]::FromHexString($h)))){
    $binary=[Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes("$eb\$($test[0])"))
    Require ($binary.Contains([Text.Encoding]::Latin1.GetString([byte[]]$test[1])))
  }
  $phase='PROOF'
  foreach($dir in 'proof','north','supervisor'){
    New-Item -Type Directory -Path "$b\inputs\$dir"|Out-Null
    Copy-Item "$f\$dir\*.cs","$f\$dir\*.csproj","$f\$dir\packages.lock.json" "$b\inputs\$dir"
  }
  Copy-Item "$src\global.json" "$b\inputs"
  $proof="$b\inputs\proof\stage"
  $north="$b\inputs\north\stage"
  foreach($dir in $proof,$north){
    New-Item -Type Directory -Path $dir|Out-Null
    Copy-Item $bundle "$dir\app" -Recurse
  }
  Build "$b\inputs\proof\Proof.csproj" proof @()
  Copy-Item "$b\proof\bin\Proof\release\Proof.*" "$proof\app" -Exclude '*.pdb'
  Copy-Item "$embedded\job.exe" $proof
  New-Item -Type Directory -Path "$proof\role","$north\writer","$north\app\projector"|Out-Null
  foreach($name in ($managed+'nethost.dll')){Copy-Item "$eb\$name" "$proof\role"}
  Copy-Item "$embedded\probe.exe" "$proof\role"
  $phase='NORTH_COMPILE_ONLY'
  Build "$b\inputs\north\North.csproj" north @()
  Build "$b\inputs\supervisor\Supervisor.csproj" supervisor @()
  Copy-Item "$b\north\bin\North\release\UserDimensions.Ledger.Tests.*" "$north\app" -Exclude '*.pdb'
  Copy-Item "$ordinary\sqlite3.projector.dll" "$north\app\projector"
  $descriptor='{"format":"UDDL-PROJECTION-ENGINE","version":1,"sqlite_sha256":"'+$projector+'"}'
  Require ($descriptor.Length -eq 130)
  [IO.File]::WriteAllText("$north\app\projector\projection-engine.v1.json",$descriptor,[Text.Encoding]::ASCII)
  Get-ChildItem $bundle -File | Copy-Item -Destination "$north\writer"
  Copy-Item "$eb\nethost.dll","$ordinary\sqlite3.dll","$embedded\snapshot-seed.exe" "$north\writer"
  $wrapper="$b\wrapper"
  New-Item -ItemType Directory -Path "$wrapper\supervisor"|Out-Null
  Copy-Item "$embedded\north-job.exe" "$wrapper\job.exe"
  foreach($ext in 'dll','deps.json','runtimeconfig.json'){
    Copy-Item "$b\supervisor\bin\Supervisor\release\Supervisor.$ext" "$wrapper\supervisor"
  }
  $records=@(
    Compare-Stage $bundle "$f\proof\package.txt" 17 PACKAGE
    Compare-Stage $proof "$f\proof\stage.sha256" 28 PROOF
    Compare-Stage $north "$f\north\expected.sha256" 32 NORTH
    Compare-Stage $wrapper "$f\supervisor\expected.sha256" 4 WRAPPER
  )
  Require ($records.Count -eq 81)
  foreach($record in $records){
    $folder=switch($record.Set){PACKAGE{$bundle} PROOF{$proof} NORTH{$north} WRAPPER{$wrapper}}
    $bytes=[IO.File]::ReadAllBytes("$folder\$($record.Path)")
    foreach($encoding in [Text.Encoding]::Latin1,[Text.Encoding]::Unicode){
      foreach($root in $src,$b,$HOME){
        Require (![Text.Encoding]::Latin1.GetString($bytes).Contains([Text.Encoding]::Latin1.GetString($encoding.GetBytes($root)),[StringComparison]::OrdinalIgnoreCase))
      }
    }
  }
  Write-Host "BUILD_ONLY MVID $id PROJECTOR $projector API_PAIRS 300 METADATA 8"
  $records | ConvertTo-Json | Set-Content "$v\inventory.json"
  [pscustomobject]@{Rows=$records;Id=$id}
}
function Verify-Twins($left,$right){
  Require ($left.Rows.Count -eq 81 -and $right.Rows.Count -eq 81)
  $newPins=@(Get-Content -LiteralPath "$f\build\candidate.sha256")
  Require ((SHA "$f\build\candidate.sha256") -ceq '0FBDA41819719DFC2E8ED180D92C70034729363AFC6C5A0D6758801E4335E689')
  Require ($newPins.Count -eq 81)
  $candidateDrift=0
  $unequal=0
  $changed=0
  for($i=0;$i -lt 81;$i++){
    $a=$left.Rows[$i];$z=$right.Rows[$i]
    Require ($a.Set -ceq $z.Set -and $a.Index -eq $z.Index -and $a.Path -ceq $z.Path -and $a.Reference -ceq $z.Reference)
    if($a.Digest -cne $z.Digest){$unequal++}
    if($newPins[$i] -cne "$($a.Set) $($a.Index) $($a.Digest)" -or $newPins[$i] -cne "$($z.Set) $($z.Index) $($z.Digest)"){$candidateDrift++}
    if(!$a.Same -or !$z.Same){$changed++}
    # Digests remain in the two local review inventories.
  }
  Write-Host "TWIN_DIFFERENCES $unequal REFERENCE_DIFFERENCES $changed"
  Write-Host "CANDIDATE_DIFFERENCES $candidateDrift"
  $sameCandidate=($candidateDrift -eq 0 -and $left.Id -eq [guid]'b8a3f78f-59d7-438c-b5ef-91239090212f')
  $sameReference=($changed -eq 0 -and $left.Id -eq [guid]'01442193-2cf2-4c38-8761-3d527707ecbb')
  Write-Host "CANDIDATE_MATCH $sameCandidate ORIGINAL_MATCH $sameReference"
  Require ($unequal -eq 0 -and $left.Id -eq $right.Id)
  if(!$sameReference){Write-Host 'HISTORICAL_HOLD'}
  Require (!$sameReference -and $changed -eq 24)
  # Matching even the historical bytes cannot authorize a different candidate.
  if(!$sameCandidate){throw 'CANDIDATE_DRIFT'}
}
$b="$env:RUNNER_TEMP\mcp25-static"
$phase='ENVIRONMENT'
try{
  Require ($env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch' -and $env:GITHUB_REPOSITORY -ceq 'AnthonyCOlsen/DatabaseDistributedLedger' -and $env:GITHUB_RUN_NUMBER -ceq '1' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:GITHUB_REF -ceq 'refs/heads/main')
  Require ($IsWindows -and [Environment]::Is64BitProcess -and $env:RUNNER_ARCH -ceq 'X64' -and
    $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and
    $env:ImageVersion -ceq '20261213.340.1' -and $PSVersionTable.PSVersion.ToString() -ceq '7.6.11' -and
    [Environment]::OSVersion.Version.Build -eq 26100 -and (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR -eq 34034)
  Require (!(Test-Path $b) -and $src -cmatch '^[A-Za-z]:\\[A-Za-z0-9_\\.-]+$')
  New-Item -ItemType Directory -Path $b|Out-Null
  [IO.File]::Open("$b\spent",'CreateNew','Write','None').Dispose()
  $phase='TOOLCHAIN'
  $env:VSROOT="$env:ProgramFiles\Microsoft Visual Studio\18\Enterprise"
  Require ($env:SOURCE_A -ceq "$env:RUNNER_TEMP\mcp25-source-A" -and $env:SOURCE_B -ceq "$env:RUNNER_TEMP\mcp25-source-B")
  Require ($f -ceq "$env:SOURCE_A\tests\DeveloperTests\mcp-hosted")
  Require ($env:GENERATORS -ceq 'APPROVED_BUILD_TOOLS_ONLY')
  $phase='FIRST'
  $left=Make-Set "$b\buildA" $env:SOURCE_A
  Check-BuildEnvironment
  $phase='SECOND'
  $right=Make-Set "$b\buildB" $env:SOURCE_B
  Check-BuildEnvironment
  $phase='INVENTORY'
  Verify-Twins $left $right
  Write-Host 'CANDIDATE_PAIR_ONLY'
}catch{Write-Host "HOLD $phase";exit 1}
