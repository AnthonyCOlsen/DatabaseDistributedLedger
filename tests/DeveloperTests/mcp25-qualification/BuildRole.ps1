# Private source proposal. Only a supervised creator may invoke a role.
param([Parameter(Mandatory)][string]$root,[Parameter(Mandatory)][string]$role,[string]$Missing='')
$ErrorActionPreference='Stop'

if($env:MCP25_BUILD -cne 'BOUND' -or $env:MCP25_LAYOUT_SHA256 -cnotmatch '\A[A-F0-9]{64}\z' -or
   $role -cnotmatch '\A(products|B|[CD]\.(wrapper|observer|owner|supervisor)|sender|receiver)\z' -or
   $root -cne (Get-Location).ProviderPath -or [Environment]::ProcessPath -cne $env:MCP_PWSH){throw 'binding'}
# One supervised products job. Only the two fixed IDs below can reach this path.
function Receive-MissingArchive([string]$id,[long]$limit){
    $name=$id.ToLowerInvariant()+'.nupkg'
    $url=[uri]$urls[$id]
    $handler=[Net.Http.HttpClientHandler]::new()
    $client=$null
    try {
        $handler.AllowAutoRedirect=$false
        $handler.UseCookies=$false
        $handler.UseProxy=$false
        $handler.UseDefaultCredentials=$false
        $handler.CheckCertificateRevocationList=$true
        $client=[Net.Http.HttpClient]::new($handler,$false)
        $client.MaxResponseContentBufferSize=$files[$id]
        $ms=$limit-[Environment]::TickCount64
        if($ms -le 0 -or $ms -gt 45000){throw 'budget'}
        $client.Timeout=[TimeSpan]::FromMilliseconds($ms)
        # Standard response-content buffering keeps the body under the same timeout.
        $res=$client.GetAsync($url).GetAwaiter().GetResult()
        try {
            if([int]$res.StatusCode -ne 200 -or $res.RequestMessage.RequestUri -ne $url -or
               $res.Headers.Location -or $res.Content.Headers.ContentRange -or
               $res.Content.Headers.ContentEncoding.Count){throw 'response'}
            [byte[]]$body=$res.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            if($body.Length -ne $files[$id] -or
               [Convert]::ToHexString([Security.Cryptography.SHA512]::HashData($body)) -cne $pins[$name] -or
               [Environment]::TickCount64 -ge $limit){throw 'archive'}
            $out=[IO.File]::Open((Join-Path $feed $name),'CreateNew','Write','None')
            try{$out.Write($body,0,$body.Length)}finally{$out.Dispose()}
            if([Environment]::TickCount64 -ge $limit){throw 'budget'}
        }finally{$res.Dispose()}
    }finally{
        if($null -ne $client){$client.Dispose()}
        $handler.Dispose()
    }
}
function Confirm-LocalFeed {
    $exe='C:\Program Files\dotnet\dotnet.exe'
    $sdk='C:\Program Files\dotnet\sdk\10.0.405'
    $feed=Join-Path $env:RUNNER_TEMP 'mcp25-reviewed-feed'
    $recipeFile="$PSScriptRoot\sender-recipe.json"
    if((Get-FileHash -LiteralPath $recipeFile).Hash -cne '7B507852FEFC6D0D343E2E76BB85CF9AE1505FA88B26456BE252519D70BD3B20'){throw 'recipe'}
    $pins=(Get-Content -LiteralPath $recipeFile -Raw|ConvertFrom-Json -AsHashtable).feedSHA512
    $files=[ordered]@{
        'Microsoft.NET.ILLink.Tasks.10.0.16'=1538246
        'Microsoft.NETCore.App.Runtime.win-x64.10.0.16'=39991624
    }
    $tools=@{
        'NuGet.Packaging.dll'='5E2F8610D3F902350078A57B443F2AED56E714876312F77F51F1E07D59F062DE'
        'NuGet.Commands.dll'='2FA7A7651CD6E1AED850658ECA2D824C6757A69153FCC31198DF792FEC688300'
        'NuGet.CommandLine.XPlat.dll'='3CA5E0C59B78B574F17A0126608960B905AD0846FAE3A5996F498F5D134D391C'
    }
    if($env:NUGET_CERT_REVOCATION_MODE -and $env:NUGET_CERT_REVOCATION_MODE -ine 'online'){throw 'trust'}
    foreach($dll in $tools.Keys){
        if((Get-FileHash -LiteralPath "$sdk\$dll").Hash -cne $tools[$dll]){throw 'verifier'}
    }
    if($pins.Count -ne 2 -or (Get-FileHash -LiteralPath "$root\global.json").Hash -cne '73E4565F03925C448C170E3803DDA3C1C5A951CE219AD6B1043293B741581D35'){throw 'inputs'}
    $available=@([IO.Directory]::GetFileSystemEntries($feed)|ForEach-Object{[IO.Path]::GetFileName($_)})
    $present=@($files.Keys|Where-Object{$available -ccontains ($_.ToLowerInvariant()+'.nupkg')})
    $absent=@($files.Keys|Where-Object{$_ -cnotin $present})
    $names=@($absent|ForEach-Object{$_.ToLowerInvariant()+'.nupkg'})
    if($available.Count -ne $present.Count -or ($names -join '+') -cne $Missing){throw 'inventory'}
    if($absent.Count){
        # Approved scope only. A reviewed, immutable release is still required.
        $urls=@{}
        $terms=@('184775404|1428503975|windows-2025|qualification|1|1|missing-only|no-install|no-export')
        foreach($id in @($files.Keys)){
            $name=$id.ToLowerInvariant()+'.nupkg'
            $slug=$name.Substring(0,$name.Length-'.10.0.16.nupkg'.Length)
            $urls[$id]="https://api.nuget.org/v3-flatcontainer/$slug/10.0.16/$name"
            $terms+=($urls[$id]+'|'+$files[$id]+'|'+$pins[$name])
        }
        $scope=[Text.Encoding]::ASCII.GetBytes(($terms -join [char]10))
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($scope)) -cne
           'C030218B22CA0DA3954BE42E715823A4B32633F9EFF0DC72D93A32129D929A47'){throw 'scope'}
        $approvedRelease='08340d99230740e69c0b96b5984d2d34'
        if($approvedRelease -cnotmatch '\A[a-f0-9]{32}\z' -or
           $env:MCP25_RELEASE -cne $approvedRelease -or $env:MCP25_RELEASE_PIN -cne $approvedRelease -or
           $env:MCP25_ALLOCATION -cnotmatch '\A[A-F0-9]{64}\z' -or
           $env:GITHUB_RUN_NUMBER -cne '1' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or
           $env:GITHUB_JOB -cne 'qualification' -or $env:GITHUB_ACTOR -cne 'AnthonyCOlsen' -or
           $env:GITHUB_ACTOR_ID -cne '184775404' -or $env:GITHUB_TRIGGERING_ACTOR -cne 'AnthonyCOlsen' -or
           $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_REPOSITORY_ID -cne '1428503975' -or
           $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){throw 'cache only'}
    }
    $env:DOTNET_CLI_HOME="$root\verify-home"
    if((& $exe --version) -cne '10.0.405' -or $LASTEXITCODE){throw 'version'}
    # Validate cached signatures first. Never refetch on any verification failure.
    $limit=0L
    foreach($id in ($present+$absent)){
        if($id -cin $absent){
            if(!$limit){
                $now=[Environment]::TickCount64
                $armed=[long]$env:MCP25_ARMED_MS
                if($armed -le 0 -or $armed -gt $now){throw 'arm'}
                $limit=[Math]::Min($now+45000L,$armed+1492000L)
            }
            Receive-MissingArchive $id $limit
        }
        $name=$id.ToLowerInvariant()+'.nupkg'
        $path=Join-Path $feed $name
        $held=[IO.File]::Open($path,'Open','Read','Read')
        try {
            if($held.Length -ne $files[$id] -or [Convert]::ToHexString([Security.Cryptography.SHA512]::HashData($held)) -cne $pins[$name]){throw 'archive'}
            $log=@(& $exe nuget verify $path --all --verbosity detailed 2>&1)
            if($LASTEXITCODE -or ($log|Where-Object{$_ -isnot [string] -or $_ -match '^\s*(warning|error|warn|fail)\b'})){throw 'signature'}
            $lines=@($log|ForEach-Object{$_.Trim()})
            $types=@($lines -cmatch '^Signature type: ')
            $hashes=@($lines -cmatch '^SHA256 hash: ')
            if(($types -join '|') -cne 'Signature type: Author|Signature type: Repository' -or
               $hashes.Count -ne 4 -or
               $hashes[0] -cne 'SHA256 hash: 9A1B131BEE0605433056A4EA3815478A8E177961A968C6C0027C1093D1FEB630' -or
               $hashes[2] -cne 'SHA256 hash: 1F4B311D9ACC115C8DC8018B5A49E00FCE6DA8E2855F9F014CA6F34570BC482D' -or
               @($lines -ceq 'Verifying the repository countersignature with certificate:').Count -ne 1 -or
               @($lines -ceq "Successfully verified package '$id'.").Count -ne 1){throw 'signers'}
            $held.Position=0
            if([Convert]::ToHexString([Security.Cryptography.SHA512]::HashData($held)) -cne $pins[$name]){throw 'changed'}
        }finally{$held.Dispose()}
    }
}
if($role -ceq 'products'){
  $previousHome=$env:DOTNET_CLI_HOME
  try{Confirm-LocalFeed}finally{$env:DOTNET_CLI_HOME=$previousHome}
  & "$PSScriptRoot\ProductPair.ps1"
  if($LASTEXITCODE){throw 'product'}
  return
}
Set-StrictMode -Version Latest
$exe='C:\Program Files\dotnet\dotnet.exe'
$env:VSROOT='C:\Program Files\Microsoft Visual Studio\18\Enterprise'
$env:BUILD_SOURCE=$src="$root\src"
$env:BUILD_HOME=$b="$root\out"
$env:DOTNET_CLI_HOME="$root\home"
$env:NUGET_PACKAGES="$root\packages"
$env:NUGET_HTTP_CACHE_PATH="$root\http"
$env:TEMP=$env:TMP="$root\temp"
if($role -ceq 'B'){
  $reviewed09='MEASURE_ONLY'
  . "$root\managed.ps1"
  return
}
if($role -ceq 'receiver'){
  $recipe=Get-Content "$PSScriptRoot\receiver-recipe.json" -Raw|ConvertFrom-Json -AsHashtable
  foreach($k in $recipe.childSettings.Keys){[Environment]::SetEnvironmentVariable($k,$recipe.childSettings[$k].Replace('{R}',$root),'Process')}
  Set-Location -LiteralPath $recipe.workingDirectory.Replace('{R}',$root)
  if((& $exe --version) -cne '10.0.405' -or $LASTEXITCODE){throw 'sdk'}
  foreach($index in 1,2){
    $vector=@($recipe.commands[$index]|ForEach-Object{$_.Replace('{R}',$root)})
    & $exe @vector
    if($LASTEXITCODE){throw 'receiver'}
  }
  return
}
if($role -ceq 'sender'){
  $recipe=Get-Content -LiteralPath "$PSScriptRoot\sender-recipe.json" -Raw | ConvertFrom-Json -AsHashtable
  foreach($k in $recipe.environment.Keys){[Environment]::SetEnvironmentVariable($k,$recipe.environment[$k].Replace('{R}',$root),'Process')}
  Set-Location -LiteralPath "$root\sender"
  foreach($key in 'version','restore','publish'){
    $vector=@($recipe.commands[$key]|ForEach-Object{$_.Replace('{R}',$root)})
    if($key -ceq 'version'){
      if((& $exe @vector) -cne '10.0.405' -or $LASTEXITCODE){throw 'sdk'}
    }else{
      & $exe @vector
      if($LASTEXITCODE){throw 'sender'}
    }
  }
  return
}
Set-Location -LiteralPath $src
if((& $exe --version) -cne '10.0.405' -or $LASTEXITCODE){throw 'sdk'}
$part=$role.Split('.')[1]
if($part -in 'supervisor','owner'){
  $project=if($part -eq 'owner'){'North.csproj'}else{'Supervisor.csproj'}
  $flags=@('--artifacts-path',$b,'--disable-build-servers','-p:NuGetAudit=true','-p:Deterministic=true','-p:TreatWarningsAsErrors=true','-p:ImportDirectoryBuildProps=false','-p:ImportDirectoryBuildTargets=false','-p:ManagePackageVersionsCentrally=false','-p:UseSharedCompilation=false',"-p:PathMap=$src=X:\src%2C$b=X:\out")
  & $exe restore $project --locked-mode --source "$root\feed" @flags
  if($LASTEXITCODE){throw 'restore'}
  & $exe build $project -c Release --no-restore @flags
  if($LASTEXITCODE){throw 'compiler'}
}else{
  $env:PG09_MODE='MEASURE_ONLY'
  [void](New-Item -ItemType Directory -Path "$b\native")
  & "$root\native.cmd" $role
  if($LASTEXITCODE){throw 'native'}
}
