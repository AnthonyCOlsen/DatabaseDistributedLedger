#requires -Version 7.4
# Source-only. No stage runs until an independently reviewed revision enables it.
param([string]$Work,[string]$Commit,[string]$Tree,[string]$Sdk)
$ErrorActionPreference='Stop'
$approved=$false
if (!$approved -or !$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {throw 'Blocked'}
if ((git rev-parse HEAD) -cne $Commit -or $LASTEXITCODE -or (git rev-parse 'HEAD^{tree}') -cne $Tree -or $LASTEXITCODE -or
    (git status --porcelain) -or $LASTEXITCODE -or $Commit -cne $env:GITHUB_SHA -or $Tree -cnotmatch '^[a-f0-9]{40}$' -or $Commit -cnotmatch '^[a-f0-9]{40}$') {throw 'Source'}
if ((git ls-files --others --ignored --exclude-standard) -or (Get-Location).Path -ne $env:GITHUB_WORKSPACE -or $LASTEXITCODE) {throw 'Clean checkout required'}
$root=[IO.Path]::GetFullPath($Work)
if ((Split-Path $root) -ne [IO.Path]::TrimEndingDirectorySeparator($env:RUNNER_TEMP) -or (Split-Path $root -Leaf) -cnotmatch '^visual-[0-9a-f]{32}$' -or
    (@(Get-ChildItem -LiteralPath $root -Force).Name -join ',') -cne 'private.log') {throw 'Workspace'}
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
$env:DOTNET_NOLOGO='true'
$env:NUGET_PACKAGES="$root/nuget"
$env:DOTNET_CLI_HOME="$root/home"
$env:NUGET_HTTP_CACHE_PATH="$root/http"
$dotnet=(Get-Command dotnet -CommandType Application | Select-Object -First 1).Source
$selected=& $dotnet --version
if ($LASTEXITCODE -or $selected -cne $Sdk) {throw 'SDK'}
$list=& $dotnet --list-sdks
if ($LASTEXITCODE) {throw 'inventory'}
$runtimes=& $dotnet --list-runtimes
if ($LASTEXITCODE) {throw 'runtime'}
$stage="$root/stage"
& ./build/Build-DashboardHost.ps1 -Stage $stage -NuGetOrg
& ./tests/DeveloperTests/Test-DashboardBundle.ps1 -Stage $stage
foreach ($project in 'ledgerctl','UDDL.DashboardHost') {
    $entry="src/$project/$project.csproj"
    & $dotnet restore $entry --locked-mode --source https://api.nuget.org/v3/index.json
    if ($LASTEXITCODE) {throw 'locked restore'}
    & $dotnet build $entry -c Release --no-restore
    if ($LASTEXITCODE) {throw 'ordinary build'}
}
& ./tests/DeveloperTests/Test-DashboardHost.ps1 -PublishedHost ./src/UDDL.DashboardHost/bin/Release/net10.0 -BundledHost "$stage/out"
if ((git status --porcelain --untracked-files=no) -or $LASTEXITCODE) {throw 'tracked mutation'}
$cli=(Resolve-Path 'src/ledgerctl/bin/Release/net10.0').Path
$inventory=[ordered]@{}
foreach($file in Get-ChildItem -LiteralPath $cli -Force){
    if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'CLI shape'}
    $inventory[$file.Name]=(Get-FileHash -LiteralPath $file.FullName).Hash
}
foreach($name in 'ledgerctl.exe','ledgerctl.dll','ledgerctl.deps.json','ledgerctl.runtimeconfig.json','UserDimensions.Ledger.dll'){
    if(!$inventory.Contains($name)){throw 'CLI missing'}
}
$manifest="$stage/host-manifest.json"
$receipt=Get-Content -LiteralPath $manifest -Raw|ConvertFrom-Json -AsHashtable
if($receipt.sdk -cne $selected -or $receipt.source -cne 'Online' -or $receipt.files.Count -ne 341){throw 'receipt'}
& ./build/Test-DashboardPayload.ps1 -Directory "$stage/out" -Receipt $receipt
$zip="$root/same-job.zip"
[IO.Compression.ZipFile]::CreateFromDirectory("$stage/out",$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
[ordered]@{commit=$Commit;tree=$Tree;cwd=$PWD.Path;dotnet=$dotnet;sdk=$selected;sdks=@($list);runtimes=@($runtimes)
    cli=$inventory;manifest=(Get-FileHash $manifest).Hash;archive=(Get-FileHash $zip).Hash
    run=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;runtime=$receipt.version
}|ConvertTo-Json -Depth 6|Set-Content "$root/build.json" -Encoding utf8NoBOM
