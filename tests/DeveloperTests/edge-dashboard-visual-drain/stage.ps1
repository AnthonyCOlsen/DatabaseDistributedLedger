#requires -Version 7.4
# Source-only. No stage runs until an independently reviewed revision enables it.
param([string]$Work,[string]$Commit,[string]$Tree,[string]$Sdk,[string]$ApprovedExe,[string]$ApprovedDigest)
$ErrorActionPreference='Stop'
function Set-VisualStep([string]$Name) {
    # Best effort and outside the stage directory. Failures never change a check.
    try { [IO.File]::WriteAllText($env:VISUAL_STEP,$Name) } catch {}
}
$approved=($env:GITHUB_SHA -cmatch '^[a-f0-9]{40}$' -and $env:W_MERGE -ceq $env:GITHUB_SHA -and
    $env:GITHUB_RUN_NUMBER -ceq '1' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:W_APPROVE -ceq 'true' -and
    $env:GITHUB_ACTOR -ceq 'AnthonyCOlsen' -and $env:GITHUB_TRIGGERING_ACTOR -ceq 'AnthonyCOlsen' -and
    $env:GITHUB_REPOSITORY -ceq 'AnthonyCOlsen/DatabaseDistributedLedger' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and
    $env:GITHUB_WORKFLOW_REF -ceq 'AnthonyCOlsen/DatabaseDistributedLedger/.github/workflows/edge-dashboard-visual-drain.yml@refs/heads/main' -and
    $env:W_PR -cmatch '^[1-9][0-9]{0,8}$' -and $env:GITHUB_JOB -ceq 'empty' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch')
if (!$approved -or !$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {throw 'Blocked'}
Set-VisualStep 'INIT'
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
function Assert-VisualResolution($Command,$Expected,$ExpectedHash) {
    if ($Command.CommandType -ne 'Application' -or $Command.Source -ine $Expected -or
        ![IO.Path]::IsPathFullyQualified($Expected) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$' -or
        (Get-Item -LiteralPath $Expected).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $Expected -Algorithm SHA256).Hash -cne $ExpectedHash) {throw 'SDK host'}
}
function Confirm-VisualHost {
    Assert-VisualResolution (Get-Command dotnet -ErrorAction Stop) $ApprovedExe $ApprovedDigest
}
Confirm-VisualHost
$dotnet=$ApprovedExe
Set-VisualStep 'SDK'
$selected=& $dotnet --version
if ($LASTEXITCODE -or $selected -cne $Sdk) {throw 'SDK'}
Set-VisualStep 'LIST'
$list=& $dotnet --list-sdks
if ($LASTEXITCODE) {throw 'inventory'}
$runtimes=& $dotnet --list-runtimes
if ($LASTEXITCODE) {throw 'runtime'}
$stage="$root/stage"
$originalPath=$env:PATH
try {
    $env:PATH=[IO.Path]::GetDirectoryName($ApprovedExe)
    Confirm-VisualHost
    Set-VisualStep 'PACKAGE'
    & ./build/Build-DashboardHost.ps1 -Stage $stage -NuGetOrg
} finally {
    $env:PATH=$originalPath
}
Confirm-VisualHost
Set-VisualStep 'BUNDLE'
& ./tests/DeveloperTests/Test-DashboardBundle.ps1 -Stage $stage
foreach ($project in 'ledgerctl','UDDL.DashboardHost') {
    $entry="src/$project/$project.csproj"
    Set-VisualStep ($project+'_RESTORE')
    & $dotnet restore $entry --locked-mode --source https://api.nuget.org/v3/index.json
    if ($LASTEXITCODE) {throw 'locked restore'}
    Set-VisualStep ($project+'_BUILD')
    & $dotnet build $entry -c Release --no-restore
    if ($LASTEXITCODE) {throw 'ordinary build'}
}
Set-VisualStep 'ISOLATION'
& ./tests/DeveloperTests/Test-DashboardHost.ps1 -PublishedHost ./src/UDDL.DashboardHost/bin/Release/net10.0 -BundledHost "$stage/out"
if ((git status --porcelain --untracked-files=no) -or $LASTEXITCODE) {throw 'tracked mutation'}
Set-VisualStep 'CLI_FILES'
$cli=(Resolve-Path 'src/ledgerctl/bin/Release/net10.0').Path
$inventory=[ordered]@{}
foreach($file in Get-ChildItem -LiteralPath $cli -Force){
    if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'CLI shape'}
    $inventory[$file.Name]=(Get-FileHash -LiteralPath $file.FullName).Hash
}
foreach($name in 'ledgerctl.exe','ledgerctl.dll','ledgerctl.deps.json','ledgerctl.runtimeconfig.json','UserDimensions.Ledger.dll'){
    if(!$inventory.Contains($name)){throw 'CLI missing'}
}
Set-VisualStep 'MANIFEST'
$manifest="$stage/host-manifest.json"
$receipt=Get-Content -LiteralPath $manifest -Raw|ConvertFrom-Json -AsHashtable
if($receipt.sdk -cne $selected -or $receipt.source -cne 'Online' -or $receipt.files.Count -ne 341){throw 'receipt'}
& ./build/Test-DashboardPayload.ps1 -Directory "$stage/out" -Receipt $receipt
Set-VisualStep 'ZIP'
$zip="$root/same-job.zip"
[IO.Compression.ZipFile]::CreateFromDirectory("$stage/out",$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
[ordered]@{commit=$Commit;tree=$Tree;cwd=$PWD.Path;dotnet=$dotnet;sdk=$selected;sdks=@($list);runtimes=@($runtimes)
    cli=$inventory;manifest=(Get-FileHash $manifest).Hash;archive=(Get-FileHash $zip).Hash
    run=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;runtime=$receipt.version
}|ConvertTo-Json -Depth 6|Set-Content "$root/build.json" -Encoding utf8NoBOM
