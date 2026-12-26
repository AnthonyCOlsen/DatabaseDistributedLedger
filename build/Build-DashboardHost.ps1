#requires -Version 7.2
<#
.SYNOPSIS
Build the optional self-contained Windows x64 managed Dashboard host in a fresh external directory.
.DESCRIPTION
Supply -OfflineCache with a populated NuGet global-packages layout, or explicitly select -NuGetOrg.
Run from a clean checkout. Only the out directory is the host payload. Keep its adjacent receipt
for comparison. This development build does not install a service, enable viewing, or package
registered native components. Linux, installed operation and browser qualification are separate.
#>
[CmdletBinding(DefaultParameterSetName='Offline')]
param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory,ParameterSetName='Offline')][string]$OfflineCache,
    [Parameter(Mandatory,ParameterSetName='Online')][switch]$NuGetOrg
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Requires Windows x64 PowerShell'
}
$root = (Resolve-Path "$PSScriptRoot/..").Path
$Stage = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Stage, $PWD.Path))
if ($Stage.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $Stage) -or $Stage -match '[;*?%$]') { throw 'Use a new external stage' }
$feed = if ($NuGetOrg) { 'https://api.nuget.org/v3/index.json' }
        else { (Resolve-Path -LiteralPath $OfflineCache).Path }
$rid = 'win-x64'
$version = '10.0.16'
# PackageDownload items are outside the project dependency locks. Pin the complete signed
# NuGet.org archives independently. Review all three together on a servicing change.
$packs = [ordered]@{
    'Microsoft.NETCore.App.Runtime.win-x64' = 'E5ECD16B22CC7E7268A7974845E343F893749E17D60A0C5AF3913401C534BCFC'
    'Microsoft.AspNetCore.App.Runtime.win-x64' = '063A62B6B69C8C7BCBAF06CB3FDD3679A804724D00745C57DC624637EE88D97C'
    'Microsoft.NETCore.App.Host.win-x64' = 'D62E00BBC67DCF36519F938FC36CDA246DA8DB8C06AC9DF98F31BAC9B3206555'
}
$projects = 'UDDL.DashboardHost','UserDimensions.Ledger'
$entry = 'src/UDDL.DashboardHost/UDDL.DashboardHost.csproj'
$locks = @{}
$old = $env:NUGET_HTTP_CACHE_PATH, $env:NUGET_SCRATCH
Push-Location $root
try {
    $sdk = dotnet --version
    if ($LASTEXITCODE -or $sdk -cnotmatch '^(10\.0\.4(0[3-9]|[1-9][0-9])|11\.0\.101)$') { throw 'Unverified Dashboard packaging SDK' }
    New-Item -ItemType Directory -Path $Stage | Out-Null
    $env:NUGET_HTTP_CACHE_PATH = "$Stage/http"
    $env:NUGET_SCRATCH = "$Stage/temp"
    foreach ($name in $projects) {
        $file = "src/$name/packages.lock.json"
        $locks[$file] = (Get-FileHash $file).Hash
        $lock = Get-Content $file -Raw | ConvertFrom-Json -AsHashtable
        if ($lock.dependencies.Count -ne 1 -or !$lock.dependencies.Contains('net10.0')) {
            throw 'Review changed lock targets'
        }
        $lock.dependencies["net10.0/$rid"] = [ordered]@{}
        $lock | ConvertTo-Json -Depth 40 | Set-Content -LiteralPath "$Stage/$name.lock.json" -Encoding utf8NoBOM
    }
    # An installed matching host pack suppresses the SDK's download. Still require
    # the pinned archive and publish from the template verified below.
    @'
<Project>
  <PropertyGroup>
    <NuGetLockFilePath>$(MSBuildThisFileDirectory)$(MSBuildProjectName).lock.json</NuGetLockFilePath>
  </PropertyGroup>
  <ItemGroup Condition="'$(MSBuildProjectName)' == 'UDDL.DashboardHost' And Exists('$(NetCoreTargetingPackRoot)/Microsoft.NETCore.App.Host.win-x64/$(RuntimeFrameworkVersion)')">
    <PackageDownload Include="Microsoft.NETCore.App.Host.win-x64" Version="[$(RuntimeFrameworkVersion)]" />
  </ItemGroup>
</Project>
'@ | Set-Content -LiteralPath "$Stage/locks.targets" -Encoding utf8NoBOM
    $opts = @("-p:RuntimeIdentifier=$rid", '-p:SelfContained=true', "-p:RuntimeFrameworkVersion=$version",
        '-p:DisableTransitiveFrameworkReferenceDownloads=true', "-p:CustomAfterMicrosoftCommonTargets=$Stage/locks.targets",
        "-p:ArtifactsPath=$Stage/artifacts", '-p:RestoreLockedMode=true', "-p:RestorePackagesPath=$Stage/packages")
    dotnet msbuild $entry -nologo -target:GenerateRestoreGraphFile "-p:RestoreGraphOutputPath=$Stage/graph.json" @opts
    if ($LASTEXITCODE) { throw 'Restore graph failed' }
    $graph = Get-Content -LiteralPath "$Stage/graph.json" -Raw | ConvertFrom-Json -AsHashtable
    $pending = [Collections.Generic.HashSet[string]]::new([string[]]$projects)
    foreach ($p in $graph.projects.Values) {
        $name = $p.restore.projectName
        $props = $p.restore.restoreLockProperties
        if (!$pending.Remove($name) -or !$props.restoreLockedMode -or
            $props.nuGetLockFilePath -ne "$Stage\$name.lock.json" -or $p.restore.packagesPath -ne "$Stage\packages") {
            throw 'Unexpected project or lock/cache routing'
        }
        $wanted = if ($name -eq $projects[0]) { $packs.Keys } else { 'Microsoft.NETCore.App.Runtime.win-x64' }
        $requests = $p.frameworks.'net10.0'.downloadDependencies
        if ((($requests.name | Sort-Object) -join ',') -cne (($wanted | Sort-Object) -join ',') -or
            ($requests | Where-Object version -ne "[$version, $version]")) { throw 'Unexpected runtime graph' }
    }
    if ($pending.Count) { throw 'Incomplete graph' }
    dotnet restore $entry --locked-mode --source $feed @opts
    if ($LASTEXITCODE) { throw 'Dashboard restore failed' }
    $template = $null
    $runtimeFiles = @{}
    foreach ($id in $packs.Keys) {
        $lower = $id.ToLowerInvariant()
        $archive = "$Stage/packages/$lower/$version/$lower.$version.nupkg"
        if ((Get-FileHash -LiteralPath $archive).Hash -cne $packs[$id]) { throw "Package mismatch $id" }
        # Compare the signed archive contents with what the SDK actually selects.
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            foreach ($item in $zip.Entries) {
                if ($item.FullName -notmatch '^runtimes/win-x64/(native|lib/net10\.0)/[^/]+$') { continue }
                $stream = $item.Open()
                try { $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
                finally { $stream.Dispose() }
                if ($id -eq 'Microsoft.NETCore.App.Host.win-x64') {
                    if ($item.Name -eq 'apphost.exe') {
                        $template = "$Stage/packages/$lower/$version/$($item.FullName)"
                        if ((Get-FileHash -LiteralPath $template).Hash -cne $digest) { throw 'Apphost mismatch' }
                    }
                } else {
                    $runtimeFiles.Add($item.Name, $digest)
                }
            }
        } finally { $zip.Dispose() }
    }
    if (!$template) { throw 'Missing verified application host' }
    $out = "$Stage/out"
    dotnet publish $entry -c Release --no-restore --self-contained true -r $rid -o $out "-p:AppHostSourcePath=$template" @opts
    if ($LASTEXITCODE) { throw 'Dashboard publish failed' }
    $bin = "$Stage/artifacts/bin/UDDL.DashboardHost/release_win-x64"
    $manifest = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $bin -File -Force | Sort-Object Name) {
        $manifest.Add($file.Name, (Get-FileHash -LiteralPath $file.FullName).Hash)
    }
    $patched = "$Stage/artifacts/obj/UDDL.DashboardHost/release_win-x64/apphost.exe"
    if ($manifest['UDDL.DashboardHost.exe'] -cne (Get-FileHash -LiteralPath $patched).Hash) {
        throw 'Unexpected application host'
    }
    $receipt = [ordered]@{sdk=$sdk; rid=$rid; version=$version; source=$PSCmdlet.ParameterSetName
        packageSha256=$packs; runtimeFiles=$runtimeFiles; files=$manifest}
    & "$PSScriptRoot/Test-DashboardPayload.ps1" -Directory $out -Receipt $receipt
    foreach ($file in $locks.Keys) {
        if ((Get-FileHash $file).Hash -cne $locks[$file]) { throw 'Source lock changed' }
    }
    $receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$Stage/host-manifest.json" -Encoding utf8NoBOM
} finally {
    $env:NUGET_HTTP_CACHE_PATH, $env:NUGET_SCRATCH = $old
    Pop-Location
}
