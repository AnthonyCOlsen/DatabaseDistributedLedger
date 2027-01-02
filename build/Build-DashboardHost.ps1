#requires -Version 7.2
<#
.SYNOPSIS
Build the optional self-contained Windows x64 managed Dashboard host in a fresh external directory.
.DESCRIPTION
Supply -OfflineCache with a populated NuGet global-packages layout, or explicitly select -NuGetOrg.
Run from a clean checkout. Only the out directory is the host payload. Keep its adjacent receipt
for comparison. This build does not install a service or enable any feature.
For an opt-in paired build, pass -RegisteredWindowsWalRoot
(the Step 2 output root) and -RegisteredManifestSha256 (independent lowercase SHA-256).
For the full Step 4 package also supply -CompanionRoot (embedded/, telemetry/ and
companion-manifest.json) and -CompanionManifestSha256 from the reviewed companion build.
The manifest binds rid, projector_sha256, telemetry_source and files (relative paths with
forward slashes and uppercase SHA-256 values). Retain the Step 2 package separately. Installed operation and browser qualification are separate.
#>
[CmdletBinding(DefaultParameterSetName='Offline')]
param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory,ParameterSetName='Offline')][string]$OfflineCache,
    [Parameter(Mandatory,ParameterSetName='Online')][switch]$NuGetOrg,
    [ValidateNotNullOrEmpty()][string]$RegisteredWindowsWalRoot,
    [ValidatePattern('\A[0-9a-f]{64}\z',Options='None')][string]$RegisteredManifestSha256,
    [ValidateNotNullOrEmpty()][string]$CompanionRoot,
    [ValidatePattern('\A[0-9a-f]{64}\z',Options='None')][string]$CompanionManifestSha256
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Requires Windows x64 PowerShell'
}
$root = (Resolve-Path "$PSScriptRoot/..").Path
$Stage = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Stage, $PWD.Path))
if ($Stage.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $Stage) -or $Stage -match '[;*?%$]') { throw 'Use a new external stage' }
# A registered service provisions fresh locations from its own app base.
# Copy only the validated projector pair. The Step 2 reader stays separate.
function Read-RegisteredPair([string]$directory, [string]$expected) {
    $directory = [IO.Path]::GetFullPath($directory, $PWD.Path)
    $manifestPath = Join-Path $directory 'package-manifest.json'
    $payload = Join-Path $directory 'package'
    $raw = [IO.File]::ReadAllBytes($manifestPath)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant() -cne $expected) {
        throw 'Step 2 receipt differs from independent pin'
    }
    $info = [Text.UTF8Encoding]::new($false,$true).GetString($raw) | ConvertFrom-Json -AsHashtable
    if ($info.format -cne 'uddl-step2-build-package-v1' -or $info.platform -cne 'win-x64' -or
        [IO.Path]::TrimEndingDirectorySeparator([string]$info.sourceRoot) -ine $root -or $info.nativeSelection -cne 'UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1') {
        throw 'Expected registered Windows package from this checkout'
    }
    $reader = $info.wal.reader_sha256
    $writer = $info.wal.projector_sha256
    if ($reader -isnot [string] -or $writer -isnot [string] -or $reader -ceq $writer -or
        $reader -cnotmatch '\A[0-9a-f]{64}\z' -or $writer -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid registered WAL role pins'
    }
    $descriptor = 'projector\projection-engine.v1.json'
    $module = 'projector\sqlite3.projector.dll'
    $pins = @{}
    foreach ($relative in 'sqlite3.dll',$module,$descriptor,'UserDimensions.Ledger.dll','nethost.dll') {
        $entries = @($info.files | Where-Object { $_.path -ieq $relative })
        $item = Get-Item -Force -LiteralPath (Join-Path $payload $relative)
        $node = $item
        while ($null -ne $node) {
            if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected WAL source' }
            $node = if ($node -is [IO.FileInfo]) { $node.Directory } else { $node.Parent }
        }
        if ($item.PSIsContainer -or $entries.Count -ne 1 -or $entries[0].path -cne $relative -or
            $item.Length -ne $entries[0].bytes -or $item.Length -lt 1 -or
            ($relative -eq $module -and $item.Length -gt 64MB) -or
            ($relative -eq $descriptor -and $item.Length -gt 4096)) { throw 'Unexpected WAL input' }
        $digest = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
        if ($digest -cne $entries[0].sha256) { throw 'WAL payload differs from receipt' }
        $pins[$relative] = $digest.ToLowerInvariant()
    }
    $canonical = '{"format":"UDDL-PROJECTION-ENGINE","version":1,"sqlite_sha256":"' + $writer + '"}'
    $descriptorHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))).ToLowerInvariant()
    if ($pins['sqlite3.dll'] -cne $reader -or $pins[$module] -cne $writer -or $pins[$descriptor] -cne $descriptorHash) {
        throw 'Registered reader, projector and descriptor disagree'
    }
    return [ordered]@{package_sha256=$expected;reader_sha256=$reader;projector_sha256=$writer;descriptor_sha256=$descriptorHash}
}
$registered = $PSBoundParameters.ContainsKey('RegisteredWindowsWalRoot')
if ($registered -ne $PSBoundParameters.ContainsKey('RegisteredManifestSha256')) { throw 'Supply both registered package arguments' }
if ($registered) {
    $RegisteredWindowsWalRoot = [IO.Path]::GetFullPath($RegisteredWindowsWalRoot, $PWD.Path)
    $pair = Read-RegisteredPair $RegisteredWindowsWalRoot $RegisteredManifestSha256
}
$full = $PSBoundParameters.ContainsKey('CompanionRoot')
if ($full -ne $PSBoundParameters.ContainsKey('CompanionManifestSha256') -or ($full -and !$registered)) {
    throw 'Companions require both companion arguments and a registered WAL pair'
}
if ($full) {
    $CompanionRoot = [IO.Path]::GetFullPath($CompanionRoot, $PWD.Path)
    $raw = [IO.File]::ReadAllBytes((Join-Path $CompanionRoot 'companion-manifest.json'))
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant() -cne $CompanionManifestSha256) {
        throw 'Companion receipt differs from independent pin'
    }
    $inputs = [Text.UTF8Encoding]::new($false,$true).GetString($raw) | ConvertFrom-Json -AsHashtable
    $roles = [ordered]@{
        Helper='uddl-embedded-read.exe'; Reader='sqlite3.dll'; Bridge='UserDimensions.Ledger.dll'
        NetHost='nethost.dll'; Crypto='BouncyCastle.Cryptography.dll'; Compress='SharpCompress.dll'
        Deps='UserDimensions.Ledger.deps.json'; RuntimeConfig='UserDimensions.Ledger.runtimeconfig.json'
    }
    $paths = @(@($roles.Values) + @('LICENSE','THIRD_PARTY_NOTICES.txt') | ForEach-Object { "embedded/$_" })
    $paths += 'telemetry/uddl_telemetry_sqlite3.dll'
    if ($inputs.rid -cne 'win-x64' -or $inputs.projector_sha256 -cne $pair.projector_sha256 -or
        $inputs.telemetry_source -cne 'cc0dd4aa2103947dfc019d8e8103c298906ccf36' -or
        $inputs.files -isnot [Collections.IDictionary] -or $inputs.files.Count -ne $paths.Count) {
        throw 'Expected matching Windows companions and upstream SQLite 3.54.1'
    }
    foreach ($path in $paths) {
        $digest = $inputs.files[$path]
        if ($inputs.files.Keys -cnotcontains $path -or $digest -isnot [string] -or $digest -cnotmatch '\A[0-9A-F]{64}\z') {
            throw 'Invalid companion pin'
        }
        $file = Get-Item -LiteralPath (Join-Path $CompanionRoot $path) -Force
        if ($file.PSIsContainer -or !$file.Length) { throw 'Unexpected companion source' }
        for ($node = $file.Directory; $null -ne $node; $node = $node.Parent) {
            if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected companion source' }
        }
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $file.FullName).Hash -cne $digest) { throw 'Companion source mismatch' }
    }
}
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
    $targets = @'
<Project>
  <PropertyGroup>
    <NuGetLockFilePath>$(MSBuildThisFileDirectory)$(MSBuildProjectName).lock.json</NuGetLockFilePath>
  </PropertyGroup>
  <ItemGroup Condition="'$(MSBuildProjectName)' == 'UDDL.DashboardHost' And Exists('$(NetCoreTargetingPackRoot)/Microsoft.NETCore.App.Host.win-x64/$(RuntimeFrameworkVersion)')">
    <PackageDownload Include="Microsoft.NETCore.App.Host.win-x64" Version="[$(RuntimeFrameworkVersion)]" />
  </ItemGroup>
</Project>
'@
    if ($full) {
        # Only fixed role names and verified hex enter the host Ledger assembly.
        $metadata = foreach ($role in $roles.Keys) {
            $pin = $inputs.files["embedded/$($roles[$role])"].ToLowerInvariant()
            '    <AssemblyMetadata Include="UddlMcp{0}Sha256" Value="{1}" />' -f $role,$pin
        }
        $group = '  <ItemGroup Condition="''$(MSBuildProjectName)'' == ''UserDimensions.Ledger''">'
        $targets = $targets.Replace('</Project>', ((@($group) + $metadata + @('  </ItemGroup>','</Project>')) -join [Environment]::NewLine))
    }
    $targets | Set-Content -LiteralPath "$Stage/locks.targets" -Encoding utf8NoBOM
    $opts = @("-p:RuntimeIdentifier=$rid", '-p:SelfContained=true', "-p:RuntimeFrameworkVersion=$version",
        '-p:DisableTransitiveFrameworkReferenceDownloads=true', "-p:CustomAfterMicrosoftCommonTargets=$Stage/locks.targets",
        "-p:ArtifactsPath=$Stage/artifacts", '-p:RestoreLockedMode=true', "-p:RestorePackagesPath=$Stage/packages")
    if ($registered) {
        $opts += @('-p:UddlWindowsWalCompileOnly=true', "-p:UddlWindowsProjectorSha256=$($pair.projector_sha256)")
    }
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
    if ($registered) {
        $pair['projector_directory'] = 'projector'
        $receipt['wal'] = $pair
        $projector = Join-Path $out 'projector'
        New-Item -ItemType Directory -Path $projector | Out-Null
        foreach ($leaf in 'projection-engine.v1.json','sqlite3.projector.dll') {
            [IO.File]::Copy((Join-Path $RegisteredWindowsWalRoot "package/projector/$leaf"), (Join-Path $projector $leaf))
        }
    }
    if ($full) {
        foreach ($folder in 'embedded','telemetry') {
            New-Item -ItemType Directory -Path (Join-Path $out $folder) | Out-Null
        }
        foreach ($path in $paths) {
            [IO.File]::Copy((Join-Path $CompanionRoot $path), (Join-Path $out $path))
        }
        $receipt['companions'] = $inputs.files
        $receipt['telemetry_source'] = $inputs.telemetry_source
    }
    & "$PSScriptRoot/Test-DashboardPayload.ps1" -Directory $out -Receipt $receipt
    foreach ($file in $locks.Keys) {
        if ((Get-FileHash $file).Hash -cne $locks[$file]) { throw 'Source lock changed' }
    }
    $receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$Stage/host-manifest.json" -Encoding utf8NoBOM
} finally {
    $env:NUGET_HTTP_CACHE_PATH, $env:NUGET_SCRATCH = $old
    Pop-Location
}
