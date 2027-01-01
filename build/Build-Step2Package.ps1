# Build-only packaging. Never installs/starts a service or opens a database.
# Run from an existing Windows x64 Native Tools environment after locked restore.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string] $OutputRoot,
    [Parameter(Mandatory=$true)][string] $DotnetHostPack,
    [switch] $RegisteredWindowsWal,
    [ValidateNotNullOrEmpty()][string] $DotnetExecutable,
    # Opt in with a local UDDL Git repository containing the pristine SQLite import.
    [ValidateNotNullOrEmpty()][string] $DashboardCompanionsFrom
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Get-AbsolutePath([string] $Value) {
    if ($Value -notmatch '^[A-Za-z]:[\\/]' -or $Value -match '["\r\n]') {
        throw 'Use an absolute local drive path without quotes or newlines.'
    }
    return [IO.Path]::GetFullPath($Value).TrimEnd('\')
}
function Resolve-DotnetExecutable([string] $ExplicitPath) {
    if (!$ExplicitPath) {
        $hosts = @(Get-Command dotnet.exe -CommandType Application -ErrorAction Stop |
            Select-Object -ExpandProperty Source -Unique)
        if ($hosts.Count -ne 1) {
            throw 'Expected one dotnet.exe. Specify -DotnetExecutable with the absolute path used for restore.'
        }
        $ExplicitPath = $hosts[0]
    }
    $exe = Get-AbsolutePath $ExplicitPath
    if ([IO.Path]::GetFileName($exe) -ine 'dotnet.exe' -or !(Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw 'Expected an existing dotnet.exe file.'
    }
    return $exe
}
function Assert-Unredirected([string] $Value) {
    $cursor = $Value
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Build paths must not traverse a reparse point: $cursor"
            }
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}
function Assert-X64Pe([string] $Path) {
    # Read headers only; never load or execute a candidate DLL to identify it.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $reader = New-Object IO.BinaryReader($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) { throw "Invalid PE image: $Path" }
        $stream.Position = 60
        $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 26)) { throw "Invalid PE header: $Path" }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "Expected a Windows x64 image: $Path"
        }
        $stream.Position = $offset + 24
        if ($reader.ReadUInt16() -ne 0x020b) { throw "Expected a PE32+ image: $Path" }
    }
    finally { $stream.Dispose() }
}
function Invoke-BuildTool([string] $Executable, [string[]] $Arguments, [string] $Working, [string] $Log) {
    # Direct process launch, no shell parsing. All arguments here are fixed options
    # or prevalidated paths; quotes/newlines are refused, including in nmake macros.
    foreach ($argument in $Arguments) {
        if ($argument -match '["\r\n]' -or $argument.EndsWith('\')) {
            throw 'Unsupported build argument.'
        }
    }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Executable
    $start.Arguments = (($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $start.WorkingDirectory = $Working
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (!$process.Start()) { throw 'Build process did not start.' }
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        [IO.File]::WriteAllText($Log + '.log', $out.GetAwaiter().GetResult())
        [IO.File]::WriteAllText($Log + '.err', $err.GetAwaiter().GetResult())
        [IO.File]::WriteAllText($Log + '.exit', [string]$process.ExitCode)
        if ($process.ExitCode -ne 0) { throw "Build failed; inspect $Log.log and $Log.err. Partial output preserved." }
    }
    finally { $process.Dispose() }
}

# Only the reviewed Windows registered variant uses these role-specific
# exports. The five private functions are dllexport in the writer source.
function Get-ProjectorApi {
    @('sqlite3_sourceid','sqlite3_open_v2','sqlite3_close','sqlite3_prepare_v2',
      'sqlite3_step','sqlite3_reset','sqlite3_finalize','sqlite3_column_int64',
      'sqlite3_column_double','sqlite3_column_text','sqlite3_column_type',
      'sqlite3_column_blob','sqlite3_column_bytes','sqlite3_bind_null',
      'sqlite3_bind_int64','sqlite3_bind_double','sqlite3_bind_text','sqlite3_bind_blob',
      'sqlite3_bind_zeroblob','sqlite3_malloc64','sqlite3_free','sqlite3_serialize',
      'sqlite3_deserialize')
}
function Assert-WalReaderMarker([byte[]] $Bytes) {
    # Both roles export the SQLite API. Inspect the lease receipt selected by the reader.
    $image = [Text.Encoding]::ASCII.GetString($Bytes)
    if (!$image.Contains("`0WAL_SNAPSHOT_ACQUIRED`0") -or $image.Contains("`0PROJECTION_LEASE_ACQUIRED`0")) {
        throw 'Expected only the registered Windows WAL reader marker.'
    }
}

function Assert-WalRole([string] $Leaf, [bool] $Writer, [string] $RoleDirectory = $native, [string] $LogDirectory = $OutputRoot) {
    $dll = Join-Path $RoleDirectory $Leaf
    Assert-X64Pe $dll
    $log = Join-Path $LogDirectory ($Leaf + '-exports')
    Invoke-BuildTool $dumpbin @('/nologo','/exports',$dll) $RoleDirectory $log
    $names = @(Get-Content -LiteralPath ($log + '.log') | ForEach-Object {
        if ($_ -cmatch '^\s*\d+\s+[\dA-Fa-f]+\s+[\dA-Fa-f]+\s+(\S+)') { $Matches[1] }
    })
    $private = @('uddlWinStageSessionCycle','uddlWinLiveOpen','uddlWinLiveVisit',
                 'uddlWinLivePages','uddlWinLiveClose')
    $needed = @(Get-ProjectorApi)
    if ($Writer) { $needed += $private }
    else {
        Assert-WalReaderMarker ([IO.File]::ReadAllBytes($dll))
        # Additional read-only client imports beyond the common API.
        $needed += @('sqlite3_db_readonly','sqlite3_file_control','sqlite3_set_authorizer',
            'sqlite3_shutdown','sqlite3_limit','sqlite3_progress_handler','sqlite3_prepare_v3',
            'sqlite3_stmt_readonly','sqlite3_bind_parameter_count','sqlite3_bind_parameter_name',
            'sqlite3_column_count','sqlite3_column_name','sqlite3_column_decltype',
            'sqlite3_errcode','sqlite3_extended_errcode','sqlite3_errmsg')
    }
    foreach ($name in $needed) {
        if ($names -cnotcontains $name) { throw "Missing $Leaf export $name" }
    }
    if (($Writer -and $names.Count -ne $needed.Count) -or
        (!$Writer -and @($names | Where-Object { $_ -match '^uddl' }).Count)) {
        throw "Unexpected WAL role exports in $Leaf"
    }
}

# Optional Step 4 build. Nothing here is installed, activated or copied into Step 2's package.
function New-DashboardCompanions {
    $stage = Join-Path $OutputRoot 'companions'
    $work = Join-Path $OutputRoot 'companion-build'
    $bridge = Join-Path $work 'bridge'
    $reader = Join-Path $work 'reader'
    $ordinary = Join-Path $work 'ordinary'
    foreach ($directory in @($bridge,$reader,$ordinary)) { [IO.Directory]::CreateDirectory($directory) | Out-Null }

    # Use the locked Ledger restore and the actual Step 2 writer pin. Keep bridge obj/bin separate.
    $project = Join-Path $repo 'src\UserDimensions.Ledger\UserDimensions.Ledger.csproj'
    Invoke-BuildTool $dotnet @('build',$project,'--no-restore','--configuration','Release','--output',$bridge,
        "-p:IntermediateOutputPath=$work\obj/",'-p:UseSharedCompilation=false','-nodeReuse:false',
        '-p:UddlWindowsWalCompileOnly=true',"-p:UddlWindowsProjectorSha256=$projectorPin",
        '-p:UddlEmbeddedMcpBridge=true') $repo (Join-Path $work 'bridge-build')
    $stream = [IO.File]::OpenRead((Join-Path $bridge 'UserDimensions.Ledger.dll'))
    try {
        $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            $metadata = [Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
            $mvid = $metadata.GetGuid($metadata.GetModuleDefinition().Mvid)
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }

    # Reuse the generated amalgamation and export definition, never the ordinary reader DLL.
    foreach ($leaf in 'sqlite3.c','sqlite3.h','sqlite3.def') {
        [IO.File]::Copy((Join-Path $native $leaf),(Join-Path $reader $leaf))
    }
    [IO.File]::WriteAllLines((Join-Path $reader 'pin.h'),
        [string[]]@('#define UDDL_MCP_BRIDGE_MVID ' + ($mvid.ToByteArray() -join ',')),[Text.Encoding]::ASCII)
    Invoke-BuildTool $nmake @('/nologo','/f',$make,('TOP=' + $top),'PLATFORM=x64','UDDL_NATIVE=1',
        'USE_CRT_DLL=0','OPTIMIZATIONS=0','USE_RC=0','OPTS=-DSQLITE_ENABLE_API_ARMOR=1 -DSQLITE_ENABLE_STAT4=1',
        'embedded-reader') $reader (Join-Path $work 'reader-build')
    Assert-WalRole 'sqlite3.dll' $false $reader $work
    $library = Get-Item -LiteralPath (Join-Path $reader 'sqlite3.dll')
    $hash = (Get-FileHash -LiteralPath $library.FullName -Algorithm SHA256).Hash
    $bytes = [Convert]::FromHexString($hash) -join ','
    [IO.File]::WriteAllLines((Join-Path $reader 'package_pin.h'),[string[]]@(
        "static const BYTE expectedLibrarySha256[32] = {$bytes};"
        "static const LONGLONG expectedLibraryBytes = $($library.Length);"
    ),[Text.Encoding]::ASCII)
    $helper = Join-Path $repo 'tools\ai\uddl-mcp\embedded_win.c'
    Invoke-BuildTool $cl @('/nologo','/TC','/std:c11','/W4','/WX','/I.','/Fohelper.obj',$helper,
        '/Feuddl-embedded-read.exe','/link','bcrypt.lib') $reader (Join-Path $work 'helper-build')
    Assert-X64Pe (Join-Path $reader 'uddl-embedded-read.exe')

    # Extract the repository's pristine import locally. Do not build telemetry from src/sqlite.
    $source = 'cc0dd4aa2103947dfc019d8e8103c298906ccf36'
    $git = Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Source
    $zip = Join-Path $work 'upstream.zip'
    Invoke-BuildTool $git @('--no-lazy-fetch','--no-replace-objects','archive','--format=zip',
        "--output=$zip",$source,'third_party/sqlite') $DashboardCompanionsFrom (Join-Path $work 'import')
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,(Join-Path $work 'source'))
    $upstream = Join-Path $work 'source\third_party\sqlite'
    if ([IO.File]::ReadAllText((Join-Path $upstream 'manifest.uuid')).Trim() -cne
        '555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76') { throw 'Unexpected SQLite source' }
    Invoke-BuildTool $nmake @('/nologo','/f',(Join-Path $upstream 'Makefile.msc'),('TOP=' + $upstream),
        'PLATFORM=x64','USE_CRT_DLL=0','USE_RC=0','dll') $ordinary (Join-Path $work 'telemetry-build')
    Assert-X64Pe (Join-Path $ordinary 'sqlite3.dll')

    $embedded = [IO.Directory]::CreateDirectory((Join-Path $stage 'embedded')).FullName
    $telemetry = [IO.Directory]::CreateDirectory((Join-Path $stage 'telemetry')).FullName
    foreach ($leaf in 'UserDimensions.Ledger.dll','UserDimensions.Ledger.deps.json','UserDimensions.Ledger.runtimeconfig.json',
        'BouncyCastle.Cryptography.dll','SharpCompress.dll','LICENSE','THIRD_PARTY_NOTICES.txt') {
        [IO.File]::Copy((Join-Path $bridge $leaf),(Join-Path $embedded $leaf))
    }
    foreach ($leaf in 'sqlite3.dll','uddl-embedded-read.exe') {
        [IO.File]::Copy((Join-Path $reader $leaf),(Join-Path $embedded $leaf))
    }
    [IO.File]::Copy((Join-Path $package 'nethost.dll'),(Join-Path $embedded 'nethost.dll'))
    [IO.File]::Copy((Join-Path $ordinary 'sqlite3.dll'),(Join-Path $telemetry 'uddl_telemetry_sqlite3.dll'))
    $pins = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $stage -Recurse -File -Force | Sort-Object FullName) {
        Assert-Unredirected $file.FullName
        $key = $file.FullName.Substring($stage.Length + 1).Replace('\','/')
        $pins.Add($key,(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)
    }
    if ($pins.Count -ne 11 -or $pins['embedded/sqlite3.dll'] -cne $hash) { throw 'Companion output mismatch' }
    $record = [ordered]@{rid='win-x64';projector_sha256=$projectorPin;bridge_mvid=$mvid.ToString()
        telemetry_source=$source;files=$pins}
    $manifest = Join-Path $stage 'companion-manifest.json'
    [IO.File]::WriteAllText($manifest,($record | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
    Write-Output "CompanionManifestSha256: $((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant())"
}

if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess -or $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'Use a 64-bit PowerShell in the installed x64 Native Tools environment.'
}
$withCompanions = $PSBoundParameters.ContainsKey('DashboardCompanionsFrom')
if ($withCompanions) {
    if (!$RegisteredWindowsWal -or $PSVersionTable.PSVersion -lt [version]'7.2') {
        throw 'Dashboard companions use the registered Windows WAL build and Dashboard PowerShell 7.2+ tooling.'
    }
    $DashboardCompanionsFrom = Get-AbsolutePath $DashboardCompanionsFrom
    Assert-Unredirected $DashboardCompanionsFrom
}
$OutputRoot = Get-AbsolutePath $OutputRoot
$DotnetHostPack = Get-AbsolutePath $DotnetHostPack
$artifactRoot = Join-Path $repo 'artifacts'
if (!$OutputRoot.StartsWith($artifactRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose a new output directory below this checkout artifacts directory.'
}
Assert-Unredirected $OutputRoot
Assert-Unredirected $DotnetHostPack
if (Test-Path -LiteralPath $OutputRoot) { throw 'OutputRoot already exists. Preserve it and select a new build directory.' }
$nethost = Join-Path $DotnetHostPack 'runtimes\win-x64\native\nethost.dll'
if (!(Test-Path -LiteralPath $nethost -PathType Leaf)) { throw 'The selected installed Windows x64 host pack has no nethost.dll.' }
Assert-X64Pe $nethost
foreach ($project in @('UserDimensions.Ledger', 'ledgerctl')) {
    if (!(Test-Path -LiteralPath (Join-Path $repo ('src\' + $project + '\obj\project.assets.json')) -PathType Leaf)) {
        throw 'Locked managed restore is a separate prerequisite; this build never downloads packages.'
    }
}
$cl = (Get-Command cl.exe -CommandType Application -ErrorAction Stop).Source
$link = (Get-Command link.exe -CommandType Application -ErrorAction Stop).Source
$nmake = (Get-Command nmake.exe -CommandType Application -ErrorAction Stop).Source
$dotnet = Resolve-DotnetExecutable $DotnetExecutable
$native = Join-Path $OutputRoot 'native'
$managed = Join-Path $OutputRoot 'managed'
$package = Join-Path $OutputRoot 'package'
foreach ($directory in @($native, $managed, $package)) { [IO.Directory]::CreateDirectory($directory) | Out-Null }
$top = Join-Path $repo 'src\sqlite'
$make = Join-Path $top 'Makefile.msc'
$target = 'dll'
$managedArgs = @('build', (Join-Path $repo 'src\ledgerctl\ledgerctl.csproj'),
    '--no-restore', '--configuration', 'Release', '--output', $managed,
    '-p:UseAppHost=true', '-p:UseSharedCompilation=false', '-nodeReuse:false')
if ($RegisteredWindowsWal) {
    $dumpbin = (Get-Command dumpbin.exe -CommandType Application -ErrorAction Stop).Source
    $make = Join-Path $PSScriptRoot 'WindowsWal.mak'
    $target = 'wal-pair'
    $managedArgs += '-p:UddlWindowsWalCompileOnly=true'
    [IO.File]::WriteAllLines((Join-Path $native 'projector.def'),
        [string[]](@('EXPORTS') + @(Get-ProjectorApi)), [Text.Encoding]::ASCII)
}
Invoke-BuildTool $nmake @('/nologo', '/f', $make, ('TOP=' + $top),
    'PLATFORM=x64', 'UDDL_NATIVE=1', 'USE_CRT_DLL=0', 'OPTIMIZATIONS=0',
    'USE_RC=0', 'OPTS=-DSQLITE_ENABLE_API_ARMOR=1 -DSQLITE_ENABLE_STAT4=1', $target) $native (Join-Path $OutputRoot 'native-build')
if ($RegisteredWindowsWal) {
    Assert-WalRole 'sqlite3.dll' $false
    Assert-WalRole 'sqlite3.projector.dll' $true
    $projectorPin = (Get-FileHash -LiteralPath (Join-Path $native 'sqlite3.projector.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
    $managedArgs += "-p:UddlWindowsProjectorSha256=$projectorPin"
}
Invoke-BuildTool $dotnet $managedArgs $repo (Join-Path $OutputRoot 'managed-build')

$required = @('ledgerctl.exe', 'ledgerctl.dll', 'ledgerctl.deps.json', 'ledgerctl.runtimeconfig.json',
    'UserDimensions.Ledger.dll', 'UserDimensions.Ledger.deps.json', 'UserDimensions.Ledger.runtimeconfig.json',
    'BouncyCastle.Cryptography.dll', 'SharpCompress.dll', 'LICENSE', 'THIRD_PARTY_NOTICES.txt')
foreach ($leaf in $required) {
    if (!(Test-Path -LiteralPath (Join-Path $managed $leaf) -PathType Leaf)) { throw "Required build output is missing: $leaf" }
}
foreach ($leaf in @('sqlite3.dll', 'sqlite3.h')) {
    if (!(Test-Path -LiteralPath (Join-Path $native $leaf) -PathType Leaf)) { throw "Required native output is missing: $leaf" }
}
Assert-X64Pe (Join-Path $native 'sqlite3.dll')
Assert-X64Pe (Join-Path $managed 'ledgerctl.exe')
# Keep the complete managed runtime dependency set, rather than guessing only the
# top-level package dependencies. Debug symbols are useful for the later QA handoff.
Get-ChildItem -LiteralPath $managed -File -Recurse | ForEach-Object {
    Assert-Unredirected $_.FullName
    $relative = $_.FullName.Substring($managed.Length + 1)
    $destination = Join-Path $package $relative
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
    [IO.File]::Copy($_.FullName, $destination, $false)
}
foreach ($leaf in @('sqlite3.dll', 'sqlite3.h')) {
    [IO.File]::Copy((Join-Path $native $leaf), (Join-Path $package $leaf), $false)
}
[IO.File]::Copy($nethost, (Join-Path $package 'nethost.dll'), $false)
if ($RegisteredWindowsWal) {
    $payload = [IO.Directory]::CreateDirectory((Join-Path $package 'projector')).FullName
    $module = Join-Path $payload 'sqlite3.projector.dll'
    [IO.File]::Copy((Join-Path $native 'sqlite3.projector.dll'), $module, $false)
    $writerPin = (Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash.ToLowerInvariant()
    $readerPin = (Get-FileHash -LiteralPath (Join-Path $package 'sqlite3.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($writerPin -cne $projectorPin) { throw 'Projector bytes changed after managed build selection.' }
    if ($readerPin -eq $writerPin) { throw 'The WAL roles must have separate images.' }
    $descriptor = [ordered]@{format='UDDL-PROJECTION-ENGINE';version=1;sqlite_sha256=$writerPin}
    [IO.File]::WriteAllText((Join-Path $payload 'projection-engine.v1.json'),
        ($descriptor | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
}
$installation = [IO.Directory]::CreateDirectory((Join-Path $package 'installation')).FullName
[IO.File]::Copy((Join-Path $repo 'build/installation/windows/Install-EventLog.ps1'), (Join-Path $installation 'Install-EventLog.ps1'), $false)
$files = @(Get-ChildItem -LiteralPath $package -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{ path=$_.FullName.Substring($package.Length + 1); bytes=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
})
$receipt = [ordered]@{
    format='uddl-step2-build-package-v1'; platform='win-x64'; nativeSelection='UDDL_NATIVE=1';
    sourceRoot=$repo; hostPack=$DotnetHostPack; compiler=$cl; linker=$link;
    qualification='compile_and_link_only'; tests='NOT_RUN'; installed=$false; serviceStarted=$false;
    implementationComplete=$false; files=$files
}
if ($RegisteredWindowsWal) {
    $receipt.nativeSelection = 'UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1'
    $receipt['wal'] = [ordered]@{reader_sha256=$readerPin;projector_sha256=$writerPin;installed=$false}
}
if ($withCompanions) { New-DashboardCompanions }
# Receipt is emitted last. It is a build inventory, not signed provenance or a
# completion/installation certificate. Interrupted output is never auto-cleaned.
[IO.File]::WriteAllText((Join-Path $OutputRoot 'package-manifest.json'),
    ($receipt | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
Write-Output "Compile-only package assembled: $package"
