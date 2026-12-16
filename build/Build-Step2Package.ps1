# Build-only packaging. Never installs/starts a service or opens a database.
# Run from an existing Windows x64 Native Tools environment after locked restore.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string] $OutputRoot,
    [Parameter(Mandatory=$true)][string] $DotnetHostPack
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

if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess -or $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'Use a 64-bit PowerShell in the installed x64 Native Tools environment.'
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
$dotnet = (Get-Command dotnet.exe -CommandType Application -ErrorAction Stop).Source
$native = Join-Path $OutputRoot 'native'
$managed = Join-Path $OutputRoot 'managed'
$package = Join-Path $OutputRoot 'package'
foreach ($directory in @($native, $managed, $package)) { [IO.Directory]::CreateDirectory($directory) | Out-Null }
$top = Join-Path $repo 'src\sqlite'
Invoke-BuildTool $nmake @('/nologo', '/f', (Join-Path $top 'Makefile.msc'), ('TOP=' + $top),
    'PLATFORM=x64', 'UDDL_NATIVE=1', 'USE_CRT_DLL=0', 'OPTIMIZATIONS=0',
    'USE_RC=0', 'OPTS=-DSQLITE_ENABLE_API_ARMOR=1 -DSQLITE_ENABLE_STAT4=1', 'dll') $native (Join-Path $OutputRoot 'native-build')
Invoke-BuildTool $dotnet @('build', (Join-Path $repo 'src\ledgerctl\ledgerctl.csproj'),
    '--no-restore', '--configuration', 'Release', '--output', $managed,
    '-p:UseAppHost=true', '-p:UseSharedCompilation=false', '-nodeReuse:false') $repo (Join-Path $OutputRoot 'managed-build')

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
# Receipt is emitted last. It is a build inventory, not signed provenance or a
# completion/installation certificate. Interrupted output is never auto-cleaned.
[IO.File]::WriteAllText((Join-Path $OutputRoot 'package-manifest.json'),
    ($receipt | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
Write-Output "Compile-only package assembled: $package"
