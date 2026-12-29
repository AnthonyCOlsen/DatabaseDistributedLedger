# One fresh PowerShell principal per root. No project build or payload launch.
param([string]$Root, [string]$Role)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    $PSVersionTable.PSVersion -lt [semver]'7.4.0' -or $env:MCP_PAIR -cne 'COMPILE_ONLY' -or
    $Role -cne 'C.wrapper' -or $Root -cne $PWD.Path -or $Root -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9._\\-]+\z' -or
    $env:VSCMD_SKIP_SENDTELEMETRY -cne '1' -or $env:DOTNET_CLI_TELEMETRY_OPTOUT -cne '1' -or
    $env:POWERSHELL_TELEMETRY_OPTOUT -cne '1') { throw 'Role' }
foreach ($key in 'CL','_CL_','LINK','_LINK_','INCLUDE','LIB','LIBPATH','VSCMD_VER','DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS') {
    if ([Environment]::GetEnvironmentVariable($key)) { throw 'Ambient override' }
}
$env:TEMP = "$Root\temp"
$env:TMP = $env:TEMP
$env:DOTNET_CLI_HOME = "$Root\home"
$env:NUGET_PACKAGES = "$Root\packages"
$env:NUGET_HTTP_CACHE_PATH = "$Root\http"
$src = "$Root\src"
$out = "$Root\out"
function Stage([string]$name) { [IO.File]::WriteAllText("$Root\stage",$name) }
Stage 'DISCOVERY'
$finder = "$([Environment]::GetFolderPath('ProgramFilesX86'))\Microsoft Visual Studio\Installer\vswhere.exe"
$instance = @(& $finder -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -format json | ConvertFrom-Json)
if ($LASTEXITCODE -or $instance.Count -ne 1 -or [version]$instance[0].installationVersion -lt [version]'17.0') { throw 'VS' }
$env:MCP_VS = $instance[0].installationPath
Stage 'ENVIRONMENT'
$setup = & "$env:SystemRoot\System32\cmd.exe" /d /c "$PSScriptRoot\setup.cmd"
if ($LASTEXITCODE) { throw 'VS environment' }
foreach ($name in 'VCToolsInstallDir','VCToolsVersion','WindowsSdkDir','WindowsSDKVersion','INCLUDE','LIB','LIBPATH','PATH') {
    $values = @($setup | Where-Object { $_.StartsWith("$name=", [StringComparison]::OrdinalIgnoreCase) })
    if ($values.Count -ne 1 -or !$values[0].Substring($name.Length+1)) { throw 'Missing environment' }
    [Environment]::SetEnvironmentVariable($name,$values[0].Substring($name.Length+1))
}
Stage 'TOOLS'
$vc = $env:VCToolsVersion.TrimEnd('\')
$kit = $env:WindowsSDKVersion.TrimEnd('\')
$vcRoot = "$env:MCP_VS\VC\Tools\MSVC\$vc"
$kits = "$([Environment]::GetFolderPath('ProgramFilesX86'))\Windows Kits\10"
$bin = "$vcRoot\bin\Hostx64\x64"
if ([version]$vc -lt [version]'14.30' -or [version]$kit -lt [version]'10.0.20348.0' -or
    $env:VCToolsInstallDir.TrimEnd('\') -ne $vcRoot -or $env:WindowsSdkDir.TrimEnd('\') -ne $kits) { throw 'Tool selection' }
function Check-First([string]$list, [string]$file, [string]$expected) {
    foreach ($folder in $list.Split(';',[StringSplitOptions]::RemoveEmptyEntries)) {
        $p = [IO.Path]::Combine($folder.Trim('"'),$file)
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            if ([IO.Path]::GetFullPath($p) -ne $expected) { throw 'Shadowed tool or library' }
            return
        }
    }
    throw 'Missing input'
}
$paths = [ordered]@{dev="$env:MCP_VS\Common7\Tools\VsDevCmd.bat"}
foreach ($tool in 'cl','link','lib','nmake','dumpbin','c1','c1xx','c2') {
    $ext = if ($tool -in 'c1','c1xx','c2') { 'dll' } else { 'exe' }
    $paths[$tool] = "$bin\$tool.$ext"
    if ($ext -eq 'exe') { Check-First $env:PATH "$tool.exe" $paths[$tool] }
}
$paths.rc = "$kits\bin\$kit\x64\rc.exe"
$paths.header = "$kits\Include\$kit\um\Windows.h"
Check-First $env:PATH rc.exe $paths.rc
Check-First $env:INCLUDE Windows.h $paths.header
Check-First $env:LIB libcmt.lib "$vcRoot\lib\x64\libcmt.lib"
Check-First $env:LIB libucrt.lib "$kits\Lib\$kit\ucrt\x64\libucrt.lib"
foreach ($lib in 'kernel32','advapi32','bcrypt','onecore','psapi') {
    $paths[$lib] = "$kits\Lib\$kit\um\x64\$lib.lib"
    Check-First $env:LIB "$lib.lib" $paths[$lib]
}
# These three are inventory context only. The build does not run dotnet.
$dot = "$env:ProgramFiles\dotnet"
function Latest([string]$parent, [version]$floor) {
    $v = Get-ChildItem -LiteralPath $parent -Directory | Where-Object {
        $_.Name -cmatch '^\d+\.\d+\.\d+$' -and [version]$_.Name -ge $floor
    } | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (!$v) { throw 'Missing inventory' }
    return $v.Name
}
$sdk = if (Test-Path -LiteralPath "$dot\sdk\10.0.405\dotnet.dll") { '10.0.405' } else { Latest "$dot\sdk" '10.0.0' }
$packs = "$dot\packs\Microsoft.NETCore.App.Host.win-x64"
$pack = if (Test-Path -LiteralPath "$packs\10.0.16") { '10.0.16' } else { Latest $packs '10.0.0' }
$paths.hostexe = "$dot\dotnet.exe"
$paths.cli = "$dot\sdk\$sdk\dotnet.dll"
$paths.nethost = "$packs\$pack\runtimes\win-x64\native\nethost.dll"
function ToolVersion([string]$path) {
    $item = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
    return (@($item.FileMajorPart,$item.FileMinorPart,$item.FileBuildPart,$item.FilePrivatePart) -join '.')
}
function Inventory {
    $digests = [ordered]@{}
    foreach ($item in $paths.GetEnumerator()) {
        $digests[$item.Key] = (Get-FileHash -LiteralPath $item.Value -Algorithm SHA256).Hash
    }
    $versions = [ordered]@{
        vs=$instance[0].installationVersion; vc=$vc; kit=$kit; sdk=$sdk; pack=$pack
        compiler=(ToolVersion $paths.cl)
        linker=(ToolVersion $paths.link)
        ps=$PSVersionTable.PSVersion.ToString()
    }
    [ordered]@{versions=$versions; hashes=$digests; paths=$paths} | ConvertTo-Json -Depth 4 -Compress
}
Stage 'INVENTORY'
$before = Inventory
[IO.File]::WriteAllText("$Root\tools.json",$before)
$env:CL = "/experimental:deterministic /Brepro /pathmap:$src=X:\src /pathmap:$out=X:\out"
$env:_LINK_ = '/Brepro /INCREMENTAL:NO /PDBALTPATH:%_PDB%'
Set-Location -LiteralPath "$out\native"
if (Get-ChildItem -Force) { throw 'Output root not empty' }
Stage 'COMPILER'
& $paths.cl /nologo /W4 /WX /MT /TC /std:c11 "$src\owner-job.c" /Fejob.exe
if ($LASTEXITCODE -ne 0) { throw 'Compiler' }
Stage 'VERIFY'
if ((Inventory) -cne $before) { throw 'Inventory changed' }
Stage 'RETURN'
