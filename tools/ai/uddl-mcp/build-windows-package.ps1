#Requires -Version 7.0
# Run in the registered WAL build job after verifying the pair and its receipt.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WalRoot,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ReaderSha256,
    [Parameter(Mandatory)][string]$OutputRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    $env:VSCMD_ARG_TGT_ARCH -ne 'x64' -or ![IO.Path]::IsPathFullyQualified($WalRoot) -or
    ![IO.Path]::IsPathFullyQualified($OutputRoot) -or (Test-Path -LiteralPath $OutputRoot)) {
    throw 'Expected x64 developer shell, absolute WAL build root and fresh absolute output'
}
$mcp = $PSScriptRoot
$pkg = Join-Path $WalRoot 'package'
$library = Join-Path $pkg 'sqlite3.dll'
$receipt = Get-Content -LiteralPath "$WalRoot\package-manifest.json" -Raw | ConvertFrom-Json
if ($receipt.format -cne 'uddl-step2-build-package-v1' -or $receipt.platform -cne 'win-x64' -or
    $receipt.nativeSelection -cne 'UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1' -or
    $receipt.wal.reader_sha256 -ne $ReaderSha256 -or $receipt.wal.projector_sha256 -eq $ReaderSha256 -or
    (Get-FileHash -LiteralPath $library).Hash -ne $ReaderSha256 -or
    (Test-Path -LiteralPath "$mcp\package_pin.h")) { throw 'Registered WAL package mismatch' }

$out = Join-Path $OutputRoot 'server'
$items = Join-Path $OutputRoot 'analyzers.json'
$project = Join-Path $mcp 'Uddl.Mcp.csproj'
New-Item -ItemType Directory -Path $out | Out-Null
Push-Location -LiteralPath $mcp
try {
    $api = [regex]::Matches((Get-Content "$mcp\read.c" -Raw), '\bF\((\w+)\)')
    $needed = @($api | ForEach-Object { 'sqlite3_' + $_.Groups[1].Value })
    if ($needed.Count -ne 30 -or ($needed | Sort-Object -Unique).Count -ne 30) {
      throw 'Review changed MCP API set'
    }
    $exports = & dumpbin.exe /nologo /exports "$pkg\sqlite3.dll"
    if ($LASTEXITCODE -ne 0) { throw 'Reader export inspection failed' }
    # Accept a nonzero local RVA and, optionally, a same-name incremental
    # linker thunk. Reject forwarders, other aliases and unrecognized suffixes.
    $directRow = '^\s*[0-9]+\s+[0-9A-Fa-f]+\s+(?!00000000)[0-9A-Fa-f]{8}\s+(sqlite3_[A-Za-z0-9_]+)(?:\s+=\s+@ILT\+[0-9]+\(\1\))?\s*$'
    $direct = @($exports | ForEach-Object {
      if ($_ -cmatch $directRow) { $Matches[1] }
    })
    foreach ($name in $needed) {
        if (@($direct -ceq $name).Count -ne 1) { throw "Expected one direct reader export $name" }
    }
    $bytes = (Get-Item -LiteralPath $library).Length
    $pin = ([Convert]::FromHexString($ReaderSha256) -join ',')
    @(
        "static const BYTE expectedLibrarySha256[32] = {$pin};"
        "static const LONGLONG expectedLibraryBytes = $bytes;"
    ) | Set-Content -LiteralPath "$OutputRoot\package_pin.h" -Encoding ascii
    $helper = Join-Path $out 'uddl-read.exe'
    $flags = @('/nologo','/TC','/std:c11','/W4','/WX',"/I$OutputRoot","/I$pkg","/Fo$OutputRoot\helper.obj")
    & cl.exe @flags "$mcp\win_package.c" "/Fe$helper" /link bcrypt.lib
    if ($LASTEXITCODE -ne 0) { throw 'Pinned helper build failed' }
    $helperHash = (Get-FileHash -LiteralPath $helper).Hash
    dotnet restore $project --locked-mode --verbosity quiet
    if ($LASTEXITCODE -ne 0) { throw 'Locked MCP restore failed' }
    # Publish to local disk only. Record the analyzer items from this same build.
    dotnet msbuild $project -t:Publish -p:Configuration=Release "-p:PublishDir=$out" `
      "-p:UddlMcpReader=$ReaderSha256" "-p:UddlMcpHelper=$helperHash" `
      -p:RunAnalyzers=true -p:RunAnalyzersDuringBuild=true -p:TreatWarningsAsErrors=true `
      -getItem:Analyzer "-getResultOutputFile:$items" -verbosity:minimal
    if ($LASTEXITCODE -ne 0) { throw 'Managed MCP build failed' }
    $analyzers = (Get-Content $items -Raw | ConvertFrom-Json).Items.Analyzer
    $pinned = @($analyzers | Where-Object {
      $_.FullPath -match '[\\/]modelcontextprotocol\.core[\\/]2\.5\.0[\\/]analyzers[\\/].*[\\/]ModelContextProtocol\.Analyzers\.dll$'
    })
    if ($pinned.Count -ne 1 -or !(Test-Path -LiteralPath $pinned[0].FullPath -PathType Leaf)) {
      throw 'Expected the locked ModelContextProtocol.Core analyzer'
    }
    foreach ($file in 'Uddl.Mcp.dll','Uddl.Mcp.deps.json','Uddl.Mcp.runtimeconfig.json','ModelContextProtocol.Core.dll') {
      if (!(Test-Path -LiteralPath (Join-Path $out $file) -PathType Leaf)) { throw "Missing $file" }
    }
    if ((Get-FileHash -LiteralPath $library).Hash -ne $ReaderSha256 -or
        (Get-FileHash -LiteralPath $helper).Hash -ne $helperHash) { throw 'Package changed during build' }
    $files = foreach ($file in Get-ChildItem -LiteralPath $out -File -Force -Recurse) {
        [ordered]@{ path = [IO.Path]::GetRelativePath($out,$file.FullName)
                    sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash }
    }
    $manifest = Join-Path $OutputRoot 'mcp-package.json'
    [ordered]@{ format = 'uddl-mcp-win-x64-v1'; reader = $ReaderSha256
                helper = $helperHash; files = @($files) } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifest -Encoding utf8NoBOM
    Write-Host "MCP package SHA256 $((Get-FileHash -LiteralPath $manifest).Hash)"
}
finally { Pop-Location }
