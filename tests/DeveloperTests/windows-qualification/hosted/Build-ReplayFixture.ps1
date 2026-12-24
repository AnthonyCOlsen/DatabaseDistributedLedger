# Run only after the reviewed registered x64 build in a fresh developer shell.
# No service, registry operations, test host, or native client execution.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Require([bool]$ok, [string]$step) { if (!$ok) { throw "HOLD $step" } }
function Sha([string]$p) { (Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant() }
function Inventory([string]$root) {
    $pins = @{}
    foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse -Force) {
        $name = [IO.Path]::GetRelativePath($root,$file.FullName).ToLowerInvariant()
        $pins.Add($name,(Sha $file.FullName))
    }
    $pins
}
Require ($env:VSCMD_ARG_TGT_ARCH -ceq 'x64' -and !$env:CL -and !$env:_CL_ -and !$env:LINK) 'TOOLCHAIN'
$base = Join-Path $PWD 'artifacts\wal-pilot'
$stock = Join-Path $base 'package'
$receipt = "$base\package-manifest.json"
$manifest = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
$manifestHash = Sha $receipt
$reader = Sha "$stock\sqlite3.dll"
$writer = Sha "$stock\projector\sqlite3.projector.dll"
Require ($manifest.sourceRoot -eq $PWD.Path -and $manifest.qualification -ceq 'compile_and_link_only' -and
    $manifest.wal.reader_sha256 -ceq $reader -and $manifest.wal.projector_sha256 -ceq $writer -and
    $reader -ne $writer -and $writer -ne ('0'*64)) 'WAL ROLES'
$raw = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes("$stock\sqlite3.dll"))
Require ($raw.Contains(([char]0).ToString()+'WAL_SNAPSHOT_ACQUIRED'+[char]0) -and
    !$raw.Contains(([char]0).ToString()+'PROJECTION_LEASE_ACQUIRED'+[char]0)) 'READER'
$descriptor = Get-Content "$stock\projector\projection-engine.v1.json" -Raw | ConvertFrom-Json
Require ($descriptor.sqlite_sha256 -ceq $writer -and (Sha "$stock\sqlite3.h") -eq (Sha "$base\native\sqlite3.h")) 'PROJECTOR AND HEADER'
function VerifyStock {
    $remaining = Inventory $stock
    foreach ($item in $manifest.files) {
        Require ($remaining[$item.path] -eq $item.sha256) 'STOCK ENTRY'
        $remaining.Remove($item.path)
    }
    Require (!$remaining.Count -and (Sha $receipt) -eq $manifestHash) 'STOCK'
}
VerifyStock
$out = Join-Path $PWD 'artifacts\replay-foreground'
Require (!(Test-Path -LiteralPath $out)) 'OUTPUT'
foreach ($name in 'replay-foreground\package','replay-foreground\seed','replay-foreground\probe','replay-foreground\observer') {
    New-Item -ItemType Directory -Path (Join-Path $PWD "artifacts\$name") | Out-Null
}
$lib = "$base\native\sqlite3.lib"
$archive = & dumpbin.exe /nologo /all $lib
$names = @($archive | ForEach-Object {
    if ($_ -match '^\s*DLL name\s*:\s*(\S+)\s*$') { $Matches[1] }
} | Sort-Object -Unique)
Require (!$LASTEXITCODE -and $names.Count -eq 1 -and $names[0] -ieq 'sqlite3.dll') 'LIB'
foreach ($kind in 'seed','probe','observer') {
    $exe = "$out\$kind\$kind.exe"
    $flags = @('/DUDDL_WIN_REGISTERED_WAL','/DUDDL_REPLAY_TEST')
    if ($kind -eq 'observer') {
        & cl.exe /nologo /TP /std:c++17 /EHsc /W4 /WX @flags "/Fo$out\$kind.obj" "/Fe$exe" "$PSScriptRoot\ReplayRundown.cpp" /link /MACHINE:X64 advapi32.lib ole32.lib
    } else {
        $source = 'replay_snapshot.c'
        if ($kind -eq 'seed') { $flags = @(); $source = 'snapshot.c' }
        & cl.exe /nologo /TC /std:c11 /W4 /c @flags "/I$stock" "/Fo$out\$kind.obj" "$PSScriptRoot\..\$source"
        Require (!$LASTEXITCODE) 'COMPILE'
        & link.exe /nologo /MACHINE:X64 /SUBSYSTEM:CONSOLE "/OUT:$exe" "$out\$kind.obj" $lib
    }
    Require (!$LASTEXITCODE) 'LINK'
    $pe = & dumpbin.exe /nologo /headers $exe
    Require (!$LASTEXITCODE -and ($pe -match '8664 machine \(x64\)').Count -gt 0 -and
        ($pe -match '20B magic # \(PE32\+\)').Count -gt 0) 'PE'
    if ($kind -ne 'observer') {
        $imports = & dumpbin.exe /nologo /imports $exe
        $sqlite = @($imports | Where-Object { $_ -match '^\s*\S*sqlite\S*\.dll\s*$' })
        Require (!$LASTEXITCODE -and $sqlite.Count -eq 1 -and $sqlite[0].Trim() -ieq 'sqlite3.dll') 'DLL'
        $symbols = & dumpbin.exe /nologo /imports:sqlite3.dll $exe
        Require (!$LASTEXITCODE) 'IMPORTS'
        foreach ($symbol in 'sqlite3_prepare_v2','sqlite3_finalize','sqlite3_open_v2','sqlite3_db_readonly','sqlite3_step','sqlite3_close') {
            Require (($symbols -cmatch ("\s"+$symbol+"\s*$")).Count -gt 0) 'SYMBOL'
        }
    }
    Write-Host "PASS X64 $kind $(Sha $exe)"
}
$tests = 'tests\UserDimensions.Ledger.Tests\UserDimensions.Ledger.Tests.csproj'
$cli = 'src\ledgerctl\ledgerctl.csproj'
foreach ($mode in 'ordinary','registered','replay') {
    $options = @('--configuration','Release','--no-restore','-p:UseAppHost=true','-p:UseSharedCompilation=false','-nodeReuse:false')
    if ($mode -ne 'ordinary') { $options += @('-p:UddlWindowsWalCompileOnly=true',"-p:UddlWindowsProjectorSha256=$writer") }
    if ($mode -eq 'replay') { $options += '-p:UddlReplayTest=true' }
    foreach ($proj in $cli,$tests) {
        $leaf = if ($proj -eq $tests) { 'checks' } else { 'cli' }
        & dotnet build $proj @options --output "$out\$mode-$leaf"
        Require (!$LASTEXITCODE) 'BUILD'
    }
    $dll = 'UserDimensions.Ledger.dll'
    $assembly = Sha "$out\$mode-cli\$dll"
    Require ($assembly -eq (Sha "$out\$mode-checks\$dll")) 'TEST ASSEMBLY'
    if ($mode -eq 'registered') { Require ($assembly -eq (Sha "$stock\$dll")) 'REGISTERED ASSEMBLY' }
    if ($mode -ne 'replay') {
        Require (!$env:UDDL_TEST_CONFIG -and !$env:UDDL_TEST_CONTROL) 'AMBIENT INPUT'
        try {
            $env:UDDL_TEST_CONFIG = 'invalid-relative-config'
            $env:UDDL_TEST_CONTROL = 'invalid-test-handle'
            & dotnet "$out\$mode-checks\UserDimensions.Ledger.Tests.dll" --replay-hold-production-exclusion
            Require (!$LASTEXITCODE) 'PRODUCTION EXCLUSION'
        } finally { $env:UDDL_TEST_CONFIG = $null; $env:UDDL_TEST_CONTROL = $null }
        Write-Host "PASS $mode EXCLUSION $assembly"
    } else {
        Require ($assembly -ne (Sha "$stock\$dll")) 'TEST ROLE'
        Write-Host "PASS $mode TEST PAIR $assembly"
    }
}
foreach ($item in $manifest.files) {
    $name = $item.path
    $src = if ($name -in 'ledgerctl.exe','ledgerctl.dll','ledgerctl.pdb','UserDimensions.Ledger.dll','UserDimensions.Ledger.pdb') {
        "$out\replay-cli\$name"
    } else { "$stock\$name" }
    $dest = "$out\package\$name"
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest)) | Out-Null
    [IO.File]::Copy($src,$dest,$false)
}
VerifyStock
$record = [ordered]@{manifest=$manifestHash; package=(Inventory "$out\package"); checks=(Inventory "$out\replay-checks")
    seed=(Sha "$out\seed\seed.exe"); probe=(Sha "$out\probe\probe.exe"); observer=(Sha "$out\observer\observer.exe")}
[IO.File]::WriteAllText("$out\build.json",($record | ConvertTo-Json -Compress))
Write-Host "PASS BUILD $(Sha "$out\build.json")"
