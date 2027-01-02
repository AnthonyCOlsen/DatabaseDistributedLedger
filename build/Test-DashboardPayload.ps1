#requires -Version 7.2
# Supply an independently retained build receipt. Never execute payload files here.
param([Parameter(Mandatory)][string]$Directory,
      [Parameter(Mandatory)][System.Collections.IDictionary]$Receipt)
$ErrorActionPreference = 'Stop'
if ($Receipt.rid -cne 'win-x64' -or $Receipt.version -cne '10.0.16') { throw 'Unsupported receipt' }
$layout = @{}
if ($Receipt.Contains('companions')) {
    $layout = @{
        embedded = @('uddl-embedded-read.exe','sqlite3.dll','UserDimensions.Ledger.dll','nethost.dll',
            'BouncyCastle.Cryptography.dll','SharpCompress.dll','UserDimensions.Ledger.deps.json',
            'UserDimensions.Ledger.runtimeconfig.json','LICENSE','THIRD_PARTY_NOTICES.txt')
        telemetry = @('uddl_telemetry_sqlite3.dll')
    }
    if (!$Receipt.Contains('wal') -or $Receipt.companions -isnot [Collections.IDictionary] -or
        $Receipt.companions.Count -ne ($layout.embedded.Count + $layout.telemetry.Count) -or
        $Receipt.telemetry_source -cne 'cc0dd4aa2103947dfc019d8e8103c298906ccf36') { throw 'Invalid companion inventory' }
}
if ($Receipt.Contains('wal')) {
    if ($Receipt.wal.projector_directory -isnot [string] -or $Receipt.wal.projector_directory -cne 'projector') {
        throw 'Expected registered projector directory'
    }
    $projector = @{
        'projection-engine.v1.json' = $Receipt.wal.descriptor_sha256
        'sqlite3.projector.dll' = $Receipt.wal.projector_sha256
    }
    foreach ($digest in $projector.Values) {
        if ($digest -isnot [string] -or $digest -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid projector pin' }
    }
    if ($Receipt.wal.reader_sha256 -ceq $Receipt.wal.projector_sha256) { throw 'Projector role mismatch' }
    $layout.projector = @($projector.Keys)
}
$files = @(Get-ChildItem -LiteralPath $Directory -Force)
if ($files.Count -ne ($Receipt.files.Count + $layout.Count)) { throw 'Inventory count' }
foreach ($item in $files) {
    if ($item.PSIsContainer) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $layout.Keys -cnotcontains $item.Name) {
            throw 'Unexpected payload directory'
        }
        $names = $layout[$item.Name]
        $children = @(Get-ChildItem -LiteralPath $item.FullName -Force)
        if ($children.Count -ne $names.Count) { throw 'Companion inventory count' }
        foreach ($child in $children) {
            if ($item.Name -ceq 'projector') {
                if ($child.PSIsContainer -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $names -cnotcontains $child.Name -or
                    (Get-FileHash -LiteralPath $child.FullName).Hash.ToLowerInvariant() -cne $projector[$child.Name]) {
                    throw 'Projector mismatch'
                }
                continue
            }
            $path = "$($item.Name)/$($child.Name)"
            if ($child.PSIsContainer -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $names -cnotcontains $child.Name -or $Receipt.companions[$path] -isnot [string] -or
                (Get-FileHash -LiteralPath $child.FullName).Hash -cne $Receipt.companions[$path]) {
                throw 'Companion mismatch'
            }
        }
        $layout.Remove($item.Name)
        continue
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !$Receipt.files.Contains($item.Name) -or
        (Get-FileHash -LiteralPath $item.FullName).Hash -cne $Receipt.files[$item.Name]) {
        throw 'Payload mismatch'
    }
}
if ($layout.Count) { throw 'Missing companion directory' }
foreach ($name in 'UDDL.DashboardHost.exe','UDDL.DashboardHost.dll','UserDimensions.Ledger.dll',
    'hostfxr.dll','hostpolicy.dll','coreclr.dll','Microsoft.AspNetCore.Server.Kestrel.Core.dll',
    'Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets.dll','LICENSE','THIRD_PARTY_NOTICES.txt') {
    if (!$Receipt.files.Contains($name)) { throw 'Missing required payload' }
}
$rc = (Get-Content -LiteralPath "$Directory/UDDL.DashboardHost.runtimeconfig.json" -Raw |
    ConvertFrom-Json -AsHashtable).runtimeOptions
if ($rc.Contains('framework') -or $rc.Contains('frameworks') -or $rc.includedFrameworks.Count -ne 2) {
    throw 'Expected a self-contained host'
}
$deps = Get-Content -LiteralPath "$Directory/UDDL.DashboardHost.deps.json" -Raw | ConvertFrom-Json -AsHashtable
$target = $deps.runtimeTarget.name
if ($target -cne '.NETCoreApp,Version=v10.0/win-x64') { throw 'Wrong runtime target' }
foreach ($framework in 'Microsoft.NETCore.App','Microsoft.AspNetCore.App') {
    $match = @($rc.includedFrameworks | Where-Object { $_.name -ceq $framework })
    $key = "runtimepack.$framework.Runtime.win-x64/10.0.16"
    $pack = $deps.targets[$target][$key]
    if ($match.Count -ne 1 -or $match[0].version -cne '10.0.16' -or !$pack.runtime.Count) {
        throw 'Wrong included frameworks'
    }
    foreach ($asset in @($pack.runtime.Keys) + @($pack.native.Keys)) {
        if ($asset -and (!$Receipt.files.Contains($asset) -or
            $Receipt.files[$asset] -cne $Receipt.runtimeFiles[$asset])) { throw 'Runtime asset mismatch' }
    }
}
$count = $Receipt.files.Count
if ($Receipt.Contains('wal')) { $count += $projector.Count }
if ($Receipt.Contains('companions')) { $count += $Receipt.companions.Count }
Write-Output "PASS self-contained win-x64 10.0.16 ($count files)"
