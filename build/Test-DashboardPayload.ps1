#requires -Version 7.2
# Supply an independently retained build receipt. Never execute payload files here.
param([Parameter(Mandatory)][string]$Directory,
      [Parameter(Mandatory)][System.Collections.IDictionary]$Receipt)
$ErrorActionPreference = 'Stop'
if ($Receipt.rid -cne 'win-x64' -or $Receipt.version -cne '10.0.16') { throw 'Unsupported receipt' }
$files = @(Get-ChildItem -LiteralPath $Directory -Force)
if ($files.Count -ne $Receipt.files.Count) { throw 'Inventory count' }
foreach ($item in $files) {
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !$Receipt.files.Contains($item.Name) -or
        (Get-FileHash -LiteralPath $item.FullName).Hash -cne $Receipt.files[$item.Name]) {
        throw 'Payload mismatch'
    }
}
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
Write-Output "PASS self-contained win-x64 10.0.16 ($($files.Count) files)"
