# Offline checks only. Inspect Release outputs without invoking an entry point.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PublishedHost)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$cli = "$root/src/ledgerctl/bin/Release/net10.0"
$core = "$root/src/UserDimensions.Ledger/bin/Release/net10.0"
$web = (Resolve-Path -LiteralPath $PublishedHost).Path

function Assert-RuntimeShape([string]$Base, [string]$Names) {
    $options = (Get-Content -LiteralPath "$Base.runtimeconfig.json" -Raw | ConvertFrom-Json).runtimeOptions
    $frameworks = @($options.framework) + @($options.frameworks)
    $namesFound = @($frameworks | Where-Object { $_ } | ForEach-Object { $_.name } | Sort-Object)
    if (($namesFound -join ',') -cne $Names) { throw "Unexpected runtime requirements in $Base" }
}

foreach ($base in "$cli/ledgerctl", "$core/UserDimensions.Ledger") {
    Assert-RuntimeShape $base 'Microsoft.NETCore.App'
    if (Select-String -LiteralPath "$base.deps.json" -Pattern 'Microsoft\.AspNetCore|UDDL\.DashboardHost' -Quiet) {
        throw 'Ordinary dependency graph contains dashboard dependencies'
    }
}
Assert-RuntimeShape "$web/UDDL.DashboardHost" 'Microsoft.AspNetCore.App,Microsoft.NETCore.App'
$ledger = (Get-FileHash -LiteralPath "$core/UserDimensions.Ledger.dll").Hash
foreach ($dir in $cli, $web) {
    if ((Get-FileHash -LiteralPath "$dir/UserDimensions.Ledger.dll").Hash -cne $ledger) {
        throw 'Published Ledger implementation differs'
    }
}

$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$web/UDDL.DashboardHost.dll"))
foreach ($asset in 'index.html','dashboard.css') {
    $resource = $assembly.GetManifestResourceStream("Dashboard.$asset")
    if (!$resource) { throw "Missing $asset" }
    $bytes = [IO.MemoryStream]::new()
    try {
        $resource.CopyTo($bytes)
        $content = $bytes.ToArray()
        $file = [IO.File]::ReadAllBytes("$root/src/UDDL.DashboardHost/Assets/$asset")
        if (![Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($content, $file)) {
            throw "Incorrect embedded $asset"
        }
        $text = [Text.Encoding]::UTF8.GetString($content)
        if ($text -match 'https?:|//|@import|url\s*\(|<script') { throw 'Unexpected active or external content' }
        if ($asset -eq 'index.html') {
            if (!$text.Contains('href="dashboard.css"') -or !$text.Contains('No observation feed connected')) {
                throw 'Missing style reference or disconnected state'
            }
            foreach ($match in [regex]::Matches($text, 'href="#([^"]+)"')) {
                if (!$text.Contains('id="' + $match.Groups[1].Value + '"')) { throw 'Missing panel' }
            }
        }
    } finally {
        $resource.Dispose()
        $bytes.Dispose()
    }
}
Write-Output 'PASS Core-only Ledger and CLI, optional web framework, identical Ledger DLL, embedded offline shell'
