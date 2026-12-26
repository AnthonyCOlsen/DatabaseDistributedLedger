# Offline checks only. Inspect Release outputs without invoking an entry point.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PublishedHost, [string]$BundledHost)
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
    if (Get-ChildItem -LiteralPath (Split-Path $base) -File |
        Where-Object Name -Match '^(Microsoft\.AspNetCore\.|UDDL\.DashboardHost\.)') {
        throw 'Ordinary output contains web payload'
    }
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

function Assert-DashboardAssets([string]$Directory) {
    $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$Directory/UDDL.DashboardHost.dll"))
    $assets = 'bootstrap.mjs','client.mjs','dashboard.css','index.html','receiver.mjs','wire.mjs'
    if ((($assembly.GetManifestResourceNames() | Sort-Object) -join ',') -cne
        (($assets | ForEach-Object { "Dashboard.$_" }) -join ',')) { throw 'Unexpected resource inventory' }
    foreach ($asset in $assets) {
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
            if ($asset -eq 'index.html') {
                $entry = '<script type="module" src="./client.mjs"></script>'
                if ($text.Split($entry, [StringSplitOptions]::None).Length -ne 2) { throw 'Missing or duplicate local bootstrap' }
                $text = $text.Replace($entry, '')
            }
            if ($asset -in 'client.mjs','bootstrap.mjs','wire.mjs') {
                $local = $text -creplace "(?m)^import \{(receiver|attempt|target|target,assembler)\} from '\./(receiver|bootstrap|wire)\.mjs';\r?$",''
                if ($local -match 'https?:|//[^\s]|\b(import|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b') {
                    throw 'Unexpected external module dependency'
                }
                if ($asset -eq 'client.mjs') {
                    if (!$local.Contains("env.fetch(target(route, key),") -or
                        !$local.Contains("mode:'same-origin'") -or !$local.Contains("redirect:'error'")) {
                        throw 'Expected local observation stream'
                    }
                    $local = $local.Replace("env.fetch(target(route, key),",'')
                }
                if ($local -match '\bfetch\b') { throw 'Unexpected module request' }
            } elseif ($asset -eq 'receiver.mjs') {
                if ($text -match 'https?:|\b(import|fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b') {
                    throw 'Unexpected receiver networking or import'
                }
            } elseif ($text -match 'https?:|//|@import|url\s*\(|<script') { throw 'Unexpected active or external content' }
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
}
Assert-DashboardAssets $web
if ($PSBoundParameters.ContainsKey('BundledHost')) { Assert-DashboardAssets (Resolve-Path -LiteralPath $BundledHost).Path }
Write-Output 'PASS Core-only Ledger and CLI, optional web framework, identical Ledger DLL, embedded offline shell'
