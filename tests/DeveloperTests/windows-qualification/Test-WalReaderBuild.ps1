# Offline controls. Parse the package script without running its build or loading a DLL.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$build = Join-Path $PSScriptRoot '..\..\..\build'
$package = Join-Path $build 'Build-Step2Package.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($package, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Package script did not parse' }
$marker = @($ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-WalReaderMarker'
}, $false))
if ($marker.Count -ne 1) { throw 'Missing or ambiguous reader marker check' }
. ([scriptblock]::Create($marker[0].Extent.Text))

function Test-Marker([string] $Name, [string] $Image, [bool] $Expected) {
    $accepted = $true
    try { Assert-WalReaderMarker ([Text.Encoding]::ASCII.GetBytes($Image)) }
    catch {
        if ($_.Exception.Message -cne 'Expected only the registered Windows WAL reader marker.') { throw }
        $accepted = $false
    }
    if ($accepted -ne $Expected) { throw "Wrong marker verdict for $Name" }
}

$wal = "`0WAL_SNAPSHOT_ACQUIRED`0"
$legacy = "`0PROJECTION_LEASE_ACQUIRED`0"
Test-Marker registered ("MZ" + $wal + "tail") $true
Test-Marker legacy $legacy $false
Test-Marker missing 'MZ' $false
Test-Marker ambiguous ($wal + $legacy) $false
Test-Marker reversed ($legacy + $wal) $false
Test-Marker prefix ("X" + $wal.Substring(1)) $false
Test-Marker suffix ($wal.Substring(0, $wal.Length - 1) + "X") $false
Test-Marker wrongCase ($wal.ToLowerInvariant()) $false

# The reader flags must be visible when NMAKE reads the amalgamation recipe.
function Test-ReaderRules([string[]] $Lines) {
    $order = @(
        'WAL_INTEROP = $(TOP)\..\UserDimensions.Ledger\NativeInterop',
        'WAL_COMMON = -DUDDL_WIN_REGISTERED_WAL=1 -I"$(WAL_INTEROP)"',
        'CORE_COMPILE_OPTS = $(CORE_CCONV_OPTS) $(WAL_COMMON) -DUDDL_WAL_TARGET_READER=1',
        '!include "$(TOP)\Makefile.msc"',
        'wal-pair: $(SQLITE3DLL) sqlite3.projector.dll',
        'projector.lo: sqlite3.c',
        '$(LTCOMPILE) $(CORE_CCONV_OPTS) $(WAL_COMMON) -c "$(WAL_INTEROP)\RegisteredWalWindowsProjector.c"'
    )
    $previous = -1
    foreach ($rule in $order) {
        $at = [Array]::IndexOf($Lines, $rule)
        if ($at -le $previous -or [Array]::LastIndexOf($Lines, $rule) -ne $at) { return $false }
        $previous = $at
    }
    return @($Lines -cmatch 'UDDL_WAL_TARGET_READER').Count -eq 1
}

$rules = [string[]]([IO.File]::ReadAllLines((Join-Path $build 'WindowsWal.mak')).Trim())
if (!(Test-ReaderRules $rules)) { throw 'Incorrect registered reader or projector recipe' }
$include = @($rules -clike '!include *')
if (Test-ReaderRules ($include + @($rules -cnotlike '!include *'))) { throw 'Accepted late reader flags' }
if (Test-ReaderRules ($rules -creplace '-DUDDL_WIN_REGISTERED_WAL=1', '')) { throw 'Accepted missing registered flag' }
if (Test-ReaderRules ($rules -creplace '-DUDDL_WAL_TARGET_READER=1', '')) { throw 'Accepted missing reader flag' }
if (Test-ReaderRules ($rules -creplace ' -c ', ' -DUDDL_WAL_TARGET_READER=1 -c ')) { throw 'Accepted reader flag on projector' }
if ($ast.Extent.Text -match 'UDDL_WAL_TARGET_READER') { throw 'Reader flag escaped into package-wide arguments' }
Write-Output 'PASS 8 inert reader markers and 6 build controls'
