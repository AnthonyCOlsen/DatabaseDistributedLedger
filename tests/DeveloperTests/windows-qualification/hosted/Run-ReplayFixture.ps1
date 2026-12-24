# One reviewed foreground case on a fresh hosted runner only. No retries or SCM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Revision,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$BuildPin
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$stage = 'ADMISSION'
try {
    $case = $env:UDDL_REPLAY_CASE
    if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or
        $env:GITHUB_REPOSITORY -cne 'AnthonyCOlsen/DatabaseDistributedLedger' -or
        $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or
        $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
        $env:RUNNER_ARCH -cne 'X64' -or $env:ImageOS -cnotin 'win25','win25-vs2026' -or
        $env:UDDL_REPLAY_RESERVATION -cne 'REVIEWED_DISPOSABLE_ONCE' -or
        $case -cnotin 'BEFORE','AFTER','CANCEL','RELEASE','TIMEOUT','DISCONNECT' -or
        $env:GITHUB_RUN_ID -cnotmatch '^[1-9][0-9]*$' -or $env:GITHUB_SHA -cne $Revision -or
        $env:GITHUB_WORKSPACE -ine $PWD.Path -or $env:UDDL_TEST_CONFIG -or
        $env:UDDL_TEST_RELEASE -or $env:UDDL_TEST_CONTROL) { throw 'unreleased' }
    $stage = 'SOURCE'
    $head = git rev-parse HEAD
    if ($LASTEXITCODE -or $head -cne $Revision) { throw 'source' }
    $dirty = git status --porcelain --untracked-files=normal
    if ($LASTEXITCODE -or $dirty) { throw 'checkout' }
    $stage = 'PACKAGE'
    & python -IB "$PSScriptRoot\replay_case.py" CHECK_BUILD $Revision $BuildPin
    if ($LASTEXITCODE) { throw 'build' }
    $stage = 'FRESH_DIRECTORIES'
    $temp = $env:RUNNER_TEMP
    if (![IO.Path]::IsPathFullyQualified($temp) -or [IO.Path]::GetFullPath($temp) -cne $temp -or
        $temp -cnotmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($temp)).DriveFormat -ne 'NTFS') {
        throw 'temp'
    }
    for ($d = [IO.DirectoryInfo]::new($temp); $null -ne $d; $d = $d.Parent) {
        if (!$d.Exists -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'redirect' }
    }
    Add-Type -Path "$PSScriptRoot\FreshDirectory.cs"
    $root = Join-Path $temp ('uddl-replay-' + $env:GITHUB_RUN_ID)
    $config = Join-Path $temp ('uddl-config-' + $env:GITHUB_RUN_ID)
    Add-Type -Path "$PWD\src\UserDimensions.Ledger\TestHooks\ReplayWindowsConfig.cs" -CompilerOptions '/define:UDDL_REPLAY_TEST,UDDL_REPLAY_FIXTURE_PARENT'
    $custody = [UserDimensions.Ledger.ReplayConfigSupervisor]::new($temp)
    try {
        # Atomic CreateDirectoryW only. A collision stops the trial.
        foreach ($path in $root,"$root\database","$root\registry","$root\service","$root\checkpoints",$config) {
            [FreshDirectory]::Create($path,'Operator')
            if (!(Get-Acl -LiteralPath $path).AreAccessRulesProtected) { throw 'unprotected root' }
        }
        $stage = 'CONFIG'
        $bytes = [Text.Encoding]::ASCII.GetBytes('{"version":1,"enabled_hooks":["REPLAY_HOLD"]}')
        $custody.Create($config, $bytes)
        # The two independently created Operator directories must still agree.
        $access = [Security.AccessControl.AccessControlSections]::Access
        $operator = (Get-Acl -LiteralPath $root).GetSecurityDescriptorSddlForm($access)
        $actual = Get-Acl -LiteralPath $config
        if (!$actual.AreAccessRulesProtected -or $actual.GetSecurityDescriptorSddlForm($access) -cne $operator) {
            throw 'config protection'
        }
        $custody.Verify()
        $stage = 'OWNER'
        & python -IB "$PSScriptRoot\replay_case.py" $case $Revision $BuildPin
        if ($LASTEXITCODE) { throw 'trial' }
        $stage = 'CONFIG'
        $custody.Verify()
    } finally { $custody.Dispose() }
    # Reservation file removal is verified by the holder. Synthetic files stay on
    # this single-use VM for runner disposal, including on uncertain cleanup.
} catch {
    Write-Host "HOLD FOREGROUND $stage"
    exit 1
}
