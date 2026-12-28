#requires -Version 7.4
using namespace System.Security.AccessControl
using namespace System.Security.Principal
param([string]$Work,[string]$Principal,[ValidateSet('Create','Validate')][string]$Mode)
$ErrorActionPreference='Stop'
function Set-VisualStep([string]$Name) {
    # Best effort and outside the stage directory. Failures never change a check.
    try { [IO.File]::WriteAllText($env:VISUAL_STEP,$Name) } catch {}
}
$approved=($env:GITHUB_SHA -cmatch '^[a-f0-9]{40}$' -and $env:W_MERGE -ceq $env:GITHUB_SHA -and
    $env:GITHUB_RUN_NUMBER -ceq '1' -and $env:GITHUB_RUN_ATTEMPT -ceq '1' -and $env:W_APPROVE -ceq 'true' -and
    $env:GITHUB_ACTOR -ceq 'AnthonyCOlsen' -and $env:GITHUB_TRIGGERING_ACTOR -ceq 'AnthonyCOlsen' -and
    $env:GITHUB_REPOSITORY -ceq 'AnthonyCOlsen/DatabaseDistributedLedger' -and $env:GITHUB_REF -ceq 'refs/heads/main' -and
    $env:GITHUB_WORKFLOW_REF -ceq 'AnthonyCOlsen/DatabaseDistributedLedger/.github/workflows/edge-dashboard-visual-drain.yml@refs/heads/main' -and
    $env:W_PR -cmatch '^[1-9][0-9]{0,8}$' -and $env:GITHUB_JOB -ceq 'empty' -and $env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch')
if (!$approved -or !$IsWindows -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {throw 'Blocked'}
Set-VisualStep 'INIT'
Set-VisualStep 'SID'
$sid=[WindowsIdentity]::GetCurrent().User.Value
if ($sid -cne $Principal) {throw 'Principal'}
Set-VisualStep 'ROOT'
$parent=Get-Item -LiteralPath $Work -Force
if($parent.Parent.FullName -ne [IO.Path]::TrimEndingDirectorySeparator($env:RUNNER_TEMP) -or
    $parent.Name -cnotmatch '^visual-[0-9a-f]{32}$' -or [IO.DriveInfo]::new($parent.Root.Name).DriveFormat -ne 'NTFS'){throw 'Scope'}
for($d=$parent;$null -ne $d;$d=$d.Parent){
    if($d.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancestor'}
}
Set-VisualStep 'DESCRIPTOR'
$ids=@($sid,'S-1-5-18','S-1-5-32-544')|Sort-Object -Unique
$acl=[DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
foreach($id in $ids){
    $acl.AddAccessRule([FileSystemAccessRule]::new([SecurityIdentifier]::new($id),
        [FileSystemRights]::FullControl,[InheritanceFlags]'ContainerInherit,ObjectInherit',
        [PropagationFlags]::None,[AccessControlType]::Allow))
}
$base=Join-Path $parent.FullName 'fixture'
foreach($path in @($base,"$base/service","$base/checkpoint","$base/input","$base/state")){
    $dir=[IO.DirectoryInfo]::new($path)
    if($Mode -ceq 'Create'){
        if(Test-Path -LiteralPath $path){throw 'Occupied'}
        Set-VisualStep 'CREATE'
        [IO.FileSystemAclExtensions]::Create($dir,$acl)
    }
    Set-VisualStep 'CHECK'
    $dir.Refresh()
    if(!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Directory'}
    $current=[IO.FileSystemAclExtensions]::GetAccessControl($dir)
    if(!$current.AreAccessRulesProtected -or
       $current.GetSecurityDescriptorSddlForm([AccessControlSections]::Access) -cne
       $acl.GetSecurityDescriptorSddlForm([AccessControlSections]::Access)){throw 'Root ACL'}
    if(($Mode -ceq 'Create' -or $dir.Name -in @('service','checkpoint')) -and
       @($dir.EnumerateFileSystemInfos()).Count -ne 0){throw 'Unexpected inventory'}
}

