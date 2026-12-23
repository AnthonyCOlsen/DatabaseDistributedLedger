#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Create','Verify','Update','Launch')][string]$Action,
    [Parameter(Mandatory)][string]$Deployment,
    [Parameter(Mandatory)][string]$StateRoot,
    [Parameter(Mandatory)][string]$ServiceSid,
    [Parameter(Mandatory)][string]$CollectorSid,
    [string]$ExpectedConfiguration,
    # Optional borrowed WindowsIdentity for in-process provisioning. Do not bind
    # strings to WindowsIdentity(string) or accept passwords or numeric handles.
    [ValidateNotNull()][object]$ServiceContext
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows installation requires NTFS and SCM.' }
$utf8 = [Text.UTF8Encoding]::new($false, $true)
function Require([bool]$condition, [string]$reason) { if (!$condition) { throw $reason } }
function Canonical([string]$path) {
    Require ($path -cmatch '^[A-Za-z]:\\' -and $path -cnotmatch '[\x00-\x1f\x7f-\x9f]' -and
        $utf8.GetByteCount($path) -le 4096 -and $path.Substring(2) -notmatch ':' -and
        [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($path)) -ceq $path) 'Invalid canonical path.'
    foreach ($part in $path.Substring(3).Split('\')) {
        Require (!$part.EndsWith('.') -and !$part.EndsWith(' ')) 'Ambiguous Win32 path component.'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path))
    Require ($drive.DriveType -eq 'Fixed' -and $drive.DriveFormat -eq 'NTFS') 'Local fixed NTFS required.'
}
# Deployment paths use operator-managed permissions. Check the actual location
# and object without inferring alteration from a workload's potential access.
function CheckedItem([string]$path, [bool]$directory) {
    Canonical $path
    $item = Get-Item -Force -LiteralPath $path
    Require ([bool]$item.PSIsContainer -eq $directory) 'Unexpected object type.'
    $leaf = $item
    while ($null -ne $item) {
        Require (!(($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) 'Redirected path.'
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
    return $leaf
}
# Existing host-state and binary integrity checks remain separate.
function Protected([string]$path, [bool]$directory, [string[]]$writers, [bool]$restrictLeaf) {
    $item = CheckedItem $path $directory
    while ($null -ne $item) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $descriptor = $acl.GetSecurityDescriptorBinaryForm()
        Require ($null -ne [Security.AccessControl.RawSecurityDescriptor]::new($descriptor,0).DiscretionaryAcl) 'Storage has no discretionary ACL.'
        # Owners have implicit DACL control unless Windows limits owner rights.
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        Require ($owner -in $writers) 'Untrusted path owner.'
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            $sid = $rule.IdentityReference.Value
            if ($sid -in $writers) { continue }
            $write = [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
            Require (!(($rule.FileSystemRights -band $write))) 'Path writable by a non-provisioned identity.'
            Require (!$restrictLeaf -or $item.FullName -ine $path) 'Service state is too broadly readable.'
        }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
public static class ReceiptNative {
    [DllImport("shell32", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CommandLineToArgvW(string s,out int n);
    [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool MoveFileExW(string a,string b,uint f);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string p,uint a,uint sh,IntPtr sa,uint d,uint f,IntPtr t);
    [StructLayout(LayoutKind.Sequential)] struct Info { public uint attr,cl,ch,al,ah,wl,wh,vol,szH,szL,links,idxH,idxL; }
    [DllImport("kernel32", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool LogonUserW(string name, string domain, IntPtr password, int type, int provider, out SafeAccessTokenHandle token);

    public static WindowsIdentity LocalServiceIdentity() {
        // The built-in LocalService account has no domain UPN. Use the documented LogonUserW service logon.
        const int LOGON32_LOGON_SERVICE = 5, LOGON32_PROVIDER_DEFAULT = 0;
        bool ok = LogonUserW("LocalService", "NT AUTHORITY", IntPtr.Zero,
            LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, out var token);
        int error = Marshal.GetLastWin32Error();
        using (token) {
            if (!ok) throw new Win32Exception(error);
            if (token == null || token.IsInvalid || token.IsClosed)
                throw new InvalidOperationException("Invalid LocalService token.");
            // WindowsIdentity duplicates the handle before the logon token is disposed.
            return new WindowsIdentity(token.DangerousGetHandle());
        }
    }
    public static string[] Split(string s){int n;IntPtr p=CommandLineToArgvW(s,out n);if(p==IntPtr.Zero)throw new Win32Exception();try{
        var a=new string[n];for(int i=0;i<n;i++)a[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));return a;
    }finally{LocalFree(p);}}
    public static void Publish(string a,string b,bool replace){if(!MoveFileExW(a,b,8u|(replace?1u:0u)))throw new Win32Exception();}
    public static string Identity(string p,bool dir,uint access=0){
        using(var h=CreateFileW(p,access,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
            if(h.IsInvalid || !GetFileInformationByHandle(h,out var i))throw new Win32Exception();
            if((i.attr&0x400)!=0 || ((i.attr&16)!=0)!=dir || (!dir&&i.links!=1))throw new InvalidOperationException("Unsafe receipt object.");
            return i.vol.ToString("x8")+i.idxH.ToString("x8")+i.idxL.ToString("x8");
        }}
}
'@
function Bytes([object]$value) { return ,$utf8.GetBytes((ConvertTo-Json -Depth 10 -Compress -InputObject $value) + [char]10) }
function Hex([byte[]]$data) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant() }
function Digest($v) {
    $s = [Text.StringBuilder]::new("UDDL-EVENTLOG-INSTALLATION-V1" + [char]10)
    foreach ($v0 in @($v.installation_id,$v.revision,$v.deployment_directory,$v.service_account.kind,$v.service_account.value,$v.service_state_root,$v.eventlog_directory)) {
        $null = $s.Append($utf8.GetByteCount($v0).ToString([Globalization.CultureInfo]::InvariantCulture)).Append(':').Append($v0)
    }
    Hex ($utf8.GetBytes($s.ToString()))
}
function Fields($object,[string[]]$names) {
    $props = @($object.EnumerateObject() | ForEach-Object Name)
    Require ($props.Count -eq $names.Count) 'Missing or duplicate receipt fields.'
    foreach ($name in $names) { Require ($props -ccontains $name) 'Unknown or duplicate receipt field.' }
}
function Receipt([byte[]]$raw) {
    Require ($raw.Length -gt 1 -and $raw.Length -le 65536 -and $raw[-1] -eq 10) 'Receipt byte limit or missing LF.'
    $doc = [Text.Json.JsonDocument]::Parse($utf8.GetString($raw))
    try {
        $el=$doc.RootElement
        Fields $el @('schema_version','installation_id','revision','deployment_directory','service_account','service_state_root','eventlog_directory','configuration_id')
        Require ($el.GetProperty('schema_version').GetRawText() -ceq '1') 'Invalid schema version.'
        $acc=$el.GetProperty('service_account')
        Fields $acc @('kind','value')
        $v=[ordered]@{schema_version=1}
        foreach ($name in @('installation_id','revision','deployment_directory','service_state_root','eventlog_directory','configuration_id')) {
            $v[$name]=$el.GetProperty($name).GetString()
        }
        $v.service_account=[ordered]@{kind=$acc.GetProperty('kind').GetString();value=$acc.GetProperty('value').GetString()}
        $id=[Guid]::ParseExact($v.installation_id,'D')
        Require ($id -ne [Guid]::Empty -and $id.ToString('D') -ceq $v.installation_id) 'Invalid installation UUID.'
        $rev=[long]0
        Require ($v.revision -cmatch '^[1-9][0-9]{0,18}$' -and [long]::TryParse($v.revision,[ref]$rev)) 'Invalid revision.'
        Canonical $v.deployment_directory
        Canonical $v.service_state_root
        Canonical $v.eventlog_directory
        Require ($v.deployment_directory -ceq $Deployment -and $v.eventlog_directory -ceq [IO.Path]::Combine($v.service_state_root,'eventlog')) 'Receipt path mismatch.'
        Require ($v.service_account.kind -ceq 'WINDOWS_SID' -and
            [Security.Principal.SecurityIdentifier]::new($v.service_account.value).Value -ceq $v.service_account.value) 'Invalid service SID.'
        Require ($v.configuration_id -ceq (Digest $v)) 'Invalid receipt hash.'
        return $v
    } finally { $doc.Dispose() }
}
function ResolveServiceSid([string]$name) {
    if ($name -ieq 'LocalSystem') { return 'S-1-5-18' }
    if ($name.StartsWith('.\',[StringComparison]::Ordinal)) {
        $name = [Environment]::MachineName + $name.Substring(1)
    }
    return [Security.Principal.NTAccount]::new($name).Translate([Security.Principal.SecurityIdentifier]).Value
}
function GetServiceIdentity([string]$sid, [string]$name, [object]$context) {
    if ($null -ne $context) {
        Require ($context -is [Security.Principal.WindowsIdentity]) 'Supply a live WindowsIdentity in process.'
        return $context
    }
    # A matching effective token also works for local accounts without a domain UPN.
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($current.User.Value -ceq $sid) { return $current }
    $current.Dispose()
    if ($sid -ceq 'S-1-5-19') { return [ReceiptNative]::LocalServiceIdentity() }
    # WindowsIdentity(string) is a UPN logon, not a workgroup account lookup.
    Require ($name -cmatch '^[^@\\]+@[^@\\]+$') 'Supply the configured service WindowsIdentity in process for the access check.'
    return [Security.Principal.WindowsIdentity]::new($name)
}
Require ([Security.Principal.SecurityIdentifier]::new($ServiceSid).Value -ceq $ServiceSid) 'Invalid service SID.'
Require ([Security.Principal.SecurityIdentifier]::new($CollectorSid).Value -ceq $CollectorSid) 'Invalid collector SID.'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $trusted = @('S-1-5-18','S-1-5-32-544',$operator.User.Value) } finally { $operator.Dispose() }
Canonical $Deployment
Protected $StateRoot $true ($trusted + $ServiceSid) $true
$log = [IO.Path]::Combine($StateRoot,'eventlog')
Protected $log $true ($trusted + $ServiceSid) $true
Require (!($StateRoot -ieq $Deployment -or $StateRoot.StartsWith($Deployment+'\',[StringComparison]::OrdinalIgnoreCase) -or $Deployment.StartsWith($StateRoot+'\',[StringComparison]::OrdinalIgnoreCase))) 'Deployment and service state must be separate.'
$svc=Get-CimInstance Win32_Service -Filter "Name='UDDLLedgerService'"
Require ($null -ne $svc -and ($svc.State -eq 'Stopped' -or ($Action -eq 'Verify' -and $svc.State -eq 'Running'))) 'Unqualified SCM service state.'
if ($svc.State -eq 'Running') {
    $process = Get-CimInstance Win32_Process -Filter ("ProcessId=" + [uint32]$svc.ProcessId)
    Require ($null -ne $process) 'SCM process is unavailable.'
    $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
    Require ($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $ServiceSid -and
        $process.CommandLine -ceq $svc.PathName) 'Actual SCM launch differs from the retained selection.'
}
Require ((ResolveServiceSid $svc.StartName) -ceq $ServiceSid) 'SCM identity mismatch.'
# Only the existing dispatch command selects the service log root. Refuse runtime
# injection or a service-specific environment block that the checked launch did not bind.
$scmKey = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\UDDLLedgerService'
Require (!($scmKey.GetValueNames() -contains 'Environment')) 'Unaccounted service environment.'
$machineEnv = [Environment]::GetEnvironmentVariables([EnvironmentVariableTarget]::Machine)
foreach ($name in @('DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','CORECLR_ENABLE_PROFILING','COR_ENABLE_PROFILING')) {
    Require ([string]::IsNullOrEmpty($machineEnv[$name])) 'Unaccounted runtime environment override.'
}
$argv=[ReceiptNative]::Split($svc.PathName)
Require ($argv.Count -in 5,6 -and $argv[-4] -ceq 'service' -and $argv[-3] -ceq 'dispatch' -and $argv[-2] -ceq '--registry') 'Unaccounted SCM service arguments.'
Require (($argv.Count -eq 5 -and [IO.Path]::GetFileName($argv[0]) -ieq 'ledgerctl.exe') -or
    ($argv.Count -eq 6 -and [IO.Path]::GetFileName($argv[0]) -ieq 'dotnet.exe' -and [IO.Path]::GetFileName($argv[1]) -ieq 'ledgerctl.dll')) 'Unexpected service entry point.'
foreach ($binary in $argv[0..($argv.Count-5)]) { Protected $binary $false $trusted $false }
$registry=$argv[-1]
Require ([IO.Path]::GetDirectoryName($registry) -ceq $StateRoot) 'Effective registry disagrees with independently selected host state.'
$stateAcl = Get-Acl -LiteralPath $StateRoot
Require ($stateAcl.AreAccessRulesProtected) 'State root must have a protected ACL.'
$marker=[IO.Path]::Combine($StateRoot,'eventlog-host.v1.json')
foreach ($file in @($registry,$marker,[IO.Path]::Combine($log,'rotation.v1.json'),[IO.Path]::Combine($log,'allocation.lock'))) {
    Protected $file $false ($trusted + $ServiceSid) $true
    $null=[ReceiptNative]::Identity($file,$false)
}
$regData=Get-Content -Raw -LiteralPath $registry | ConvertFrom-Json -AsHashtable
$mark=Get-Content -Raw -LiteralPath $marker | ConvertFrom-Json -AsHashtable
Require ($regData.format -ceq 'UDDL-SERVICE-REGISTRY' -and $mark.format -ceq 'UDDL-EVENTLOG-HOST' -and $mark.version -eq 1 -and
    $mark.service_principal -ceq $ServiceSid -and $regData.service_principal -ceq $ServiceSid -and $regData.registry_id -ceq $mark.registry_id) 'Service provisioning mismatch.'
# The effective service context must match the SCM selection and reach required state.
$identity=GetServiceIdentity $ServiceSid $svc.StartName $ServiceContext
try {
    Require ($identity.User.Value -ceq $ServiceSid -and $null -ne $identity.AccessToken -and
        !$identity.AccessToken.IsInvalid -and !$identity.AccessToken.IsClosed) 'Unqualified service account token.'
    [Security.Principal.WindowsIdentity]::RunImpersonated($identity.AccessToken,[Action]{
        $null=[ReceiptNative]::Identity($log,$true,3)
        $null=[ReceiptNative]::Identity($StateRoot,$true,3)
        $null=[ReceiptNative]::Identity($registry,$false,1)
    })
    $null=CheckedItem $Deployment $true
    $mapping=[ordered]@{command=@($argv);account=$ServiceSid;registry_id=$mark.registry_id;state=[ReceiptNative]::Identity($StateRoot,$true);log=[ReceiptNative]::Identity($log,$true)}
    function ReadProtected([string]$path) {
        $null=CheckedItem $path $false
        $before=[ReceiptNative]::Identity($path,$false)
        Require ((Get-Item -LiteralPath $path).Length -le 65536) 'Oversized protected metadata.'
        $bytes=[IO.File]::ReadAllBytes($path)
        $null=CheckedItem $path $false
        Require ($bytes.Length -le 65536 -and [ReceiptNative]::Identity($path,$false) -ceq $before) 'Deployment metadata changed while reading.'
        return ,$bytes
    }
    function WriteProtected([string]$path,[byte[]]$raw,[bool]$replace) {
        $tmp=[IO.Path]::Combine($Deployment,'.install-'+[guid]::NewGuid().ToString('N'))
        $out=[IO.FileStream]::new($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $null=CheckedItem $tmp $false
            $out.Write($raw); $out.Flush($true)
        } finally { $out.Dispose() }
        [ReceiptNative]::Publish($tmp,$path,$replace)
        Require ((Hex (ReadProtected $path)) -ceq (Hex $raw)) 'Durable publication readback mismatch.'
    }
    $path=[IO.Path]::Combine($Deployment,'uddl-eventlog-installation.v1.json')
    $lockPath=[IO.Path]::Combine($Deployment,'.uddl-provision.lock')
    if ([IO.File]::Exists($lockPath)) { $null=ReadProtected $lockPath }
    $lease=[IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
    try {
        $null=CheckedItem $lockPath $false
        if ($Action -eq 'Create') {
            Require (!$ExpectedConfiguration -and !(Test-Path -LiteralPath $path) -and
                !(Get-ChildItem -LiteralPath $Deployment -Force | Where-Object { $_.Name -like '.uddl-association-*' -or $_.Name -like '.install-*' })) 'First installation requires unused receipt storage.'
            $id=[Guid]::NewGuid().ToString('D');$rev=[long]1
        } else {
            $old=ReadProtected $path
            $v=Receipt $old
            Require ($ExpectedConfiguration -ceq $v.configuration_id) 'Stale or missing independent launch association.'
            $archive=ReadProtected ([IO.Path]::Combine($Deployment,'.uddl-association-'+$v.configuration_id))
            $prior=($utf8.GetString($archive)|ConvertFrom-Json -AsHashtable)
            Require ($prior.receipt -ceq [Convert]::ToBase64String($old)) 'Previous evidence mismatch.'
            if ($Action -in 'Verify','Launch') {
                Require ($v.service_account.value -ceq $ServiceSid -and $v.service_state_root -ceq $StateRoot -and
                    $prior.mapping -ceq (Hex (Bytes $mapping))) 'Effective launch differs from retained association.'
                if ($Action -eq 'Launch') { Start-Service -Name UDDLLedgerService }
                $v.configuration_id; return
            }
            Protected $v.service_state_root $true ($trusted + $v.service_account.value) $true
            Protected $v.eventlog_directory $true ($trusted + $v.service_account.value) $true
            Require ([ReceiptNative]::Identity($v.service_state_root,$true) -ceq $prior.launch.state -and
                [ReceiptNative]::Identity($v.eventlog_directory,$true) -ceq $prior.launch.log) 'Prior retained log directories are unavailable.'
            Require ($v.service_state_root -cne $StateRoot -or $v.service_account.value -cne $ServiceSid) 'Configuration is unchanged.'
            $id=$v.installation_id;$rev=[long]$v.revision
            Require ($rev -lt [long]::MaxValue) 'Revision exhausted.'
            $rev++
        }
        $v=[ordered]@{schema_version=1;installation_id=$id;revision=$rev.ToString([Globalization.CultureInfo]::InvariantCulture);deployment_directory=$Deployment
            service_account=[ordered]@{kind='WINDOWS_SID';value=$ServiceSid};service_state_root=$StateRoot;eventlog_directory=$log}
        $v.configuration_id=Digest $v
        $raw=Bytes $v
        $null=Receipt $raw
        WriteProtected ([IO.Path]::Combine($Deployment,'.uddl-association-'+$v.configuration_id)) (Bytes ([ordered]@{receipt=[Convert]::ToBase64String($raw);mapping=(Hex (Bytes $mapping));launch=$mapping})) $false
        WriteProtected $path $raw ($Action -eq 'Update')
        $v.configuration_id
    } finally { $lease.Dispose() }
} finally {
    # The provisioning host retains ownership of an explicitly supplied context.
    if ($null -eq $ServiceContext -and $null -ne $identity) { $identity.Dispose() }
}
