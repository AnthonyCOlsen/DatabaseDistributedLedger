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
    [ValidateNotNull()][object]$ServiceContext,
    # Optional independent pin from the trusted SCM provisioning controller.
    [ValidateNotNullOrEmpty()][string]$ScmProvisioningSha256,
    [ValidateNotNullOrEmpty()][string]$DashboardHostExecutable,
    [ValidatePattern('\A[0-9a-f]{64}\z',Options='None')][string]$DashboardManifestSha256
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
# Keep descriptor integrity separate from effective access. An owner or a single
# access rule cannot establish substitution or the rights of a service token.
function Protected([string]$path, [bool]$directory) {
    $item = CheckedItem $path $directory
    while ($null -ne $item) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $descriptor = $acl.GetSecurityDescriptorBinaryForm()
        Require ($null -ne [Security.AccessControl.RawSecurityDescriptor]::new($descriptor,0).DiscretionaryAcl) 'Storage has no discretionary ACL.'
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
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
    // Compare observed access descriptors across the provisioning/launch
    // boundary. No owner or ACL template is prescribed by this comparison.
    public static string AccessFingerprint(string state, string log, string registry) {
        using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256)) {
            foreach (string path in new[]{state,log,registry}) {
                FileSystemSecurity descriptor = path == registry
                    ? (FileSystemSecurity)new FileInfo(path).GetAccessControl()
                    : new DirectoryInfo(path).GetAccessControl();
                var data = descriptor.GetSecurityDescriptorBinaryForm();
                hash.AppendData(BitConverter.GetBytes(data.Length));
                hash.AppendData(data);
            }
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
    }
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
# The trusted provisioner pins these bytes independently, while it observes
# the SCM setup process, its configured command, account, PID and start time.
# A result read from service storage alone is not a trusted launch binding.
function ConfirmScmAccess([byte[]]$raw, [string]$pin, $binding) {
    Require ($pin -cmatch '\A[0-9a-f]{64}\z' -and (Hex $raw) -ceq $pin) 'SCM observation mismatch.'
    $doc=[Text.Json.JsonDocument]::Parse($utf8.GetString($raw))
    try {
        $el=$doc.RootElement
        Fields $el @('format','version','service_sid','registry_id','process_id','start_ticks',
            'state_id','log_id','registry_file_id','registry_sha256','access_sha256')
        Require ($el.GetProperty('format').GetString() -ceq 'UDDL-SCM-PROVISION' -and
            $el.GetProperty('version').GetRawText() -ceq '1') 'Unexpected SCM provisioning record.'
        $ticks=$el.GetProperty('start_ticks').GetString()
        Require ($el.GetProperty('process_id').GetInt32() -gt 0 -and
            $ticks -cmatch '\A[1-9][0-9]{0,18}\z' -and [long]$ticks -le [DateTime]::MaxValue.Ticks) 'Invalid SCM process evidence.'
        foreach ($field in $binding.Keys) {
            Require ($el.GetProperty($field).GetString() -ceq $binding[$field]) 'SCM provisioning binding changed.'
        }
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
Canonical $Deployment
Protected $StateRoot $true
$log = [IO.Path]::Combine($StateRoot,'eventlog')
Protected $log $true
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
$dashboard=$PSBoundParameters.ContainsKey('DashboardHostExecutable')
Require ($dashboard -eq $PSBoundParameters.ContainsKey('DashboardManifestSha256')) 'Dashboard selection requires both arguments.'
if ($dashboard) {
    # Select the exact reviewed apphost only for a new SCM-provisioned association.
    Canonical $DashboardHostExecutable
    Require ($PSBoundParameters.ContainsKey('ScmProvisioningSha256') -and $Action -in 'Create','Verify','Launch' -and
        $argv.Count -eq 5 -and [string]::Equals($argv[0],$DashboardHostExecutable,[StringComparison]::Ordinal) -and
        [IO.Path]::GetFileName($argv[0]) -ceq 'UDDL.DashboardHost.exe') 'Unexpected Dashboard service entry point.'
    $hostDir=[IO.Path]::GetDirectoryName($DashboardHostExecutable)
    Require ([IO.Path]::GetFileName($hostDir) -ceq 'out') 'Expected reviewed Dashboard deployment layout.'
    $hostReceipt=[IO.Path]::Combine([IO.Path]::GetDirectoryName($hostDir),'host-manifest.json')
    Protected $hostReceipt $false
    $null=[ReceiptNative]::Identity($hostReceipt,$false)
    Require ((Get-Item -LiteralPath $hostReceipt).Length -le 1MB) 'Oversized host receipt.'
    $hostBytes=[IO.File]::ReadAllBytes($hostReceipt)
    Require ((Hex $hostBytes) -ceq $DashboardManifestSha256) 'Dashboard host receipt mismatch.'
    $inventory=$utf8.GetString($hostBytes) | ConvertFrom-Json -AsHashtable
    Require ($inventory.rid -ceq 'win-x64' -and $inventory.files -is [Collections.IDictionary] -and
        $inventory.wal.package_sha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $inventory.wal.projector_sha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $inventory.wal.reader_sha256 -cmatch '\A[0-9a-f]{64}\z' -and
        $inventory.wal.reader_sha256 -cne $inventory.wal.projector_sha256) 'Expected registered Dashboard inventory.'
    foreach ($leaf in 'UDDL.DashboardHost.exe','UDDL.DashboardHost.dll','UserDimensions.Ledger.dll') {
        Require ($inventory.files.Contains($leaf)) 'Incomplete Dashboard deployment.'
    }
    Protected $hostDir $true
    $layout = @{}
    if ($inventory.Contains('companions')) {
        $layout = @{
            embedded = @('uddl-embedded-read.exe','sqlite3.dll','UserDimensions.Ledger.dll','nethost.dll',
                'BouncyCastle.Cryptography.dll','SharpCompress.dll','UserDimensions.Ledger.deps.json',
                'UserDimensions.Ledger.runtimeconfig.json','LICENSE','THIRD_PARTY_NOTICES.txt')
            telemetry = @('uddl_telemetry_sqlite3.dll')
        }
        if (!$inventory.Contains('wal') -or $inventory.companions -isnot [Collections.IDictionary] -or
            $inventory.companions.Count -ne ($layout.embedded.Count + $layout.telemetry.Count) -or
            $inventory.telemetry_source -cne 'cc0dd4aa2103947dfc019d8e8103c298906ccf36') { throw 'Invalid companion inventory' }
    }
    if ($inventory.wal.projector_directory -isnot [string] -or $inventory.wal.projector_directory -cne 'projector') {
        throw 'Expected registered projector directory'
    }
    $projector = @{
        'projection-engine.v1.json' = $inventory.wal.descriptor_sha256
        'sqlite3.projector.dll' = $inventory.wal.projector_sha256
    }
    foreach ($digest in $projector.Values) {
        if ($digest -isnot [string] -or $digest -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid projector pin' }
    }
    if ($inventory.wal.reader_sha256 -ceq $inventory.wal.projector_sha256) { throw 'Projector role mismatch' }
    $layout.projector = @($projector.Keys)
    $items=@(Get-ChildItem -LiteralPath $hostDir -Force)
    Require ($items.Count -eq ($inventory.files.Count + $layout.Count)) 'Dashboard inventory count mismatch.'
    foreach ($item in $items) {
        if ($item.PSIsContainer) {
            Require ($layout.Keys -ccontains $item.Name) 'Unexpected Dashboard directory.'
            Protected $item.FullName $true
            $null=[ReceiptNative]::Identity($item.FullName,$true)
            $names=$layout[$item.Name]
            $children=@(Get-ChildItem -LiteralPath $item.FullName -Force)
            Require ($children.Count -eq $names.Count) 'Companion inventory count mismatch.'
            foreach ($child in $children) {
                Require (!$child.PSIsContainer -and $names -ccontains $child.Name) 'Unexpected Dashboard companion.'
                Protected $child.FullName $false
                $null=[ReceiptNative]::Identity($child.FullName,$false)
                if ($item.Name -ceq 'projector') {
                    Require ((Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $projector[$child.Name]) 'Dashboard projector mismatch.'
                    continue
                }
                $pin=$inventory.companions["$($item.Name)/$($child.Name)"]
                Require ($pin -is [string] -and (Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256).Hash -ceq $pin) 'Dashboard companion mismatch.'
            }
            $layout.Remove($item.Name)
            continue
        }
        Require ($inventory.files.Contains($item.Name)) 'Unexpected Dashboard file.'
        Protected $item.FullName $false
        $null=[ReceiptNative]::Identity($item.FullName,$false)
        Require ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ceq $inventory.files[$item.Name]) 'Dashboard payload mismatch.'
    }
    Require ($layout.Count -eq 0) 'Missing Dashboard companion directory.'
} else {
    Require (($argv.Count -eq 5 -and [IO.Path]::GetFileName($argv[0]) -ieq 'ledgerctl.exe') -or
        ($argv.Count -eq 6 -and [IO.Path]::GetFileName($argv[0]) -ieq 'dotnet.exe' -and [IO.Path]::GetFileName($argv[1]) -ieq 'ledgerctl.dll')) 'Unexpected service entry point.'
}
foreach ($binary in $argv[0..($argv.Count-5)]) { Protected $binary $false }
$registry=$argv[-1]
Require ([IO.Path]::GetDirectoryName($registry) -ceq $StateRoot) 'Effective registry disagrees with independently selected host state.'
$marker=[IO.Path]::Combine($StateRoot,'eventlog-host.v1.json')
foreach ($file in @($registry,$marker,[IO.Path]::Combine($log,'rotation.v1.json'),[IO.Path]::Combine($log,'allocation.lock'))) {
    Protected $file $false
    $null=[ReceiptNative]::Identity($file,$false)
}
$regData=Get-Content -Raw -LiteralPath $registry | ConvertFrom-Json -AsHashtable
$mark=Get-Content -Raw -LiteralPath $marker | ConvertFrom-Json -AsHashtable
Require ($regData.format -ceq 'UDDL-SERVICE-REGISTRY' -and $mark.format -ceq 'UDDL-EVENTLOG-HOST' -and $mark.version -eq 1 -and
    $mark.service_principal -ceq $ServiceSid -and $regData.service_principal -ceq $ServiceSid -and $regData.registry_id -ceq $mark.registry_id) 'Service provisioning mismatch.'
# Never fall back to a second logon after an SCM proof failure.
$fromScm=$PSBoundParameters.ContainsKey('ScmProvisioningSha256')
Require (!$fromScm -or ($null -eq $ServiceContext -and $Action -ne 'Update')) 'Conflicting or unsupported SCM provisioning mode.'
$identity=$null
try {
    if (!$fromScm) {
        $identity=GetServiceIdentity $ServiceSid $svc.StartName $ServiceContext
        Require ($identity.User.Value -ceq $ServiceSid -and $null -ne $identity.AccessToken -and
            !$identity.AccessToken.IsInvalid -and !$identity.AccessToken.IsClosed) 'Unqualified service account token.'
        [Security.Principal.WindowsIdentity]::RunImpersonated($identity.AccessToken,[Action]{
            $null=[ReceiptNative]::Identity($log,$true,3)
            $null=[ReceiptNative]::Identity($StateRoot,$true,3)
            $null=[ReceiptNative]::Identity($registry,$false,1)
        })
    }
    $null=CheckedItem $Deployment $true
    if ($dashboard -and $Action -eq 'Create') {
        Require (@(Get-ChildItem -LiteralPath $Deployment -Force).Count -eq 0) 'Dashboard requires fresh empty receipt storage.'
    }
    $mapping=[ordered]@{command=@($argv);account=$ServiceSid;registry_id=$mark.registry_id;state=[ReceiptNative]::Identity($StateRoot,$true);log=[ReceiptNative]::Identity($log,$true)}
    if ($dashboard) { $mapping['dashboard_manifest_sha256']=$DashboardManifestSha256 }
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
        if ($fromScm) {
            $proofPath=[IO.Path]::Combine($StateRoot,'scm-provision.v1.json')
            Protected $proofPath $false
            $proof=ReadProtected $proofPath
            $binding=[ordered]@{
                service_sid=$ServiceSid
                registry_id=$mark.registry_id
                state_id=$mapping.state
                log_id=$mapping.log
                registry_file_id=[ReceiptNative]::Identity($registry,$false)
                registry_sha256=(Get-FileHash -LiteralPath $registry -Algorithm SHA256).Hash.ToLowerInvariant()
                access_sha256=[ReceiptNative]::AccessFingerprint($StateRoot,$log,$registry)
            }
            ConfirmScmAccess $proof $ScmProvisioningSha256 $binding
            Require ($binding.registry_file_id -ceq [ReceiptNative]::Identity($registry,$false) -and
                $mapping.state -ceq [ReceiptNative]::Identity($StateRoot,$true) -and
                $mapping.log -ceq [ReceiptNative]::Identity($log,$true)) 'SCM resource changed during verification.'
            $mapping.scm_provisioning_sha256=$ScmProvisioningSha256
        }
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
            Require (!$prior.launch.Contains('dashboard_manifest_sha256')) 'Dashboard deployments cannot use Update.'
            Protected $v.service_state_root $true
            Protected $v.eventlog_directory $true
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
