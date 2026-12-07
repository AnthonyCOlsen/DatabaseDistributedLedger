using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// A single independently provisioned machine profile for the disposable host.
// Neither a database setting nor a service registry can create this grant.
[SupportedOSPlatform("windows")]
internal sealed record MutationDisposableHost(Guid Id, string PipeName, string Principal, string Root)
{
    private const string ProfileValue = "DisposableHost";
    private const int MaxProfileBytes = 4096;
    private const string SystemSid = "S-1-5-18", AdministratorsSid = "S-1-5-32-544";

    internal static MutationDisposableHost? Read()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var software = machine.OpenSubKey("SOFTWARE", RegistryRights.ReadKey)
            ?? throw Unavailable();
        using var product = software.OpenSubKey("UDDL", RegistryRights.ReadKey);
        if (product is null) return null;
        using var service = product.OpenSubKey("LedgerService", RegistryRights.ReadKey);
        if (service is null) return null;
        RequireProtected(product);
        RequireProtected(service);
        // A present value with an unsupported registry type must not be
        // interpreted as an absent reservation on the normal route.
        if (!service.GetValueNames().Contains(ProfileValue, StringComparer.OrdinalIgnoreCase)) return null;
        if (service.GetValueKind(ProfileValue) != RegistryValueKind.Binary ||
            service.GetValue(ProfileValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is
                not byte[] { Length: <= MaxProfileBytes } bytes)
            throw new LedgerException("SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                "Disposable host trust requires a bounded REG_BINARY machine profile.");
        return Decode(bytes);
    }

    internal static MutationDisposableHost Decode(byte[] bytes)
    {
        using var document = StrictJson.Parse(bytes, MaxProfileBytes);
        var json = document.RootElement;
        StrictJson.Fields(json, "version", "scope_id", "pipe_name", "service_principal", "root");
        var id = StrictJson.Uuid(StrictJson.Text(json, "scope_id"));
        var pipe = MutationPipeEndpoint.Validate(StrictJson.Text(json, "pipe_name"));
        var principal = new SecurityIdentifier(StrictJson.Text(json, "service_principal"));
        var path = StrictJson.Text(json, "root");
        Errors.Require(StrictJson.Integer(json, "version") == 1 &&
            pipe != MutationPipeEndpoint.Default && principal.IsAccountSid() &&
            path.Length > 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\',
            "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Disposable trust requires its own pipe, account and local root.");
        var root = Paths.Absolute(path);
        var drive = new DriveInfo(Path.GetPathRoot(root)!);
        Errors.Require(root.Length > 3 && Directory.Exists(root) &&
            drive.DriveType == DriveType.Fixed && drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase),
            "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "The provisioned disposable root requires local NTFS.");
        return new(id, pipe, principal.Value, root);
    }

    internal static MutationDisposableHost Require(string pipeName)
    {
        var host = Read();
        if (host is null || host.PipeName != pipeName) throw Unavailable();
        return host;
    }

    private static LedgerException Unavailable()
        => new("SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Protected disposable host provisioning is unavailable.");

    private static void RequireProtected(RegistryKey key)
    {
        var security = key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        Errors.Require(Trusted(descriptor.Owner) && descriptor.DiscretionaryAcl is not null &&
            (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0,
            "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Disposable trust requires administrator-owned registry configuration.");
        // Check the raw ACEs, including generic write/all (not exposed by
        // RegistryRights). Unrecognized access grants cannot establish trust.
        const int writes = (int)(RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.CreateLink |
            RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership) | 0x50000000;
        foreach (GenericAce ace in descriptor.DiscretionaryAcl!)
            Errors.Require(ace is QualifiedAce rule &&
                (rule.AceQualifier == AceQualifier.AccessDenied ||
                 (rule.AceQualifier == AceQualifier.AccessAllowed &&
                  (Trusted(rule.SecurityIdentifier) || (rule.AccessMask & writes) == 0))),
                "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "An ordinary principal can replace disposable host trust.");
    }

    private static bool Trusted(SecurityIdentifier? sid) => sid?.Value is SystemSid or AdministratorsSid;

    internal void RequireClient(MutationDatabaseTarget target)
    {
        using var current = WindowsIdentity.GetCurrent();
        Errors.Require(current.User is { } caller && caller.Value != Principal,
            "SERVICE_PEER_UNTRUSTED", 4, "Disposable client and host require independent Windows identities.");
        RequireBelow(target.DatabasePath, "database");
        RequireBelow(target.InstanceRoot, "database");
    }

    internal void RequireService()
    {
        using var current = WindowsIdentity.GetCurrent();
        Errors.Require(Read() == this && current.User?.Value == Principal &&
            MutationInstalledClient.ServicePrincipalIfInstalled() != Principal,
            "SERVICE_IDENTITY_REQUIRED", 4, "Disposable hosting requires its independently provisioned Windows identity.");
        MutationServiceStorage.ValidatePrivateRoot(Root, requireProtected: true);
    }

    internal void RequireBelow(string path, string area)
    {
        var areaPath = Path.Combine(Root, area);
        var physicalRoot = PhysicalPath(Root);
        var physicalArea = PhysicalPath(areaPath);
        Errors.Require(IsBelow(path, areaPath) && IsBelow(physicalArea, physicalRoot) &&
            IsBelow(PhysicalPath(path), physicalArea),
            "SERVICE_BINDING_MISMATCH", 4, "Disposable storage must stay inside its provisioned area.");
    }

    internal void RequireOutside(string path)
    {
        var normal = PhysicalPath(path);
        var disposable = PhysicalPath(Root);
        Errors.Require(!normal.Equals(disposable, StringComparison.OrdinalIgnoreCase) &&
            !IsBelow(normal, disposable) && !IsBelow(disposable, normal),
            "SERVICE_BINDING_MISMATCH", 4, "Normal storage overlaps the provisioned disposable area.");
    }

    private static bool IsBelow(string path, string parent)
        => path.StartsWith(Path.EndsInDirectorySeparator(parent) ? parent : parent + Path.DirectorySeparatorChar,
            StringComparison.OrdinalIgnoreCase);

    // Resolve volume aliases and 8.3 names before comparing storage. A planned
    // path may have an absent tail, but only under a verified physical ancestor.
    private static string PhysicalPath(string path)
    {
        var missing = new Stack<string>();
        for (var current = Paths.Absolute(path); ; current = Path.GetDirectoryName(current)!)
        {
            using var handle = CreateFileW(current, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, 0x02200000, IntPtr.Zero); // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            if (!handle.IsInvalid)
            {
                Errors.Require(GetFileInformationByHandle(handle, out var information) &&
                    (information.Attributes & FileAttributes.ReparsePoint) == 0 &&
                    ((information.Attributes & FileAttributes.Directory) != 0 || information.Links == 1),
                    "SERVICE_BINDING_MISMATCH", 4, "Storage aliases and file hard links cannot establish isolation.");
                var buffer = new char[32768];
                uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 1); // VOLUME_NAME_GUID
                Errors.Require(length > 0 && length < buffer.Length, "SERVICE_BINDING_MISMATCH", 4,
                    "Cannot establish the physical storage boundary.");
                var resolved = new string(buffer, 0, (int)length);
                foreach (var component in missing) resolved = Path.Combine(resolved, component);
                return resolved;
            }
            int error = Marshal.GetLastPInvokeError();
            Errors.Require(error is 2 or 3 && Path.GetDirectoryName(current) is not null,
                "SERVICE_BINDING_MISMATCH", 4, "Cannot establish the physical storage boundary.");
            missing.Push(Path.GetFileName(current));
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share, IntPtr security,
        FileMode creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, [Out] char[] path, uint capacity, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        internal FileAttributes Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);
}
