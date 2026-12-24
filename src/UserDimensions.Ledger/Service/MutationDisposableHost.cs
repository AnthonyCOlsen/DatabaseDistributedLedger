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

#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
    // Only the test reservation's first, pre-write read supplies an observer.
    // It retains categories only. No second registry or descriptor read.
    internal sealed class KeyProbe
    {
        internal enum Role { MACHINE, SOFTWARE, PRODUCT, SERVICE }
        internal enum Point
        {
            OPEN, SECURITY_READ, DESCRIPTOR, OWNER, DACL_NULL, DACL_PRESENT,
            ACE_TABLE, ACE_TYPE, ACE_QUALIFIER, WRITE_ALLOW, WRITE_ALLOW_INHERITED,
            WRITE_ALLOW_INHERIT_ONLY, WRITE_ALLOW_INHERITED_ONLY,
            VALUE_NAMES, PROFILE_READ, PROFILE_DECODE, PROFILE_ABSENT,
            NO_SUBKEYS, NO_VALUES
        }
        internal Role Key { get; private set; }
        internal Point Step { get; private set; }
        internal void At(Role key, Point step) => (Key, Step) = (key, step);
        internal void At(Point step) => Step = step;

        // Describe an already rejected predicate. The existing checks below
        // remain authoritative, including their treatment of inherit-only ACEs.
        internal void Rejected(RawSecurityDescriptor descriptor, GenericAce? entry)
        {
            if (entry is null)
                At(!Trusted(descriptor.Owner) ? Point.OWNER :
                    descriptor.DiscretionaryAcl is null ? Point.DACL_NULL : Point.DACL_PRESENT);
            else if (entry is not QualifiedAce rule) At(Point.ACE_TYPE);
            else if (rule.AceQualifier != AceQualifier.AccessAllowed) At(Point.ACE_QUALIFIER);
            else At((entry.AceFlags & (AceFlags.Inherited | AceFlags.InheritOnly)) switch
            {
                AceFlags.InheritOnly => Point.WRITE_ALLOW_INHERIT_ONLY,
                AceFlags.Inherited => Point.WRITE_ALLOW_INHERITED,
                AceFlags.Inherited | AceFlags.InheritOnly => Point.WRITE_ALLOW_INHERITED_ONLY,
                _ => Point.WRITE_ALLOW
            });
        }
    }

#endif
    internal static MutationDisposableHost? Read()
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        => Read(null);

    internal static MutationDisposableHost? Read(KeyProbe? probe)
#endif
    {
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Role.MACHINE, KeyProbe.Point.OPEN);
#endif
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Role.SOFTWARE, KeyProbe.Point.OPEN);
#endif
        using var software = machine.OpenSubKey("SOFTWARE", RegistryRights.ReadKey)
            ?? throw Unavailable();
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Role.PRODUCT, KeyProbe.Point.OPEN);
#endif
        using var product = software.OpenSubKey("UDDL", RegistryRights.ReadKey);
        if (product is null) return null;
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Role.SERVICE, KeyProbe.Point.OPEN);
#endif
        using var service = product.OpenSubKey("LedgerService", RegistryRights.ReadKey);
        if (service is null) return null;
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Role.PRODUCT, KeyProbe.Point.SECURITY_READ);
        RequireProtected(product, probe);
        probe?.At(KeyProbe.Role.SERVICE, KeyProbe.Point.SECURITY_READ);
        RequireProtected(service, probe);
        probe?.At(KeyProbe.Point.VALUE_NAMES);
#else
        RequireProtected(product);
        RequireProtected(service);
#endif
        // A present value with an unsupported registry type must not be
        // interpreted as an absent reservation on the normal route.
        if (!service.GetValueNames().Contains(ProfileValue, StringComparer.OrdinalIgnoreCase)) return null;
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Point.PROFILE_READ);
#endif
        if (service.GetValueKind(ProfileValue) != RegistryValueKind.Binary ||
            service.GetValue(ProfileValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is
                not byte[] { Length: <= MaxProfileBytes } bytes)
            throw new LedgerException("SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                "Disposable host trust requires a bounded REG_BINARY machine profile.");
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Point.PROFILE_DECODE);
#endif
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

#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
    private static void RequireProtected(RegistryKey key, KeyProbe? probe)
#else
    private static void RequireProtected(RegistryKey key)
#endif
    {
        var security = key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Point.DESCRIPTOR);
#endif
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        CheckDescriptor(descriptor, probe);
    }

    private static void CheckDescriptor(RawSecurityDescriptor descriptor, KeyProbe? probe)
    {
        GenericAce? entry = null;
        try
        {
#endif
        Errors.Require(Trusted(descriptor.Owner) && descriptor.DiscretionaryAcl is not null &&
            (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0,
            "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Disposable trust requires administrator-owned registry configuration.");
        // Check the raw ACEs, including generic write/all (not exposed by
        // RegistryRights). Unrecognized access grants cannot establish trust.
        const int writes = (int)(RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.CreateLink |
            RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership) | 0x50000000;
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        probe?.At(KeyProbe.Point.ACE_TABLE);
#endif
        foreach (GenericAce ace in descriptor.DiscretionaryAcl!)
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        {
            entry = ace;
#endif
            Errors.Require(ace is QualifiedAce rule &&
                (rule.AceQualifier == AceQualifier.AccessDenied ||
                 (rule.AceQualifier == AceQualifier.AccessAllowed &&
                  (Trusted(rule.SecurityIdentifier) || (rule.AccessMask & writes) == 0))),
                "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "An ordinary principal can replace disposable host trust.");
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
        }
        }
        catch (LedgerException) when (probe != null)
        {
            try { probe.Rejected(descriptor, entry); }
            catch { /* Never replace the original validation failure. */ }
            throw;
        }
#endif
    }

    private static bool Trusted(SecurityIdentifier? sid) => sid?.Value is SystemSid or AdministratorsSid;

    internal void RequireClient(MutationDatabaseTarget target)
    {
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
    internal static string PhysicalPath(string path)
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

    internal static string PhysicalDirectoryIdentity(string path)
    {
        using var handle = CreateFileW(Paths.Absolute(path), 0, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, FileMode.Open, 0x02200000, IntPtr.Zero);
        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var identity) ||
            (identity.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new LedgerException(
            "PROJECTION_RECOVERY_REQUIRED", 4, "Cannot establish the original physical directory identity.");
        return DirectoryIdentity(identity);
    }

    internal static string PhysicalFileIdentity(string path)
    {
        using var handle = CreateFileW(Paths.Absolute(path), 0, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, FileMode.Open, 0x02200000, IntPtr.Zero);
        return PhysicalFileIdentity(handle);
    }

    internal static string PhysicalFileIdentity(SafeFileHandle handle)
    {
        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var identity) || identity.Links != 1 ||
            (identity.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Cannot pin the original unique physical projection fence.");
        return DirectoryIdentity(identity);
    }

    private static string DirectoryIdentity(FileInformation identity) =>
        FormattableString.Invariant($"{identity.Volume:X8}{identity.IndexHigh:X8}{identity.IndexLow:X8}{identity.Creation.dwHighDateTime:X8}{identity.Creation.dwLowDateTime:X8}");

    internal static void RemoveUnreservedProjectionStage(string root, string path, string sha512)
    {
        root = Paths.Absolute(root);
        path = Paths.Absolute(path);
        if (!string.Equals(Path.GetDirectoryName(path), root, StringComparison.OrdinalIgnoreCase) ||
            !ProjectionInstallEvidence.IsStageLeaf(Path.GetFileName(path)))
            throw new IOException("Cannot identify the original private projection stage.");
        const uint openPhysical = 0x02200000; // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        using var parent = CreateFileW(root, 0, FileShare.ReadWrite, IntPtr.Zero, FileMode.Open, openPhysical, IntPtr.Zero);
        if (parent.IsInvalid || !GetFileInformationByHandle(parent, out var boundary) ||
            (boundary.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new IOException("Cannot pin the projection stage parent.");
        using var handle = CreateFileW(path, 0x80010000, FileShare.None, IntPtr.Zero,
            FileMode.Open, openPhysical, IntPtr.Zero); // GENERIC_READ | DELETE
        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out var stage) ||
            (stage.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 || stage.Links != 1)
            throw new IOException("Cannot pin the original private projection stage.");
        var parentPath = FinalPath(parent);
        var stagePath = FinalPath(handle);
        if (!stagePath.Equals(Path.Combine(parentPath, Path.GetFileName(path)), StringComparison.OrdinalIgnoreCase))
            throw new IOException("The projection stage is outside its pinned parent.");
        using var file = new FileStream(handle, FileAccess.Read);
        if (file.Length is < 100 or > 64 * 1024 * 1024 ||
            Binary.Hex(System.Security.Cryptography.SHA512.HashData(file)) != sha512)
            throw new IOException("The private projection stage differs from its original bytes.");
        byte deleteOnClose = 1;
        if (!SetFileInformationByHandle(handle, 4, ref deleteOnClose, 1))
            throw new IOException("Cannot remove the verified private projection stage.");

        static string FinalPath(SafeFileHandle pinned)
        {
            var buffer = new char[32768];
            uint length = GetFinalPathNameByHandleW(pinned, buffer, (uint)buffer.Length, 1);
            if (length == 0 || length >= buffer.Length) throw new IOException("Cannot resolve the pinned projection path.");
            return new string(buffer, 0, (int)length);
        }
    }

    internal static void RemoveRetiredStat(string root, string leaf, Func<string, bool> ownsIdentity, CancellationToken stop)
    {
        root = Paths.Absolute(root);
        using var parent = OpenPinned(root, delete: false);
        if (!GetFileInformationByHandle(parent, out var info) ||
            (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new IOException("Cannot pin the original STAT parent.");
        if (!leaf.StartsWith("DEL", StringComparison.Ordinal) ||
            !uint.TryParse(leaf.AsSpan(3), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var slot) || slot == 0)
            throw new IOException("Invalid retired STAT slot.");
        Remove(Path.Combine(root, leaf), 0);

        void Remove(string path, int depth)
        {
            stop.ThrowIfCancellationRequested();
            using var handle = OpenPinned(path, delete: true);
            bool readable = GetFileInformationByHandle(handle, out var current);
            bool directory = (current.Attributes & FileAttributes.Directory) != 0;
            if (!readable || (current.Attributes & FileAttributes.ReparsePoint) != 0 ||
                (!directory && current.Links != 1) || depth > 8 ||
                (depth == 0 && (!directory || !ownsIdentity(DirectoryIdentity(current)))))
                throw new IOException("Cannot verify the retired STAT object.");
            if (directory)
                foreach (var child in Directory.EnumerateFileSystemEntries(path))
                    Remove(child, depth + 1);
            byte deleteOnClose = 1;
            if (!SetFileInformationByHandle(handle, 4, ref deleteOnClose, 1))
                throw new IOException("Cannot remove the verified retired STAT object.");
        }

        static SafeFileHandle OpenPinned(string path, bool delete)
        {
            var handle = CreateFileW(path, delete ? 0x10000u : 0, FileShare.ReadWrite,
                IntPtr.Zero, FileMode.Open, 0x02200000, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            handle.Dispose();
            throw new IOException("Cannot pin the retired STAT path.");
        }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int informationClass,
        ref byte information, uint size);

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
