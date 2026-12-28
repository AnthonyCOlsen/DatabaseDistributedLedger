using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// A single independently provisioned machine profile for the disposable host.
// Neither a database setting nor a service registry can create this grant.
[SupportedOSPlatform("windows")]
internal sealed record MutationDisposableHost(Guid Id, string PipeName, string Principal, string Root)
{
    private const int MaxProfileBytes = 4096;

    internal static string ProfilePath
    {
        get
        {
            var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData,
                Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(common)) throw Unavailable();
            return Path.Combine(Paths.Absolute(common), "UDDL", "disposable-host.json");
        }
    }

    internal static MutationDisposableHost? Read()
    {
        var bytes = ReadProfileBytes(ProfilePath);
        return bytes is null ? null : Decode(bytes);
    }

    // Only the OS-known location above designates a host. This storage operation
    // also permits testing the exact absence semantics on an isolated directory.
    internal static byte[]? ReadProfileBytes(string path)
    {
        try
        {
            var folder = Path.GetDirectoryName(path)!;
            using var common = PinDirectory(Path.GetDirectoryName(folder)!);
            if (!Paths.ExistsOrRefuse(folder)) return null;
            using var parent = PinDirectory(folder);
            if (!Paths.ExistsOrRefuse(path)) return null;

            // Keep both namespace components and the original leaf stable until
            // the bounded read completes. Reject links, directories and aliases.
            using var file = CreateFileW(path, 0x80000000, FileShare.Read, IntPtr.Zero,
                FileMode.Open, 0x00200000, IntPtr.Zero); // GENERIC_READ | OPEN_REPARSE_POINT
            var identity = PhysicalFileIdentity(file);
            var bytes = Paths.ReadBounded(path, MaxProfileBytes, "SERVICE_CONFIGURATION_UNAVAILABLE");
            if (bytes.Length == 0 || identity != PhysicalFileIdentity(path)) throw Unavailable();
            return bytes;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or LedgerException
            or System.Security.SecurityException)
        {
            throw Unavailable();
        }
    }

    internal static SafeFileHandle PinDirectory(string path)
    {
        var pin = CreateFileW(Paths.Absolute(path), 0, FileShare.ReadWrite,
            IntPtr.Zero, FileMode.Open, 0x02200000, IntPtr.Zero);
        if (!pin.IsInvalid && GetFileInformationByHandle(pin, out var info) &&
            (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory)
            return pin;
        pin.Dispose();
        throw Unavailable();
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
    // NULL is reserved for a missing entry or parent. An inconclusive name
    // query must not enter a caller's absent-target provisioning path.
    internal static string? StoredDatabaseName(string path)
    {
        using var file = CreateFileW(path, 0, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, FileMode.Open, 0x00200000, IntPtr.Zero); // OPEN_REPARSE_POINT
        if (file.IsInvalid)
        {
            if (Marshal.GetLastPInvokeError() is 2 or 3) return null;
            throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Cannot inspect the database entry.");
        }
        var buffer = new char[32768];
        uint size = GetFinalPathNameByHandleW(file, buffer, (uint)buffer.Length, 4); // VOLUME_NAME_NONE
        Errors.Require(size > 0 && size < buffer.Length, "SERVICE_BINDING_MISMATCH", 4,
            "Cannot verify the stored database filename.");
        return new string(buffer, 0, (int)size);
    }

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
