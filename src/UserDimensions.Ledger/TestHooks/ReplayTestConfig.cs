#if UDDL_REPLAY_TEST
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using static UserDimensions.Ledger.ReplayTestLaunch;

namespace UserDimensions.Ledger;

internal static class ReplayTestConfig
{
    [SupportedOSPlatform("linux")]
    internal static Stream? OpenLinux(string path)
    {
        const int noFollow = 0x20000, closeOnExec = 0x80000, nonBlock = 0x800, directory = 0x10000, pathOnly = 0x200000;
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        SafeFileHandle parent = new((nint)OpenAt(-100, "/", pathOnly | directory | closeOnExec), true);
        try
        {
            for (int i = 0; i < parts.Length; i++)
            {
                var parentInfo = Inspect(parent);
                // A sticky trusted temporary parent protects its already owned children
                // against rename. Every selected child is checked through the opened fd.
                Require(ConfigOwnerIsSupervisor(parentInfo.Owner) &&
                    (parentInfo.Mode & 0xf000) == 0x4000 &&
                    ((parentInfo.Mode & 0x12) == 0 || (parentInfo.Mode & 0x200) != 0));
                bool leaf = i == parts.Length - 1;
                int fd = OpenAt(parent.DangerousGetHandle().ToInt32(), parts[i],
                    noFollow | closeOnExec | (leaf ? nonBlock : pathOnly | directory));
                if (fd < 0)
                {
                    if (Marshal.GetLastPInvokeError() == 2) return null; // Just ENOENT.
                    throw new IOException("Cannot open protected replay test configuration.");
                }
                var next = new SafeFileHandle((nint)fd, true);
                if (leaf)
                {
                    try
                    {
                        var file = Inspect(next);
                        Require(ConfigOwnerIsSupervisor(file.Owner) && (file.Mode & 0xf000) == 0x8000 &&
                            (file.Mode & 0x12) == 0 && file.Links == 1);
                        return new FileStream(next, FileAccess.Read);
                    }
                    catch { next.Dispose(); throw; }
                }
                parent.Dispose();
                parent = next;
            }
            throw new InvalidDataException("Missing replay test configuration name.");
        }
        finally { parent.Dispose(); }
    }

    [SupportedOSPlatform("linux")]
    private static LinuxServicePaths.Node Inspect(SafeFileHandle file)
    {
        const uint fields = 0x0f; // type, mode, link count, UID
        Require(!file.IsInvalid);
        Require(Stat(file, "", 0x1000, fields, out var node) == 0 && (node.Mask & fields) == fields);
        return node;
    }

    [SupportedOSPlatform("windows")]
    internal static Stream? OpenWindows(string path)
    {
        Require(!path.StartsWith(@"\\", StringComparison.Ordinal) &&
            !path.AsSpan(2).Contains(':'));
        using var identity = WindowsIdentity.GetCurrent();
        var principal = identity.User!.Value;
        var trusted = new HashSet<string> { principal, "S-1-5-18", "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" };
        var parent = new DirectoryInfo(Path.GetDirectoryName(path)!);
        var ancestors = new Stack<DirectoryInfo>();
        for (var dir = parent; dir is not null; dir = dir.Parent) ancestors.Push(dir);
        try
        {
            foreach (var dir in ancestors)
            {
                Require((File.GetAttributes(dir.FullName) & FileAttributes.ReparsePoint) == 0);
                ValidateAcl(dir.GetAccessControl(), trusted, dir.FullName == parent.FullName, true);
            }
            var attr = File.GetAttributes(path);
            Require((attr & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) == 0);
            var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                Require(GetFileInformationByHandle(stream.SafeFileHandle, out var info) &&
                    info.Links == 1 && (info.Attributes & (uint)FileAttributes.ReparsePoint) == 0);
                ValidateAcl(stream.GetAccessControl(), trusted, true, false);
                return stream;
            }
            catch { stream.Dispose(); throw; }
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateAcl(FileSystemSecurity security, HashSet<string> trusted, bool immediate, bool directory)
    {
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        Require(descriptor.Owner is not null && trusted.Contains(descriptor.Owner.Value) &&
            descriptor.DiscretionaryAcl is not null && (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0);
        var writes = FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership |
            FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
        if (directory) writes |= FileSystemRights.DeleteSubdirectoriesAndFiles;
        if (immediate) writes |= FileSystemRights.WriteData | FileSystemRights.AppendData;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                ((rule.FileSystemRights & writes) != 0 || ((uint)rule.FileSystemRights & 0x50000000) != 0))
                Require(trusted.Contains(rule.IdentityReference.Value));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative
    {
        internal uint Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32")] private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfoNative info);
    [DllImport("libc", EntryPoint="openat", SetLastError=true)] private static extern int OpenAt(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, int flags);
    [DllImport("libc", EntryPoint="statx")] private static extern int Stat(SafeFileHandle fd, string path, int flags, uint mask, out LinuxServicePaths.Node node);
}
#endif
