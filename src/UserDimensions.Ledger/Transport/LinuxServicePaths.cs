using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
internal static class LinuxServicePaths
{
    internal static void RequirePrivateRoot(string root)
    {
        var owner = EffectiveUid();
        RequireParents(root, owner);
        var node = Inspect(root);
        Require(node.Owner == owner && node.Mode == 0x41c0); // directory, 0700
    }

    internal static void RequirePrivateFile(string path)
    {
        RequirePrivateRoot(Path.GetDirectoryName(path)!);
        var node = Inspect(path);
        Require(node.Owner == EffectiveUid() && node.Mode == 0x8180 && node.Links == 1); // regular, 0600
    }

    internal static FileStream AcquireHostLock(string path)
    {
        RequirePrivateFile(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        try
        {
            // An explicit nonblocking kernel lock also holds when runtime
            // file-sharing emulation is disabled for the host process.
            if (Flock(file.SafeFileHandle, 2 | 4) != 0)
                throw new IOException("The provisioned host ownership lock is unavailable.");
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static void Require(bool valid) => Errors.Require(valid, "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
        "The local service path owner, type or permissions could not be verified.");

    internal static void RequireParents(string path, uint owner)
    {
        var parent = Path.GetDirectoryName(path)!;
        var dir = "/";
        CheckDirectory(dir, owner);
        foreach (var component in parent.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            dir = Path.Combine(dir, component);
            CheckDirectory(dir, owner);
        }
    }

    private static void CheckDirectory(string path, uint owner)
    {
        var node = Inspect(path);
        Require((node.Mode & 0xf000) == 0x4000 && (node.Owner == 0 || node.Owner == owner) &&
            (node.Mode & 0x12) == 0); // Group (including POSIX ACL mask) and other write bits.
    }

    internal static Node Inspect(string path)
    {
        const uint fields = 0x110f; // TYPE | MODE | NLINK | UID | INO | MNT_ID
        Require(StatAt(-100, path, 0x100, fields, out var stat) == 0 && (stat.Mask & fields) == fields);
        return stat;
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    internal struct Node
    {
        [FieldOffset(0)] internal uint Mask;
        [FieldOffset(16)] internal uint Links;
        [FieldOffset(20)] internal uint Owner;
        [FieldOffset(28)] internal ushort Mode;
        [FieldOffset(32)] internal ulong Inode;
        [FieldOffset(144)] internal ulong MountId;
    }

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int StatAt(int dir, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out Node node);
    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static extern int Flock(Microsoft.Win32.SafeHandles.SafeFileHandle handle, int operation);
    [DllImport("libc", EntryPoint = "geteuid")]
    internal static extern uint EffectiveUid();
}
