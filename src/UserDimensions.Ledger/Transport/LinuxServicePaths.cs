using Microsoft.Win32.SafeHandles;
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

    internal static void RequirePrivateFile(string path) => _ = PrivateFile(path);

    private static Node PrivateFile(string path)
    {
        RequirePrivateRoot(Path.GetDirectoryName(path)!);
        var node = Inspect(path);
        Require(node.Owner == EffectiveUid() && node.Mode == 0x8180 && node.Links == 1); // regular, 0600
        return node;
    }

    internal static FileStream AcquireHostLock(string path)
    {
        var original = PrivateFile(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        try
        {
            // An explicit nonblocking kernel lock also holds when runtime
            // file-sharing emulation is disabled for the host process.
            if (Flock(file.SafeFileHandle, 2 | 4) != 0)
                throw new IOException("The provisioned host ownership lock is unavailable.");
            RequireHostIdentity(path, file, original);
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    // Compare the locked file description to the protected name. An
    // unlinked or substituted inode cannot coordinate competing hosts.
    internal static void RequireHostIdentity(string path, FileStream file, Node? original = null)
    {
        const uint fields = 0x110f;
        Require(StatHandle(file.SafeFileHandle, "", 0x1000, fields, out var held) == 0 &&
            (held.Mask & fields) == fields); // statx AT_EMPTY_PATH
        var named = PrivateFile(path);
        Require(MatchesHost(held, named, original ?? named));
    }

    internal static bool MatchesHost(Node held, Node named, Node original) =>
        held.MountId == named.MountId && held.Inode == named.Inode &&
        original.MountId == named.MountId && original.Inode == named.Inode &&
        held.Links == 1 && held.Mode == named.Mode && held.Owner == named.Owner;

    // Metadata only. Holding the reference prevents inode reuse while observed.
    // This does not keep a listener accepting or prove abandonment after a crash.
    internal static SafeFileHandle Pin(string path)
    {
        const int pathOnly = 0x200000, noFollow = 0x20000, closeOnExec = 0x80000;
        int fd = Open(path, pathOnly | noFollow | closeOnExec);
        if (fd < 0) throw ObservationError(Marshal.GetLastPInvokeError());
        return new SafeFileHandle((nint)fd, ownsHandle: true);
    }

    private static Exception ObservationError(int error) => error is 1 or 13
        ? new UnauthorizedAccessException("Access denied observing the local listener.")
        : new IOException("Cannot observe the local listener.", new System.ComponentModel.Win32Exception(error));

    internal static void RequirePinned(SafeFileHandle pin, Node named, bool directory)
    {
        var held = ObserveHandle(pin);
        Require(MatchesBinding(held, named, directory));
    }

    internal static Node ObserveHandle(SafeFileHandle pin)
    {
        const uint fields = 0x110f;
        if (StatHandle(pin, "", 0x1000, fields, out var held) != 0)
            throw ObservationError(Marshal.GetLastPInvokeError());
        Require((held.Mask & fields) == fields);
        return held;
    }

    // The kernel socket inode in /proc/net/unix is distinct from the
    // filesystem entry. The launcher must observe both while pinned.
    internal static ulong ListenerInode(System.Net.Sockets.SafeSocketHandle socket)
    {
        const uint inode = 0x100;
        if (StatSocket(socket, "", 0x1000, inode, out var node) != 0)
            throw ObservationError(Marshal.GetLastPInvokeError());
        Require((node.Mask & inode) != 0 && node.Inode != 0);
        return node.Inode;
    }

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int StatSocket(System.Net.Sockets.SafeSocketHandle socket,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out Node node);

    internal static bool MatchesBinding(Node held, Node named, bool directory) =>
        (held.Mode & 0xf000) == (directory ? 0x4000 : 0xc000) &&
        (named.Mode & 0xf000) == (held.Mode & 0xf000) &&
        held.MountId == named.MountId && held.Inode == named.Inode &&
        (directory || (held.Links == 1 && named.Links == 1));

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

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
    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int StatHandle(Microsoft.Win32.SafeHandles.SafeFileHandle fd,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out Node node);
    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static extern int Flock(Microsoft.Win32.SafeHandles.SafeFileHandle handle, int operation);
    [DllImport("libc", EntryPoint = "geteuid")]
    internal static extern uint EffectiveUid();
}
