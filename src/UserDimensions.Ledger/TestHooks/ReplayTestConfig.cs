#if UDDL_REPLAY_TEST
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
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
    internal static Stream? OpenWindows(string path, Action<string>? mark = null)
    {
        // Only the disposable test reservation supplies a diagnostic sink.
        mark?.Invoke("LOCAL_PATH");
        Require(!path.StartsWith(@"\\", StringComparison.Ordinal));
        mark?.Invoke("STREAM_PATH");
        Require(!path.AsSpan(2).Contains(':'));
        Require(Path.IsPathFullyQualified(path) && Path.GetFullPath(path) == path &&
            Path.GetFileName(path) == "uddl.test.config.json");
        using var pins = new ReplayWindowsConfig(mark);
        try
        {
            pins.Ancestors(Path.GetDirectoryName(path)!, true);
            return pins.Reader(path);
        }
        catch (FileNotFoundException) { return null; }
    }

    [DllImport("libc", EntryPoint="openat", SetLastError=true)] private static extern int OpenAt(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, int flags);
    [DllImport("libc", EntryPoint="statx")] private static extern int Stat(SafeFileHandle fd, string path, int flags, uint mask, out LinuxServicePaths.Node node);
}
#endif
