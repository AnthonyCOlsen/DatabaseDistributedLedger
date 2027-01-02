#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Linux x64 glibc. Never make descriptors inheritable in the multi-threaded host.
// The child alone gets stdin, stdout, reports, identity and projection, in order.
[SupportedOSPlatform("linux")]
internal sealed class McpLinuxChild
{
    private const int Count = 5;
    private readonly NetworkStream[] pipes = new NetworkStream[Count];
    internal NetworkStream Input => pipes[0];
    internal NetworkStream Output => pipes[1];
    internal NetworkStream Reports => pipes[2];
    // Data or EOF can rule out delivery. Neither proves a successful close.
    internal bool ReportPending => Reports.Socket.Poll(0, SelectMode.SelectRead);
    internal NetworkStream Identity => pipes[3];
    internal NetworkStream Projection => pipes[4];
    private int pid, status;
    private bool reaped;
    internal bool Started => pid > 0;

    [StructLayout(LayoutKind.Sequential, Size = 80)]
    private struct Actions { private IntPtr alignment; } // posix_spawn_file_actions_t
    [DllImport("libc")] private static extern int posix_spawn_file_actions_init(out Actions actions);
    [DllImport("libc")] private static extern int posix_spawn_file_actions_destroy(ref Actions actions);
    [DllImport("libc")] private static extern int posix_spawn_file_actions_adddup2(ref Actions actions, int source, int dest);
    [DllImport("libc")] private static extern int posix_spawn_file_actions_addclosefrom_np(ref Actions actions, int start);
    [DllImport("libc")] private static extern int posix_spawn(out int child, string path, ref Actions actions,
        IntPtr attributes, IntPtr[] argv, IntPtr[] env);
    [DllImport("libc")] private static extern int socketpair(int domain, int type, int protocol, [Out] int[] pair);
    [DllImport("libc")] private static extern int fcntl(int fd, int command, int minimum);
    [DllImport("libc", SetLastError = true)] private static extern int waitpid(int child, out int result, int options);
    [DllImport("libc")] private static extern int kill(int child, int signal);

    private static void Check(int result)
    {
        if (result != 0) throw new IOException("Embedded helper spawn failed.");
    }

    internal void Start(string executable, string reader, string database)
    {
        var args = new IntPtr[4];
        var ends = new SafeFileHandle?[Count];
        Check(posix_spawn_file_actions_init(out var actions));
        try
        {
            for (int i = 0; i < Count; ++i)
            {
                var pair = new int[2];
                Check(socketpair(1, 1 | 0x80000, 0, pair)); // AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC
                using var remote = new SafeFileHandle(pair[1], true);
                var local = new SafeSocketHandle(pair[0], true);
                try
                {
                    var socket = new Socket(local);
                    try { pipes[i] = new NetworkStream(socket, ownsSocket: true); }
                    catch { socket.Dispose(); throw; }
                }
                catch { local.Dispose(); throw; }
                // No source can alias another action's destination.
                int fd = fcntl(pair[1], 1030, Count); // F_DUPFD_CLOEXEC
                if (fd < 0) throw new IOException();
                ends[i] = new SafeFileHandle(fd, true);
                Check(posix_spawn_file_actions_adddup2(ref actions, fd, i));
            }
            Check(posix_spawn_file_actions_addclosefrom_np(ref actions, Count));
            args[0] = Marshal.StringToCoTaskMemUTF8(executable);
            args[1] = Marshal.StringToCoTaskMemUTF8(reader);
            args[2] = Marshal.StringToCoTaskMemUTF8(database);
            Check(posix_spawn(out int owned, executable, ref actions, IntPtr.Zero, args, [IntPtr.Zero]));
            pid = owned;
        }
        finally
        {
            foreach (var end in ends) end?.Dispose();
            foreach (var arg in args) Marshal.FreeCoTaskMem(arg);
            posix_spawn_file_actions_destroy(ref actions);
        }
    }

    // The launcher is the only waiter. No signal after reaping or on ECHILD.
    private bool Poll()
    {
        while (!reaped)
        {
            int rc = waitpid(pid, out status, 1); // WNOHANG
            if (rc == 0) return false;
            if (rc == pid) reaped = true;
            else if (Marshal.GetLastPInvokeError() != 4) throw new IOException("Child exit unknown.");
        }
        return true;
    }

    // Keep the sole waiter rooted even if the two-second budget expires
    // immediately after SIGKILL. Late reaping never restores eligibility.
    private Task<bool>? reap;
    internal Task<bool> Abort()
    {
        if (!Poll()) Check(kill(pid, 9));
        return reap = Wait(CancellationToken.None);
    }

    internal async Task<bool> Wait(CancellationToken stop)
    {
        while (!Poll()) await Task.Delay(10, stop).ConfigureAwait(false);
        return status == 0;
    }

    internal void Close()
    {
        Exception? fault = null;
        foreach (var pipe in pipes)
            try { pipe?.Dispose(); } catch (Exception error) { fault ??= error; }
        if (fault != null) throw new McpCleanupFailure(fault);
    }
}
#endif
