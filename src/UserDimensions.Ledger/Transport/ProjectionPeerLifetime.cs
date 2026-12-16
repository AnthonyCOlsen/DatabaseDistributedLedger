using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Pin only a waitable process handle obtained from the kernel pipe peer. A
// reused numeric PID or an application-supplied claim never proves exit.
internal sealed class ProjectionPeerLifetime
{
    private readonly SafeWaitHandle? windows;
    private readonly SafeFileHandle? linux;
    private ProjectionPeerLifetime(SafeWaitHandle handle) => windows = handle;
    private ProjectionPeerLifetime(SafeFileHandle handle) => linux = handle;
    [SupportedOSPlatform("windows")]
    internal static ProjectionPeerLifetime? Capture(uint process)
    {
        const uint Synchronize = 0x00100000;
        var handle = OpenProcess(Synchronize, false, process);
        if (!handle.IsInvalid && WaitForSingleObject(handle, 0) == 0x00000102)
            return new(handle);
        handle.Dispose();
        return null;
    }

    [SupportedOSPlatform("linux")]
    internal static ProjectionPeerLifetime? Capture(System.Net.Sockets.Socket socket)
    {
        // SO_PEERPIDFD atomically pins the process authenticated by this socket.
        // Older kernels can still use the original session and physical fence.
        uint length = sizeof(int);
        if (PeerPidFd(socket.SafeHandle, 1, 77, out int fd, ref length) != 0) return null;
        var handle = new SafeFileHandle(new IntPtr(fd), ownsHandle: true);
        if (length == sizeof(int) && !handle.IsInvalid) return new(handle);
        handle.Dispose();
        return null;
    }

    internal bool Exited()
    {
        if (OperatingSystem.IsWindows()) return windows is not null && WaitForSingleObject(windows, 0) == 0;
        if (!OperatingSystem.IsLinux() || linux is null) return false;
        var poll = new PollDescriptor { File = linux.DangerousGetHandle().ToInt32(), Events = 1 };
        bool exited = Poll(ref poll, 1, 0) == 1 && (poll.Returned & 1) != 0;
        GC.KeepAlive(linux);
        return exited;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PollDescriptor { internal int File; internal short Events, Returned; }

    [DllImport("libc", EntryPoint = "getsockopt", SetLastError = true)]
    private static extern int PeerPidFd(System.Net.Sockets.SafeSocketHandle socket, int level, int option,
        out int fd, ref uint length);
    [DllImport("libc", EntryPoint = "poll", SetLastError = true)]
    private static extern int Poll(ref PollDescriptor descriptor, nuint count, int timeout);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern SafeWaitHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint process);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint timeout);
}
