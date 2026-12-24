#if UDDL_REPLAY_TEST
using System.Globalization;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

internal static class ReplayTestLaunch
{
    internal static ReplayTestHold? Open(bool windowsForeground = false)
    {
        var path = Environment.GetEnvironmentVariable("UDDL_TEST_CONFIG");
        if (path is null) return null;
        Require(Path.IsPathFullyQualified(path) && Path.GetFullPath(path) == path &&
            Path.GetFileName(path) == "uddl.test.config.json");
        using var file = OperatingSystem.IsLinux() ? ReplayTestConfig.OpenLinux(path) :
            OperatingSystem.IsWindows() ? ReplayTestConfig.OpenWindows(path) :
            throw new PlatformNotSupportedException();
        if (file is null || !Enabled(file)) return null;

        string? input = Environment.GetEnvironmentVariable("UDDL_TEST_CONTROL");
        Require(input is { Length: > 0 } && input.All(char.IsAsciiDigit));
        if (!ulong.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            throw new InvalidDataException("Invalid inherited test control handle.");
        Stream channel = OperatingSystem.IsLinux() ? UnixStream(number) :
            OperatingSystem.IsWindows() ? WindowsStream(number) : throw new PlatformNotSupportedException();
        try { return new ReplayTestHold(channel, windowsForeground); }
        catch { channel.Dispose(); throw; }
    }

    internal static bool Enabled(Stream file, Action<string>? mark = null)
    {
        mark?.Invoke("HOOK_JSON");
        using var doc = JsonDocument.Parse(file);
        mark?.Invoke("HOOK_OBJECT");
        Require(doc.RootElement.ValueKind == JsonValueKind.Object);
        bool version = false, hooks = false, hold = false;
        foreach (var field in doc.RootElement.EnumerateObject())
        {
            if (field.NameEquals("version") && !version)
            {
                mark?.Invoke("HOOK_VERSION_TYPE");
                Require(field.Value.ValueKind == JsonValueKind.Number);
                mark?.Invoke("HOOK_VERSION");
                Require(field.Value.GetRawText() == "1");
                version = true;
            }
            else if (field.NameEquals("enabled_hooks") && !hooks)
            {
                mark?.Invoke("HOOK_ARRAY");
                Require(field.Value.ValueKind == JsonValueKind.Array);
                foreach (var hook in field.Value.EnumerateArray())
                {
                    mark?.Invoke("HOOK_TYPE");
                    Require(hook.ValueKind == JsonValueKind.String);
                    mark?.Invoke("HOOK_NAME");
                    Require(hook.GetString() == "REPLAY_HOLD");
                    mark?.Invoke("HOOK_UNIQUE");
                    Require(!hold);
                    hold = true;
                }
                hooks = true;
            }
            else
            {
                mark?.Invoke("HOOK_MEMBER");
                throw new InvalidDataException("Unexpected replay test configuration member.");
            }
        }
        mark?.Invoke("HOOK_HAS_VERSION");
        Require(version);
        mark?.Invoke("HOOK_HAS_LIST");
        Require(hooks);
        mark?.Invoke("HOOK_ENABLED");
        return hold;
    }

    internal static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException("Unqualified replay test input.");
    }

    [SupportedOSPlatform("linux")]
    internal static bool ConfigOwnerIsSupervisor(uint owner)
    {
        if (owner == 0 || owner == LinuxServicePaths.EffectiveUid()) return true;
        // A separately provisioned non-root supervisor may own the configuration.
        // Trust that UID only when the kernel identifies it as the control peer.
        var input = Environment.GetEnvironmentVariable("UDDL_TEST_CONTROL");
        if (!int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int fd) || fd < 0 ||
            !ConnectedUnixStream(fd)) return false;
        var cred = new PeerCredential();
        uint size = (uint)Marshal.SizeOf<PeerCredential>();
        return PeerIdentity(fd, 1, 17, ref cred, ref size) == 0 && size == Marshal.SizeOf<PeerCredential>() &&
            cred.Pid > 0 && cred.Uid == owner;
    }

    [SupportedOSPlatform("linux")]
    private static bool ConnectedUnixStream(int fd)
    {
        byte[] peer = new byte[128];
        uint len = (uint)peer.Length, size = sizeof(int);
        return (Fcntl(fd, 3, 0) & 3) == 2 && GetPeer(fd, peer, ref len) == 0 && len >= 2 &&
            BitConverter.ToUInt16(peer) == 1 && SocketOption(fd, 1, 3, out int type, ref size) == 0 && type == 1;
    }

    [SupportedOSPlatform("linux")]
    private static Stream UnixStream(ulong number)
    {
        Require(number <= int.MaxValue);
        int fd = (int)number;
        // Do not pass this capability to children.
        Require(ConnectedUnixStream(fd) && Fcntl(fd, 2, 1) == 0);
        var socket = new Socket(new SafeSocketHandle((nint)fd, ownsHandle: true));
        try
        {
            Require(socket.AddressFamily == AddressFamily.Unix && socket.SocketType == SocketType.Stream);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }

    [SupportedOSPlatform("windows")]
    private static Stream WindowsStream(ulong number)
    {
        Require(number > 0 && number < (ulong)nint.MaxValue);
        // Validate a borrowed handle before assuming ownership of any OS object.
        using var borrowed = new SafePipeHandle((nint)number, ownsHandle: false);
        Require(GetFileType(borrowed) == 3 && GetNamedPipeInfo(borrowed, out uint flags, 0, 0, 0) &&
            (flags & 4) == 0 && PeekNamedPipe(borrowed, 0, 0, 0, out _, 0));
        // ObjectBasicInformation. Reject a one-way pipe even if an OS read succeeds.
        // PUBLIC_OBJECT_BASIC_INFORMATION requires exactly 14 DWORDs (56 bytes).
        byte[] info = new byte[56];
        Require(NtQueryObject(borrowed, 0, info, info.Length, out _) == 0 &&
            (BitConverter.ToUInt32(info, 4) & 3) == 3);
        // FileModeInformation: synchronous handles have either SYNCHRONOUS_IO bit.
        Require(NtQueryInformationFile(borrowed, out _, out uint mode, sizeof(uint), 16) == 0 &&
            SetHandleInformation(borrowed, 1, 0));
        var handle = new SafePipeHandle((nint)number, ownsHandle: true);
        try { return new NamedPipeClientStream(PipeDirection.InOut, (mode & 0x30) == 0, true, handle); }
        catch { handle.Dispose(); throw; }
    }

    internal static async ValueTask<int> Read(Stream stream, Memory<byte> buffer)
    {
        // A blocking ReadFile on a synchronous pipe handle can serialize a write on
        // the same file object. Only read bytes already present on our exclusive end.
        if (OperatingSystem.IsWindows() && stream is NamedPipeClientStream pipe)
        {
            while (true)
            {
                if (!PeekNamedPipe(pipe.SafePipeHandle, 0, 0, 0, out var available, 0)) return 0;
                if (available > 0) { buffer = buffer[..(int)Math.Min(available, (uint)buffer.Length)]; break; }
                await Task.Delay(15).ConfigureAwait(false);
            }
        }
        return await stream.ReadAsync(buffer).ConfigureAwait(false);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatus { internal nint Status, Information; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PeerCredential { internal int Pid; internal uint Uid, Gid; }
    [DllImport("libc", EntryPoint="getsockopt")] private static extern int PeerIdentity(int fd, int level, int option, ref PeerCredential value, ref uint size);
    [DllImport("libc", EntryPoint="getsockopt")] private static extern int SocketOption(int fd, int level, int option, out int value, ref uint size);
    [DllImport("libc", EntryPoint="fcntl")] private static extern int Fcntl(int fd, int operation, int arg);
    [DllImport("libc", EntryPoint="getpeername")] private static extern int GetPeer(int fd, [Out] byte[] address, ref uint count);
    [DllImport("kernel32")] private static extern uint GetFileType(SafePipeHandle handle);
    [DllImport("kernel32")] private static extern bool GetNamedPipeInfo(SafePipeHandle handle, out uint flags, nint a, nint b, nint c);
    [DllImport("kernel32")] private static extern bool SetHandleInformation(SafePipeHandle handle, uint mask, uint flags);
    [DllImport("kernel32")] private static extern bool PeekNamedPipe(SafePipeHandle handle, nint b, uint size, nint read, out uint available, nint left);
    [DllImport("ntdll")] private static extern int NtQueryObject(SafePipeHandle handle, int kind, [Out] byte[] data, int size, out int returned);
    [DllImport("ntdll")] private static extern int NtQueryInformationFile(SafePipeHandle handle, out IoStatus status, out uint mode, int size, int kind);
}
#endif
