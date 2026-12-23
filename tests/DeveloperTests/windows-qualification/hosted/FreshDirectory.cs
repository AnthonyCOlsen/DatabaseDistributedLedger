using System;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

// Atomic creation only. An existing name fails; no existing directory is modified.
public static class FreshDirectory
{
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);

    public static void Create(string path, string kind)
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        var children = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (string sid in new[] { "S-1-5-18", "S-1-5-32-544", WindowsIdentity.GetCurrent().User.Value })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.FullControl, children, PropagationFlags.None, AccessControlType.Allow));
        if (kind != "Operator")
        {
            var access = kind switch {
                "Traverse" => FileSystemRights.ReadAndExecute,
                "Workspace" => FileSystemRights.ReadAndExecute | FileSystemRights.CreateDirectories,
                "Read" => FileSystemRights.ReadAndExecute,
                _ => throw new ArgumentException()
            };
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-19"), access,
                kind == "Read" ? children : InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        }
        var pin = GCHandle.Alloc(acl.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes {
                Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pin.AddrOfPinnedObject()
            };
            if (!CreateDirectoryW(path, ref attributes)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { pin.Free(); }
    }
}

// Hold the original process object across SCM stop. Never reopen by PID for exit evidence.
public sealed class RetainedProcess : IDisposable
{
    const uint Synchronize = 0x00100000, QueryLimitedInformation = 0x1000;
    const uint Signaled = 0, Timeout = 258;
    readonly SafeProcessHandle handle;
    public int Id { get; }

    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern bool GetProcessTimes(SafeProcessHandle process, out long created,
        out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint code);

    public RetainedProcess(int pid, long expectedCreationTicks)
    {
        Id = pid;
        handle = OpenProcess(Synchronize | QueryLimitedInformation, false, pid);
        try
        {
            if (handle.IsInvalid || !GetProcessTimes(handle, out long created, out _, out _, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (DateTime.FromFileTimeUtc(created).Ticks != expectedCreationTicks || WaitForExit(0))
                throw new InvalidOperationException("Live process mismatch");
        }
        catch { handle.Dispose(); throw; }
    }

    public bool WaitForExit(int milliseconds)
    {
        if (milliseconds < 0) throw new ArgumentOutOfRangeException(nameof(milliseconds));
        return WaitForSingleObject(handle, (uint)milliseconds) switch {
            Signaled => true,
            Timeout => false,
            _ => throw new Win32Exception(Marshal.GetLastWin32Error())
        };
    }

    public uint ReadExitCode()
    {
        if (!WaitForExit(0)) throw new InvalidOperationException("Exit not observed");
        if (!GetExitCodeProcess(handle, out uint code))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return code;
    }

    public void Dispose() => handle.Dispose();
}
