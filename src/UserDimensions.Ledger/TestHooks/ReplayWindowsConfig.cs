#if UDDL_REPLAY_TEST
#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Hold the actual path, including the volume root. Ancestors need not belong
// to the fixture. Do not infer custody from a particular owner or group.
[SupportedOSPlatform("windows")]
internal sealed class ReplayWindowsConfig : IDisposable
{
    private readonly List<(string Path, string Area, SafeFileHandle Handle, Stamp Original)> pins = new();
    private readonly Action<string>? mark;
    private readonly record struct Stamp(uint Volume, ulong Index, string Security);
    private const uint ReadAttributesAndControl = 0x20080, ListDirectory = 1;
    private const uint OpenReparse = 0x200000, DirectorySemantics = 0x2000000;

    internal ReplayWindowsConfig(Action<string>? mark = null) => this.mark = mark;

    private void Check(string code, bool valid)
    {
        mark?.Invoke(code);
        if (!valid) throw new InvalidDataException("Unverified replay fixture.");
    }

    internal void Ancestors(string parent, bool includeParent)
    {
        mark?.Invoke("ANCESTRY");
        var dirs = new Stack<DirectoryInfo>();
        for (DirectoryInfo? dir = new DirectoryInfo(parent); dir != null; dir = dir.Parent) dirs.Push(dir);
        while (dirs.Count > 0)
        {
            var dir = dirs.Pop();
            Pin(dir.FullName, includeParent && dirs.Count == 0 ? "PARENT" : pins.Count == 0 ? "ROOT" : "ANCESTOR");
        }
    }

    private SafeFileHandle Open(string path, string area, bool bridge = false)
    {
        mark?.Invoke(area + "_OPEN");
        bool file = area == "FILE";
        // Directory opens request ordinary list access so NTFS share-delete
        // exclusion is active. No directory contents are enumerated.
        var handle = CreateFileW(path, file ? 0x80000000u : ReadAttributesAndControl | ListDirectory,
            file && !bridge ? FileShare.Read : FileShare.ReadWrite, IntPtr.Zero,
            3, OpenReparse | (file ? 0 : DirectorySemantics), IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastWin32Error();
        handle.Dispose();
        if ((error == 2 || error == 3) && !pins.Exists(p => p.Path == path)) throw new FileNotFoundException();
        if (error == 5) throw new UnauthorizedAccessException();
        throw new IOException("Cannot open protected replay fixture.");
    }

    private Stamp Inspect(SafeFileHandle h, string path, string area)
    {
        bool file = area == "FILE";
        Check(area + "_DISK", GetFileType(h) == 1);
        Check(area + "_INFO", GetFileInformationByHandle(h, out var info));
        var attr = (FileAttributes)info.Attributes;
        Check(area + "_REPARSE", (attr & FileAttributes.ReparsePoint) == 0);
        Check(area + "_DIRECTORY", ((attr & FileAttributes.Directory) == 0) == file);
        Check(area + "_DEVICE", (attr & FileAttributes.Device) == 0);
        if (file) Check("FILE_LINKS", info.Links == 1);
        ulong index = ((ulong)info.IndexHigh << 32) | info.IndexLow;
        Check(area + "_IDENTITY", index != 0 && (pins.Count == 0 || info.Volume == pins[0].Original.Volume));
        var name = new char[path.Length + 5];
        uint n = GetFinalPathNameByHandleW(h, name, (uint)name.Length, 0);
        Check(area + "_LOCATION", n == path.Length + 4 &&
            string.Equals(new string(name, 0, (int)n), @"\\?\" + path, StringComparison.OrdinalIgnoreCase));
        mark?.Invoke(area + "_ACL_READ");
        const uint ownerAndDacl = 5;
        var raw = new byte[65536 + 256];
        Check(area + "_ACL_READ", GetKernelObjectSecurity(h, ownerAndDacl, raw, (uint)raw.Length, out uint used)
            && used > 0 && used <= raw.Length);
        mark?.Invoke(area + "_DESCRIPTOR");
        var descriptor = new RawSecurityDescriptor(raw, 0);
        Check(area + "_OWNER_PRESENT", descriptor.Owner != null);
        Check(area + "_DACL", descriptor.DiscretionaryAcl != null);
        Check(area + "_DACL_PRESENT", (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0);
        if (file)
        {
            // No file mutation authority beyond the actual supervisor directory.
            // Compare the live grant scope, without classifying account names.
            var parent = pins.Find(p => p.Area == "PARENT").Original;
            var directory = new RawSecurityDescriptor(Convert.FromHexString(parent.Security), 0);
            var writers = Writers(directory, true);
            foreach (var writer in Writers(descriptor, false))
                Check("FILE_WRITER_SCOPE", writers.TryGetValue(writer.Key, out int rights)
                    && (writer.Value & ~rights) == 0);
        }
        return new Stamp(info.Volume, index, Convert.ToHexString(raw, 0, (int)used));
    }

    private Dictionary<string, int> Writers(RawSecurityDescriptor descriptor, bool directory)
    {
        var result = new Dictionary<string, int>();
        string point = directory ? "PARENT_RULES" : "FILE_RULES";
        mark?.Invoke(point);
        foreach (GenericAce entry in descriptor.DiscretionaryAcl!)
        {
            if ((entry.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (entry is not CommonAce ace || ace.IsCallback) throw new InvalidDataException();
            const int mutation = 0x500d0116; // generic all/write, owner/DACL/delete, attributes/EA, append/write
            int rights = ace.AccessMask & mutation;
            if (rights == 0) continue;
            if (ace.AceQualifier == AceQualifier.AccessDenied && !directory) continue;
            Check(point, ace.AceQualifier == AceQualifier.AccessAllowed);
            var key = ace.SecurityIdentifier.Value;
            result.TryGetValue(key, out int previous);
            result[key] = previous | rights;
        }
        return result;
    }

    internal void Pin(string path, string area)
    {
        var h = Open(path, area);
        try
        {
            var stamp = Inspect(h, path, area);
            foreach (var pin in pins) Check(area + "_IDENTITY", pin.Original.Index != stamp.Index);
            pins.Add((path, area, h, stamp));
        }
        catch { h.Dispose(); throw; }
    }

    internal void Verify()
    {
        foreach (var (path, area, handle, original) in pins)
        {
            Check(area + "_CONTINUITY", Inspect(handle, path, area) == original);
            using var fresh = Open(path, area);
            Check(area + "_CONTINUITY", Inspect(fresh, path, area) == original);
        }
    }

    internal Stream Reader(string path)
    {
        var handle = Open(path, "FILE");
        try
        {
            var stamp = Inspect(handle, path, "FILE");
            Verify();
            using var second = Open(path, "FILE");
            Check("FILE_CONTINUITY", Inspect(second, path, "FILE") == stamp);
            return new FileStream(handle, FileAccess.Read);
        }
        catch { handle.Dispose(); throw; }
    }

#if UDDL_REPLAY_FIXTURE_PARENT
    // The hosted supervisor alone creates the file. Bridge the original
    // writable handle to a read-only pin without ever sharing delete.
    internal void Create(string path, byte[] expected)
    {
        using var writer = File.Open(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
        writer.Write(expected);
        writer.Flush(true);
        var original = Inspect(writer.SafeFileHandle, path, "FILE");
        using var bridge = Open(path, "FILE", true);
        Check("FILE_CONTINUITY", Inspect(bridge, path, "FILE") == original);
        writer.Dispose();
        Pin(path, "FILE");
        Check("FILE_CONTINUITY", pins[^1].Original == original);
        using var reader = Reader(path);
        var bytes = new byte[expected.Length];
        reader.ReadExactly(bytes);
        Check("FILE_CONTENT", reader.ReadByte() == -1 && bytes.AsSpan().SequenceEqual(expected));
    }
#endif

    public void Dispose()
    {
        for (int i = pins.Count - 1; i >= 0; --i) pins[i].Handle.Dispose();
        pins.Clear();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative
    {
        internal uint Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32")] private static extern uint GetFileType(SafeFileHandle h);
    [DllImport("kernel32")] private static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoNative info);
    [DllImport("kernel32", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, [Out] char[] name, uint count, uint flags);
    [DllImport("advapi32")] private static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint fields,
        [Out] byte[] descriptor, uint size, out uint needed);
}

#if UDDL_REPLAY_FIXTURE_PARENT
// Loaded only by Run-ReplayFixture.ps1, never built into ledgerctl.
[SupportedOSPlatform("windows")]
public sealed class ReplayConfigSupervisor : IDisposable
{
    private readonly ReplayWindowsConfig pins = new ReplayWindowsConfig();

    public ReplayConfigSupervisor(string temp)
    {
        try { pins.Ancestors(temp, false); }
        catch { Dispose(); throw; }
    }

    public void Create(string directory, byte[] expected)
    {
        pins.Pin(directory, "PARENT");
        pins.Create(Path.Combine(directory, "uddl.test.config.json"), expected);
    }

    public void Verify() => pins.Verify();
    public void Dispose() => pins.Dispose();
}
#endif
#endif
