using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

internal static class ManagedDatabaseName
{
    private const string Extension = ".DLDB";

    internal static bool Exact(string path) =>
        Path.GetFileName(path).Length > Extension.Length && path.EndsWith(Extension, StringComparison.Ordinal);

    internal static bool MatchesEntry(string path)
    {
        if (!Exact(path)) return false;
        string? stored;
        if (OperatingSystem.IsWindows())
        {
            stored = MutationDisposableHost.StoredDatabaseName(path);
        }
        else if (OperatingSystem.IsLinux())
        {
            // O_PATH observes the directory entry without requiring data access.
            using var handle = OpenPath(path, 0x200000 | 0x20000 | 0x80000); // O_PATH | O_NOFOLLOW | O_CLOEXEC
            if (handle.IsInvalid)
            {
                if (Marshal.GetLastPInvokeError() != 2) return false; // ENOENT
                stored = null;
            }
            else
            {
                return LinuxStoredNameMatches(handle);
            }
        }
        else return false;
        if (stored is not null) return Exact(stored);

        // A missing uppercase entry is eligible for the caller's existing setup
        // checks only if the same stem has no conflicting extension spelling.
        return !OtherSuffixSpellings(path).Any(Exists);
    }

    // Use the already pinned object. A null or unobservable link cannot
    // establish the spelling, and the caller retains ownership of the handle.
    internal static bool LinuxStoredNameMatches(SafeFileHandle handle)
    {
        var stored = new FileInfo($"/proc/self/fd/{handle.DangerousGetHandle()}").LinkTarget;
        GC.KeepAlive(handle);
        return stored is not null && Exact(stored);
    }

    // Callers pass an exact uppercase path or a single exact uppercase leaf.
    internal static IEnumerable<string> OtherSuffixSpellings(string path)
    {
        var suffix = Extension.ToCharArray();
        for (int mask = 1; mask < 16; mask++)
        {
            for (int i = 1; i <= 4; i++)
                suffix[i] = (mask & (1 << (i - 1))) == 0 ? Extension[i] : char.ToLowerInvariant(Extension[i]);
            yield return path[..^5] + new string(suffix);
        }
    }

    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern SafeFileHandle OpenPath(string path, int flags);
}
