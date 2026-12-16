using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal static class ProjectionPhysicalStorage
{
    internal static string PhysicalPath(string path)
    {
        if (OperatingSystem.IsWindows()) return MutationDisposableHost.PhysicalPath(path);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        path = Paths.Absolute(path);
        // A Linux advisory lock is bound to an inode. Only the service or the
        // administrator may replace names in the projection namespace.
        LinuxServicePaths.RequireParents(path, LinuxServicePaths.EffectiveUid());
        LinuxDurableFiles.RequireProjectionPath(path);
        return path;
    }

    internal static string PhysicalDirectoryIdentity(string path)
    {
        if (OperatingSystem.IsWindows()) return MutationDisposableHost.PhysicalDirectoryIdentity(path);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        PhysicalPath(path);
        return LinuxDurableFiles.ProjectionIdentity(path, directory: true);
    }

    internal static string PhysicalFileIdentity(string path)
    {
        if (OperatingSystem.IsWindows()) return MutationDisposableHost.PhysicalFileIdentity(path);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        PhysicalPath(path);
        return LinuxDurableFiles.ProjectionIdentity(path, directory: false);
    }

    internal static string PhysicalFileIdentity(SafeFileHandle file)
    {
        if (OperatingSystem.IsWindows()) return MutationDisposableHost.PhysicalFileIdentity(file);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        return LinuxDurableFiles.ProjectionIdentity(file, directory: false);
    }
}
