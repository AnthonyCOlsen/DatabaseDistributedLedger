#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Linux metadata checks must not open/close the database or SHM inode: doing
// that from any thread can drop the SQLite process's POSIX locks.
internal readonly record struct WalReaderFiles(uint Owner, ulong Mount, ulong Main, ulong Wal, ulong Shm)
{
    internal readonly record struct File(uint Owner, ulong MountId, ulong Inode, uint Links, ushort Mode);

    [SupportedOSPlatform("linux")]
    private static File Inspect(string path)
    {
        var node = LinuxServicePaths.Inspect(path);
        return new(node.Owner, node.MountId, node.Inode, node.Links, node.Mode);
    }

    internal static WalReaderFiles Validate(uint client, uint service, ulong mount, File main, File wal, File shm)
    {
        Errors.Require(mount != 0 && client is > 0 and < uint.MaxValue && client != service, "PROJECTION_RECOVERY_REQUIRED", 4, "A distinct unprivileged reader is required.");
        return ProtectedSet(service, mount, main, wal, shm);
    }

    internal static WalReaderFiles ProtectedSet(uint service, ulong mount, File main, File wal, File shm)
    {
        Errors.Require(service is > 0 and < uint.MaxValue && mount != 0 &&
            Valid(main) && Valid(wal) && Valid(shm) &&
            main.Inode != wal.Inode && main.Inode != shm.Inode && wal.Inode != shm.Inode,
            "PROJECTION_RECOVERY_REQUIRED", 4, "The protected WAL file set is unavailable.");
        return new(service, mount, main.Inode, wal.Inode, shm.Inode);

        bool Valid(File node) =>
            node.Owner == service && node.MountId == mount && node.Inode != 0 &&
            node.Links == 1 && (node.Mode & 0xf012) == 0x8000;
    }

    [SupportedOSPlatform("linux")]
    internal static WalReaderFiles ObserveWriter(string path)
    {
        uint service = LinuxServicePaths.EffectiveUid();
        var paths = RegisteredImagePaths.Live(path);
        LinuxServicePaths.RequireParents(path, service);
        LinuxServicePaths.RequireParents(paths.Wal, service);
        ProjectionStagingWriter.RequireAbsentCompanions(path);
        Errors.Require(!Paths.ExistsOrRefuse(paths.Journal), "PROJECTION_RECOVERY_REQUIRED", 4,
            "A mapped rollback journal conflicts with the live WAL image.");
        var mount = LinuxServicePaths.Inspect(Path.GetDirectoryName(path)!).MountId;
        LinuxDurableFiles.RequireWalMount(mount, path);
        return ProtectedSet(service, mount, Inspect(path), Inspect(paths.Wal), Inspect(paths.Shm));
    }

    [SupportedOSPlatform("linux")]
    internal static WalReaderFiles Observe(string path, uint service)
    {
        var paths = RegisteredImagePaths.Live(path);
        LinuxServicePaths.RequireParents(path, service);
        LinuxServicePaths.RequireParents(paths.Wal, service);
        ProjectionStagingWriter.RequireAbsentCompanions(path);
        Errors.Require(!Paths.ExistsOrRefuse(paths.Journal), "PROJECTION_RECOVERY_REQUIRED", 4,
            "A mapped rollback journal conflicts with the live WAL image.");
        var mount = LinuxServicePaths.Inspect(Path.GetDirectoryName(path)!).MountId;
        LinuxDurableFiles.RequireWalMount(mount, path);
        return Validate(LinuxServicePaths.EffectiveUid(), service, mount, Inspect(path),
            Inspect(paths.Wal), Inspect(paths.Shm));
    }

    [SupportedOSPlatform("linux")]
    internal static string Fence(string path, uint service)
    {
        LinuxServicePaths.RequireParents(path, service);
        var entry = LinuxServicePaths.Inspect(path);
        Errors.Require(entry.Links == 1 && (entry.Owner == 0 || entry.Owner == service) &&
            (entry.Mode & 0xf012) == 0x8000 && entry.Inode != 0 &&
            entry.MountId == LinuxServicePaths.Inspect(Path.GetDirectoryName(path)!).MountId,
            "PROJECTION_FENCE_UNAVAILABLE", 4, "Unverified physical fence.");
        return FormattableString.Invariant($"{service}:{entry.MountId}:{entry.Inode}");
    }
}
#endif
