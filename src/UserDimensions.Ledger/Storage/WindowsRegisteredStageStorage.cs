using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Private replacement stage storage only. No live .DLDB open, registration,
// publication, replay admission, or authority is established here. The
// registered replay owner must independently prove custody, drain/fence,
// signed history and receipt before using a verified stage.
[SupportedOSPlatform("windows")]
internal sealed partial class WindowsRegisteredStageStorage
{
    private readonly string root;
    private readonly string rootIdentity;
    private readonly string rootPhysical;
    private readonly string stageIdentity;
    internal string Path { get; }

    private WindowsRegisteredStageStorage(string root, string rootIdentity, string rootPhysical,
        string path, string stageIdentity)
        => (this.root, this.rootIdentity, this.rootPhysical, Path, this.stageIdentity) =
            (root, rootIdentity, rootPhysical, path, stageIdentity);

    private static void Require(bool condition) => Errors.Require(condition,
        "PROJECTION_RECOVERY_REQUIRED", 4, "The original private Windows WAL stage could not be verified.");

    // The root must already have been provisioned through the existing protected
    // private-storage procedure. This method never adjusts security settings.
    internal static WindowsRegisteredStageStorage CreateEmpty(string protectedStageRoot)
    {
        var root = Paths.Absolute(protectedStageRoot);
        MutationPrivateStorage.ValidatePrivateRoot(root, requireProtected: true);
        var drive = new DriveInfo(System.IO.Path.GetPathRoot(root)!);
        Require(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS");
        var identity = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(root);
        var physical = ProjectionPhysicalStorage.PhysicalPath(root);
        var path = System.IO.Path.Combine(root, ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage");
        ProjectionStagingWriter.RequireNoSidecars(path);
        string fileIdentity;
        // New private stage only; no existing name is reopened or replaced.
        using (var seed = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite,
            FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fileIdentity = ProjectionPhysicalStorage.PhysicalFileIdentity(seed.SafeFileHandle);
            seed.Flush(flushToDisk: true);
        }
        var stage = new WindowsRegisteredStageStorage(root, identity, physical, path, fileIdentity);
        stage.VerifyOriginal();
        ProjectionStagingWriter.RequireNoSidecars(path);
        return stage;
    }

    private void VerifyRoot()
    {
        MutationPrivateStorage.ValidatePrivateRoot(root, requireProtected: true);
        Require(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(root) == rootIdentity &&
            ProjectionPhysicalStorage.PhysicalPath(root).Equals(rootPhysical, Paths.Comparison));
    }

    private string ObservePrivateLeaf(string path)
    {
        MutationPrivateStorage.ValidatePrivateFile(path);
        Require(ProjectionPhysicalStorage.PhysicalPath(path).Equals(
            System.IO.Path.Combine(rootPhysical, System.IO.Path.GetFileName(path)), Paths.Comparison));
        return ProjectionPhysicalStorage.PhysicalFileIdentity(path);
    }

    private void VerifyOriginal()
    {
        VerifyRoot();
        Require(ObservePrivateLeaf(Path) == stageIdentity);
        VerifyRoot();
    }

    internal sealed record FileSet(string Main, string Wal, string Shm);

    // Metadata observation of an existing private writer stage. This does not
    // open SQLite, validate its active handles or establish a live writer.
    internal FileSet ObservePrivateFileSet()
    {
        VerifyOriginal();
        Require(!Paths.ExistsOrRefuse(Path + "-journal"));
        var wal = ObservePrivateLeaf(Path + "-wal");
        var shm = ObservePrivateLeaf(Path + "-shm");
        Require(wal != stageIdentity && shm != stageIdentity && wal != shm);
        VerifyOriginal();
        Require(ObservePrivateLeaf(Path + "-wal") == wal && ObservePrivateLeaf(Path + "-shm") == shm);
        return new(stageIdentity, wal, shm);
    }

    // The caller supplies bytes independently observed in the trusted writer's
    // verified transaction and must have drained/closed SQLite first. Confirm
    // existing bytes and data durability only; no publication or receipt here.
    internal void ConfirmClosed(byte[] expected, DurableFiles files)
    {
        ArgumentNullException.ThrowIfNull(expected);
        Require(expected.Length is >= 100 and <= 64 * 1024 * 1024);
        VerifyOriginal();
        ProjectionStagingWriter.RequireNoSidecars(Path);
        files.Confirm(Path, expected);
        VerifyOriginal();
        ProjectionStagingWriter.RequireNoSidecars(Path);
    }
}
