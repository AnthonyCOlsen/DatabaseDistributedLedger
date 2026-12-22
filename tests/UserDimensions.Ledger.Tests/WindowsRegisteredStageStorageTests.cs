using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static void WindowsRegisteredStageControls()
    {
#if !UDDL_WAL_TARGET_READER && !UDDL_WAL_PILOT
        Check("Windows staging refuses missing support without creating a sibling or restoring identity", () =>
        {
            var parent = Path.Combine(Repository(), "local", "win-stage-parent-" + Guid.NewGuid().ToString("N"));
            var files = new DurableFiles();
            files.Directory(parent);
            var target = new MutationDatabaseTarget(Path.Combine(parent, "Sample.DLDB"), Path.Combine(parent, "Sample"),
                Guid.NewGuid(), new string('a', 64), new string('b', 64), new string('c', 128));
            var image = RegisteredImagePaths.Live(target);
            byte[] original = [1, 2, 3];
            files.Publish(target.DatabasePath, original);
            var before = Directory.GetLastWriteTimeUtc(parent);
            Throws("PROJECTION_STAGE_INVALID", () => ProjectionStagingWriter.StageDirectory(target, create: true));
            Throws("PROJECTION_STAGE_INVALID", () => files.EnsureStageDirectory(image));
            Assert(Directory.GetLastWriteTimeUtc(parent) == before &&
                Directory.EnumerateFileSystemEntries(parent).Single() == target.DatabasePath &&
                File.ReadAllBytes(target.DatabasePath).SequenceEqual(original));

            files.Directory(target.InstanceRoot);
            var identity = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(target.InstanceRoot);
            Assert(ProjectionStagingWriter.StageDirectory(target, create: true) == image.StageRoot);
            var child = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(image.StageRoot);
            Assert(ProjectionStagingWriter.StageDirectory(target, create: true) == image.StageRoot &&
                ProjectionPhysicalStorage.PhysicalDirectoryIdentity(target.InstanceRoot) == identity &&
                ProjectionPhysicalStorage.PhysicalDirectoryIdentity(image.StageRoot) == child &&
                Directory.EnumerateFileSystemEntries(target.InstanceRoot).Single() == image.StageRoot);
        });
#endif
        Check("Windows private WAL stage storage: fresh private stage and exact file-set observation", () =>
        {
            var parent = Path.Combine(Repository(), "local", "win-stage-" + Guid.NewGuid().ToString("N"));
            var image = RegisteredImagePaths.Live(Path.Combine(parent, "synthetic.DLDB"));
            var root = image.StageRoot;
            var files = new DurableFiles();
            // Existing product provisioner; applies only to this fresh synthetic
            // private test directory, exactly like existing event-log controls.
            files.Directory(image.SupportRoot);
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var stage = WindowsRegisteredStageStorage.CreateEmpty(root);
            var issued = image.PrivateStage(Path.GetFileName(stage.Path));
            Assert(stage.Path == issued.Main && issued.Wal != image.Wal && issued.Shm != image.Shm &&
                issued.Journal != image.Journal && Directory.EnumerateFileSystemEntries(parent).Single() == image.SupportRoot);
            Assert(new FileInfo(stage.Path).Length == 0);
            files.Publish(issued.Wal, [1, 2, 3]);
            files.Publish(issued.Shm, [4, 5, 6]);
            var set = stage.ObservePrivateFileSet();
            Assert(set.Main != set.Wal && set.Main != set.Shm && set.Wal != set.Shm);
            Assert(set == stage.ObservePrivateFileSet());
            // This fixture remains evidence. No live database, receipt or
            // authority is created. A still-present sidecar set is not retired.
        });
        Check("Windows private WAL stage storage: closed bytes and existing exact-stage retirement", () =>
        {
            var parent = Path.Combine(Repository(), "local", "win-stage-" + Guid.NewGuid().ToString("N"));
            var image = RegisteredImagePaths.Live(Path.Combine(parent, "synthetic.DLDB"));
            var root = image.StageRoot;
            var files = new DurableFiles();
            files.Directory(image.SupportRoot);
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var stage = WindowsRegisteredStageStorage.CreateEmpty(root);
            var issued = image.PrivateStage(Path.GetFileName(stage.Path));
            Assert(stage.Path == issued.Main && issued.Wal != image.Wal && issued.Shm != image.Shm &&
                issued.Journal != image.Journal && Directory.EnumerateFileSystemEntries(parent).Single() == image.SupportRoot);
            byte[] expected = Enumerable.Range(0, 128).Select(i => (byte)i).ToArray();
            using (var fixture = new FileStream(stage.Path, FileMode.Open, FileAccess.Write,
                FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fixture.Write(expected);
                fixture.Flush(flushToDisk: true);
            }
            stage.ConfirmClosed(expected, files);
            Assert(Paths.ReadBounded(stage.Path, expected.Length).SequenceEqual(expected));
            // Existing retirement procedure on only the exact disposable
            // unreserved fixture, not a live generation or published image.
            MutationDisposableHost.RemoveUnreservedProjectionStage(root, stage.Path,
                Binary.Hex(SHA512.HashData(expected)));
            Assert(!Paths.ExistsOrRefuse(stage.Path));
        });
    }
}
