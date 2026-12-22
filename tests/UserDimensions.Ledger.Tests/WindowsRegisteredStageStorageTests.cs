using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static void WindowsRegisteredStageControls()
    {
        Check("Windows private WAL stage storage: fresh private stage and exact file-set observation", () =>
        {
            var root = Path.Combine(Repository(), "local", "win-stage-" + Guid.NewGuid().ToString("N"));
            var files = new DurableFiles();
            // Existing product provisioner; applies only to this fresh synthetic
            // private test directory, exactly like existing event-log controls.
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var stage = WindowsRegisteredStageStorage.CreateEmpty(root);
            Assert(new FileInfo(stage.Path).Length == 0);
            files.Publish(stage.Path + "-wal", [1, 2, 3]);
            files.Publish(stage.Path + "-shm", [4, 5, 6]);
            var set = stage.ObservePrivateFileSet();
            Assert(set.Main != set.Wal && set.Main != set.Shm && set.Wal != set.Shm);
            Assert(set == stage.ObservePrivateFileSet());
            // This fixture remains evidence. No live database, receipt or
            // authority is created. A still-present sidecar set is not retired.
        });
        Check("Windows private WAL stage storage: closed bytes and existing exact-stage retirement", () =>
        {
            var root = Path.Combine(Repository(), "local", "win-stage-" + Guid.NewGuid().ToString("N"));
            var files = new DurableFiles();
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var stage = WindowsRegisteredStageStorage.CreateEmpty(root);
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
