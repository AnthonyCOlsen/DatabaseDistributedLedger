using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
#if UDDL_WIN_REGISTERED_WAL
    [SupportedOSPlatform("windows")]
    private static void CheckPublication(bool module)
    {
        string role = module ? "PRIVATE" : "ORDINARY";
        string step = "PARENT";
        string? tempIdentity = null;
        string observation = "NOT_SEEN";
        int before = 0, after = 0;
        try
        {
            var parent = Path.Combine(Repository(), "local", "win-projector-" + Guid.NewGuid().ToString("N"));
            var service = Path.Combine(parent, "service");
            var leaf = Path.Combine(service, "synthetic.bin");
            var files = new DurableFiles();
            files.Directory(parent);
            if (module)
            {
                step = "MISSING_ROOT";
                Throws("DURABILITY_UNCERTAIN", () => files.PublishPrivateModule(leaf, [1]));
                Assert(!Directory.EnumerateFileSystemEntries(parent).Any());
            }
            step = "ROOT";
            MutationServiceStorage.CreatePrivateRoot(service, files);
            string rootId = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(service);
            Assert(!Directory.EnumerateFileSystemEntries(service).Any());

            // Observe the closed temporary without changing the publication outcome.
            // Never enumerate unrelated locations or print file names or exceptions.
            var writer = new DurableFiles(name =>
            {
                if (name == "before-write:synthetic.bin") step = "WRITE";
                if (name == "after-flush:synthetic.bin") step = "FLUSHED";
                if (name == "after-rename:synthetic.bin") { after++; step = "RENAMED"; }
                if (name != "before-rename:synthetic.bin") return;
                before++;
                step = "RENAME";
                try
                {
                    observation = "ROOT_ID";
                    Assert(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(service) == rootId);
                    observation = "ENUMERATE";
                    string temp = Directory.EnumerateFileSystemEntries(service).Take(2).Single();
                    observation = "NAME";
                    string nameOnly = Path.GetFileName(temp);
                    Assert(nameOnly.Length == 42);
                    Assert(Guid.TryParseExact(nameOnly.Substring(6, 32), "N", out var id) &&
                        id != Guid.Empty && temp == Path.Combine(service, ".uddl-" + id.ToString("N") + ".tmp"));
                    observation = "TEMP_ID";
                    tempIdentity = ProjectionPhysicalStorage.PhysicalFileIdentity(temp);
                    observation = "OBSERVED";
                }
                catch (Exception) { tempIdentity = null; }
            });
            step = "PUBLISH";
            if (module) writer.PublishPrivateModule(leaf, [1]);
            else writer.Publish(leaf, [1]);
            step = "CALLBACK";
            Assert(before == 1 && after == 1 && tempIdentity != null);
            step = "FINAL_ID";
            Assert(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(service) == rootId &&
                ProjectionPhysicalStorage.PhysicalFileIdentity(leaf) == tempIdentity);
            step = "METADATA";
            MutationPrivateStorage.ValidatePrivateFile(leaf);
            Assert((File.GetAttributes(leaf) & (FileAttributes.ReadOnly | FileAttributes.Directory |
                FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device)) == 0);
            step = "NO_OVERWRITE";
            if (module) Throws("OUTPUT_EXISTS", () => files.PublishPrivateModule(leaf, [2]));
            else Throws("OUTPUT_EXISTS", () => files.Publish(leaf, [2]));
            step = "READBACK";
            Assert(File.ReadAllBytes(leaf).SequenceEqual(new byte[] { 1 }) &&
                Directory.EnumerateFileSystemEntries(service).Single() == leaf &&
                ProjectionPhysicalStorage.PhysicalFileIdentity(leaf) == tempIdentity);
            Console.WriteLine($"PUBLICATION {role} PASS");
        }
        catch (Exception error)
        {
            string kind = error switch
            {
                LedgerException { Code: "IO_ERROR" } => "IO_ERROR",
                LedgerException { Code: "PROJECTION_RECOVERY_REQUIRED" } => "IDENTITY",
                LedgerException => "LEDGER",
                UnauthorizedAccessException => "DENIED",
                IOException => "IO",
                _ => "OTHER"
            };
            int native = 0;
            if (error is LedgerException failure &&
                failure.Details.GetType().GetProperty("native_error")?.GetValue(failure.Details) is int value)
                native = value;
            else if ((uint)error.HResult >> 16 == 0x8007) native = error.HResult & 65535;
            string code = native is > 0 and <= 65535 ? $"WIN32_{native}" : "UNKNOWN";
            Console.WriteLine($"PUBLICATION {role} FAIL {step} {observation} {kind} {code}");
            throw new InvalidOperationException("Synthetic publication failed.");
        }
    }
#endif

    [SupportedOSPlatform("windows")]
    internal static void WindowsRegisteredStageControls()
    {
#if UDDL_WIN_REGISTERED_WAL
        Check("Windows projector provisioning requires matching package, module and Ledger pin", () =>
        {
            byte[] module = [1, 2, 3];
            byte[] different = [3, 2, 1];
            static string Hash(byte[] data) => Binary.Hex(SHA256.HashData(data));
            static byte[] Descriptor(byte[] data) => System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
                new { format = "UDDL-PROJECTION-ENGINE", version = 1, sqlite_sha256 = Hash(data) });
            var pin = Hash(module);
            var descriptor = Descriptor(module);
            ProjectionNativeImage.CheckWindowsPair(descriptor, module, pin);
            void Reject(byte[] manifest, byte[] bytes) => Throws("PROJECTION_ENGINE_MISMATCH",
                () => ProjectionNativeImage.CheckWindowsPair(manifest, bytes, pin));
            Reject([], module);
            Reject(new byte[4097], module);
            Reject(descriptor, []);
            Reject(descriptor, different);
            Reject(Descriptor(different), module);
            Reject(Descriptor(different), different);
        });
        Check("Windows ordinary publication in a fresh private root", () => CheckPublication(false));
        Check("Windows projector publication requires an existing root and never overwrites", () => CheckPublication(true));
        Check("Windows authenticated WAL subscription requires exact ordered file identities", () =>
        {
            var request = Guid.NewGuid();
            var generation = Guid.NewGuid();
            var target = new MutationDatabaseTarget("Example.DLDB", "Example", Guid.NewGuid(),
                new string('a', 64), new string('b', 64), new string('c', 128));
            var ids = new ProjectionStagingWriter.WindowsSet("parent", "support",
                new string('A', 40), new string('B', 40), new string('C', 40));
            Assert(ids.Objects == new string('a', 40) + new string('b', 40) + new string('c', 40));
            var evidence = new MutationRoutedProjectionRead(target, request, generation, false, new string('d', 128))
                { ValidBeforeUtcMs = 123, WalObjects = ids.Objects };
            MutationRoutedProjectionRead Parse(string? objects, Guid expected) =>
                MutationPipeResults.ProjectionRead(System.Text.Json.JsonSerializer.SerializeToElement(
                    evidence with { WalObjects = objects }), target, request, expected, false, true);
            Assert(Parse(ids.Objects, generation) == evidence);
            Throws("IDENTITY_MISMATCH", () => Parse(null, generation));
            foreach (var bad in new[] { ids.Objects[..^2], ids.Objects + "00", ids.Objects.ToUpperInvariant() })
                Throws("SERVICE_RESPONSE_INVALID", () => Parse(bad, generation));
            Throws("SERVICE_RESPONSE_INVALID", () => Parse(ids.Objects, Guid.NewGuid()));
        });
        Check("Windows live writer requires both restart files or neither", () =>
        {
            ProjectionStagingWriter.WindowsSet.RequirePair(false, false);
            ProjectionStagingWriter.WindowsSet.RequirePair(true, true);
            Throws("PROJECTION_RECOVERY_REQUIRED", () => ProjectionStagingWriter.WindowsSet.RequirePair(true, false));
            Throws("PROJECTION_RECOVERY_REQUIRED", () => ProjectionStagingWriter.WindowsSet.RequirePair(false, true));
        });
        Check("Windows live writer requires distinct same-volume file and directory identities", () =>
        {
            static string Id(int index) => $"01234567{index:X32}";
            ProjectionStagingWriter.WindowsSet.RequireSameVolume(Id(1), Id(2), Id(3), Id(4), Id(5));
            foreach (var invalid in new[] { Id(2), Id(3), Id(4), "FFFFFFFF" + Id(5)[8..], string.Empty })
                Throws("PROJECTION_RECOVERY_REQUIRED", () =>
                    ProjectionStagingWriter.WindowsSet.RequireSameVolume(Id(1), Id(2), Id(3), Id(4), invalid));
        });
#endif
        Check("Windows private credential reopens under its original binding and refuses replacement", () =>
        {
            var files = new DurableFiles();
            var root = Path.Combine(Scratch, "credential-provision");
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var original = new InstanceManifest(Guid.NewGuid(), new string('a', 64),
                new(new string('b', 64), new string('c', 128)));
            MutationCredential.Provision(root, original, files);
            var path = Path.Combine(root, MutationCredential.FileName);
            string identity = ProjectionPhysicalStorage.PhysicalFileIdentity(path);
            using var first = MutationCredential.Open(root, original);
            Throws("OUTPUT_EXISTS", () => MutationCredential.Provision(root, original, files));
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () =>
            {
                using var wrong = MutationCredential.Open(root, original with { InstanceId = Guid.NewGuid() });
            });
            using var reopened = MutationCredential.Open(root, original);
            Assert(CryptographicOperations.FixedTimeEquals(first.Key, reopened.Key));
            Assert(Directory.EnumerateFileSystemEntries(root).Single() == path &&
                ProjectionPhysicalStorage.PhysicalFileIdentity(path) == identity);
        });
        Check("Windows reset credential publication preserves the exact retained packet across interruption", () =>
        {
            // Exercise the publication and interrupted-file recovery primitives used by
            // MutationResetInstallation.EnsurePrivateFiles without activating a reset.
            var files = new DurableFiles();
            var root = Path.Combine(Scratch, "credential-recovery");
            MutationServiceStorage.CreatePrivateRoot(root, files);
            var replacement = new InstanceManifest(Guid.NewGuid(), new string('d', 64),
                new(new string('b', 64), new string('c', 128)));
            byte[] retained = MutationCredential.CreatePacket(replacement);
            var path = Path.Combine(root, MutationCredential.FileName);
            var interruption = new IOException("Interrupted credential publication");
            var interrupted = new DurableFiles(point =>
            {
                if (point == "before-rename:" + MutationCredential.FileName) throw interruption;
            });
            try { interrupted.PublishPrivateCredential(path, retained); }
            catch (IOException error) when (ReferenceEquals(error, interruption)) { }
            Assert(!Paths.ExistsOrRefuse(path));
            string temp = Directory.EnumerateFileSystemEntries(root).Single();
            MutationServiceStorage.ValidatePrivateFile(temp);
            string identity = ProjectionPhysicalStorage.PhysicalFileIdentity(temp);
            byte[] other = MutationCredential.CreatePacket(replacement);
            Throws("RECOVERY_REQUIRED", () => files.Confirm(temp, other));
            files.Confirm(temp, retained);
            files.Move(temp, path);
            Throws("OUTPUT_EXISTS", () => files.PublishPrivateCredential(path, other));
            using var expected = MutationCredential.OpenPacket(retained, replacement);
            using var reopened = MutationCredential.Open(root, replacement);
            Assert(CryptographicOperations.FixedTimeEquals(expected.Key, reopened.Key));
            Assert(Directory.EnumerateFileSystemEntries(root).Single() == path &&
                ProjectionPhysicalStorage.PhysicalFileIdentity(path) == identity &&
                File.ReadAllBytes(path).AsSpan().SequenceEqual(retained));
        });
#if (!UDDL_WAL_TARGET_READER || UDDL_WIN_REGISTERED_WAL) && !UDDL_WAL_PILOT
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
#if UDDL_WIN_REGISTERED_WAL
            Throws("PROJECTION_STAGE_INVALID", () => MutationServiceStorage.PrepareWindowsStage(target, create: true));
#endif
            Throws("PROJECTION_STAGE_INVALID", () => ProjectionStagingWriter.StageDirectory(target, create: true));
            Throws("PROJECTION_STAGE_INVALID", () => files.EnsureStageDirectory(image));
            Assert(Directory.GetLastWriteTimeUtc(parent) == before &&
                Directory.EnumerateFileSystemEntries(parent).Single() == target.DatabasePath &&
                File.ReadAllBytes(target.DatabasePath).SequenceEqual(original));

            files.Directory(target.InstanceRoot);
            var identity = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(target.InstanceRoot);
#if UDDL_WIN_REGISTERED_WAL
            Throws("PROJECTION_STAGE_INVALID", () => MutationServiceStorage.PrepareWindowsStage(target, create: false));
            Assert(!Directory.EnumerateFileSystemEntries(target.InstanceRoot).Any());
            MutationServiceStorage.PrepareWindowsStage(target, create: true);
            var provisioned = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(image.StageRoot);
            MutationServiceStorage.PrepareWindowsStage(target, create: false);
            MutationServiceStorage.PrepareWindowsStage(target, create: true);
            Assert(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(image.StageRoot) == provisioned);
#endif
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
            files.Directory(image.SupportRoot);
#if UDDL_WIN_REGISTERED_WAL
            var target = new MutationDatabaseTarget(image.Main, image.SupportRoot, Guid.NewGuid(),
                new string('a', 64), new string('b', 64), new string('c', 128));
            MutationServiceStorage.PrepareWindowsStage(target, create: true);
#else
            MutationServiceStorage.CreatePrivateRoot(root, files);
#endif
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
