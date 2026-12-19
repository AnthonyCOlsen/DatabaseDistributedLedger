#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Runtime.InteropServices;

namespace UserDimensions.Ledger;

internal static partial class ProjectionStagingWriter
{
    private const string WalMap = "SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_identity";
    private const string WalProgress = "SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_projection";

    private static void RequireWal(bool valid) => Errors.Require(valid, "PROJECTION_RECOVERY_REQUIRED", 4,
        "The original registered SQLite WAL transaction could not be confirmed.");

    private sealed partial class Database
    {
        private readonly bool ledgerFile;
        private bool drained;

        internal Database(ProjectionNativeImage engine, string path, bool seed)
        {
            api = engine.Api;
            ledgerFile = true;
            Verify(api.OpenLedger(path, out handle, seed ? 1 : 0));
        }

        internal void RequireWalMode()
        {
            using var mode = Prepare("PRAGMA journal_mode");
            RequireWal(mode.Step() == 100 && mode.Text() == "wal" && mode.Step() == 101 &&
                Integer("PRAGMA synchronous") == 2 && Integer("PRAGMA cache_spill") == 0 &&
                Integer("PRAGMA busy_timeout") == 0);
        }

        internal byte[] Pages(bool preview)
        {
            Verify(api.LedgerPages(handle, preview ? 1 : 0, out var memory, out long size));
            try
            {
                RequireWal(memory != IntPtr.Zero && size is >= 100 and <= MaxImageBytes);
                var copy = new byte[(int)size];
                Marshal.Copy(memory, copy, 0, copy.Length);
                return copy;
            }
            finally { api.Free(memory); }
        }

        internal void Integrity()
        {
            using var check = Prepare("PRAGMA quick_check");
            RequireWal(check.Step() == 100 && check.Text() == "ok" && check.Step() == 101);
        }

        internal void Drain()
        {
            using var result = Prepare("PRAGMA wal_checkpoint(TRUNCATE)");
            RequireWal(result.Step() == 100 && result.Integer() == 0 &&
                result.IntegerAt(1) == 0 && result.IntegerAt(2) == 0 && result.Step() == 101);
            drained = true;
        }
    }

    // The installed file may inherit a provisioned read ACL. Keep even a
    // closed replacement behind a service-only directory until publication.
    internal static string WalStageRoot(string parent, bool create = false)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var root = Path.Combine(Paths.Absolute(parent), ".uddl-wal-stages");
        LinuxServicePaths.RequireParents(root, LinuxServicePaths.EffectiveUid());
        if (create) new DurableFiles().Directory(root);
        LinuxServicePaths.RequirePrivateRoot(root);
        RequireWal(LinuxServicePaths.Inspect(root).MountId == LinuxServicePaths.Inspect(parent).MountId);
        return root;
    }

    [SupportedOSPlatform("linux")]
    internal static Stage BuildWalStage(string parent, ProjectionReplayPlan cut, Guid generation,
        CancellationToken stop, ProjectionNativeImage engine)
    {
        MutationPrivateStorage.ValidatePrivateRoot(engine.PrivateRoot, requireProtected: true);
        var name = ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage";
        var path = Path.Combine(WalStageRoot(parent, create: true), name);
        RequireWal(generation != Guid.Empty);
        RequireNoSidecars(path);
        stop.ThrowIfCancellationRequested();
        var image = ProjectionReplayImage.Build(cut, stop);
        using (var seed = LinuxDurableFiles.CreateProjectionStage(path)) seed.Flush(true);
        _ = ProjectionPhysicalStorage.PhysicalPath(path);
        var checkpoint = Guid.NewGuid();
        byte[] map, progress, pages;
        using (var db = new Database(engine, path, true))
        {
            db.RequireWalMode();
            db.Execute("BEGIN IMMEDIATE");
            (map, progress) = ApplyCut(db, cut, image, generation, checkpoint, stop);
            stop.ThrowIfCancellationRequested();
            db.Execute("COMMIT");
            db.Execute("BEGIN");
            db.Integrity();
            RequireWal(db.ReadBlob(WalMap).SequenceEqual(map) && db.ReadBlob(WalProgress).SequenceEqual(progress));
            pages = db.Pages(false);
            db.Execute("COMMIT");
            db.Drain();
        }
        RequireNoSidecars(path);
        var hash = Binary.Sha512(pages);
        RequireWal(ProjectionImageInstaller.MatchesClosedImage(path, hash));
        stop.ThrowIfCancellationRequested();
        LinuxDurableFiles.ConfirmWalParent(path);
        var result = new Stage(path, generation, checkpoint, hash, Binary.Sha512(map), Binary.Sha512(progress));
        _ = VerifyImage(path, result, cut.Target, engine);
        return result;
    }

    internal static void RequireSuccessor(MutationDatabaseTarget target, ProjectionInstallEvidence original,
        VerifiedProgress prior, ProjectionReplayPlan cut, Guid next)
    {
        RequireWal(MutationCallBinding.SameTarget(cut.Target, target) &&
            prior.WalSnapshot?.Confirms(target, prior, original) == true &&
            next != Guid.Empty && next != prior.Checkpoint && prior.Applied.Count < cut.EventIds.Count &&
            cut.OrderedOriginals().Take(prior.Applied.Count).SequenceEqual(prior.Applied.Select(x => (x.Key, x.Value))));
    }

    [SupportedOSPlatform("linux")]
    internal sealed class RegisteredWriter : IDisposable
    {
        private readonly MutationDatabaseTarget target;
        private readonly ProjectionNativeImage engine;
        private readonly Database db;
        private readonly WalReaderFiles files;
        private bool failed, disposed;

        internal VerifiedProgress Current { get; private set; }
        internal string ModuleHash => engine.ModuleHash;
        internal (IntPtr Open, IntPtr SourceId) WriterSymbols => engine.WriterSymbols;

        internal RegisteredWriter(MutationDatabaseTarget target, string root, ProjectionInstallEvidence confirmed,
            string moduleHash)
        {
            this.target = target;
            string path = target.DatabasePath;
            uint service = LinuxServicePaths.EffectiveUid();
            RequireWal(service is > 0 and < uint.MaxValue && Paths.Absolute(path) == path &&
                !Paths.ExistsOrRefuse(path + "-journal"));
            LinuxServicePaths.RequireParents(path, service);
            LinuxDurableFiles.ObserveWalFile(path);
            var main = LinuxServicePaths.Inspect(path);
            var mount = LinuxServicePaths.Inspect(Path.GetDirectoryName(path)!).MountId;
            RequireWal(main.Owner == service && main.Links == 1 && (main.Mode & 0xf012) == 0x8000 &&
                main.MountId == mount && main.Inode != 0);
            // Never ask SQLite to initialize an unpaired or foreign sidecar.
            bool hasWal = Paths.ExistsOrRefuse(path + "-wal");
            RequireWal(hasWal == Paths.ExistsOrRefuse(path + "-shm"));
            WalReaderFiles? before = hasWal ? WalReaderFiles.ObserveWriter(path) : null;
            if (!hasWal) RequireWal(ProjectionImageInstaller.MatchesClosedImage(path, confirmed.ImageHash));
            engine = ProjectionNativeImage.OpenInstalled(root);
            try
            {
                RequireWal(engine.ModuleHash == moduleHash);
                db = new Database(engine, path, false);
                try
                {
                    db.RequireWalMode();
                    files = WalReaderFiles.ObserveWriter(path);
                    RequireWal(files.Main == main.Inode && (before is null || before == files));
                    LinuxDurableFiles.ConfirmWalParent(path);
                    Current = Read(confirmed);
                }
                catch { db.Dispose(); throw; }
            }
            catch { engine.Dispose(); throw; }
        }

        private void Named() => RequireWal(!disposed && !failed &&
            !Paths.ExistsOrRefuse(target.DatabasePath + "-journal") &&
            WalReaderFiles.ObserveWriter(target.DatabasePath) == files);

        private VerifiedProgress Read(ProjectionInstallEvidence confirmed)
        {
            Named();
            db.Execute("BEGIN");
            db.Integrity();
            var map = db.ReadBlob(WalMap);
            var progress = db.ReadBlob(WalProgress);
            var verified = RegisteredWalSnapshot.Verify(target, confirmed, db.Pages(false), map, progress);
            db.Execute("COMMIT");
            Named();
            return verified;
        }

        internal VerifiedProgress Check(ProjectionInstallEvidence confirmed)
        {
            Named();
            RequireWal(Current.WalSnapshot?.Confirms(target, Current, confirmed) == true);
            return Current;
        }

        internal VerifiedProgress Append(ProjectionReconstruction reconstruction, ProjectionApplicationContext owner,
            ProjectionInstallReceipt receipts, ProjectionInstallEvidence original, ProjectionReplayPlan plan,
            VerifiedProgress previous, CancellationToken stop)
        {
            var checkpoint = Guid.NewGuid();
            RequireSuccessor(target, original, previous, plan, checkpoint);
            RequireWal(ReferenceEquals(Check(original), previous) && receipts.ReadConfirmedEvidence() == original &&
                reconstruction.OwnsCheckpoint(owner) && EventDiagnostics.Current is not null);
            var image = ProjectionReplayImage.Build(plan, stop);
            stop.ThrowIfCancellationRequested();
            bool committing = false, transaction = false;
            try
            {
                db.RequireWalMode();
                db.Execute("BEGIN IMMEDIATE");
                transaction = true;
                var (map, progress) = ApplyCut(db, plan, image, original.Generation, checkpoint, stop,
                    new(previous, original.ImageHash));
                db.Integrity();
                RequireWal(db.ReadBlob(WalMap).SequenceEqual(map) && db.ReadBlob(WalProgress).SequenceEqual(progress));
                var preview = db.Pages(true);
                var next = new ProjectionInstallEvidence(original.ReplayId, original.Generation, checkpoint,
                    Binary.Sha512(preview), Binary.Sha512(map), Binary.Sha512(progress)) { WalCommit = true };
                var expected = RegisteredWalSnapshot.Verify(target, next, preview, map, progress);
                RequireWal(expected.HistoryDigest == plan.HistoryDigest && expected.CutoffUtcMs == plan.CutoffUtcMs &&
                    expected.Applied.SequenceEqual(plan.EventIds.Zip(plan.SignedHashes, KeyValuePair.Create)));
                var proof = CheckpointLogRecovery.For(target, next.ReplayId,
                    new(target.DatabasePath, next.Generation, checkpoint, next.ImageHash, next.MapHash, next.ProgressHash));
                stop.ThrowIfCancellationRequested();
                Named();
                return reconstruction.AdvanceVerified(owner, previous, () =>
                {
                    EventDiagnostics.RequireHealthy();
                    RequireWal(owner.Connected && receipts.ReadConfirmedEvidence() == original);
                    receipts.Reserve(next);
                    Named();
                    RequireWal(owner.Connected);
                    committing = true;
                    db.Execute("COMMIT");
                    transaction = false;
                    LinuxDurableFiles.ConfirmWalParent(target.DatabasePath);
                    var observed = Read(next);
                    Current = receipts.ConfirmReserved(next.ReplayId, observed);
                    return Current;
                }, proof);
            }
            catch
            {
                // The invocation after COMMIT is never repeated. Preserve any
                // disputed reservation and require independent reconciliation.
                failed = true;
                try { if (transaction && !committing) db.Execute("ROLLBACK"); }
                finally { reconstruction.RequireReconciliation(); }
                throw;
            }
        }

        // Caller holds the drained generation and the exclusive physical fence.
        internal void Retire(ProjectionInstallEvidence confirmed)
        {
            Check(confirmed);
            _ = Read(confirmed);
            db.Drain();
            Dispose();
            RequireWal(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath, confirmed.ImageHash));
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            db.Dispose();
            engine.Dispose();
        }
    }
}
#endif
