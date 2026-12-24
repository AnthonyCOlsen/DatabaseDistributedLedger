#if UDDL_WAL_TARGET_READER || UDDL_WIN_OWNER_COMPONENT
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
        private bool drained;
#if UDDL_WIN_OWNER_COMPONENT
        // Synchronous borrow inside the one native stage callback. The
        // projector owns sqlite3_close and its separate cleanup result.
        private readonly WindowsStageIngress? ingress;
        private readonly IntPtr session;
        private readonly ProjectionNativeImage.InspectStage? inspect;
#if UDDL_WIN_REGISTERED_WAL
        private readonly WindowsLiveConnection? live;
        internal Database(ProjectionSqliteApi api, WindowsLiveConnection live, IntPtr db)
            => (this.api, this.live, handle) = (api, live, db);
        internal bool Borrowed => live is not null || ingress is not null;
#else
        internal bool Borrowed => ingress is not null;
#endif
        internal bool Drained => drained;

        internal Database(ProjectionSqliteApi api, WindowsStageIngress ingress, IntPtr session,
            IntPtr db, IntPtr inspect)
        {
            RequireWal(db != IntPtr.Zero && session != IntPtr.Zero && inspect != IntPtr.Zero);
            this.api = api;
            this.ingress = ingress;
            this.session = session;
            this.handle = db;
            this.inspect = Marshal.GetDelegateForFunctionPointer<ProjectionNativeImage.InspectStage>(inspect);
        }

        internal byte[] ObserveStage(int phase)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            IntPtr memory = IntPtr.Zero;
            long size = 0;
            try
            {
                ingress!.CheckIssued(session, (owner, evidence) =>
                    inspect!(owner, evidence, phase, out memory, out size));
                if (phase != 2)
                {
                    RequireWal(memory == IntPtr.Zero && size == 0);
                    return Array.Empty<byte>();
                }
                RequireWal(memory != IntPtr.Zero && size is >= 100 and <= MaxImageBytes);
                var copy = new byte[(int)size];
                Marshal.Copy(memory, copy, 0, copy.Length);
                return copy;
            }
            finally { if (memory != IntPtr.Zero) api.Free(memory); }
        }

        internal byte[] Pages(bool preview)
        {
#if UDDL_WIN_REGISTERED_WAL
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            if (live is not null) return live.Pages(handle, preview);
#endif
            RequireWal(!preview);
            return ObserveStage(2);
        }
#else
        private readonly bool ledgerFile;

        internal Database(ProjectionNativeImage engine, RegisteredOpenImage image)
        {
            api = engine.Api;
            ledgerFile = true;
            Verify(api.OpenLedger(image.Proposed().Main, out handle, image.IsStage ? 1 : 0));
        }

#endif
        internal void RequireWalMode()
        {
            using var mode = Prepare("PRAGMA journal_mode");
            RequireWal(mode.Step() == 100 && mode.Text() == "wal" && mode.Step() == 101 &&
                Integer("PRAGMA synchronous") == 2 && Integer("PRAGMA cache_spill") == 0 &&
                Integer("PRAGMA busy_timeout") == 0);
        }

#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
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

#endif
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

    // Same fresh-stage transaction for the existing Linux writer and
    // the disabled Windows component. No append, reservations or promotion.
    private static (byte[] Map, byte[] Progress, byte[] Pages) RunStageTransaction(
        Database db, ProjectionReplayPlan cut, ProjectionReplayImage image,
        Guid generation, Guid checkpoint, CancellationToken stop)
    {
        db.RequireWalMode();
        db.Execute("BEGIN IMMEDIATE");
#if UDDL_WIN_OWNER_COMPONENT
        db.ObserveStage(0);
#endif
        var (map, progress) = ApplyCut(db, cut, image, generation, checkpoint, stop);
#if UDDL_WIN_OWNER_COMPONENT
        db.ObserveStage(1);
#endif
        stop.ThrowIfCancellationRequested();
        db.Execute("COMMIT");
        db.Execute("BEGIN");
        db.Integrity();
        RequireWal(db.ReadBlob(WalMap).SequenceEqual(map) && db.ReadBlob(WalProgress).SequenceEqual(progress));
        var pages = db.Pages(false);
        db.Execute("COMMIT");
        db.Drain();
        return (map, progress, pages);
    }

#if UDDL_WIN_OWNER_COMPONENT
    internal sealed record PrivateReadback(byte[] Pages, string ImageHash, string MapHash, string ProgressHash);

    [SupportedOSPlatform("windows")]
    internal static PrivateReadback ApplyBorrowedStage(ProjectionSqliteApi api, WindowsStageIngress ingress,
        IntPtr session, IntPtr handle, IntPtr inspect, ProjectionReplayPlan cut, ProjectionReplayImage image,
        Guid generation, Guid checkpoint, CancellationToken stop)
    {
        var db = new Database(api, ingress, session, handle, inspect);
        var (map, progress, pages) = RunStageTransaction(db, cut, image, generation, checkpoint, stop);
        RequireWal(db.Drained);
        var hash = Binary.Sha512(pages);
        var result = DecodeProgress(progress, generation, checkpoint, hash, cut.Target);
        RequireWal(result.HistoryDigest == cut.HistoryDigest && result.CutoffUtcMs == cut.CutoffUtcMs &&
            result.Applied.SequenceEqual(cut.EventIds.Zip(cut.SignedHashes, KeyValuePair.Create)));
        return new(pages, hash, Binary.Sha512(map), Binary.Sha512(progress));
    }
#else
    // The installed file may inherit a provisioned read ACL. Keep even a
    // closed replacement behind a service-only directory until publication.
    internal static string WalStageRoot(MutationDatabaseTarget target, bool create = false)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var paths = RegisteredImagePaths.Live(target);
        var parent = Path.GetDirectoryName(paths.Main)!;
        var root = paths.StageRoot;
        LinuxServicePaths.RequireParents(root, LinuxServicePaths.EffectiveUid());
        if (create) new DurableFiles().EnsureStageDirectory(paths);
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
        var live = RegisteredImagePaths.Live(cut.Target);
        RequireWal(Paths.Absolute(parent) == Path.GetDirectoryName(live.Main));
        var path = live.PrivateStage(name).Main;
        RequireWal(WalStageRoot(cut.Target, create: true) == Path.GetDirectoryName(path));
        RequireWal(generation != Guid.Empty);
        RequireNoSidecars(path);
        stop.ThrowIfCancellationRequested();
        var image = ProjectionReplayImage.Build(cut, stop);
        using (var seed = LinuxDurableFiles.CreateProjectionStage(path)) seed.Flush(true);
        _ = ProjectionPhysicalStorage.PhysicalPath(path);
        var checkpoint = Guid.NewGuid();
        byte[] map, progress, pages;
        using (var db = new Database(engine, RegisteredOpenImage.ForIssuedStage(cut.Target, path, name)))
        {
            (map, progress, pages) = RunStageTransaction(db, cut, image, generation, checkpoint, stop);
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

#endif

#if UDDL_WAL_TARGET_READER
    internal static void RequireSuccessor(MutationDatabaseTarget target, ProjectionInstallEvidence original,
        VerifiedProgress prior, ProjectionReplayPlan cut, Guid next)
    {
        RequireWal(MutationCallBinding.SameTarget(cut.Target, target) &&
            prior.WalSnapshot?.Confirms(target, prior, original) == true &&
            next != Guid.Empty && next != prior.Checkpoint && prior.Applied.Count < cut.EventIds.Count &&
            cut.OrderedOriginals().Take(prior.Applied.Count).SequenceEqual(prior.Applied.Select(x => (x.Key, x.Value))));
    }

#if UDDL_WIN_REGISTERED_WAL
    [SupportedOSPlatform("windows")]
#else
    [SupportedOSPlatform("linux")]
#endif
    internal sealed class RegisteredWriter : IDisposable
    {
        private readonly MutationDatabaseTarget target;
        private readonly ProjectionNativeImage engine;
#if UDDL_WIN_REGISTERED_WAL
        private readonly WindowsLiveConnection live;
        private Database db => live.Current;

        internal string ObjectsFor(VerifiedProgress progress)
        {
            Named();
            RequireWal(ReferenceEquals(progress, Current));
            return live.Objects;
        }
#else
        private readonly Database db;
        private readonly WalReaderFiles files;
#endif
        private readonly RegisteredImagePaths paths;
        private bool failed, disposed;

        internal VerifiedProgress Current { get; private set; }
        internal string ModuleHash => engine.ModuleHash;
        internal (IntPtr Open, IntPtr SourceId) WriterSymbols => engine.WriterSymbols;

        internal RegisteredWriter(MutationDatabaseTarget target, string root, ProjectionInstallEvidence confirmed,
            string moduleHash, ProjectionInstallEvidence? prior = null)
        {
            this.target = target;
            paths = RegisteredImagePaths.Live(target);
#if UDDL_WIN_REGISTERED_WAL
            live = new WindowsLiveConnection(target, root, confirmed, moduleHash, requirePair: prior is not null);
            engine = live.Engine;
            try
            {
                Current = live.Invoke(() =>
                {
                    db.RequireWalMode();
                    return Read(confirmed, prior);
                });
            }
            catch { live.Dispose(); throw; }
#else
            string path = paths.Main;
            RequireAbsentCompanions(path); // Quarantine unresolved adjacent legacy evidence.
            uint service = LinuxServicePaths.EffectiveUid();
            RequireWal(service != uint.MaxValue && Paths.Absolute(path) == path &&
                !Paths.ExistsOrRefuse(paths.Journal));
            LinuxServicePaths.RequireParents(path, service);
            LinuxServicePaths.RequireParents(paths.Wal, service);
            LinuxDurableFiles.ObserveWalFile(path);
            var main = LinuxServicePaths.Inspect(path);
            var mount = LinuxServicePaths.Inspect(Path.GetDirectoryName(path)!).MountId;
            RequireWal(LinuxServicePaths.Inspect(paths.SupportRoot).MountId == mount &&
                main.Owner == service && main.Links == 1 && (main.Mode & 0xf012) == 0x8000 &&
                main.MountId == mount && main.Inode != 0);
            // Never ask SQLite to initialize an unpaired or foreign sidecar.
            bool hasWal = Paths.ExistsOrRefuse(paths.Wal);
            RequireWal(hasWal == Paths.ExistsOrRefuse(paths.Shm));
            WalReaderFiles? before = hasWal ? WalReaderFiles.ObserveWriter(path) : null;
            if (!hasWal) RequireWal(prior is null && ProjectionImageInstaller.MatchesClosedImage(path, confirmed.ImageHash));
            engine = ProjectionNativeImage.OpenInstalled(root);
            try
            {
                RequireWal(engine.ModuleHash == moduleHash);
                db = new Database(engine, RegisteredOpenImage.ForTarget(target));
                try
                {
                    db.RequireWalMode();
                    files = WalReaderFiles.ObserveWriter(path);
                    RequireWal(files.Main == main.Inode && (before is null || before == files));
                    LinuxDurableFiles.ConfirmWalParent(path);
                    LinuxDurableFiles.ConfirmWalParent(paths.Wal);
                    Current = Read(confirmed, prior);
                }
                catch { db.Dispose(); throw; }
            }
            catch { engine.Dispose(); throw; }
#endif
        }

#if UDDL_WIN_REGISTERED_WAL
        private void Named()
        {
            RequireWal(!disposed && !failed);
            live.Named();
        }
#else
        private void Named() => RequireWal(!disposed && !failed &&
            !Paths.ExistsOrRefuse(paths.Journal) &&
            WalReaderFiles.ObserveWriter(target.DatabasePath) == files);
#endif

        private VerifiedProgress Read(ProjectionInstallEvidence confirmed, ProjectionInstallEvidence? prior = null)
        {
            Named();
            db.Execute("BEGIN");
            db.Integrity();
            var map = db.ReadBlob(WalMap);
            var progress = db.ReadBlob(WalProgress);
            // Select from the same transaction, never close and retry a failed verification.
            var pages = db.Pages(false);
            if (prior is not null && Binary.Sha512(pages) == prior.ImageHash) confirmed = prior;
            var verified = RegisteredWalSnapshot.Verify(target, confirmed, pages, map, progress);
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
#if UDDL_WIN_REGISTERED_WAL
            try
            {
                return live.Invoke(() => AppendCore(reconstruction, owner, receipts, original, plan, previous, stop));
            }
            catch
            {
                failed = true;
                reconstruction.RequireReconciliation();
                throw;
            }
        }

        private VerifiedProgress AppendCore(ProjectionReconstruction reconstruction, ProjectionApplicationContext owner,
            ProjectionInstallReceipt receipts, ProjectionInstallEvidence original, ProjectionReplayPlan plan,
            VerifiedProgress previous, CancellationToken stop)
        {
#endif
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
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                    reconstruction.ObserveWalTest("BEFORE", target, next, stop);
#endif
                    committing = true;
                    db.Execute("COMMIT");
                    transaction = false;
#if !UDDL_WIN_REGISTERED_WAL
                    LinuxDurableFiles.ConfirmWalParent(target.DatabasePath);
                    LinuxDurableFiles.ConfirmWalParent(paths.Wal);
#endif
                    var observed = Read(next);
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                    reconstruction.ObserveWalTest("AFTER", target, next, stop);
#endif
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
#if UDDL_WIN_REGISTERED_WAL
            try
            {
                RequireWal(live.Invoke(() =>
                {
                    _ = Read(confirmed);
                    db.Drain();
                    return db.Drained;
                }));
                disposed = true;
                live.Close(drained: true);
            }
            catch { failed = true; throw; }
#else
            _ = Read(confirmed);
            db.Drain();
            Dispose();
            LinuxDurableFiles.ConfirmWalParent(paths.Wal);
#endif
            RequireWal(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath, confirmed.ImageHash));
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
#if UDDL_WIN_REGISTERED_WAL
            live.Dispose();
#else
            db.Dispose();
            engine.Dispose();
#endif
        }
    }
#endif
}
#endif
