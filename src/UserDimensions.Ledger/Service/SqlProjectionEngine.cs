#if UDDL_WAL_TARGET_READER
using Progress = UserDimensions.Ledger.ProjectionStagingWriter.VerifiedProgress;

namespace UserDimensions.Ledger;

internal sealed partial class MutationService
{
    // The serialized Ledger owner supplies an authorized, ordered cut and
    // retains decisions about history, readiness and outstanding log debt.
    // This boundary receives neither an SQL request nor a signing credential.
    private interface ISqlProjectionEngine : IDisposable
    {
        bool HasWriter { get; }
#if UDDL_WIN_REGISTERED_WAL
        string ObjectsFor(Progress progress);
#endif
        Progress OpenVerified(ProjectionInstallEvidence? evidence, ProjectionNativeImage installed,
            ProjectionInstallEvidence? prior = null);
        Progress OpenPredecessor(ProjectionInstallEvidence confirmed, ProjectionInstallReceipt receipts,
            ProjectionNativeImage installed, out bool migration);
        Progress? PreparePredecessor(ProjectionInstallEvidence? confirmed, ProjectionInstallReceipt receipts,
            ProjectionNativeImage installed);
        Progress ApplyAppend(ProjectionApplicationContext owner, ProjectionInstallReceipt receipts,
            ProjectionInstallEvidence baseline, ProjectionExecutionWork.Built batch, Progress? previous,
            ProjectionNativeImage installed, CancellationToken stop);
        Progress InstallReplay(ProjectionReconstruction.Attempt attempt, ProjectionApplicationContext owner,
            ProjectionExecutionWork.Built batch, ProjectionNativeImage installed, ProjectionInstallReceipt receipts,
            ProjectionReplayJournal replay, CancellationToken stop);
        Progress? ReconcileReplay(ProjectionInstallReceipt.Recovery recovery, ProjectionInstallReceipt receipts,
            ProjectionNativeImage installed, Func<Progress, bool> stillCurrent);
    }

    // One instance per registered target. The private staging worker never
    // receives this object or the live SQLite connection.
    private sealed class RegisteredSqlEngine(MutationDatabaseTarget databaseTarget, string serviceRoot,
        DurableFiles serviceFiles, ProjectionReconstruction reconstruction) : ISqlProjectionEngine
    {
        private ProjectionStagingWriter.RegisteredWriter? registeredWriter;
#if UDDL_WIN_REGISTERED_WAL
        [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
        private static bool WriterPlatform => OperatingSystem.IsWindows();
#else
        [System.Runtime.Versioning.SupportedOSPlatformGuard("linux")]
        private static bool WriterPlatform => OperatingSystem.IsLinux();
#endif

        public bool HasWriter => registeredWriter is not null;
#if UDDL_WIN_REGISTERED_WAL
        public string ObjectsFor(Progress progress) => OperatingSystem.IsWindows() && registeredWriter is not null
            ? registeredWriter.ObjectsFor(progress) : throw WalUnavailable();
#endif

        public Progress OpenVerified(ProjectionInstallEvidence? evidence,
            ProjectionNativeImage installed, ProjectionInstallEvidence? prior = null)
        {
            if (!WriterPlatform || evidence is null || (prior is not null && registeredWriter is not null)) throw WalUnavailable();
            registeredWriter ??= new(databaseTarget, serviceRoot, evidence, installed.ModuleHash, prior);
            if (registeredWriter.ModuleHash != installed.ModuleHash) throw WalUnavailable();
            return registeredWriter.Check(prior is not null && registeredWriter.Current.Checkpoint == prior.Checkpoint
                ? prior : evidence);
        }

        private void RetireWal(ProjectionInstallEvidence? prior)
        {
            if (registeredWriter is null) return;
            if (!WriterPlatform || prior is null) throw WalUnavailable();
            registeredWriter.Retire(prior);
            registeredWriter = null;
        }

        // A closed predecessor has to verify under the original installation
        // witness before classification. No in-place legacy conversion.
        private bool LegacyClosed(ProjectionInstallEvidence confirmed, ProjectionInstallReceipt receipts)
        {
            string path = databaseTarget.DatabasePath;
            var paths = RegisteredImagePaths.Live(databaseTarget);
            if (registeredWriter is not null || confirmed.WalCommit ||
                Paths.ExistsOrRefuse(paths.Wal) || Paths.ExistsOrRefuse(paths.Shm)) return false;
            _ = receipts.VerifyCommitted() ?? throw WalUnavailable();
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Span<byte> header = stackalloc byte[20];
            file.ReadExactly(header);
            return header[18] == 1 && header[19] == 1;
        }

        public Progress? PreparePredecessor(ProjectionInstallEvidence? confirmed,
            ProjectionInstallReceipt receipts, ProjectionNativeImage installed)
        {
            if (registeredWriter is not null) return OpenVerified(confirmed, installed);
            if (MutationLocation.ProjectionMissing(databaseTarget.DatabasePath)) return null;
            if (confirmed is null) throw WalUnavailable();
            using var fence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles, requireExisting: true);
            return LegacyClosed(confirmed, receipts) ? receipts.VerifyCommitted() : OpenVerified(confirmed, installed);
        }

        public Progress OpenPredecessor(ProjectionInstallEvidence confirmed, ProjectionInstallReceipt receipts,
            ProjectionNativeImage installed, out bool migration)
        {
            migration = LegacyClosed(confirmed, receipts);
            return migration ? receipts.VerifyCommitted()! : OpenVerified(confirmed, installed);
        }

        public Progress ApplyAppend(ProjectionApplicationContext owner, ProjectionInstallReceipt receipts,
            ProjectionInstallEvidence baseline, ProjectionExecutionWork.Built batch, Progress? previous,
            ProjectionNativeImage installed, CancellationToken stop)
        {
            if (!WriterPlatform || registeredWriter is null || batch.Replacement is not null ||
                previous is null || registeredWriter.ModuleHash != installed.ModuleHash)
                throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "No exact live writer for the eligible cut.");
            return registeredWriter.Append(reconstruction, owner, receipts, baseline, batch.Plan, previous, stop);
        }

        public Progress InstallReplay(ProjectionReconstruction.Attempt attempt, ProjectionApplicationContext owner,
            ProjectionExecutionWork.Built batch, ProjectionNativeImage installed, ProjectionInstallReceipt receipts,
            ProjectionReplayJournal replay, CancellationToken stop)
        {
            // InstallTrusted calls retirement only after drain and under the
            // physical fence. Reopen verifies the installed receipt before activation.
            return reconstruction.InstallTrusted(attempt, owner, batch.Plan, batch.Stage, installed, receipts, replay,
                serviceFiles, batch.BeginReservation, stop, RetireWal,
                () => OpenVerified(receipts.ReadConfirmedEvidence(), installed));
        }

        public Progress? ReconcileReplay(ProjectionInstallReceipt.Recovery recovery, ProjectionInstallReceipt receipts,
            ProjectionNativeImage installed, Func<Progress, bool> stillCurrent)
        {
            var progress = receipts.Reconcile(recovery, stillCurrent);
            return progress is null ? null : OpenVerified(receipts.ReadConfirmedEvidence(), installed);
        }

        public void Dispose()
        {
            if (WriterPlatform) registeredWriter?.Dispose();
        }
    }
}
#endif
