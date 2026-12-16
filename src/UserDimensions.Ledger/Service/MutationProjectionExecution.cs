using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedProjectionExecution(MutationDatabaseTarget Target, Guid Correlation,
    Guid ReplayId, Guid Generation, Guid Checkpoint);

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionExecutionWork(ProjectionReconstruction reconstruction, Guid replayId,
    ProjectionReconstruction.Attempt? attempt, ProjectionApplicationContext owner,
    MutationDatabaseTarget target, OwnedProjectionHistory history,
    LedgerInstance.InstanceConfiguration config, IReadOnlySet<string>? prior, ProjectionNativeImage engine,
    ProjectionInstallEvidence? appendEvidence = null, ProjectionStagingWriter.VerifiedProgress? appendProgress = null) : IDisposable
{
    internal sealed record Built(ProjectionReplayPlan Plan, ProjectionStagingWriter.Stage Stage)
    {
        private bool reservationStarted;

        internal void BeginReservation() => reservationStarted = true;

        internal void DiscardUnreserved()
        {
            if (reservationStarted) return;
            try
            {
                var parent = Path.GetDirectoryName(Plan.Target.DatabasePath)!;
                if (OperatingSystem.IsLinux()) LinuxDurableFiles.RemoveProjectionStage(parent, Stage.Path, Stage.ImageHash);
                else if (OperatingSystem.IsWindows())
                    MutationDisposableHost.RemoveUnreservedProjectionStage(parent, Stage.Path, Stage.ImageHash);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or LedgerException)
            {
                System.Diagnostics.Trace.TraceWarning("UDDL projector retained an unreserved stage after cleanup failed.");
            }
        }
    }
    internal ProjectionApplicationContext Owner { get; } = owner;
    internal Guid ReplayId { get; } = replayId;
    internal ProjectionReconstruction.Attempt? Attempt { get; } = attempt;
    internal ProjectionInstallEvidence? AppendEvidence { get; } = appendEvidence;
    internal ProjectionStagingWriter.VerifiedProgress? AppendProgress { get; } = appendProgress;
    internal ProjectionNativeImage Engine { get; } = engine;

#if UDDL_REPLAY_TEST
    internal Task WaitForTestRelease(ReplayTestHold hook, CancellationToken stop) =>
        reconstruction.HoldPreparedAttempt(hook, Attempt, Owner, stop);
#endif

    internal Built Build(CancellationToken stop)
    {
        var cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000;
        var plan = ProjectionReplayPlan.FromOwnedHistory(target, history, cutoff, stop,
            prior, AppendProgress?.Applied);
        var stagingRoot = Path.GetDirectoryName(target.DatabasePath)!;
        var stage = AppendEvidence is { } baseline
            ? ProjectionStagingWriter.StageAppend(stagingRoot, plan, baseline, Engine, stop)
            : reconstruction.BuildPrivateStage(Attempt!, Owner, stagingRoot, plan, stop, Engine);
        return new(plan, stage);
    }

    internal bool StillCurrent(IReadOnlyList<SignedBlock> observed, LedgerInstance.InstanceConfiguration observedConfig,
        ProjectionReplayPlan plan, long nowUtcMs)
        => observedConfig == config && ProjectionSchedule.MatchesFiniteCut(observed, plan, prior,
            checked(nowUtcMs - observedConfig.ProjectionDelaySeconds * 1000));

    public void Dispose() => Engine.Dispose();
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedProjectionExecution? RecoverProjection(MutationAuthenticatedCall call, Guid correlation,
        Guid replayId, ProjectionApplicationContext owner)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ExecuteProjection, correlation, replayId: replayId);
            if (call.Diagnostic is { } diagnostic && reconstruction.Observe().LastProgress is { } previous)
                diagnostic.ObserveCheckpoint(previous.Checkpoint, previous.Generation);
            _ = DatabaseBinding();
            var config = ledger.RefreshOwnedInstanceConfiguration();
            var journal = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            var latest = journal.ReadLatestForOwner();
            Errors.Require(latest?.ReplayId == replayId && latest.State is "pending" or "complete",
                "PROJECTION_CUT_CHANGED", 4, "The original projection work is no longer selected.");
            using var engine = ProjectionNativeImage.OpenInstalled(serviceRoot);
            var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, engine);
            if (receipts.ReadRecovery(replayId) is not { } recovery)
            {
                reconstruction.ReconcileUnreserved(replayId, () =>
                {
                    projectionReads.ReapExited();
                    using var fence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                    receipts.ConfirmUnreservedPredecessor();
                });
                return null;
            }
            var history = CaptureOwnedProjectionHistory();
            projectionReads.ReapExited();
            bool finishOriginal = reconstruction.ObserveAttempt()?.ReplayId == replayId;
            if (latest!.State == "complete" && !finishOriginal)
            {
                var (last, ready) = reconstruction.Observe();
                if (!recovery.PendingWitness && !recovery.CandidatePresent && ready && last?.Checkpoint == recovery.Evidence.Checkpoint)
                    return null;
                Errors.Require(reconstruction.CanRestoreAppend(owner), "REPLAY_IN_PROGRESS", 4,
                    "The original live application still controls this checkpoint.");
                Errors.Require(recovery.Evidence.Generation == latest.Generation, "PROJECTION_RECOVERY_REQUIRED", 4,
                    "The recovered ordinary checkpoint differs from the original generation.");
                using var drain = reconstruction.BeginDrain(recovering: true);
                using var fence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                EventDiagnostics.Phase("RECONCILING",replayId,recovery.Evidence.Generation);
                var restored = receipts.Reconcile(recovery, candidate =>
                    ProjectionSchedule.Observe(history, candidate, candidate.CutoffUtcMs, 0).Required != ProjectionSchedule.Work.Reconstruct &&
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000 >= candidate.CutoffUtcMs);
                restored ??= receipts.VerifyCommitted() ?? throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4,
                    "Ordinary checkpoint recovery requires the independently confirmed original image.");
                bool canonical = ProjectionSchedule.Observe(history, restored, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    config.ProjectionDelaySeconds).Required != ProjectionSchedule.Work.Reconstruct;
                EventDiagnostics.Checkpoint(restored,replayId);
                reconstruction.RestoreAppend(owner, restored, canonical);
                if (canonical) RefreshProjectionStat(history, restored);
                return new(databaseTarget, correlation, replayId, restored.Generation, restored.Checkpoint);
            }
            if (latest.State == "complete")
                Errors.Require(!recovery.PendingWitness && !recovery.CandidatePresent && recovery.Evidence.Generation == latest.Generation,
                    "PROJECTION_RECOVERY_REQUIRED", 4, "The terminal replay lacks its exact confirmed installation.");
            var attempt = reconstruction.Acquire(owner, replayId, recovery.Evidence.Generation);
            var nowCutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000;
            ProjectionStagingWriter.VerifiedProgress? progress;
            using (var writer = reconstruction.EnterWriter(attempt, owner))
            using (ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles))
            {
                EventDiagnostics.Phase("RECONCILING",replayId,recovery.Evidence.Generation);
                progress = receipts.Reconcile(recovery,
                    candidate => nowCutoff >= candidate.CutoffUtcMs && RemainsCanonical(candidate));
                if (progress is null)
                {
                    // Reconcile returned only after verifying the predecessor and
                    // durably abandoning the exact reservation.
                    writer.ConfirmAbandonedInstall();
                    return null;
                }
                EventDiagnostics.Checkpoint(progress,replayId);
                _ = journal.End(replayId, progress.Generation, progress.Applied.Count);
            }
            if (RemainsCanonical(progress))
            {
                RefreshProjectionStat(history, progress);
                reconstruction.CompleteVerified(attempt, owner, progress.Generation, progress.ImageHash, progress);
            }
            else
                reconstruction.KeepReconciledClosed(attempt, progress);
            return new(databaseTarget, correlation, replayId, progress.Generation, progress.Checkpoint);

            bool RemainsCanonical(ProjectionStagingWriter.VerifiedProgress candidate) =>
                ProjectionSchedule.Observe(history, candidate, nowCutoff, 0).Required != ProjectionSchedule.Work.Reconstruct;
        }
        finally { entered = false; }
    }

    internal ProjectionExecutionWork PrepareProjection(MutationAuthenticatedCall call, Guid correlation,
        Guid replayId, ProjectionApplicationContext owner)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ExecuteProjection, correlation, replayId: replayId);
            _ = DatabaseBinding();
            var config = ledger.RefreshOwnedInstanceConfiguration();
            var history = CaptureOwnedProjectionCohort();
            var journal = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            var latest = journal.ReadLatestForOwner();
            Errors.Require(latest?.ReplayId == replayId && latest.State is "pending" or "complete",
                "PROJECTION_CUT_CHANGED", 4, "The original projection work is no longer selected.");
            projectionReads.ReapExited();
            var engine = ProjectionNativeImage.OpenInstalled(serviceRoot);
            try
            {
                var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, engine);
                var confirmed = receipts.ReadConfirmedEvidence(); // A pending install cannot start a second stage.
                var progress = MutationLocation.ProjectionMissing(databaseTarget.DatabasePath) ? null : receipts.VerifyCommitted();
                if (progress is not null) call.Diagnostic?.ObserveCheckpoint(progress.Checkpoint, progress.Generation);
                if (latest!.State == "complete")
                {
                    var (observed, ready) = reconstruction.Observe();
                    Errors.Require(confirmed?.ReplayId == replayId && progress is not null && ready &&
                        observed?.Checkpoint == progress.Checkpoint && reconstruction.OwnsCheckpoint(owner) &&
                        ProjectionSchedule.Observe(history.Blocks, progress, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                            config.ProjectionDelaySeconds).Required == ProjectionSchedule.Work.Append,
                        "PROJECTION_CUT_CHANGED", 4, "Ordinary work needs the original open checkpoint and an eligible suffix.");
                    return new(reconstruction, replayId, null, owner, databaseTarget, history, config,
                        progress!.Applied.Values.ToHashSet(StringComparer.Ordinal), engine, confirmed, observed);
                }
                var attempt = reconstruction.Acquire(owner, replayId);
                Errors.Require(attempt.WhenDrained.IsCompletedSuccessfully, "REPLAY_IN_PROGRESS", 4,
                    "Existing projection users have not drained.");
                if (!attempt.StatPrepared)
                {
                    using var physicalFence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                    var started=EventDiagnostics.Prepare("REPLAY_STARTED",replay:replayId,generation:attempt.Generation);
                    journal.MarkStarted(replayId);
                    projectionStat.BeginReplay(replayId);
                    started?.Complete(new{
                        reason=EventDiagnostics.ReplayReason(latest.EffectiveReason),history_revision=(string?)null
                    });
                    EventDiagnostics.RequireHealthy();
                    attempt.StatPrepared = true;
                }
                return new(reconstruction, replayId, attempt, owner, databaseTarget, history, config,
                    progress?.Applied.Values.ToHashSet(StringComparer.Ordinal), engine);
            }
            catch { engine.Dispose(); throw; }
        }
        finally { entered = false; }
    }

    internal MutationRoutedProjectionExecution FinishProjection(MutationAuthenticatedCall call, Guid correlation,
        ProjectionExecutionWork work, ProjectionExecutionWork.Built built, CancellationToken stop)
    {
        Enter();
        try
        {
            var replayId = work.ReplayId;
            RequireCall(call, MutationCallOperation.ExecuteProjection, correlation, replayId: replayId);
            _ = DatabaseBinding();
            var config = ledger.RefreshOwnedInstanceConfiguration();
            var history = CaptureOwnedProjectionHistory();
            Errors.Require(work.StillCurrent(history, config, built.Plan, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()),
                "PROJECTION_CUT_CHANGED", 4,
                "Canonical history or configuration changed before installation; retain the original replay.");
            var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, work.Engine);
            var replay = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            ProjectionStagingWriter.VerifiedProgress installed;
            if (work.AppendEvidence is { } baseline)
            {
                var latest = replay.ReadLatestForOwner();
                Errors.Require(latest?.ReplayId == replayId && latest.State == "complete",
                    "PROJECTION_CUT_CHANGED", 4, "A new replay supersedes the ordinary checkpoint.");
                stop.ThrowIfCancellationRequested();
                projectionReads.ReapExited();
                using var drain = reconstruction.BeginDrain();
                using var fence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                installed = reconstruction.AdvanceVerified(work.Owner, work.AppendProgress!,
                    () => receipts.PublishAppend(baseline, built.Plan, built.Stage, built.BeginReservation),
                    CheckpointLogRecovery.For(databaseTarget,replayId,built.Stage));
            }
            else installed = reconstruction.InstallTrusted(work.Attempt!, work.Owner, built.Plan, built.Stage,
                work.Engine, receipts, replay, serviceFiles, built.BeginReservation, stop);
            var original = replay.Observe(replayId).Selected;
            Errors.Require(original?.Generation == installed.Generation && original.State == "complete",
                "PROJECTION_RECOVERY_REQUIRED", 4, "The final replay receipt differs from the exact installed generation.");
            RefreshProjectionStat(history, installed);
            return new(databaseTarget, correlation, replayId, installed.Generation, installed.Checkpoint);
        }
        finally { entered = false; }
    }

    internal bool FailUninstalledProjection(MutationAuthenticatedCall call, Guid correlation,
        ProjectionExecutionWork work, LedgerException failure)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ExecuteProjection, correlation, replayId: work.ReplayId);
            _ = DatabaseBinding();
            Errors.Require(work.Attempt is not null && ProjectionReplayEntry.CanRecordBuildFailure(failure),
                "PROJECTION_RECOVERY_REQUIRED", 4, "This outcome is not a verified pre-install replay failure.");
            var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, work.Engine);
            _ = receipts.ReadConfirmedEvidence(); // Reject any unfinished install.
            var replay = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            var failedPhase=EventDiagnostics.Prepare("REPLAY_PHASE_CHANGED",replay:work.ReplayId);
            var failedReplay=EventDiagnostics.Prepare("REPLAY_FAILED",replay:work.ReplayId);
            reconstruction.FailUninstalled(work.Attempt!, work.Owner, () =>
            {
                replay.RequirePending(work.ReplayId);
                _ = replay.End(work.ReplayId, null, failureCode: failure.Code,
                    nativeExtendedCode: (failure.Details as ProjectionSqliteFailure)?.ExtendedCode);
            });
            failedPhase?.Complete(EventDiagnostics.PhaseDetails("FAILED"));
            failedReplay?.Complete(new{error=EventDiagnostics.Error(failure),phase="REBUILDING"});
            EventDiagnostics.RequireHealthy();
            return true;
        }
        finally { entered = false; }
    }

    private void RefreshProjectionStat(IReadOnlyList<SignedBlock> history, ProjectionStagingWriter.VerifiedProgress progress)
    {
        try { projectionStat.Regenerate(history, progress); }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.TraceWarning("Projection STAT refresh deferred for replay generation {0}: {1}",
                progress.Generation, e is LedgerException ledgerError ? ledgerError.Code : e.GetType().Name);
        }
    }
}
