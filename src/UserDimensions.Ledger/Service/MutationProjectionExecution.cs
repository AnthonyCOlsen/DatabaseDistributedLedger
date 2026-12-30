using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedProjectionExecution(MutationDatabaseTarget Target, Guid Correlation,
    Guid ReplayId, Guid Generation, Guid Checkpoint);

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class ProjectionExecutionWork(ProjectionReconstruction reconstruction, Guid replayId,
    ProjectionReconstruction.Attempt? attempt, ProjectionApplicationContext owner,
    MutationDatabaseTarget target, OwnedProjectionHistory history,
    LedgerInstance.InstanceConfiguration config, IReadOnlySet<string>? prior, ProjectionNativeImage engine,
    ProjectionInstallEvidence? appendEvidence = null, ProjectionStagingWriter.VerifiedProgress? appendProgress = null) : IDisposable
{
#if UDDL_WAL_TARGET_READER
    internal sealed record Built(ProjectionReplayPlan Plan, ProjectionStagingWriter.Stage? Replacement)
#else
    internal sealed record Built(ProjectionReplayPlan Plan, ProjectionStagingWriter.Stage Stage)
#endif
    {
#if UDDL_WAL_TARGET_READER
        internal ProjectionStagingWriter.Stage Stage => Replacement ??
            throw new LedgerException("PROJECTION_CUT_CHANGED", 4, "WAL append has no file to install.");
#endif
        private bool reservationStarted;

        internal void BeginReservation() => reservationStarted = true;

        internal void DiscardUnreserved()
        {
#if UDDL_WAL_TARGET_READER
            if (Replacement is null) return;
#endif
            if (reservationStarted) return;
            try
            {
                var parent = ProjectionStagingWriter.StageDirectory(Plan.Target);
                ProjectionStagingWriter.RequireNoSidecars(Stage.Path);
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

#if UDDL_WAL_PILOT
    internal ProjectionStagingWriter.VerifiedProgress? WalBase { get; init; }

    internal Built BuildReplacement(OwnedProjectionHistory active, long now, CancellationToken stop, bool refresh = false)
    {
        var baseline = WalBase!;
        var cutoff = checked(now - config.ProjectionDelaySeconds * 1000);
        Errors.Require(cutoff >= baseline.CutoffUtcMs, "PROJECTION_CUT_CHANGED", 4,
            "The WAL eligibility horizon moved backwards.");
        // Preserve exactly the prior event and time cut for the equivalence case.
        if (ProjectionReplayPlan.HistoryFingerprint(active.Blocks) == baseline.HistoryDigest)
            cutoff = baseline.CutoffUtcMs;
        var cut = ProjectionReplayPlan.FromOwnedHistory(target, active, cutoff, stop, prior, null);
        var root = Path.GetDirectoryName(target.DatabasePath)!;
        return new(cut, reconstruction.BuildPrivateStage(Attempt!, Owner, root, cut, stop, Engine,
            refresh ? ProjectionStagingWriter.PilotWriter.PrivateRefresh : ProjectionStagingWriter.PilotWriter.PrivateB));
    }
#endif

    internal Built Build(CancellationToken stop)
    {
#if UDDL_WAL_PILOT
        if (WalBase is not null)
            return BuildReplacement(history, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), stop);
#endif
        var plan = PlanForBuild(stop);
        var stagingRoot = Path.GetDirectoryName(target.DatabasePath)!;
#if UDDL_WAL_TARGET_READER
        if (AppendEvidence is not null) return new(plan, null);
#if UDDL_WIN_REGISTERED_WAL
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var closed = CheckStageMain(plan, stop);
        Errors.Require(closed.Replay == ReplayId && closed.Generation == Attempt!.Generation &&
            ProjectionImageInstaller.MatchesClosedImage(closed.Issued.Path, closed.ImageHash),
            "PROJECTION_STAGE_INVALID", 4, "The verified Windows stage no longer matches its attempt.");
        var stage = new ProjectionStagingWriter.Stage(closed.Issued.Path, closed.Generation,
            closed.Checkpoint, closed.ImageHash, closed.MapHash, closed.ProgressHash);
        _ = ProjectionStagingWriter.VerifyImage(stage.Path, stage, target, Engine);
#else
        var stage = reconstruction.BuildPrivateStage(Attempt!, Owner, stagingRoot, plan, stop, Engine);
#endif
#else
        var stage = AppendEvidence is { } baseline
            ? ProjectionStagingWriter.StageAppend(stagingRoot, plan, baseline, Engine, stop)
            : reconstruction.BuildPrivateStage(Attempt!, Owner, stagingRoot, plan, stop, Engine);
#endif
        return new(plan, stage);
    }

    private ProjectionReplayPlan PlanForBuild(CancellationToken stop)
    {
        var cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000;
        return ProjectionReplayPlan.FromOwnedHistory(target, history, cutoff, stop,
            prior, AppendProgress?.Applied);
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
#if UDDL_WAL_PILOT
            if (pilotWriter is { } pilot)
            {
                if (latest!.State == "pending")
                {
                    Errors.Require(!latest.Automatic && pilot.CanReplace &&
                        receipts.ReadConfirmedEvidence()?.Generation == pilot.Current.Generation &&
                        receipts.ReadRecovery(replayId) is null &&
                        reconstruction.Observe().LastProgress?.Checkpoint == pilot.Current.Checkpoint,
                        "PROJECTION_RECOVERY_REQUIRED", 4, "An uncertain pilot installation must remain fenced.");
                    return null;
                }
                // A consumed pilot never restores the old closed seed as current.
                var (pinned, admitted) = reconstruction.Observe();
                var proof = receipts.ReadConfirmedEvidence();
                Errors.Require(latest!.State == "complete" && admitted && pinned is not null &&
                    proof?.Checkpoint == pinned.Checkpoint && proof.ReplayId == replayId &&
                    reconstruction.OwnsCheckpoint(owner) && pilot.Matches(pinned),
                    "PROJECTION_RECOVERY_REQUIRED", 4, "Pilot cannot recover or reuse a consumed checkpoint.");
                return null;
            }
#endif
#if UDDL_WAL_PILOT
            if (PilotTrace.Restart)
                Errors.Require(latest is { State: "pending", Automatic: false } &&
                    receipts.ReadRecovery(replayId) is { PendingWitness: true, CandidatePresent: true },
                    "PROJECTION_RECOVERY_REQUIRED", 4, "Expected one witnessed interrupted replacement.");
#endif
            var installation = receipts.ReadRecovery(replayId);
#if UDDL_WAL_TARGET_READER
            var permit = call.Diagnostic?.Pilot;
            if (permit is not null)
                PilotCheckpoint.Require(permit.Operation == MutationCallOperation.ExecuteProjection &&
                    permit.Owner == call.Diagnostic!.Writer.Replacement(call.Diagnostic.Correlation) &&
                    permit.Owner.MatchesEntry(latest) && owner.Connected &&
                    installation is { PendingWitness:true, CandidatePresent:true } &&
                    installation.Evidence == permit.Owner.Evidence && !reconstruction.Observe().Ready);
#endif
            if (installation is not { } recovery)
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
#if UDDL_WIN_REGISTERED_WAL
                // Rebinding a lost application to the exact still-open, confirmed writer
                // changes no file or SQLite transaction. Never open a new writer here.
                bool reattach = !recovery.PendingWitness && !recovery.CandidatePresent && permit is null &&
                    last is not null && recovery.Evidence.ReplayId == replayId &&
                    last.WalSnapshot?.Confirms(databaseTarget, last, recovery.Evidence) == true &&
                    reconstruction.DetachedWalOwner(owner, last) && sqlEngine.HasWriter &&
                    receipts.ReadConfirmedEvidence() == recovery.Evidence &&
                    CheckWalDebt(recovery.Evidence, owner, pending: false) is null &&
                    ProjectionSchedule.Observe(history, last, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        config.ProjectionDelaySeconds).Required != ProjectionSchedule.Work.Reconstruct &&
                    ReferenceEquals(sqlEngine.OpenVerified(recovery.Evidence, engine), last);
#else
                const bool reattach = false;
#endif
                using var drain = reconstruction.BeginDrain(recovering: true);
                using var fence = reattach ? null : ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                EventDiagnostics.Phase("RECONCILING",replayId,recovery.Evidence.Generation);
#if UDDL_WAL_TARGET_READER
                var restored = RecoverWal(recovery, receipts, engine, owner, candidate =>
                    ProjectionSchedule.Observe(history, candidate, candidate.CutoffUtcMs, 0).Required != ProjectionSchedule.Work.Reconstruct &&
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000 >= candidate.CutoffUtcMs);
#else
                var restored = receipts.Reconcile(recovery, candidate =>
                    ProjectionSchedule.Observe(history, candidate, candidate.CutoffUtcMs, 0).Required != ProjectionSchedule.Work.Reconstruct &&
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - config.ProjectionDelaySeconds * 1000 >= candidate.CutoffUtcMs);
                restored ??= receipts.VerifyCommitted() ?? throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4,
                    "Ordinary checkpoint recovery requires the independently confirmed original image.");
#endif
                bool canonical = ProjectionSchedule.Observe(history, restored, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    config.ProjectionDelaySeconds).Required != ProjectionSchedule.Work.Reconstruct;
#if UDDL_WAL_TARGET_READER
                ConfirmWalCheckpoint(receipts, restored, owner);
#else
                EventDiagnostics.Checkpoint(restored,replayId);
#endif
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
#if UDDL_WAL_PILOT
                PilotCheckpoint? pending = null;
                if (PilotTrace.Restart)
                {
                    EventDiagnostics.RequireHealthy();
                    pending = call.Diagnostic?.Writer.PilotPending;
                    PilotCheckpoint.Require(pending is not null && pending == call.Diagnostic?.Pilot?.Owner &&
                        pending.Evidence == recovery.Evidence && recovery.PendingWitness && recovery.CandidatePresent &&
                        owner.Connected && !reconstruction.Observe().Ready);
                }
                var stoppedCut = PilotTrace.Restart
                    ? ProjectionStagingWriter.PilotWriter.CheckInterrupted(databaseTarget, serviceRoot,
                        recovery.Evidence, engine, history, nowCutoff) : null;
#endif
#if UDDL_WAL_TARGET_READER
                if (!recovery.PendingWitness && !recovery.CandidatePresent)
                    progress = sqlEngine.OpenVerified(recovery.Evidence, engine);
                else
                {
                    var original = CheckWalDebt(recovery.Evidence, owner, pending: true);
                    if (permit is not null) PilotCheckpoint.Require(original == permit.Owner.Ticket);
                    progress = sqlEngine.ReconcileReplay(recovery, receipts, engine,
                        candidate => nowCutoff >= candidate.CutoffUtcMs && RemainsCanonical(candidate));
                }
#else
                progress = receipts.Reconcile(recovery,
                    candidate => nowCutoff >= candidate.CutoffUtcMs && RemainsCanonical(candidate));
#endif
#if UDDL_WAL_PILOT
                if (stoppedCut is not null)
                {
                    Errors.Require(progress is not null && RemainsCanonical(progress) &&
                        ExactPilotCut(CaptureOwnedProjectionHistory(), stoppedCut),
                        "PROJECTION_RECOVERY_REQUIRED", 4, "The recovered cut changed.");
                    var recoveryLog = call.Diagnostic!;
                    recoveryLog.RequireHealthy();
                    var confirmed = receipts.ReadConfirmedEvidence();
                    var detail = ((CheckpointLogRecovery)pending!.Ticket.Recovery!).VerifiedDetail(confirmed,progress);
                    PilotCheckpoint.Require(detail is not null && owner.Connected);
                    pending.BeginSettlement(recoveryLog.Pilot,confirmed);
                    var replacement = ProjectionStagingWriter.PilotWriter.RestoreStopped(databaseTarget,
                        serviceRoot, serviceFiles, progress!, recovery.Evidence, stoppedCut);
                    try
                    {
                        recoveryLog.RequireHealthy();
                        recoveryLog.Writer.Establish(pending.Ticket,detail!,recoveryLog.Root);
                        recoveryLog.RequireHealthy();
                        PilotCheckpoint.Require(recoveryLog.Writer.Outstanding(databaseTarget).Length == 0 && owner.Connected);
                        recoveryLog.ObserveCheckpoint(progress!.Checkpoint,progress.Generation);
                        PilotTrace.Phase($"settled record={pending.Ticket.Record:D} writer={pending.Ticket.Writer:D} checkpoint={progress.Checkpoint:D}");
                        pilotWriter = replacement;
                    }
                    catch { replacement.Dispose(); throw; }
                }
#endif
#if UDDL_WAL_TARGET_READER
                // A recovery-only call cannot fall through to building another image.
                if (permit is not null)
                {
                    EventDiagnostics.RequireHealthy();
                    PilotCheckpoint.Require(progress is not null && owner.Connected &&
                        nowCutoff >= progress.CutoffUtcMs && RemainsCanonical(progress));
                    permit.Owner.BeginSettlement(permit, receipts.ReadConfirmedEvidence());
                }
#endif
                if (progress is null)
                {
                    // Reconcile returned only after verifying the predecessor and
                    // durably abandoning the exact reservation.
                    writer.ConfirmAbandonedInstall();
                    return null;
                }
#if UDDL_WAL_PILOT
                if (pending is null)
                    EventDiagnostics.Checkpoint(progress,replayId);
#elif UDDL_WAL_TARGET_READER
                ConfirmWalCheckpoint(receipts, progress, owner);
#else
                EventDiagnostics.Checkpoint(progress,replayId);
#endif
                _ = journal.End(replayId, progress.Generation, progress.Applied.Count);
#if UDDL_WAL_PILOT
                if (pending is not null)
                {
                    EventDiagnostics.RequireHealthy();
                    PilotCheckpoint.Require(owner.Connected && RemainsCanonical(progress));
                }
#endif
            }
            if (RemainsCanonical(progress))
            {
                RefreshProjectionStat(history, progress);
                reconstruction.CompleteVerified(attempt, owner, progress.Generation, progress.ImageHash, progress);
#if UDDL_WAL_TARGET_READER
                reconstruction.PublishWalPosition();
#endif
#if UDDL_WAL_PILOT
                if (PilotTrace.Restart)
                {
                    reconstruction.PublishPilot(owner, progress, seed: true);
                    call.Diagnostic!.Writer.PilotPending = null;
                }
#endif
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
#if UDDL_WAL_TARGET_READER
                var progress = sqlEngine.PreparePredecessor(confirmed, receipts, engine);
#else
                var progress = MutationLocation.ProjectionMissing(databaseTarget.DatabasePath) ? null : receipts.VerifyCommitted();
#endif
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
#if UDDL_WAL_PILOT
                if (pilotWriter is { } retiring)
                {
                    Errors.Require(retiring.CanReplace && progress?.Generation == retiring.Current.Generation &&
                        reconstruction.Observe().LastProgress?.Checkpoint == retiring.Current.Checkpoint,
                        "PROJECTION_RECOVERY_REQUIRED", 4, "The original WAL witness is unavailable.");
                    return new(reconstruction, replayId, attempt, owner, databaseTarget, history, config,
                        retiring.Current.Applied.Values.ToHashSet(StringComparer.Ordinal), engine)
                        { WalBase = retiring.Current };
                }
#endif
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
#if UDDL_WAL_PILOT
        ProjectionExecutionWork.Built? refreshed = null;
#endif
        try
        {
            var replayId = work.ReplayId;
            RequireCall(call, MutationCallOperation.ExecuteProjection, correlation, replayId: replayId);
            _ = DatabaseBinding();
            var config = ledger.RefreshOwnedInstanceConfiguration();
            var history = CaptureOwnedProjectionHistory();
#if UDDL_WAL_PILOT
            if (work.WalBase is { } prior)
            {
                Errors.Require(pilotWriter is { CanReplace: true } current && current.Current == prior &&
                    work.Attempt is not null && work.AppendEvidence is null, "PROJECTION_CUT_CHANGED", 4,
                    "The WAL generation changed before replacement.");
                // No signed submission or publication is repeated. Rebuild private B
                // once inside the serialized owner turn if a suffix arrived during staging.
                if (ProjectionReplayPlan.HistoryFingerprint(history) != built.Plan.HistoryDigest)
                {
                    refreshed = work.BuildReplacement(new(databaseTarget, history),
                        DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), stop, refresh: true);
                    built = refreshed;
                    history = CaptureOwnedProjectionHistory();
                }
                Errors.Require(ExactPilotCut(history, built.Plan), "PROJECTION_CUT_CHANGED", 4,
                    "The rebuilt WAL image does not cover the entire eligible inventory.");
            }
#endif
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
#if UDDL_WAL_TARGET_READER
                installed = sqlEngine.ApplyAppend(work.Owner, receipts, baseline, built, work.AppendProgress,
                    work.Engine, stop);
#elif UDDL_WAL_PILOT
                // A single-target pilot owns a separate WAL; it never swaps the closed image.
                var writer = pilotWriter ?? throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Missing pilot writer.");
                Errors.Require(work.AppendProgress!.Checkpoint == writer.Current.Checkpoint &&
                    writer.Matches(work.AppendProgress), "PROJECTION_CUT_CHANGED", 4, "Pilot predecessor changed.");
                installed = reconstruction.AdvanceVerified(work.Owner, work.AppendProgress,
                    () => writer.Advance(built, stop), CheckpointLogRecovery.For(databaseTarget,replayId,built.Stage));
#else
                using var drain = reconstruction.BeginDrain();
                using var fence = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
                installed = reconstruction.AdvanceVerified(work.Owner, work.AppendProgress!,
                    () => receipts.PublishAppend(baseline, built.Plan, built.Stage, built.BeginReservation),
                    CheckpointLogRecovery.For(databaseTarget,replayId,built.Stage));
#endif
            }
#if UDDL_WAL_PILOT
            else if (work.WalBase is not null)
            {
                var retiring = pilotWriter!;
                installed = reconstruction.InstallTrusted(work.Attempt!, work.Owner, built.Plan, built.Stage,
                    work.Engine, receipts, replay, serviceFiles, built.BeginReservation, stop,
                    retiring, verified => pilotWriter = retiring.OpenReplacement(serviceRoot, verified));
            }
#endif
#if UDDL_WAL_TARGET_READER
            else installed = sqlEngine.InstallReplay(work.Attempt!, work.Owner, built, work.Engine, receipts, replay, stop);
#else
            else installed = reconstruction.InstallTrusted(work.Attempt!, work.Owner, built.Plan, built.Stage,
                work.Engine, receipts, replay, serviceFiles, built.BeginReservation, stop);
#endif
            var original = replay.Observe(replayId).Selected;
            Errors.Require(original?.Generation == installed.Generation && original.State == "complete",
                "PROJECTION_RECOVERY_REQUIRED", 4, "The final replay receipt differs from the exact installed generation.");
#if UDDL_WAL_PILOT
            if (work.AppendEvidence is null && work.WalBase is null)
            {
                Errors.Require(pilotWriter is null, "PROJECTION_RECOVERY_REQUIRED", 4, "Bootstrap cannot overwrite a pilot generation.");
                pilotWriter = new ProjectionStagingWriter.PilotWriter(databaseTarget, serviceRoot, serviceFiles, installed);
            }
            if (work.WalBase is not null)
            {
                history = CaptureOwnedProjectionHistory();
                Errors.Require(ExactPilotCut(history, built.Plan) && pilotWriter is { } activeWriter &&
                    activeWriter.Matches(installed) && work.StillCurrent(history,
                        ledger.RefreshOwnedInstanceConfiguration(), built.Plan, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()),
                    "PROJECTION_RECOVERY_REQUIRED", 4, "Post-install eligibility or WAL identity changed.");
            }
#endif
            RefreshProjectionStat(history, installed);
#if UDDL_WAL_TARGET_READER
            reconstruction.PublishWalPosition();
#elif UDDL_WAL_PILOT
            reconstruction.PublishPilot(work.Owner, installed, work.AppendEvidence is null);
#endif
            return new(databaseTarget, correlation, replayId, installed.Generation, installed.Checkpoint);
        }
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        catch
        {
            reconstruction.Push.Change(default);
#if UDDL_WAL_PILOT
            if (work.WalBase is not null) reconstruction.RequireReconciliation();
#endif
            throw;
        }
#endif
#if UDDL_WAL_PILOT
        finally { entered = false; refreshed?.DiscardUnreserved(); }
#else
        finally { entered = false; }
#endif
    }

#if UDDL_WAL_PILOT
    internal static bool ExactPilotCut(IReadOnlyList<SignedBlock> history, ProjectionReplayPlan plan) =>
        plan.PendingByAge == 0 && ProjectionReplayPlan.HistoryFingerprint(history) == plan.HistoryDigest &&
        history.Where(block => block.Event is { Kind: < 0x20 }).Select(block => (block.Id, block.Hash))
            .SequenceEqual(plan.OrderedOriginals());
#endif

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
