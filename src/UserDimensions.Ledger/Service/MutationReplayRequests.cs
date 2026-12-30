using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedReplay(MutationDatabaseTarget Target, Guid Correlation,
    ProjectionReplayEntry Replay, string? Disposition, bool? RequestDurable);
internal sealed record MutationRoutedProjectionClaim(MutationDatabaseTarget Target, Guid Correlation,
    Guid ReplayId, Guid Generation, bool Drained);
internal sealed record MutationRoutedProjectionWork(MutationDatabaseTarget Target, Guid Correlation, Guid? ReplayId);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    private readonly ProjectionEventLog projectionEventLog=new();
    internal MutationRoutedProjectionWork DiscoverProjectionWork(MutationAuthenticatedCall call, Guid correlation,
        ProjectionApplicationContext context, Action<Task> markDiscovery)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.DiscoverProjectionWork, correlation);
            _ = DatabaseBinding();
            markDiscovery(projectionAdvisory.ObserveNext());
            var config = ledger.RefreshOwnedInstanceConfiguration();
            projectionEventLog.Begin(config.ProjectionDelaySeconds,context);
            var journal = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            var latest = journal.ReadLatestForOwner();
#if UDDL_WAL_PILOT
            if (PilotTrace.Restart && pilotWriter is null)
                Errors.Require(latest is { State: "pending", Automatic: false } &&
                    ProjectionInstallReceipt.Unfinished(serviceRoot, databaseTarget, checkpoints),
                    "PROJECTION_RECOVERY_REQUIRED", 4, "Missing interrupted manual replay.");
#endif
            if (latest?.State == "pending")
            {
                projectionEventLog.Blocked(new LedgerException("REPLAY_IN_PROGRESS",4,"Replay has priority over a new eligibility cut."));
                if (reconstruction.ObserveAttempt() is null) reconstruction.FenceForReplay();
                return new(databaseTarget, correlation, latest.ReplayId);
            }
            if (latest?.State == "failed")
            {
                projectionEventLog.Blocked(new LedgerException("REPLAY_FAILED",4,"Recorded replay failure requires reconciliation."));
                reconstruction.ReconcileFailedReplay(latest);
                return new(databaseTarget, correlation, null);
            }
            if (latest?.State == "complete" && (reconstruction.ObserveAttempt()?.ReplayId == latest.ReplayId ||
                ProjectionInstallReceipt.Unfinished(serviceRoot, databaseTarget, checkpoints)))
            {
                projectionEventLog.Blocked(new LedgerException("PROJECTION_RECOVERY_REQUIRED",4,"Installation reconciliation precedes a new cut."));
                return new(databaseTarget, correlation, latest.ReplayId);
            }

            var active = CaptureOwnedProjectionHistory();
            var (previous, ready) = reconstruction.Observe();
            projectionEventLog.Evaluated(active,previous,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),config.ProjectionDelaySeconds);
#if UDDL_WAL_TARGET_READER
            var evaluatedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long delay = config.ProjectionDelaySeconds * 1000L;
#if UDDL_WIN_REGISTERED_WAL
            projectionAdvisory.ObservedDelayMs = delay;
#endif
            foreach (var block in active)
            {
                if (block.Event is not { Kind: < 0x20 } || block.Timestamp <= evaluatedAt - delay ||
                    previous?.Applied.GetValueOrDefault(block.Id) == block.Hash) continue;
                if (block.Timestamp <= long.MaxValue - delay)
                    projectionAdvisory.Schedule(block.Timestamp + delay);
                break; // authenticated, canonical order
            }
#endif
            string? reason;
            if (MutationLocation.ObserveRequiredProjectionMissing(databaseTarget.DatabasePath))
            {
                using var installed = ProjectionNativeImage.OpenInstalled(serviceRoot);
                reason = "missing_database";
            }
            else if (previous is { } observed)
            {
                var required = ProjectionSchedule.Observe(active, observed,
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), config.ProjectionDelaySeconds).Required;
                if (latest?.State == "complete" && latest.Generation == observed.Generation &&
                    (required == ProjectionSchedule.Work.Append || (!ready && required == ProjectionSchedule.Work.None)))
                    return new(databaseTarget, correlation, latest.ReplayId);
                reason = required == ProjectionSchedule.Work.Reconstruct ? "history_change" : !ready ? "recovery" : null;
            }
            else
            {
                using var installed = ProjectionNativeImage.OpenInstalled(serviceRoot);
                var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, installed);
                var evidence = receipts.ReadConfirmedEvidence();
                Errors.Require(evidence is not null && latest?.ReplayId == evidence.ReplayId &&
                    latest.Generation == evidence.Generation && latest.State == "complete",
                    "PROJECTION_RECOVERY_REQUIRED", 4,
                    "The existing image lacks the exact original terminal replay and independently confirmed installation receipt.");
                using var originalReaders = ProjectionReadFence.AcquireWriter(databaseTarget, serviceFiles);
#if UDDL_WAL_TARGET_READER
                var recovered = sqlEngine.OpenPredecessor(evidence!, receipts, installed, out bool migration);
                if (!migration) ConfirmWalCheckpoint(receipts, recovered, context);
#else
                var recovered = receipts.VerifyCommitted()!;
#endif
                var required = ProjectionSchedule.Observe(active, recovered, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    config.ProjectionDelaySeconds).Required;
                if (required != ProjectionSchedule.Work.Reconstruct
#if UDDL_WAL_TARGET_READER
                    && !migration
#endif
                    )
                {
                    RefreshProjectionStat(active, recovered);
                    reconstruction.RestoreVerified(context, recovered);
#if UDDL_WAL_TARGET_READER
                    reconstruction.PublishWalPosition();
                    if (required == ProjectionSchedule.Work.Append) projectionAdvisory.Signal();
#endif
                    return new(databaseTarget, correlation, null);
                }
#if UDDL_WAL_TARGET_READER
                reason = migration ? "recovery" : "history_change";
#else
                reason = "history_change";
#endif
            }
            if (reason is null)
            {
#if UDDL_WAL_TARGET_READER
                reconstruction.PublishWalPosition();
#endif
                return new(databaseTarget, correlation, null);
            }
            var (entry, _) = AdmitAndFenceReplay(journal, Guid.NewGuid(), automatic: true, reason);
            projectionReads.ReapExited();
            _ = reconstruction.Acquire(context, entry.ReplayId);
            return new(databaseTarget, correlation, entry.ReplayId);
        }
        catch(Exception error){projectionEventLog.Blocked(error);throw;}
        finally { entered = false; }
    }

    internal MutationRoutedProjectionClaim ClaimProjection(MutationAuthenticatedCall call, Guid correlation,
        Guid replayId, ProjectionApplicationContext context)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ClaimProjection, correlation, replayId: replayId);
            _ = DatabaseBinding();
            RequireHistoryFacts();
            ledger.EnsureConfig();
            using var verifiedEngine = ProjectionNativeImage.OpenInstalled(serviceRoot);
            var journal = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            var latest = journal.ReadLatestForOwner();
            Errors.Require(latest?.ReplayId == replayId, "PROJECTION_CUT_CHANGED", 4,
                "New authenticated work superseded the previously discovered checkpoint.");
            projectionReads.ReapDetachedReaders(databaseTarget, serviceFiles);
            MutationRoutedProjectionClaim Claim(Guid generation, bool drained)
            {
#if UDDL_WAL_TARGET_READER
                // Revisit an outstanding drain on the Ledger maintenance turn.
                // Elapsed time is never evidence of actual handle closure.
                if (!drained) projectionAdvisory.Schedule(0);
#endif
                return new(databaseTarget, correlation, replayId, generation, drained);
            }
            if (latest?.ReplayId == replayId && latest.State == "complete")
            {
                if (reconstruction.ObserveAttempt()?.ReplayId == replayId)
                {
                    var retained = reconstruction.Acquire(context, replayId, latest.Generation);
                    return Claim(retained.Generation, retained.WhenDrained.IsCompletedSuccessfully);
                }
                var (_, ready) = reconstruction.Observe();
                return Claim(latest.Generation!.Value,
#if UDDL_WAL_TARGET_READER
                    (ready ? reconstruction.WalAppendAvailable : reconstruction.AppendReadersDrained) &&
#else
                    reconstruction.AppendReadersDrained &&
#endif
                    (ready ? reconstruction.OwnsCheckpoint(context) : reconstruction.CanRestoreAppend(context)));
            }
            journal.RequirePending(replayId);
            var receipts = new ProjectionInstallReceipt(serviceRoot, databaseTarget, checkpoints, serviceFiles, verifiedEngine);
            var attempt = reconstruction.Acquire(context, replayId, receipts.ReadRecovery(replayId)?.Evidence.Generation);
            // This is a reservation and drain observation. A separate verified
            // writer boundary is still required before any official effect.
            return Claim(attempt.Generation, attempt.WhenDrained.IsCompletedSuccessfully);
        }
        finally { entered = false; }
    }

    internal MutationRoutedReplay Replay(MutationAuthenticatedCall call, MutationCallOperation operation,
        Guid correlation, Guid replayId)
    {
        Enter();
        try
        {
            RequireCall(call, operation, correlation, replayId: replayId);
            _ = DatabaseBinding();
            var journal = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles);
            Errors.Require(operation == MutationCallOperation.RequestReplay, "INVALID_ARGUMENT", 2,
                "Replay admission requires the request operation.");
            RequireHistoryFacts();
            ledger.EnsureConfig();
            var (entry, existing) = AdmitAndFenceReplay(journal, replayId, automatic: false, requireNewAdmission: latest =>
            {
                if (latest?.State == "failed") reconstruction.ReconcileFailedReplay(latest);
                Errors.Require(reconstruction.ObserveAttempt() is null, "REPLAY_IN_PROGRESS", 4,
                    "The previous replay still needs activation or failure recovery.");
                if (latest?.State == "complete")
                    Errors.Require(!ProjectionInstallReceipt.Unfinished(serviceRoot, databaseTarget, checkpoints),
                        "REPLAY_IN_PROGRESS", 4, "An interrupted ordinary checkpoint needs recovery first.");
            });
            return new(databaseTarget, correlation, entry, existing ? "existing" : "admitted", true);
        }
        finally { entered = false; }
    }

    private (ProjectionReplayEntry Entry, bool Existing) AdmitAndFenceReplay(ProjectionReplayJournal journal,
        Guid replayId, bool automatic, string? reason = null, Action<ProjectionReplayEntry?>? requireNewAdmission = null)
    {
#if UDDL_WAL_PILOT
        // One bootstrap, then a manual rebuild of the confirmed WAL cut only.
        var latestPilot = journal.ReadLatestForOwner();
        bool bootstrap = automatic && reason == "missing_database" && pilotWriter is null && latestPilot is null;
        bool replace = !automatic && pilotWriter is { CanReplace: true } activePilot &&
            latestPilot?.State == "complete" && latestPilot.Generation == activePilot.Current.Generation &&
            reconstruction.Observe() is { Ready: true, LastProgress: { } installed } &&
            installed.Checkpoint == activePilot.Current.Checkpoint;
        if (!bootstrap && !replace)
        {
            reconstruction.RequireReconciliation(revalidateReaders: true);
            throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "No verified pilot predecessor for replay.");
        }
#endif
        (ProjectionReplayEntry Entry, bool Existing) admitted;
        EventDiagnosticObligation? requested=null,awaiting=null;
        try { admitted = journal.Admit(replayId, automatic, reason, requireNewAdmission, selected=>{
            var diagnostic = EventDiagnostics.Current;
            if (diagnostic is null) return;
            // A surviving automatic-admission proposal may supply the original
            // replay UUID. Bind the actual selected entry before its publication.
            var proof = new ReplayLogRecovery(2,MutationCallBinding.TargetDigest(databaseTarget),
                selected.Automatic,selected.Reason,"REQUESTED");
            requested=diagnostic.Prepare("REPLAY_REQUESTED",replay:selected.ReplayId,recovery:proof);
            awaiting=diagnostic.Prepare("REPLAY_PHASE_CHANGED",replay:selected.ReplayId,
                recovery:proof with {Phase="AWAITING_CONTEXT"});
        }); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException ||
            e is LedgerException failure && failure.Code is not ("REPLAY_BUSY" or "REPLAY_ID_CONFLICT" or "REPLAY_IN_PROGRESS" or "INVALID_ARGUMENT" or "RESOURCE_LIMIT"))
        {
            reconstruction.RequireReconciliation();
            projectionAdvisory.Signal();
            throw;
        }
        // Only the durable pending decision is proof of invalidation.
        if (admitted.Entry.State == "pending" && reconstruction.ObserveAttempt() is null)
            reconstruction.FenceForReplay();
        if(!admitted.Existing)
        {
            requested?.Complete(new{
                reason=EventDiagnostics.ReplayReason(admitted.Entry.EffectiveReason),history_revision=(string?)null
            });
            awaiting?.Complete(EventDiagnostics.PhaseDetails("AWAITING_CONTEXT"));
            EventDiagnostics.RequireHealthy();
        }
        if (!admitted.Existing) projectionAdvisory.Signal();
        return admitted;
    }
}
