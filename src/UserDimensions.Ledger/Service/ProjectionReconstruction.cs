using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed class ProjectionApplicationContext(Func<bool>? exitObserved = null, Func<bool>? transportAlive = null)
{
    private int disconnected;
    private ProjectionChange? observed;
    internal void Watch(ProjectionChange signal)
    {
        // Pair full fences with Disconnect so the two reads cannot both miss.
        Interlocked.Exchange(ref observed, signal);
        if (Volatile.Read(ref disconnected) != 0) signal.Invalidate();
    }
    internal bool Connected => Volatile.Read(ref disconnected) == 0 && (transportAlive?.Invoke() ?? true);
    private readonly CancellationTokenSource lost = new();
    internal CancellationToken Lost => lost.Token;
    internal void Disconnect()
    {
        if (Interlocked.Exchange(ref disconnected, 1) == 0)
        {
            Volatile.Read(ref observed)?.Invalidate();
            lost.Cancel();
        }
    }
    internal bool ExitConfirmed => !Connected && exitObserved?.Invoke() == true;
}

// One coordinator per validated physical database owner. A context is the
// service's local application-session identity, never a client-supplied token.
internal sealed class ProjectionReconstruction(MutationDatabaseTarget target)
{
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    internal (ReplayTestHold Hook, Guid Location)? WalTest { private get; set; }
    private EventDiagnosticObligation? walTicket;

    internal void ObserveWalTest(string point, MutationDatabaseTarget actual, ProjectionInstallEvidence next,
        CancellationToken stop)
    {
        if (OperatingSystem.IsLinux() && WalTest is { } binding && walTicket is { } ticket &&
            MutationCallBinding.SameTarget(target, actual) && EventDiagnostics.Current is { } log &&
            log.Correlation.DatabaseId == target.InstanceId && log.Correlation.LocationId == binding.Location)
            binding.Hook.AtWal(point, target, next, ticket, stop);
    }
#endif
    private readonly object sync = new();
    private ProjectionChange? observed;

    // Called only for an already requested status with an attached consumer.
    // No transport check, storage access or wait for transition ownership.
    internal ProjectionChange? TrackSample()
    {
        if (!Monitor.TryEnter(sync)) return null;
        try
        {
            if (observed is null || observed.Changed) observed = new();
            (active?.Context ?? installedOwner)?.Watch(observed);
            return observed;
        }
        finally { Monitor.Exit(sync); }
    }
    private readonly ProjectionGenerationGate admission = new();
    private readonly HashSet<ProjectionReadiness.Subscription> readers = new();
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    internal readonly PilotBoard Push = new();
#endif
#if UDDL_WAL_TARGET_READER
    private ProjectionApplicationContext? watched;
    private CancellationTokenRegistration disconnect;

    // Only the owner publishes, after checking the admitted cut and settling
    // its mandatory evidence. An observer cannot turn a notice into a lease.
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void PublishWalPosition()
    {
        lock (sync)
        {
            var (progress, ready) = Observe();
            if (!ready || active is not null || installedOwner is not { } owner ||
                progress?.WalSnapshot?.Matches(target, progress) != true)
            {
                Push.Change(default);
                return;
            }
            if (watched != owner)
            {
                disconnect.Unregister();
                watched = owner;
                disconnect = owner.Lost.Register(() =>
                {
                    lock (sync) if (installedOwner == owner) Push.Change(default);
                });
            }
            Push.Change(owner.Connected ? new(progress.Generation, progress.Checkpoint) : default);
        }
    }
#endif
#if UDDL_WAL_PILOT

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void PublishPilot(ProjectionApplicationContext writer, ProjectionStagingWriter.VerifiedProgress installed, bool seed)
    {
        lock (sync)
        {
            if (seed) writer.Lost.Register(() =>
            {
                lock (sync) if (installedOwner == writer) Push.Change(default);
            });
            var (progress, ready) = Observe();
            if (!ready || installedOwner != writer || progress != installed)
                Push.Change(default);
            else
                Push.Change(new(installed.Generation, installed.Checkpoint));
        }
    }
#endif
    private bool draining;
    private long latestApplied = long.MinValue;


    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal (Guid Generation, string ImageHash, Guid Checkpoint) Subscribe(ProjectionReadiness.Subscription reader, long newestApplied,
        ProjectionStagingWriter.VerifiedProgress? expected = null)
    {
        lock (sync)
        {
            using var current = Enter();
            Errors.Require(installedOwner is { Connected: true } && current.ImageHash is not null &&
                active is null && lastProgress?.Generation == current.Generation &&
                lastProgress.ImageHash == current.ImageHash, "REPLAY_IN_PROGRESS", 4,
                "No verified projection can be subscribed.");
#if UDDL_WAL_TARGET_READER
#if UDDL_WIN_REGISTERED_WAL
            Errors.Require(OperatingSystem.IsWindows() && lastProgress?.WalSnapshot?.Matches(target, lastProgress) == true,
#else
            Errors.Require(OperatingSystem.IsLinux() && lastProgress?.WalSnapshot?.Matches(target, lastProgress) == true,
#endif
                "PROJECTION_RECOVERY_REQUIRED", 4, "No registered WAL transaction has been confirmed.");
            if (expected is not null)
                Errors.Require(lastProgress!.Generation == expected.Generation && lastProgress.Checkpoint != Guid.Empty &&
                    lastProgress.Checkpoint == expected.Checkpoint && lastProgress.ImageHash == expected.ImageHash,
                    "REPLAY_IN_PROGRESS", 4, "Installed checkpoint changed during subscription.");
            // Hold the logical grant until this exact subscription ends. A
            // disconnect still cannot prove physical release for replacement.
            admission.BindWalSnapshot(reader, current.Generation, current.ImageHash!,
                () => { lock (sync) readers.Remove(reader); }, installedOwner!.Lost);
#else
            reader.Bind(() => { lock (sync) readers.Remove(reader); }, installedOwner!.Lost);
#endif
            readers.Add(reader);
            latestApplied = Math.Max(latestApplied, newestApplied);
            return (current.Generation, current.ImageHash!, lastProgress!.Checkpoint);
        }
    }

    // A freshly signed, ordinary event strictly after the installed cut at a
    // single location cannot displace that cut. Ties, authority, imports and
    // ambiguous publication withdraw the observation instead.
    internal bool IsLaterEvent(SignedBlock block)
    {
        lock (sync) return block.Event is { Kind: < 0x20 } && block.Timestamp > latestApplied;
    }

    // Keep admission and status closed for exactly the physical attempt.
    // If the pin is busy, nothing was installed and the prior cut is still
    // authoritative. Once installation starts its own reconciliation and
    // diagnostic guards survive ending the attempt even on failure.
    internal IDisposable BeginDrain(bool recovering = false)
    {
        lock (sync)
        {
            Errors.Require(!draining, "REPLAY_IN_PROGRESS", 4, "A checkpoint is already draining.");
            var attempt = new Drain(this);
            // A recovery receipt can describe an already changed image.
            // Only RestoreAppend can qualify it, even if this pin attempt fails.
            if (recovering) reconciliationRequired = true;
            draining = true;
            try { RevalidateReaders(); }
            catch { draining = false; throw; }
            return attempt;
        }
    }

    private sealed class Drain(ProjectionReconstruction parent) : IDisposable
    {
        private bool done;
        public void Dispose()
        {
            lock (parent.sync)
            {
                if (done) return;
                done = true;
                parent.observed?.Invalidate();
                parent.draining = false;
            }
        }
    }

    // This signal cancels the grant, never the generation. Only a fresh
    // authenticated subscription may determine whether it is still usable.
    internal void RevalidateReaders() => Withdraw(ProjectionReadiness.State.Revalidate);

    // Revoke before trying the nonblocking exclusive fence. Only that fence
    // proves all native users have drained. Never wait for a client ACK.
    internal void Withdraw(ProjectionReadiness.State reason = ProjectionReadiness.State.Unknown)
    {
        lock (sync)
        {
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            Push.Change(default);
#endif
            observed?.Invalidate();
            foreach (var reader in readers) reader.Revoke(reason);
            readers.Clear();
            latestApplied = long.MinValue;
        }
    }
    private Attempt? active;
    private ProjectionApplicationContext? installedOwner;
    private ProjectionStagingWriter.VerifiedProgress? lastProgress;
    private bool reconciliationRequired;
    private bool replayFenced;
    // Target-local transition ownership, not a monitor held across logger I/O.
    // A logging failure leaves admission closed for this coordinator incarnation.
    // Entry and exit can both supersede the last sample (including a
    // concurrent status captured while evidence was still being settled).
    private bool diagnosticTransition
    {
        get;
        set
        {
            observed?.Invalidate();
            field = value;
        }
    }
    private EventLogFailure? diagnosticFailure;
    private long reconciliationEpoch;

    private void RequireDiagnosticTransitionFree()
    {
        if(diagnosticFailure is {} failure)throw failure;
        Errors.Require(!diagnosticTransition,"REPLAY_IN_PROGRESS",4,
            "A projection outcome is still crossing its required evidence boundary.");
    }
    private void RecordDiagnosticFailure(Exception error)
    {
        if(error is EventLogFailure failure)diagnosticFailure??=failure;
        else if(EventDiagnostics.Current?.Failure is {} captured)diagnosticFailure??=captured;
    }

    internal (ProjectionStagingWriter.VerifiedProgress? LastProgress, bool Ready) Observe()
    {
        lock (sync) return (lastProgress, !diagnosticTransition && diagnosticFailure is null &&
            !draining && !replayFenced && !reconciliationRequired && installedOwner?.Connected == true);
    }

    internal (Guid ReplayId, string Phase, bool Connected)? ObserveAttempt()
    {
        lock (sync)
        {
            if (active is not { } attempt) return null;
            var phase = !attempt.WhenDrained.IsCompletedSuccessfully ? "draining" :
                attempt.HasAdmittedWriter ? "validating" : "rebuilding";
            return (attempt.ReplayId, phase, attempt.Context.Connected);
        }
    }

#if UDDL_REPLAY_TEST
    internal Task HoldPreparedAttempt(ReplayTestHold hook, Attempt? attempt, ProjectionApplicationContext owner,
        CancellationToken stop)
    {
        lock (sync)
        {
            // StartRebuild cleared the usable generation. Activation removes this
            // exact active attempt. Never hold an append or an abandoned reservation.
            if (attempt is null || active != attempt || attempt.Context != owner || !attempt.StatPrepared ||
                !attempt.WhenDrained.IsCompletedSuccessfully || attempt.WriterActive || attempt.HasAdmittedWriter ||
                diagnosticTransition || diagnosticFailure is not null || reconciliationRequired)
                return Task.CompletedTask;
            attempt.PublicationTest = hook;
        }
        return hook.HoldIfBound(attempt.ReplayId, target, owner, stop);
    }
#endif

    internal void RequireReconciliation(bool revalidateReaders = false)
    {
        bool changed;
        lock (sync)
        {
            if (revalidateReaders) RevalidateReaders(); else Withdraw();
            changed=!reconciliationRequired;
            reconciliationRequired = true;
            reconciliationEpoch++;
        }
        if(changed)EventDiagnostics.Emit("PROJECTOR_CONTEXT_CHANGED",
            new{availability="OWNERSHIP_UNRESOLVED",reason="OWNERSHIP_CHANGE"});
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    internal void RequireSameGeneration(Guid previous)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            if (replayFenced || active is not null || lastProgress is { } p && p.Generation != previous)
                throw new LedgerException("REPLAY_REOPEN_REQUIRED", 4, "The original generation was retired.");
        }
    }

    // A durable replay can exist before an application worker claims it.
    // Existing leases remain releasable, while new use is denied.
    internal void FenceForReplay()
    {
        lock (sync) { replayFenced = true; Withdraw(ProjectionReadiness.State.Replay); }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void RestoreVerified(ProjectionApplicationContext context, ProjectionStagingWriter.VerifiedProgress progress)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            Errors.Require(!replayFenced && context.Connected && installedOwner is null && active is null && lastProgress is null,
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Only a fresh coordinator can restore a witnessed generation.");
            var restored = admission.StartRebuild(progress.Generation);
            admission.Activate(restored, progress.Generation, progress.ImageHash);
            installedOwner = context;
            lastProgress = progress;
            reconciliationRequired = false;
            diagnosticTransition=true;
        }
        try
        {
            EventDiagnostics.Emit("PROJECTOR_CONTEXT_CHANGED",new{availability="AVAILABLE",reason="AUTHENTICATED_CONNECT"},
                generation:progress.Generation);
            EventDiagnostics.RequireHealthy();
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    internal ProjectionGenerationGate.Admission Enter(Guid? generation = null)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            if (draining)
                throw new LedgerException("REPLAY_IN_PROGRESS", 4, "An ordinary checkpoint is draining.");
            if (replayFenced)
                throw new LedgerException(generation is null ? "REPLAY_IN_PROGRESS" : "REPLAY_REOPEN_REQUIRED",
                    4, "A confirmed replay has closed read admission.");
            if (reconciliationRequired || installedOwner is { Connected: false })
                throw new LedgerException(generation is null ? "PROJECTOR_CONTEXT_UNAVAILABLE" : "REPLAY_REOPEN_REQUIRED",
                    4, "The original application projector context is unavailable.");
            return admission.Enter(generation);
        }
    }

    internal bool OwnsCheckpoint(ProjectionApplicationContext context)
    {
        lock (sync) return !diagnosticTransition && diagnosticFailure is null &&
            !replayFenced && active is null && installedOwner == context && context.Connected && !reconciliationRequired;
    }

    internal bool AppendReadersDrained => admission.Drained;
#if UDDL_WAL_TARGET_READER
    internal bool WalAppendAvailable => admission.CanAdvanceWal;
#endif

#if UDDL_WIN_REGISTERED_WAL
    // Only a lost application session, never a failed or superseded cut.
    internal bool DetachedWalOwner(ProjectionApplicationContext next, ProjectionStagingWriter.VerifiedProgress prior)
    {
        lock (sync) return !draining && !reconciliationRequired && installedOwner is { Connected: false } &&
            ReferenceEquals(lastProgress, prior) && CanRestoreAppend(next) && admission.Drained && admission.CanAdvanceWal;
    }
#endif

    internal bool CanRestoreAppend(ProjectionApplicationContext context)
    {
        lock (sync) return !diagnosticTransition && diagnosticFailure is null &&
            !replayFenced && active is null && context.Connected &&
            (installedOwner == context || installedOwner?.Connected != true);
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void RestoreAppend(ProjectionApplicationContext context,
        ProjectionStagingWriter.VerifiedProgress progress, bool canonical)
    {
        bool changed;
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            Errors.Require(CanRestoreAppend(context) && (lastProgress is null || lastProgress.Generation == progress.Generation),
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "The original generation cannot be restored for this context.");
            changed=installedOwner!=context;
            admission.RestoreCheckpoint(progress.Generation, progress.ImageHash);
            installedOwner = context;
            lastProgress = progress;
            reconciliationRequired = !canonical;
            diagnosticTransition=true;
        }
        try
        {
            if(changed)EventDiagnostics.Emit("PROJECTOR_CONTEXT_CHANGED",new{availability="AVAILABLE",reason="AUTHENTICATED_CONNECT"},
                generation:canonical?progress.Generation:null);
            EventDiagnostics.RequireHealthy();
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal ProjectionStagingWriter.VerifiedProgress AdvanceVerified(ProjectionApplicationContext context,
        ProjectionStagingWriter.VerifiedProgress prior, Func<ProjectionStagingWriter.VerifiedProgress> install,
        CheckpointLogRecovery? checkpointProof = null)
    {
        long epoch;
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            Errors.Require(!replayFenced && active is null && installedOwner == context && context.Connected &&
                !reconciliationRequired && lastProgress == prior,
                "PROJECTION_CUT_CHANGED", 4, "The previous checkpoint no longer belongs to this application context.");
            epoch=reconciliationEpoch;
            diagnosticTransition=true;
        }
        try
        {
            var checkpoint=EventDiagnostics.Current?.Prepare("PROJECTION_CHECKPOINT_COMMITTED",generation:prior.Generation,
                recovery:checkpointProof);
            ProjectionStagingWriter.VerifiedProgress? successor = null;
            lock(sync)
            {
                Errors.Require(!replayFenced && context.Connected && reconciliationEpoch==epoch,
                    "PROJECTION_CUT_CHANGED",4,"Projection ownership changed before its installation boundary.");
                reconciliationRequired=true;
            }
#if UDDL_WAL_TARGET_READER
            Errors.Require(checkpoint is not null && prior.WalSnapshot?.Matches(target, prior) == true,
                "PROJECTION_RECOVERY_REQUIRED", 4, "Missing registered checkpoint custody.");
            admission.AdvanceWal(prior.Generation, prior.ImageHash, () =>
#else
            admission.Advance(prior.Generation, prior.ImageHash, () =>
#endif
            {
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                walTicket = checkpoint;
                try
                {
#endif
                successor = install();
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                }
                finally { walTicket = null; }
#endif
                Errors.Require(successor.Generation == prior.Generation && successor.Checkpoint != prior.Checkpoint,
                    "PROJECTION_RECOVERY_REQUIRED", 4, "The ordinary installation does not advance the original generation.");
#if UDDL_WAL_TARGET_READER
                Errors.Require(successor.WalSnapshot?.Matches(target, successor) == true,
                    "PROJECTION_RECOVERY_REQUIRED", 4, "The new transaction has no registered snapshot.");
                // The logical gate is still withdrawn. Settle the original
                // obligation before its new digest can be admitted.
                EventDiagnostics.Current!.ObserveCheckpoint(successor.Checkpoint, successor.Generation);
                checkpoint!.Complete(EventDiagnostics.CheckpointDetails(successor));
                EventDiagnostics.RequireHealthy();
#endif
                return successor.ImageHash;
            });
            lock(sync)lastProgress=successor;
#if !UDDL_WAL_TARGET_READER
            EventDiagnostics.Current?.ObserveCheckpoint(successor!.Checkpoint, successor.Generation);
            checkpoint?.Complete(EventDiagnostics.CheckpointDetails(successor!));
            EventDiagnostics.RequireHealthy();
#endif
            lock(sync)
            {
                reconciliationRequired=reconciliationEpoch!=epoch;
            }
            return successor!;
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal WriteAdmission EnterPrivateStage(Attempt attempt, ProjectionApplicationContext context, ProjectionReplayPlan cut)
    {
        Errors.Require(MutationCallBinding.SameTarget(target, cut.Target), "SERVICE_BINDING_MISMATCH", 4,
            "The projection cut differs from its original destination.");
        var writer = EnterWriter(attempt, context, mayTouchOfficial: false);
        try
        {
            EventDiagnostics.Phase("REBUILDING",attempt.ReplayId,attempt.Generation,cut.HistoryDigest,0,cut.EventIds.Count);
            EventDiagnostics.RequireHealthy();
            return writer;
        }
        catch
        {
            writer.Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal ProjectionStagingWriter.Stage BuildPrivateStage(Attempt attempt, ProjectionApplicationContext context, string stagingRoot,
#if UDDL_WAL_PILOT
        ProjectionReplayPlan cut, CancellationToken stop = default, ProjectionNativeImage? engine = null, string? privateWal = null)
#else
        ProjectionReplayPlan cut, CancellationToken stop = default, ProjectionNativeImage? engine = null)
#endif
    {
        using var writer = EnterPrivateStage(attempt, context, cut);
#if UDDL_WAL_PILOT
        return ProjectionStagingWriter.Write(stagingRoot, cut, attempt.Generation, stop, engine, privateWal);
#elif UDDL_WIN_REGISTERED_WAL
        throw new LedgerException("PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
            "Windows replay requires the original admitted execution work.");
#elif UDDL_WAL_TARGET_READER
        if (!OperatingSystem.IsLinux() || engine is null)
            throw new LedgerException("PROJECTOR_NOT_INSTALLED", 4, "Linux Ledger WAL projector required.");
        return ProjectionStagingWriter.BuildWalStage(stagingRoot, cut, attempt.Generation, stop, engine);
#else
        return ProjectionStagingWriter.Write(stagingRoot, cut, attempt.Generation, stop, engine);
#endif
    }

    // Run only inside the original owner's validated writer boundary. The
    // journal and installation receipt are held by that owner independently
    // of the staged relational file.
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal ProjectionStagingWriter.VerifiedProgress InstallTrusted(Attempt attempt,
        ProjectionApplicationContext context, ProjectionReplayPlan cut, ProjectionStagingWriter.Stage stage, ProjectionNativeImage engine,
#if UDDL_WAL_PILOT
        ProjectionInstallReceipt receipts, ProjectionReplayJournal replay, DurableFiles files, Action beginReservation, CancellationToken stop,
        ProjectionStagingWriter.PilotWriter? retiring = null, Action<ProjectionStagingWriter.VerifiedProgress>? reopen = null)
#elif UDDL_WAL_TARGET_READER
        ProjectionInstallReceipt receipts, ProjectionReplayJournal replay, DurableFiles files, Action beginReservation, CancellationToken stop,
        Action<ProjectionInstallEvidence?> retire, Func<ProjectionStagingWriter.VerifiedProgress> reopen)
#else
        ProjectionInstallReceipt receipts, ProjectionReplayJournal replay, DurableFiles files, Action beginReservation, CancellationToken stop)
#endif
    {
        Errors.Require(MutationCallBinding.SameTarget(target, cut.Target), "SERVICE_BINDING_MISMATCH", 4,
            "The projection cut differs from its original destination.");
        ProjectionStagingWriter.VerifiedProgress verified;
        using (var writer = EnterWriter(attempt, context, mayTouchOfficial: false))
        {
            replay.RequirePending(attempt.ReplayId);
            var prior = receipts.ReadConfirmedEvidence();
            EventDiagnostics.Phase("VALIDATING",attempt.ReplayId,attempt.Generation,cut.HistoryDigest,cut.EventIds.Count,cut.EventIds.Count);
            EventDiagnostics.RequireHealthy();
            var checkedStage = ProjectionStagingWriter.VerifyImage(stage.Path, stage, target, engine);
            Errors.Require(checkedStage.Generation == attempt.Generation && checkedStage.HistoryDigest == cut.HistoryDigest &&
                checkedStage.CutoffUtcMs == cut.CutoffUtcMs &&
                checkedStage.Applied.SequenceEqual(cut.EventIds.Zip(cut.SignedHashes, KeyValuePair.Create)),
                "PROJECTION_STAGE_INVALID", 4, "The staged transaction differs from its claimed finite projection cut.");
#if UDDL_WAL_PILOT
            Errors.Require((retiring is null) == (reopen is null), "PROJECTION_STAGE_INVALID", 4,
                "Incomplete WAL rotation boundary.");
            retiring?.ValidateReplacement(cut, stage, checkedStage, stop);
#endif
            stop.ThrowIfCancellationRequested();
            using var physicalFence = PrepareFencedInstall(files, attempt.ReplayId, attempt.Generation,
                stage, out bool predecessorAbsent, out var checkpoint
#if UDDL_WAL_TARGET_READER
                , () => retire(prior)
#endif
                );
            beginReservation();
            receipts.Reserve(new(attempt.ReplayId, stage.Generation, stage.Checkpoint,
                stage.ImageHash, stage.MapHash, stage.ProgressHash, Path.GetFileName(stage.Path), predecessorAbsent)
#if UDDL_WAL_TARGET_READER
                { WalReplacement = true }
#endif
                );
            // Reservation failures reconcile from durable receipt state. Only
            // a reserved writer may start changing the official image.
            writer.BeginOfficialEffects();
            // After reservation, cancellation cannot make a possibly installed
            // generation disappear. Either produce evidence or remain gated.
#if UDDL_WAL_PILOT
            retiring?.Retire();
            if (retiring is not null && PilotTrace.Boundary is {} boundary)
            {
                PilotCheckpoint.Require(checkpoint is not null);
                PilotTrace.Phase($"reserved record={checkpoint!.RecordId:D} writer={EventDiagnostics.Current!.Writer.WriterId:D} checkpoint={stage.Checkpoint:D}");
                boundary("before", attempt.ReplayId, stage);
            }
#endif
#if UDDL_REPLAY_TEST
            attempt.PublicationTest?.AtPublication("BEFORE", attempt.ReplayId, target, stage, prior, checkpoint, stop);
#endif
            ProjectionImageInstaller.Publish(target, stage, prior, files, predecessorAbsent);
#if UDDL_REPLAY_TEST
            attempt.PublicationTest?.AtPublication("AFTER", attempt.ReplayId, target, stage, prior, checkpoint, stop);
#endif
#if UDDL_WAL_PILOT
            if (retiring is not null) PilotTrace.Boundary?.Invoke("after", attempt.ReplayId, stage);
#endif
            verified = receipts.ConfirmReserved(attempt.ReplayId);
#if UDDL_WAL_PILOT
            reopen?.Invoke(verified);
#elif UDDL_WAL_TARGET_READER
            var live = reopen();
            Errors.Require(live.WalSnapshot?.Matches(target, live) == true &&
                live.Checkpoint == verified.Checkpoint && live.ImageHash == verified.ImageHash &&
                live.Generation == verified.Generation, "PROJECTION_RECOVERY_REQUIRED", 4,
                "The registered WAL snapshot differs from the published replay.");
            verified = live;
#endif
            EventDiagnostics.Current?.ObserveCheckpoint(verified.Checkpoint, verified.Generation);
            checkpoint?.Complete(EventDiagnostics.CheckpointDetails(verified));
            EventDiagnostics.Phase("ACTIVATING",attempt.ReplayId,attempt.Generation,cut.HistoryDigest,cut.EventIds.Count,cut.EventIds.Count);
            EventDiagnostics.RequireHealthy();
            _ = replay.End(attempt.ReplayId, verified.Generation, verified.Applied.Count);
        }
        CompleteVerified(attempt, context, verified.Generation, verified.ImageHash, verified);
        return verified;
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal FileStream PrepareFencedInstall(DurableFiles files, Guid replayId, Guid generation,
        ProjectionStagingWriter.Stage stage, out bool predecessorAbsent, out EventDiagnosticObligation? checkpoint
#if UDDL_WAL_TARGET_READER
        , Action? retire = null
#endif
        )
    {
        var fence = ProjectionReadFence.AcquireWriter(target, files);
        try
        {
#if UDDL_WAL_TARGET_READER
            retire?.Invoke();
#endif
            ProjectionStagingWriter.RequireNoSidecars(target.DatabasePath);
            predecessorAbsent = MutationLocation.ProjectionMissing(target.DatabasePath);
            // No installation effect is possible until the physical fence and preconditions hold.
            checkpoint = EventDiagnostics.Current?.Prepare("PROJECTION_CHECKPOINT_COMMITTED",
                replay: replayId, generation: generation, recovery: CheckpointLogRecovery.For(target, replayId, stage));
#if UDDL_WAL_TARGET_READER
            Errors.Require(retire is null || checkpoint is not null, "EVENT_LOG_PERSISTENCE_FAILED", 4,
                "WAL replacement requires the original checkpoint obligation.");
#endif
            return fence;
        }
        catch { fence.Dispose(); throw; }
    }

    internal Attempt Acquire(ProjectionApplicationContext context, Guid replayId, Guid? witnessedGeneration = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        Errors.Require(replayId != Guid.Empty, "INVALID_ARGUMENT", 2,
            "Projection work requires its authenticated application context and retained replay ID.");
        Attempt selected;bool draining=false;Guid? observedGeneration=null;
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            Errors.Require(context.Connected, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "The original application session disconnected.");
            if (active is { HasAdmittedWriter: false, WriterActive: false } abandoned && !abandoned.Context.Connected &&
                abandoned.WhenDrained.IsCompletedSuccessfully)
            {
                admission.Fail(abandoned.Rebuild);
                active = null;
            }
            if (active is { } ongoing)
            {
                Errors.Require(ongoing.ReplayId == replayId &&
                    (witnessedGeneration is null || ongoing.Generation == witnessedGeneration),
                    "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Another generation owns the reconstruction resources.");
                if (!ongoing.Context.Connected && !ongoing.WriterActive && ongoing.WhenDrained.IsCompletedSuccessfully &&
                    witnessedGeneration == ongoing.Generation)
                {
                    active = new(context, replayId, ongoing.Rebuild)
                    {
                        HasAdmittedWriter = ongoing.HasAdmittedWriter,
                        StatPrepared = ongoing.StatPrepared
                    };
                    observedGeneration=ongoing.Generation;
                }
                else
                {
                    Errors.Require(ongoing.Context == context,
                        "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Another application still owns the reconstruction resources.");
                    return ongoing;
                }
            }
            else
            {
                Withdraw(ProjectionReadiness.State.Replay);
                installedOwner = null;
                reconciliationRequired = false;
                active = new(context, replayId, admission.StartRebuild(witnessedGeneration));
                replayFenced = false;
                draining=!active.WhenDrained.IsCompletedSuccessfully;
            }
            selected=active;diagnosticTransition=true;
        }
        try
        {
            EventDiagnostics.Emit("PROJECTOR_CONTEXT_CHANGED",new{availability="AVAILABLE",reason="AUTHENTICATED_CONNECT"},
                replay:replayId,generation:observedGeneration);
            if(draining)EventDiagnostics.Phase("DRAINING",replayId,selected.Generation);
            EventDiagnostics.RequireHealthy();
            return selected;
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    // Disconnect invalidates new access. An admitted writer still needs its
    // effects reconciled before a successor can take over.
    internal WriteAdmission EnterWriter(Attempt attempt, ProjectionApplicationContext context, bool mayTouchOfficial = true)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            RequireWriterBoundary(attempt, context);
            attempt.WriterActive = true;
            attempt.HasAdmittedWriter |= mayTouchOfficial;
            return new(this, attempt);
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void CompleteVerified(Attempt attempt, ProjectionApplicationContext context, Guid verifiedGeneration,
        string verifiedImageHash, ProjectionStagingWriter.VerifiedProgress? progress = null)
    {
        long epoch;
        lock(sync)
        {
            RequireDiagnosticTransitionFree();
            RequireWriterBoundary(attempt,context);
            _=StrictJson.Hex(verifiedImageHash,64);
            epoch=reconciliationEpoch;
            diagnosticTransition=true;
        }
        try
        {
            var phase=EventDiagnostics.Prepare("REPLAY_PHASE_CHANGED",replay:attempt.ReplayId,generation:verifiedGeneration);
            var completed=progress is null?null:
                EventDiagnostics.Prepare("REPLAY_COMPLETED",replay:attempt.ReplayId,generation:verifiedGeneration);
            lock(sync)
            {
                RequireWriterBoundary(attempt,context);
                Errors.Require(reconciliationEpoch==epoch,"PROJECTOR_OWNERSHIP_UNRESOLVED",4,
                    "Projection ownership changed before activation.");
                admission.Activate(attempt.Rebuild, verifiedGeneration, verifiedImageHash);
                installedOwner=context;lastProgress=progress;
                reconciliationRequired=true;active=null;
            }
            // Activation and its durable replay outcome already exist. Fresh
            // admission remains fenced until these actual observations are readable.
            phase?.Complete(EventDiagnostics.PhaseDetails("COMPLETE",progress?.HistoryDigest,
                progress?.Applied.Count,progress?.Applied.Count));
            completed?.Complete(new{checkpoint_id=progress!.Checkpoint.ToString("D")});
            EventDiagnostics.RequireHealthy();
            lock(sync)
            {
                reconciliationRequired=reconciliationEpoch!=epoch;
            }
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    // Called by the service owner only after accounting for every writer effect
    // and resource. A disconnect by itself must never invoke this transition.
    internal void FailReconciled(Attempt attempt)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            RequireActive(attempt);
            Errors.Require(!attempt.WriterActive, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "The original writer has not released its resources.");
            observed?.Invalidate();
            admission.Fail(attempt.Rebuild);
            active = null;
        }
    }

    internal void FailUninstalled(Attempt attempt, ProjectionApplicationContext context, Action confirmFailure)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            RequireWriterBoundary(attempt, context);
            Errors.Require(!attempt.HasAdmittedWriter, "PROJECTION_RECOVERY_REQUIRED", 4,
                "A replay with possible official effects cannot be ended as an uninstalled failure.");
            diagnosticTransition=true;
        }
        try
        {
            confirmFailure();
            lock(sync)
            {
                RequireActive(attempt);
                admission.Fail(attempt.Rebuild);
                active=null;
            }
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    // The journal owner has read the exact durable pre-install failure.
    internal void ReconcileFailedReplay(ProjectionReplayEntry terminal)
    {
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            if (active is not { } attempt || attempt.ReplayId != terminal.ReplayId) return;
            Errors.Require(terminal.State == "failed" && !attempt.HasAdmittedWriter && !attempt.WriterActive &&
                attempt.WhenDrained.IsCompletedSuccessfully, "PROJECTION_RECOVERY_REQUIRED", 4,
                "The original failed replay still has unresolved writer effects.");
            observed?.Invalidate();
            admission.Fail(attempt.Rebuild);
            active = null;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void KeepReconciledClosed(Attempt attempt, ProjectionStagingWriter.VerifiedProgress progress)
    {
        lock (sync)
        {
            FailReconciled(attempt);
            lastProgress = progress;
            reconciliationRequired = true;
        }
    }

    internal void ReconcileUnreserved(Guid replayId, Action verifyPredecessor)
    {
        Attempt original;
        lock (sync)
        {
            RequireDiagnosticTransitionFree();
            if (active is not { HasAdmittedWriter: true } attempt || attempt.ReplayId != replayId) return;
            Errors.Require(!attempt.WriterActive && attempt.WhenDrained.IsCompletedSuccessfully,
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "The original writer has not released its resources.");
            original=attempt;diagnosticTransition=true;
        }
        try
        {
            verifyPredecessor();
            EventDiagnostics.RequireHealthy();
            lock(sync)
            {
                RequireActive(original);
                original.HasAdmittedWriter=false;
            }
        }
        catch(Exception error){lock(sync)RecordDiagnosticFailure(error);throw;}
        finally{lock(sync)diagnosticTransition=false;}
    }

    private void RequireActive(Attempt attempt) =>
        Errors.Require(ReferenceEquals(active, attempt), "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
            "The supplied application attempt does not own this reconstruction.");

    private void RequireWriterBoundary(Attempt attempt, ProjectionApplicationContext context)
    {
        RequireActive(attempt);
        Errors.Require(attempt.Context == context && context.Connected &&
            !attempt.WriterActive && attempt.WhenDrained.IsCompletedSuccessfully,
            "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Projection context, writer ownership or generation drain is unavailable.");
    }

    private void BeginOfficialEffects(Attempt attempt)
    {
        lock (sync)
        {
            RequireActive(attempt);
            Errors.Require(attempt.WriterActive && attempt.Context.Connected, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "The original application context disconnected before official installation.");
            attempt.HasAdmittedWriter = true;
        }
    }

    private void ConfirmAbandonedInstall(Attempt attempt)
    {
        lock (sync)
        {
            RequireActive(attempt);
            Errors.Require(attempt.WriterActive && attempt.HasAdmittedWriter, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "Only the original admitted writer can reconcile an abandoned installation.");
            attempt.HasAdmittedWriter = false;
        }
    }

    private void LeaveWriter(Attempt attempt)
    {
        lock (sync)
        {
            RequireActive(attempt);
            attempt.WriterActive = false;
        }
    }

    internal sealed class Attempt(ProjectionApplicationContext context, Guid replayId, ProjectionGenerationGate.Rebuild rebuild)
    {
#if UDDL_REPLAY_TEST
        internal ReplayTestHold? PublicationTest { get; set; }
#endif
        internal bool StatPrepared { get; set; }
        internal ProjectionApplicationContext Context { get; } = context;
        internal Guid ReplayId { get; } = replayId;
        internal Guid Generation => Rebuild.Generation;
        internal Task WhenDrained => Rebuild.WhenDrained;
        internal ProjectionGenerationGate.Rebuild Rebuild { get; } = rebuild;
        internal bool WriterActive { get; set; }
        internal bool HasAdmittedWriter { get; set; }
    }

    internal sealed class WriteAdmission(ProjectionReconstruction owner, Attempt attempt) : IDisposable
    {
        private ProjectionReconstruction? coordinator = owner;
        internal void BeginOfficialEffects() => (coordinator ?? throw new ObjectDisposedException(nameof(WriteAdmission)))
            .BeginOfficialEffects(attempt);
        internal void ConfirmAbandonedInstall() => (coordinator ?? throw new ObjectDisposedException(nameof(WriteAdmission)))
            .ConfirmAbandonedInstall(attempt);
        public void Dispose() => Interlocked.Exchange(ref coordinator, null)?.LeaveWriter(attempt);
    }
}
