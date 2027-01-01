using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedProjectionRead(MutationDatabaseTarget Target, Guid Correlation,
    Guid Generation, bool Released, string? ImageHash)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public Guid? Checkpoint { get; init; }
    [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public long? ValidBeforeUtcMs { get; init; }
#if UDDL_WIN_REGISTERED_WAL
    [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? WalObjects { get; init; }
#endif
}

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    // RequireAdmittedProjection has proved that applied originals are the
    // eligible prefix. A skipped younger block *inside* that prefix can later
    // become eligible without any new ledger write. Bound this observation by
    // exactly that existing cutoff, never by a fixed polling interval.
    internal static (long Latest, long Until) ReadHorizon(IReadOnlyList<SignedBlock> active,
        ProjectionStagingWriter.VerifiedProgress progress, long delaySeconds)
    {
        long latest = long.MinValue, until = long.MaxValue;
        int remaining = progress.Applied.Count;
        foreach (var block in active)
        {
            if (remaining == 0) break;
            if (block.Event is not { Kind: < 0x20 }) continue;
            if (progress.Applied.ContainsKey(block.Id))
            {
                remaining--;
                latest = block.Timestamp;
            }
            else until = Math.Min(until, checked(block.Timestamp + delaySeconds * 1000));
        }
        Errors.Require(remaining == 0, "REPLAY_IN_PROGRESS", 4, "Incomplete installed cut.");
        return (latest, until);
    }

    internal MutationRoutedProjectionRead ProjectionRead(MutationAuthenticatedCall call,
        MutationCallOperation operation, Guid leaseId, Guid? generation, int position, ProjectionApplicationContext owner,
        ProjectionReadiness.Subscription? subscription = null)
    {
        Enter();
        try
        {
            RequireCall(call, operation, leaseId, position: position, projectionGeneration: generation);
            _ = DatabaseBinding();
            if (operation == MutationCallOperation.ReleaseProjectionRead)
            {
                projectionReads.Release(owner, new(leaseId, generation!.Value));
                return new(databaseTarget, leaseId, generation.Value, true, null);
            }

            ledger.EnsureConfig();
            if (MutationCallBinding.IsSubscription(position) && generation is { } original)
                reconstruction.RequireSameGeneration(original);
            var (progress, ready) = reconstruction.Observe();
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            if (call.Diagnostic?.Pilot is {} recovery)
            {
#if UDDL_WAL_TARGET_READER
                // A request authenticated during recovery cannot turn into
                // a lease if settlement finishes while it waits in the queue.
                if (ready || recovery.Owner != call.Diagnostic.Writer.Replacement(call.Diagnostic.Correlation))
                    throw new LedgerException("REPLAY_IN_PROGRESS", 4, "A fresh projection open is required.");
                PilotCheckpoint.Require(recovery.Operation == MutationCallOperation.AcquireProjectionRead &&
                    generation is null && (MutationCallBinding.IsSubscription(position) || position == MutationCallBinding.UnpinnedOpenDiagnostic));
#else
                PilotCheckpoint.Require(!ready && recovery.Operation == MutationCallOperation.AcquireProjectionRead &&
                    recovery.Owner == call.Diagnostic.Writer.PilotPending && generation is null &&
                    MutationCallBinding.IsSubscription(position));
#endif
            }
#endif
            (long Latest, long Until) horizon = default;
            if (ready && progress is not null)
            {
                try
                {
                    var config = ledger.RefreshOwnedInstanceConfiguration();
                    var active = RequireAdmittedProjection(progress, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        config.ProjectionDelaySeconds);
                    if (MutationCallBinding.IsSubscription(position))
                        horizon = ReadHorizon(active, progress, config.ProjectionDelaySeconds);
                }
                catch (LedgerException e) when ((generation is null || MutationCallBinding.IsSubscription(position)) && e.Code == "REPLAY_REOPEN_REQUIRED")
                {
                    throw new LedgerException("REPLAY_IN_PROGRESS", 4, "A fresh open is waiting for a consistent projection.");
                }
            }
            else
            {
                RequireHistoryFacts();
                if (generation is null)
                {
                    var latest = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles)
                        .ReadLatestForOwner(reconcile: false);
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
                    if (call.Diagnostic?.Pilot is {} denied)
                        PilotCheckpoint.Require(denied.Owner.MatchesEntry(latest));
#endif
                    var refusal = FreshProjectionRefusal(latest, ProjectionNativeImage.HasInstalledDescriptor(serviceRoot));
                    if (refusal is not null)
                        throw new LedgerException(refusal, 4, "A consistent projection is unavailable.",
                            latest?.NativeExtendedCode is { } native ? new ProjectionSqliteFailure(native) : null);
                }
            }
            if (position == MutationCallBinding.UnpinnedOpenDiagnostic)
                throw new LedgerException(ready ? "PROJECTION_FENCE_UNAVAILABLE" : "REPLAY_IN_PROGRESS", 4,
                    "An open without a physical fence cannot acquire a reader lease.");
            if (MutationCallBinding.IsSubscription(position))
            {
                Errors.Require(subscription is not null && owner.Connected && ready && progress is not null,
                    "REPLAY_IN_PROGRESS", 4, "Projection subscription unavailable.");
#if UDDL_WIN_REGISTERED_WAL
                var objects = sqlEngine.ObjectsFor(progress!);
#endif
                var current = reconstruction.Subscribe(subscription!, horizon.Latest,
                    MutationCallBinding.IsCheckpointSubscription(position) ? progress : null);
#if UDDL_WIN_REGISTERED_WAL
                Errors.Require(current.Generation == progress!.Generation && current.ImageHash == progress.ImageHash,
                    "PROJECTION_RECOVERY_REQUIRED", 4, "The WAL writer changed during registration.");
#endif
#if UDDL_WAL_PILOT
                if (pilotWriter is null || !pilotWriter.Matches(progress!) || current.ImageHash != progress!.ImageHash)
                    throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Pilot snapshot not verified.");
                return new(databaseTarget, leaseId, current.Generation, false, pilotWriter.Snapshot)
#else
                return new(databaseTarget, leaseId, current.Generation, false, current.ImageHash)
#endif
                    {
#if UDDL_WIN_REGISTERED_WAL
                        WalObjects = objects,
#endif
                        Checkpoint = MutationCallBinding.IsCheckpointSubscription(position) ? current.Checkpoint : null,
                        ValidBeforeUtcMs = horizon.Until
                    };
            }
            var physicalFenceIdentity = generation is null && position != MutationCallBinding.FenceFirstOpen
                ? null : ProjectionPhysicalStorage.PhysicalFileIdentity(
                Path.Combine(databaseTarget.InstanceRoot, ProjectionReadFence.Leaf));
            var lease = projectionReads.Acquire(owner, generation, leaseId, physicalFenceIdentity);
            return new(databaseTarget, leaseId, lease.Generation, false, lease.ImageHash);
        }
        finally { entered = false; }
    }

    internal void MaintainProjectionReaderLeases()
    {
#if UDDL_WAL_TARGET_READER
        projectionAdvisory.Tick(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
#endif
        try
        {
            if (projectionReads.ReapDetachedReaders(databaseTarget, serviceFiles))
                projectionAdvisory.Signal();
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            // The regular recovery tick will try again. Reader cleanup never
            // blocks independent ledger history or original request recovery.
        }
    }

    internal static string? FreshProjectionRefusal(ProjectionReplayEntry? latest, bool engineInstalled)
        => latest?.State switch
        {
            "pending" => null,
            "failed" => "REPLAY_FAILED",
            _ => engineInstalled ? "PROJECTOR_CONTEXT_UNAVAILABLE" : "PROJECTOR_NOT_INSTALLED"
        };

    private IReadOnlyList<SignedBlock> RequireAdmittedProjection(ProjectionStagingWriter.VerifiedProgress progress,
        LedgerInstance.RetainedObservation retained = default)
    {
        var config = ledger.RefreshOwnedInstanceConfiguration();
        return RequireAdmittedProjection(progress, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), config.ProjectionDelaySeconds, retained);
    }

    private IReadOnlyList<SignedBlock> RequireAdmittedProjection(ProjectionStagingWriter.VerifiedProgress progress,
        long observedUtcMs, long delaySeconds, LedgerInstance.RetainedObservation retained = default)
    {
        var active = CaptureOwnedProjectionHistory(retained);
        var required = ProjectionSchedule.Observe(active, progress, observedUtcMs, delaySeconds).Required;
#if UDDL_WAL_TARGET_READER
        // A closed-stage receipt cannot authorize the live image. In particular,
        // do not schedule a legacy reconstruction to resolve a format mismatch.
#if UDDL_WIN_REGISTERED_WAL
        Errors.Require(OperatingSystem.IsWindows() && progress.WalSnapshot?.Matches(databaseTarget, progress) == true,
#else
        Errors.Require(OperatingSystem.IsLinux() && progress.WalSnapshot?.Matches(databaseTarget, progress) == true,
#endif
            "PROJECTION_RECOVERY_REQUIRED", 4, "A registered WAL transaction is required.");
        if (required != ProjectionSchedule.Work.Reconstruct)
#else
        if (required != ProjectionSchedule.Work.Reconstruct &&
#if UDDL_WAL_PILOT
            pilotWriter is not null && pilotWriter.Matches(progress))
#else
            ProjectionImageInstaller.MatchesClosedImage(databaseTarget.DatabasePath, progress.ImageHash))
#endif
#endif
            return active;
        reconstruction.RequireReconciliation(revalidateReaders: true);
        projectionAdvisory.Signal();
        throw new LedgerException("REPLAY_REOPEN_REQUIRED", 4, "The admitted projection has been invalidated.");
    }
}
