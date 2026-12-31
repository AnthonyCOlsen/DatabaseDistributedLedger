using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// A finite advisory observation of the acquired original context. No event bytes,
// request custody, publication receipt or reusable signing permission is returned.
internal sealed record MutationRoutedStatus(MutationDatabaseTarget Target, Guid Correlation,
    bool Authorized, int RetainedCount, int PendingCount, int QuarantinedCount,
    long ProjectionDelaySeconds, long ObservedUtcMs, ProjectionReplayEntry? LatestReplay,
    ProjectionReplayEntry? SelectedReplay, Guid? LastCompletedGeneration, string? ReplayRecoveryCode,
    ProjectionServiceStatus Projection)
{
    // Owner-local only. Never serialized to a management caller.
    internal ProjectionEffects? Effects { get; init; }
}

internal sealed record ProjectionStatusCheckpoint(Guid Id, Guid Generation, string HistoryRevision, int AppliedEventCount);
internal sealed record ProjectionStatusAge(long EvaluatedUtcMs, long CutoffUtcMs, long DelaySeconds, string HistoryRevision);
internal sealed record ProjectionServiceStatus(string State, string? ReadGateReason, string Availability,
    bool? ReconstructionRequired, ProjectionStatusCheckpoint? Checkpoint, ProjectionStatusAge? Age,
    int? PendingByAge, Guid? ActiveReplayId, string? ActivePhase, string? RecoveryCode, int? PendingDependencies = null, int? PendingAuthorization = null);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedStatus Status(MutationAuthenticatedCall call, Guid correlation, Guid? replayId = null)
    {
        Enter();
        try
        {
            RequireCall(call, replayId is null ? MutationCallOperation.Status : MutationCallOperation.ReadReplay,
                correlation, replayId: replayId);
            _ = DatabaseBinding();
            RequireHistoryFacts();
            ledger.RequireSettledMutationArtifacts();
            var observed = ledger.CaptureManagedStatus();
            history.Verify(observed.Local);
            history.VerifySharedCandidates(observed.Local, ledger.Limits);
            var config = ledger.RefreshOwnedInstanceConfiguration();
            (ProjectionReplayEntry? Latest, ProjectionReplayEntry? Selected, Guid? LastCompletedGeneration) replay = default;
            string? recovery = null;
            try
            {
                replay = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles).Observe(replayId);
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                recovery = e is LedgerException le ? le.Code : "REPLAY_RECOVERY_REQUIRED";
            }
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var projection = CaptureProjectionStatus(config.ProjectionDelaySeconds, now, replay.Latest, recovery, out var effects) with
            {
                PendingAuthorization = observed.Local.Blocks.Count(entry => entry.Block.LedgerId == databaseTarget.LedgerId &&
                    entry.Status == "pending" && entry.Reason == "PENDING_AUTHORITY")
            };
            return new(databaseTarget, correlation, observed.Authorized,
                observed.Local.Blocks.Count,
                observed.Local.Blocks.Count(x => x.Status == "pending"),
                observed.Local.Blocks.Count(x => x.Status == "quarantined"),
                config.ProjectionDelaySeconds, now, replay.Latest, replay.Selected, replay.LastCompletedGeneration, recovery, projection) { Effects = effects };
        }
        finally { entered = false; }
    }

    private ProjectionServiceStatus CaptureProjectionStatus(long delay, long now, ProjectionReplayEntry? latest, string? recovery,
        out ProjectionEffects? effects)
    {
        effects = null;
        var (progress, ready) = reconstruction.Observe();
        var attempt = reconstruction.ObserveAttempt();
        if (recovery is not null)
        {
            reconstruction.RequireReconciliation();
            return new("reconciling", "RECOVERY_REQUIRED", "ownership_unresolved", true, null, null,
                null, null, null, recovery);
        }
        if (ready && progress is not null)
        {
            try
            {
                var active = RequireAdmittedProjection(progress, now, delay);
                BlockWindow? window = null;
                try { window = BlockSource?.Invoke()?.Capture(); }
                catch (Exception) { /* Optional display observation cannot change status or trigger recovery. */ }
                var ages = window?.Recent.Where(b => b.Kind < 0x20)
                    .Select(b => (b.Id, b.Digest)).Distinct().ToDictionary(key => key, _ => false);
                var age = ProjectionSchedule.Observe(active, progress, now, delay, ages);
                if (window is not null && ages is { Count: > 0 })
                    effects = ProjectionEffects.Capture(window, progress, ages);
                return new("ready", null, "available", false,
                    new(progress.Checkpoint, progress.Generation, progress.HistoryDigest,
                        progress.VerifiedMaterializedCount(databaseTarget, active)),
                    new(now, age.CutoffUtcMs, delay, ProjectionReplayPlan.HistoryFingerprint(active)),
                    age.PendingByAge, null, null, null, progress.Deferred?.Count);
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                reconstruction.RequireReconciliation();
                return new("reconciling", "RECONSTRUCTION_REQUIRED", "ownership_unresolved", true, null, null,
                    null, null, null, e is LedgerException le ? le.Code : "PROJECTION_RECOVERY_REQUIRED");
            }
        }
        if (attempt is { Connected: true } inFlight)
            return new("rebuilding", "REPLAY_IN_PROGRESS", "available", true, null, null, null,
                inFlight.ReplayId, inFlight.Phase, null);
        if (latest?.State == "failed")
            return new("failed", "REPLAY_FAILED", "unknown", true, null, null, null, null, null, "REPLAY_FAILED");
        if (!ProjectionNativeImage.HasInstalledDescriptor(serviceRoot))
            return new("not_installed", "NOT_INSTALLED", "unknown", null, null, null, null, null, null, null);
        return new("unavailable", "PROJECTOR_UNAVAILABLE", "application_offline", true, null, null, null, null, null, null);
    }
}

public sealed partial class LedgerInstance
{
    internal MutationRoutedStatus? ReadServiceStatus(Guid? replayId = null)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (serviceTarget is null) return null;
        if (!MutationClientPlatform.Supported)
            throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4,
                "Registered advisory status requires its installed service.");
        return MutationLegacyRouting.Status(serviceTarget, replayId);
    }

    internal (AuthorizationSnapshot Local, bool Authorized) CaptureManagedStatus()
    {
        var binding = Bound();
        var inventory = Inventory();
        var local = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), binding);
        var shared = AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding);
        // Current authority is checked again by every new signing operation.
        // This read does not reclassify names or resolve pending request custody.
        return (local, local.AuthorizedKeys.Contains(PublicKey) && shared.AuthorizedKeys.Contains(PublicKey));
    }
}
