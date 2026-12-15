using System.Text.Json;

namespace UserDimensions.Ledger;

// Private intent only. A descriptor identifies the independently verified owner
// evidence needed after a crash. It never authorizes a product operation.
internal abstract record ServiceRecoveryProof(string TargetDigest)
{
    internal abstract void Validate(string name, EventLogSchema.Correlation correlation);

    internal static ServiceRecoveryProof Decode(JsonElement value)
    {
        if (StrictJson.Integer(value, "Version") == 1)
        {
            StrictJson.Fields(value,"Version","Stage","TargetDigest","IntentDigest","Count","Position","Block");
            return value.Deserialize<ServiceLogRecovery>() ?? throw new InvalidDataException();
        }
        if (StrictJson.Integer(value,"Version") == 3)
        {
            StrictJson.Fields(value,"Version","TargetDigest","InstallReplay","Generation","Checkpoint","ImageHash","MapHash","ProgressHash");
            return value.Deserialize<CheckpointLogRecovery>() ?? throw new InvalidDataException();
        }
        StrictJson.Fields(value,"Version","TargetDigest","Automatic","Reason","Phase");
        return value.Deserialize<ReplayLogRecovery>() ?? throw new InvalidDataException();
    }
}

internal sealed record ReplayLogRecovery(int Version, string TargetDigest, bool Automatic, string? Reason,
    string Phase) : ServiceRecoveryProof(TargetDigest)
{
    internal override void Validate(string name, EventLogSchema.Correlation correlation)
    {
        _ = StrictJson.Hex(TargetDigest,32);
        bool expected = Phase == "REQUESTED" && name == "REPLAY_REQUESTED" ||
            Phase == "AWAITING_CONTEXT" && name == "REPLAY_PHASE_CHANGED";
        if (Version != 2 || !expected || correlation.ReplayId is null ||
            correlation.DatabaseId is null || !ProjectionReplayEntry.ValidReason(Automatic,Reason))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    internal object? VerifiedDetail(Guid replayId, ProjectionReplayEntry? entry)
    {
        if (entry is null || entry.ReplayId != replayId || entry.Automatic != Automatic || entry.Reason != Reason)
            return null;
        // Every independently confirmed journal entry began with admission.
        // A pending/terminal entry alone cannot establish activation or SQL results.
        return Phase == "REQUESTED"
            ? new { reason=EventDiagnostics.ReplayReason(entry.EffectiveReason), history_revision=(string?)null }
            : EventDiagnostics.PhaseDetails("AWAITING_CONTEXT");
    }
}

internal sealed record ServiceLogRecovery(int Version, string Stage, string TargetDigest,
    string IntentDigest, int Count, int Position, Guid? Block) : ServiceRecoveryProof(TargetDigest)
{
    internal static ServiceLogRecovery For(string stage, MutationDatabaseTarget target,
        FrozenIntent intent, int position = -1) =>
        new(1, stage, MutationCallBinding.TargetDigest(target), MutationCallBinding.ContentDigest(intent),
            intent.Count, position, position < 0 ? null : intent.EventAt(position).BlockId);

    internal override void Validate(string name, EventLogSchema.Correlation c)
    {
        _ = StrictJson.Hex(TargetDigest, 32);
        _ = StrictJson.Hex(IntentDigest, 32);
        bool validStage = Stage switch {
            "P" or "A" => name == "SERVICE_REQUEST_STATE" && Position == -1 && Block is null,
            "PUBLICATION" => name == "PUBLICATION_DURABLE" && Position >= 0 && Position < Count &&
                Block is not null && Block != Guid.Empty,
            _ => false
        };
        if (Version != 1 || !validStage || Count < 1 || Count > FrozenIntent.MaxEvents ||
            c.RequestId is null || c.DatabaseId is null)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    internal bool ConfirmsUnsigned(MutationRequestObservation facts)
    {
        if (Stage != "PUBLICATION" || !facts.AcceptanceConfirmed || !facts.PreparationConfirmed ||
            facts.FrozenContentHash != IntentDigest || facts.Events.Count != Count)
            return false;
        // ObserveCore supplies this status only for an independently committed
        // obsolete receipt with no conflicting signed, candidate or publication evidence.
        var member = facts.Events.SingleOrDefault(item => item.Position == Position);
        return member is { RecordedDurable: false, Hash: null, RetainedStatus: "obsolete_not_published" } &&
            member.Block == Block;
    }

    internal object? VerifiedDetail(MutationRequestObservation facts)
    {
        if (facts.FrozenContentHash != IntentDigest || facts.Events.Count != Count) return null;
        if ((Stage == "P" && facts.PreparationConfirmed) || (Stage == "A" && facts.AcceptanceConfirmed))
            return EventDiagnostics.ObservationDetails("RECONCILED", facts);
        if (Stage != "PUBLICATION" || !facts.AcceptanceConfirmed) return null;
        var e = facts.Events.SingleOrDefault(item => item.Position == Position);
        return e is {RecordedDurable:true, Hash:not null, RetainedStatus:"retained"} && e.Block == Block
            ? new {event_guid=e.Block.ToString("D"), ordinal=Position+1,
                required_count=EventLogSchema.Number(Count), ack_id=(string?)null,
                coverage_first=(int?)null, coverage_last=(int?)null, origin="RETAINED_RECONCILIATION"}
            : null;
    }
}

// The proposed stage identifies the original obligation but cannot establish
// a commit. Recovery needs its separately confirmed install witness AND the
// verified SQLite image, GUID map and checkpoint. Never report activation here.
internal sealed record CheckpointLogRecovery(int Version,string TargetDigest,Guid InstallReplay,
    Guid Generation,Guid Checkpoint,string ImageHash,string MapHash,string ProgressHash) : ServiceRecoveryProof(TargetDigest)
{
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static CheckpointLogRecovery For(MutationDatabaseTarget target,Guid replay,ProjectionStagingWriter.Stage stage) =>
        new(3,MutationCallBinding.TargetDigest(target),replay,stage.Generation,stage.Checkpoint,
            stage.ImageHash,stage.MapHash,stage.ProgressHash);

    internal override void Validate(string name,EventLogSchema.Correlation correlation)
    {
        _=StrictJson.Hex(TargetDigest,32);
        foreach(var hash in new[]{ImageHash,MapHash,ProgressHash}) _=StrictJson.Hex(hash,64);
        if(Version!=3 || name!="PROJECTION_CHECKPOINT_COMMITTED" || correlation.DatabaseId is null ||
            InstallReplay==Guid.Empty || Checkpoint==Guid.Empty || Generation==Guid.Empty ||
            correlation.GenerationId!=Generation || correlation.ReplayId is {} replay && replay!=InstallReplay)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    internal bool Matches(ProjectionInstallEvidence? evidence) =>
        evidence is not null && evidence.ReplayId==InstallReplay && evidence.Generation==Generation &&
        evidence.Checkpoint==Checkpoint && evidence.ImageHash==ImageHash &&
        evidence.MapHash==MapHash && evidence.ProgressHash==ProgressHash;

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal object? VerifiedDetail(ProjectionInstallEvidence? evidence,ProjectionStagingWriter.VerifiedProgress? progress)
    {
        if(!Matches(evidence) || progress is null || progress.Generation!=Generation ||
            progress.Checkpoint!=Checkpoint || progress.ImageHash!=ImageHash) return null;
        return EventDiagnostics.CheckpointDetails(progress);
    }
}
