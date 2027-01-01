using System.Text.Json;

namespace UserDimensions.Ledger;

// Decode only after the endpoint identity and exact call envelope have been
// verified. These checks establish correspondence, not independent durability
// or canonical authority. Those remain the authenticated service's obligations.
internal static class MutationPipeResults
{
    internal static MutationRoutedProjectionExecution ProjectionExecution(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, Guid replayId)
    {
        StrictJson.Fields(data, "Target", "Correlation", "ReplayId", "Generation", "Checkpoint");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation &&
            StrictJson.Uuid(StrictJson.Text(data, "ReplayId")) == replayId,
            "SERVICE_RESPONSE_INVALID", 4, "Projection completion differs from the authenticated replay.");
        return new(target, correlation, replayId, StrictJson.Uuid(StrictJson.Text(data, "Generation")),
            StrictJson.Uuid(StrictJson.Text(data, "Checkpoint")));
    }
    internal static MutationRoutedProjectionRead ProjectionRead(JsonElement data, MutationDatabaseTarget target,
        Guid leaseId, Guid? requestedGeneration, bool release, bool subscribed = false, bool checkpointBound = false)
    {
        if (checkpointBound)
        {
            Errors.Require(subscribed && !release, "SERVICE_RESPONSE_INVALID", 4, "Expected checkpoint subscription.");
            StrictJson.Fields(data, "Target", "Correlation", "Generation", "Released", "ImageHash", "ValidBeforeUtcMs",
#if UDDL_WIN_REGISTERED_WAL
                "WalObjects",
#endif
                "Checkpoint");
        }
        else if (subscribed)
#if UDDL_WIN_REGISTERED_WAL
            StrictJson.Fields(data, "Target", "Correlation", "Generation", "Released", "ImageHash", "ValidBeforeUtcMs", "WalObjects");
#else
            StrictJson.Fields(data, "Target", "Correlation", "Generation", "Released", "ImageHash", "ValidBeforeUtcMs");
#endif
        else StrictJson.Fields(data, "Target", "Correlation", "Generation", "Released", "ImageHash");
        var observed = StrictJson.Uuid(StrictJson.Text(data, "Generation"));
        var hash = data.GetProperty("ImageHash").ValueKind == JsonValueKind.Null ? null : StrictJson.Text(data, "ImageHash");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == leaseId &&
            (requestedGeneration is null || requestedGeneration == observed) &&
            data.GetProperty("Released").GetBoolean() == release && (hash is null) == release,
            "SERVICE_RESPONSE_INVALID", 4, "Projection lease evidence differs from the original generation operation.");
        if (hash is not null) _ = StrictJson.Hex(hash, 64);
        return new(target, leaseId, observed, release, hash)
            {
#if UDDL_WIN_REGISTERED_WAL
                WalObjects = subscribed ? Binary.Hex(StrictJson.Hex(StrictJson.Text(data, "WalObjects"), 60,
                    "SERVICE_RESPONSE_INVALID")) : null,
#endif
                Checkpoint = checkpointBound ? StrictJson.Uuid(StrictJson.Text(data, "Checkpoint")) : null,
                ValidBeforeUtcMs = subscribed ? StrictJson.Integer(data, "ValidBeforeUtcMs") : null
            };
    }
    internal static MutationRoutedProjectionWork ProjectionWork(JsonElement data, MutationDatabaseTarget target, Guid correlation)
    {
        StrictJson.Fields(data, "Target", "Correlation", "ReplayId");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Projection work differs from the authenticated observation.");
        var replayId = data.GetProperty("ReplayId").ValueKind == JsonValueKind.Null
            ? (Guid?)null : StrictJson.Uuid(StrictJson.Text(data, "ReplayId"));
        return new(target, correlation, replayId);
    }
    internal static MutationRoutedProjectionHint ProjectionHint(JsonElement data, MutationDatabaseTarget target, Guid correlation)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Changed");
        var changed = data.GetProperty("Changed");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation &&
            changed.ValueKind is JsonValueKind.True or JsonValueKind.False,
            "SERVICE_RESPONSE_INVALID", 4, "Projection hint differs from the authenticated wait.");
        return new(target, correlation, changed.GetBoolean());
    }
    internal static MutationRoutedProjectionClaim ProjectionClaim(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, Guid replayId)
    {
        StrictJson.Fields(data, "Target", "Correlation", "ReplayId", "Generation", "Drained");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation &&
            StrictJson.Uuid(StrictJson.Text(data, "ReplayId")) == replayId,
            "SERVICE_RESPONSE_INVALID", 4, "Projection claim differs from the original replay or request.");
        return new(target, correlation, replayId, StrictJson.Uuid(StrictJson.Text(data, "Generation")),
            data.GetProperty("Drained").GetBoolean());
    }
    internal static MutationRoutedReplay Replay(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, Guid replayId, bool request)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Replay", "Disposition", "RequestDurable");
        var replay = ReadStatusReplay(data.GetProperty("Replay")) ??
            throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "The replay receipt is missing.");
        var durable = data.GetProperty("RequestDurable");
        var disposition = data.GetProperty("Disposition");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation &&
            replay.ReplayId == replayId &&
            (request
                ? !replay.Automatic && durable.ValueKind == JsonValueKind.True &&
                    disposition.ValueKind == JsonValueKind.String &&
                    (disposition.GetString() == "existing" || disposition.GetString() == "admitted" && replay.State == "pending")
                : durable.ValueKind == JsonValueKind.Null && disposition.ValueKind == JsonValueKind.Null),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid or mismatched replay result evidence.");
        return new(target, correlation, replay,
            request ? disposition.GetString() : null, request ? true : null);
    }

    internal static SignedBlock Genesis(JsonElement data, MutationDatabaseTarget target, Guid correlation)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Bytes");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Genesis recovery correlation changed.");
        var encoded = StrictJson.Text(data, "Bytes");
        Errors.Require(encoded.Length == 304, "SERVICE_RESPONSE_INVALID", 4, "Genesis response is not bounded.");
        var raw = Convert.FromBase64String(encoded);
        Errors.Require(raw.Length == 227 && Convert.ToBase64String(raw) == encoded,
            "SERVICE_RESPONSE_INVALID", 4, "Genesis response framing differs.");
        var block = BlockCodec.Parse(raw, new ResourceLimits());
        Errors.Require(block.IsGenesis && block.LedgerId == target.LedgerId && block.Hash == target.GenesisHash,
            "SERVICE_RESPONSE_INVALID", 4, "Recovery response differs from the exact original genesis pin.");
        return block;
    }

    internal static IReadOnlyList<SignedBlock> History(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, MutationHistorySelection selection)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Bytes");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Historical selection correlation changed.");
        var encoded = StrictJson.Text(data, "Bytes");
        Errors.Require(encoded.Length <= 4 * ((MutationHistorySelection.MaxResultBytes + 2) / 3),
            "SERVICE_RESPONSE_INVALID", 4, "Historical response exceeds its exact bound.");
        var bytes = Convert.FromBase64String(encoded);
        Errors.Require(Convert.ToBase64String(bytes) == encoded, "SERVICE_RESPONSE_INVALID", 4,
            "Historical response has noncanonical encoding.");
        return selection.ReadResult(bytes, target).AsReadOnly();
    }

    internal static MutationRoutedConfiguration Configuration(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, MutationConfigurationInput? change)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Limits", "ConfigFileVersion",
            "ProjectionDelaySeconds", "ChangedName", "Durable");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Configuration correlation changed.");
        var values = data.GetProperty("Limits");
        StrictJson.Fields(values, "MaxRawBlockBytes", "MaxDecompressedEventBytes",
            "MaxInflightImportBytes", "PerBlockTimeoutSeconds");
        var limits = new ResourceLimits(StrictJson.Integer(values, "MaxRawBlockBytes"),
            StrictJson.Integer(values, "MaxDecompressedEventBytes"), StrictJson.Integer(values, "MaxInflightImportBytes"),
            StrictJson.Integer(values, "PerBlockTimeoutSeconds"));
        LedgerInstance.ValidateLimits(limits);
        var version = data.GetProperty("ConfigFileVersion").ValueKind == JsonValueKind.Null
            ? (long?)null : StrictJson.Integer(data, "ConfigFileVersion");
        var delay = StrictJson.Integer(data, "ProjectionDelaySeconds");
        var name = data.GetProperty("ChangedName");
        var durable = data.GetProperty("Durable");
        Errors.Require(version is null or 1 or 2 && delay <= LedgerInstance.MaximumProjectionDelaySeconds &&
            (version == 2 || delay == LedgerInstance.DefaultProjectionDelaySeconds),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid configuration version or effective projection delay.");
        Errors.Require(change is null
                ? name.ValueKind == JsonValueKind.Null && durable.ValueKind == JsonValueKind.Null
                : version == 2 && name.ValueKind == JsonValueKind.String && name.GetString() == change.Name &&
                    durable.ValueKind == JsonValueKind.True &&
                    (change.ChangesProjectionDelay ? delay == change.Value : change.Apply(limits) == limits),
            "SERVICE_RESPONSE_INVALID", 4,
            "Configuration result differs from the requested field value.");
        return new(target, correlation, limits, version, delay, change?.Name, change is null ? null : true);
    }

    private static MutationBlockStatus BlockStatus(JsonElement row)
    {
        StrictJson.Fields(row, "Block", "Hash", "Status", "Authorization", "Reason");
        var block = StrictJson.Uuid(StrictJson.Text(row, "Block"));
        var hash = StrictJson.Text(row, "Hash");
        _ = StrictJson.Hex(hash, 64);
        var status = StrictJson.Text(row, "Status");
        var authorization = StrictJson.Text(row, "Authorization");
        var reason = Code(row, "Reason");
        Errors.Require(block != Guid.Empty &&
            ((status == "retained" && authorization == "authorized" && reason == "AUTHORIZED_RETAINED") ||
             (status == "pending" && authorization == "pending" && reason == "PENDING_AUTHORITY") ||
             (status == "quarantined" &&
              ((reason == "GENESIS_CONFLICT" && authorization is "authorized" or "pending" or "unauthorized") ||
               (reason == "UNAUTHORIZED_AT_POSITION" && authorization == "unauthorized")))),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid bounded canonical classification.");
        return new(block, hash, status, authorization, reason);
    }

    internal static MutationRoutedImport Import(JsonElement data, MutationDatabaseTarget target, MutationHistoryInput incoming)
    {
        StrictJson.Fields(data, "Target", "Request", "Block", "Duplicate", "Durable");
        var block = BlockStatus(data.GetProperty("Block"));
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Request")) == incoming.BlockId &&
            block.Block == incoming.BlockId && block.Hash == incoming.Hash &&
            data.GetProperty("Durable").GetBoolean(), "SERVICE_RESPONSE_INVALID", 4,
            "Import result differs from the exact original or qualified service outcome.");
        return new(target, incoming.BlockId, block, data.GetProperty("Duplicate").GetBoolean(), true);
    }

    internal static MutationRoutedClassifications Classify(JsonElement data, MutationDatabaseTarget target,
        Guid correlation, MutationHistoryInput selection)
    {
        StrictJson.Fields(data, "Target", "Correlation", "Blocks");
        var rows = data.GetProperty("Blocks");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation &&
            rows.ValueKind == JsonValueKind.Array && rows.GetArrayLength() == selection.Keys.Count,
            "SERVICE_RESPONSE_INVALID", 4, "Classification cohort/correlation changed.");
        var values = new List<MutationBlockStatus>(selection.Keys.Count);
        int i = 0;
        foreach (var row in rows.EnumerateArray())
        {
            var value = BlockStatus(row); var key = selection.Keys[i++];
            Errors.Require(value.Block == key.Block && value.Hash == key.Hash, "SERVICE_RESPONSE_INVALID", 4,
                "Classification changed the selected original or order.");
            values.Add(value);
        }
        return new(target, correlation, values.AsReadOnly());
    }

    internal static MutationRoutedStatus Status(JsonElement routed, MutationDatabaseTarget target, Guid correlation, Guid? replayId = null)
    {
        StrictJson.Fields(routed, "Target", "Correlation", "Authorized", "RetainedCount", "PendingCount", "QuarantinedCount",
            "ProjectionDelaySeconds", "ObservedUtcMs", "LatestReplay", "SelectedReplay", "LastCompletedGeneration", "ReplayRecoveryCode", "Projection");
        long retained = StrictJson.Integer(routed, "RetainedCount");
        long pending = StrictJson.Integer(routed, "PendingCount");
        long quarantined = StrictJson.Integer(routed, "QuarantinedCount");
        var delay = StrictJson.Integer(routed, "ProjectionDelaySeconds");
        var observed = SignedInteger(routed, "ObservedUtcMs");
        var latest = ReadStatusReplay(routed.GetProperty("LatestReplay"));
        var selected = ReadStatusReplay(routed.GetProperty("SelectedReplay"));
        var generation = routed.GetProperty("LastCompletedGeneration").ValueKind == JsonValueKind.Null
            ? (Guid?)null : StrictJson.Uuid(StrictJson.Text(routed, "LastCompletedGeneration"));
        var recovery = routed.GetProperty("ReplayRecoveryCode").ValueKind == JsonValueKind.Null
            ? null : Code(routed, "ReplayRecoveryCode");
        var projection = ProjectionStatus(routed.GetProperty("Projection"), observed, delay);
        Errors.Require(StrictJson.Uuid(StrictJson.Text(routed, "Correlation")) == correlation &&
            retained <= int.MaxValue && pending <= retained && quarantined <= retained - pending &&
            (projection.PendingAuthorization is null || projection.PendingAuthorization <= pending) &&
            delay <= LedgerInstance.MaximumProjectionDelaySeconds && (selected is null || selected.ReplayId == replayId) &&
            (recovery is null || latest is null && selected is null && generation is null) &&
            (projection.Checkpoint is null || projection.Checkpoint.Generation == generation) &&
            (projection.ActiveReplayId is null || latest?.ReplayId == projection.ActiveReplayId && latest.State == "pending"),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid correlated advisory status counts.");
        return new(target, correlation, routed.GetProperty("Authorized").GetBoolean(),
            (int)retained, (int)pending, (int)quarantined, delay, observed, latest, selected, generation, recovery, projection);
    }

    private static ProjectionServiceStatus ProjectionStatus(JsonElement value, long observed, long delay)
    {
        StrictJson.Fields(value, "State", "ReadGateReason", "Availability", "ReconstructionRequired", "Checkpoint",
            "Age", "PendingByAge", "ActiveReplayId", "ActivePhase", "RecoveryCode", "PendingDependencies", "PendingAuthorization");
        string state = StrictJson.Text(value, "State");
        string availability = StrictJson.Text(value, "Availability");
        string? reason = OptionalCode("ReadGateReason"), recovery = OptionalCode("RecoveryCode");
        var required = value.GetProperty("ReconstructionRequired");
        bool? rebuild = required.ValueKind == JsonValueKind.Null ? null : required.GetBoolean();
        var active = value.GetProperty("ActiveReplayId").ValueKind == JsonValueKind.Null ? (Guid?)null :
            StrictJson.Uuid(StrictJson.Text(value, "ActiveReplayId"));
        string? phase = value.GetProperty("ActivePhase").ValueKind == JsonValueKind.Null ? null :
            StrictJson.Text(value, "ActivePhase");
        var ageCount = value.GetProperty("PendingByAge").ValueKind == JsonValueKind.Null ? (int?)null :
            checked((int)StrictJson.Integer(value, "PendingByAge"));
        var pendingDependencies = value.GetProperty("PendingDependencies").ValueKind == JsonValueKind.Null ? (int?)null :
            checked((int)StrictJson.Integer(value, "PendingDependencies"));
        var pendingAuthorization = value.GetProperty("PendingAuthorization").ValueKind == JsonValueKind.Null ? (int?)null :
            checked((int)StrictJson.Integer(value, "PendingAuthorization"));
        var checkpoint = value.GetProperty("Checkpoint");
        var age = value.GetProperty("Age");
        ProjectionStatusCheckpoint? applied = null;
        ProjectionStatusAge? evaluated = null;
        if (checkpoint.ValueKind != JsonValueKind.Null)
        {
            StrictJson.Fields(checkpoint, "Id", "Generation", "HistoryRevision", "AppliedEventCount");
            var revision = StrictJson.Text(checkpoint, "HistoryRevision");
            _ = StrictJson.Hex(revision, 32);
            applied = new(StrictJson.Uuid(StrictJson.Text(checkpoint, "Id")), StrictJson.Uuid(StrictJson.Text(checkpoint, "Generation")),
                revision, checked((int)StrictJson.Integer(checkpoint, "AppliedEventCount")));
        }
        if (age.ValueKind != JsonValueKind.Null)
        {
            StrictJson.Fields(age, "EvaluatedUtcMs", "CutoffUtcMs", "DelaySeconds", "HistoryRevision");
            var revision = StrictJson.Text(age, "HistoryRevision");
            _ = StrictJson.Hex(revision, 32);
            var ageDelay = StrictJson.Integer(age, "DelaySeconds");
            var evaluatedUtc = SignedInteger(age, "EvaluatedUtcMs");
            var cutoff = SignedInteger(age, "CutoffUtcMs");
            Errors.Require(evaluatedUtc == observed && ageDelay == delay &&
                (Int128)cutoff == (Int128)evaluatedUtc - (Int128)ageDelay * 1000,
                "SERVICE_RESPONSE_INVALID", 4, "Projection age evidence does not match the observed cutoff.");
            evaluated = new(evaluatedUtc, cutoff, ageDelay, revision);
        }
        bool coherent = state switch
        {
            "ready" => reason is null && availability == "available" && rebuild == false && active is null && recovery is null,
            "rebuilding" => reason == "REPLAY_IN_PROGRESS" && availability == "available" && rebuild == true &&
                active is not null && phase is "draining" or "rebuilding" or "validating",
            "reconciling" => reason is "RECOVERY_REQUIRED" or "RECONSTRUCTION_REQUIRED" && availability == "ownership_unresolved" &&
                rebuild == true && recovery is not null,
            "failed" => reason == "REPLAY_FAILED" && rebuild == true,
            "not_installed" => reason == "NOT_INSTALLED" && availability == "unknown" && rebuild is null,
            "unavailable" => reason == "PROJECTOR_UNAVAILABLE" && availability == "application_offline" && rebuild == true,
            _ => false
        };
        Errors.Require(coherent && (active is null) == (phase is null) && (state == "rebuilding") == active.HasValue &&
            (state == "ready" ? applied is not null && evaluated is not null && ageCount is not null :
                applied is null && evaluated is null && ageCount is null && pendingDependencies is null),
            "SERVICE_RESPONSE_INVALID", 4, "The projection observation has inconsistent readiness evidence.");
        return new(state, reason, availability, rebuild, applied, evaluated, ageCount, active, phase, recovery, pendingDependencies, pendingAuthorization);

        string? OptionalCode(string name) => value.GetProperty(name).ValueKind == JsonValueKind.Null ? null : Code(value, name);
    }

    private static long SignedInteger(JsonElement value, string name)
    {
        var element = value.GetProperty(name);
        if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out var result) &&
            element.GetRawText() == result.ToString(System.Globalization.CultureInfo.InvariantCulture)) return result;
        throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Projection status requires an exact signed integer.");
    }

    private static ProjectionReplayEntry? ReadStatusReplay(JsonElement entry)
    {
        if (entry.ValueKind == JsonValueKind.Null) return null;
        bool hasTerminal = entry.TryGetProperty("CompletedUtcMs", out var completedValue);
        bool hasFailure = entry.TryGetProperty("FailureCode", out var failureValue);
        bool hasNative = entry.TryGetProperty("NativeExtendedCode", out var nativeValue);
        bool hasStart = entry.TryGetProperty("StartedUtcMs", out var startedValue);
        StrictJson.Fields(entry, hasStart
            ? ["ReplayId", "Automatic", "State", "Generation", "Reason", "CompletedUtcMs", "EvaluatedEvents", "FailureCode", "NativeExtendedCode", "StartedUtcMs"]
            : hasNative
            ? ["ReplayId", "Automatic", "State", "Generation", "Reason", "CompletedUtcMs", "EvaluatedEvents", "FailureCode", "NativeExtendedCode"]
            : hasFailure
            ? ["ReplayId", "Automatic", "State", "Generation", "Reason", "CompletedUtcMs", "EvaluatedEvents", "FailureCode"]
            : hasTerminal
            ? ["ReplayId", "Automatic", "State", "Generation", "Reason", "CompletedUtcMs", "EvaluatedEvents"]
            : ["ReplayId", "Automatic", "State", "Generation", "Reason"]);
        var state = StrictJson.Text(entry, "State");
        var generation = entry.GetProperty("Generation").ValueKind == JsonValueKind.Null
            ? (Guid?)null : StrictJson.Uuid(StrictJson.Text(entry, "Generation"));
        var automatic = entry.GetProperty("Automatic").GetBoolean();
        var reason = entry.GetProperty("Reason").ValueKind == JsonValueKind.Null ? null : StrictJson.Text(entry, "Reason");
        long? completed = hasTerminal && completedValue.ValueKind != JsonValueKind.Null ? SignedInteger(entry, "CompletedUtcMs") : null;
        long? evaluated = hasTerminal && entry.GetProperty("EvaluatedEvents").ValueKind != JsonValueKind.Null
            ? StrictJson.Integer(entry, "EvaluatedEvents") : null;
        string? failure = hasFailure && failureValue.ValueKind != JsonValueKind.Null ? Code(entry, "FailureCode") : null;
        long? nativeExtended = hasNative && nativeValue.ValueKind != JsonValueKind.Null
            ? StrictJson.Integer(entry, "NativeExtendedCode") : null;
        long? started = hasStart && startedValue.ValueKind != JsonValueKind.Null ? SignedInteger(entry, "StartedUtcMs") : null;
        Errors.Require(state is "pending" or "complete" or "failed" && (state == "complete") == generation.HasValue &&
            ProjectionReplayEntry.ValidReason(automatic, reason) && (completed is null || state != "pending") &&
            (evaluated is null || (state == "complete" && completed is not null && evaluated <= int.MaxValue)) &&
            ProjectionReplayEntry.ValidFailure(failure, nativeExtended) &&
            (failure is null || (state == "failed" && completed is not null)),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid replay state in advisory status.");
        return new(StrictJson.Uuid(StrictJson.Text(entry, "ReplayId")), automatic, state, generation, reason, completed, (int?)evaluated, failure, (int?)nativeExtended, started);
    }

    internal static MutationRoutedLocation Location(JsonElement routed, MutationDatabaseTarget target, Guid correlation)
    {
        // The caller already verified the exact target and authenticated endpoint.
        StrictJson.Fields(routed, "Target", "Correlation", "Registered");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(routed, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Routing response changed its correlation.");
        return new(target, correlation, routed.GetProperty("Registered").GetBoolean());
    }

    internal static MutationRequestObservation Observe(JsonElement routed, FrozenIntent frozen)
        => ParseObservation(routed, frozen.Request, frozen);

    internal static MutationRequestObservation ObserveRetained(JsonElement routed, Guid originalRequest)
        => ParseObservation(routed, originalRequest, null);

    private static MutationRequestObservation ParseObservation(JsonElement routed, Guid originalRequest, FrozenIntent? frozen)
    {
        StrictJson.Fields(routed, "Target", "Request");
        var r = routed.GetProperty("Request");
        StrictJson.Fields(r, "Request", "PreparedObserved", "HeadObserved", "PublicationComplete",
            "Code", "Events", "FrozenContentHash", "PreparationConfirmed", "AcceptanceConfirmed",
            "CancellationObserved", "CancellationConfirmed", "ExecutionFenced", "ExecutionFenceConfirmed",
            "ExecutionAbandoned", "AbandonmentConfirmed");
        var request = StrictJson.Uuid(StrictJson.Text(r, "Request"));
        var digest = StrictJson.Text(r, "FrozenContentHash");
        _ = StrictJson.Hex(digest, 32);
        Errors.Require(request == originalRequest && (frozen is null || digest == MutationCallBinding.ContentDigest(frozen)),
            "REQUEST_CONFLICT", 4, "Service observation differs from the exact frozen request.");
        bool prepared = r.GetProperty("PreparedObserved").GetBoolean();
        bool head = r.GetProperty("HeadObserved").GetBoolean();
        bool complete = r.GetProperty("PublicationComplete").GetBoolean();
        bool preparedConfirmed = r.GetProperty("PreparationConfirmed").GetBoolean();
        bool acceptedConfirmed = r.GetProperty("AcceptanceConfirmed").GetBoolean();
        bool canceled = r.GetProperty("CancellationObserved").GetBoolean();
        bool cancellationConfirmed = r.GetProperty("CancellationConfirmed").GetBoolean();
        bool fenced = r.GetProperty("ExecutionFenced").GetBoolean();
        bool fenceConfirmed = r.GetProperty("ExecutionFenceConfirmed").GetBoolean();
        bool abandoned = r.GetProperty("ExecutionAbandoned").GetBoolean();
        bool abandonmentConfirmed = r.GetProperty("AbandonmentConfirmed").GetBoolean();
        string fenceCode = abandoned
            ? (abandonmentConfirmed ? "REQUEST_RESET_ABANDONED" : "REQUEST_RESET_ABANDONMENT_UNCONFIRMED")
            : (fenceConfirmed ? "REQUEST_RESET_FENCED" : "REQUEST_RESET_FENCE_UNCONFIRMED");
        var code = Code(r, "Code");
        var events = r.GetProperty("Events");
        Errors.Require(events.ValueKind == JsonValueKind.Array && events.GetArrayLength() is > 0 and <= FrozenIntent.MaxEvents &&
            (frozen is null || events.GetArrayLength() == frozen.Count),
            "SERVICE_RESPONSE_INVALID", 4, "Service observation has an incomplete event inventory.");
        var observed = new List<MutationEventObservation>(events.GetArrayLength());
        var ids = new HashSet<Guid>();
        int position = 0;
        bool allDurable = true;
        int remainingOmissions = MutationEventProjection.DetailLimit;
        (Guid? Generation, Guid? Checkpoint)? currentProjection = null;
        foreach (var e in events.EnumerateArray())
        {
            bool hasProjection = e.TryGetProperty("Projection", out var projectionValue);
            StrictJson.Fields(e, hasProjection
                ? ["Position", "Block", "Hash", "RecordedDurable", "RetainedStatus", "Projection"]
                : ["Position", "Block", "Hash", "RecordedDurable", "RetainedStatus"]);
            var id = StrictJson.Uuid(StrictJson.Text(e, "Block"));
            Errors.Require(StrictJson.Integer(e, "Position") == position && id != Guid.Empty && ids.Add(id) &&
                (frozen is null || id == frozen.EventAt(position).BlockId),
                "SERVICE_RESPONSE_INVALID", 4, "Service observation changed ordered event identity.");
            var h = e.GetProperty("Hash");
            string? hash = h.ValueKind == JsonValueKind.Null ? null : StrictJson.Text(e, "Hash");
            if (hash is not null) _ = StrictJson.Hex(hash, 64);
            bool durable = e.GetProperty("RecordedDurable").GetBoolean();
            var status = StrictJson.Text(e, "RetainedStatus");
            Errors.Require(status.Length is > 0 and <= 80 && status.All(c => c is >= 'a' and <= 'z' or '_') &&
                (!durable || hash is not null) &&
                (status != "obsolete_not_published" || (acceptedConfirmed && !durable && hash is null)),
                "SERVICE_RESPONSE_INVALID", 4, "Invalid event evidence.");
            allDurable &= durable;
            var projection = hasProjection && projectionValue.ValueKind != JsonValueKind.Null
                ? ParseEventProjection(projectionValue, hash, status, ref remainingOmissions) : null;
            Errors.Require(status != "obsolete_not_published" || projection is not null,
                "SERVICE_RESPONSE_INVALID", 4, "Unsigned terminal evidence lacks its projection disposition.");
            if (projection is not null)
            {
                if (projection.Generation is not null && projection.State != "obsolete_not_published")
                {
                    var checkpoint = (projection.Generation, projection.Checkpoint);
                    Errors.Require(currentProjection is null || currentProjection == checkpoint,
                        "SERVICE_RESPONSE_INVALID", 4, "Current projection effects disagree on the evaluated checkpoint.");
                    currentProjection = checkpoint;
                }
                if (frozen is not null)
                {
                    var body = frozen.EventAt(position).Body;
                    Errors.Require(body[0] < 0x20, "SERVICE_RESPONSE_INVALID", 4,
                        "Projection effects require an original frozen relational event.");
                    if (projection.Omissions.Count != 0)
                    {
                        var table = EventCodec.Decode(body).TableId;
                        Errors.Require(projection.Omissions.All(omission => omission.Table == table),
                            "SERVICE_RESPONSE_INVALID", 4, "Projection omissions differ from the original frozen relational target.");
                    }
                }
            }
            observed.Add(new(position++, id, hash, durable, status, projection));
        }
        Errors.Require((!head || prepared) && (!preparedConfirmed || prepared) &&
            (!acceptedConfirmed || (preparedConfirmed && head)) &&
            (!complete || (acceptedConfirmed && allDurable)) &&
            (!cancellationConfirmed || canceled) &&
            (!fenceConfirmed || fenced) &&
            (!fenced || (preparedConfirmed && !canceled && !cancellationConfirmed)) &&
            (!abandonmentConfirmed || abandoned) &&
            (!abandoned || (fenceConfirmed && preparedConfirmed && !complete && !canceled && !allDurable)) &&
            (fenced == (code is "REQUEST_RESET_FENCED" or "REQUEST_RESET_FENCE_UNCONFIRMED" or
                "REQUEST_RESET_ABANDONED" or "REQUEST_RESET_ABANDONMENT_UNCONFIRMED") || complete) &&
            (complete || !fenced || code == fenceCode) &&
            (!canceled || (!prepared && !head && !preparedConfirmed && !acceptedConfirmed && !complete &&
                observed.All(e => !e.RecordedDurable && e.Hash is null && e.RetainedStatus == "not_published") &&
                code == (cancellationConfirmed ? "CANCELED_NOT_PUBLISHED" : "CANCELLATION_PENDING"))),
            "SERVICE_RESPONSE_INVALID", 4, "Completion lacks the required distinct custody/event evidence.");
        if (code is "PREPARATION_RESERVED" or "CANCELLATION_RESERVED")
            Errors.Require(!prepared && !head && !complete && !preparedConfirmed && !acceptedConfirmed &&
                !canceled && !cancellationConfirmed &&
                observed.All(e => !e.RecordedDurable && e.Hash is null && e.RetainedStatus == "unproven"),
                "SERVICE_RESPONSE_INVALID", 4, "An initial reservation cannot claim custody or a terminal result.");
        if (code == "OBSOLETE_NOT_PUBLISHED")
            Errors.Require(acceptedConfirmed && !complete && !fenced && !canceled &&
                observed.Any(e => e.RetainedStatus == "obsolete_not_published") &&
                observed.All(e => e.RecordedDurable || e.RetainedStatus == "obsolete_not_published"),
                "SERVICE_RESPONSE_INVALID", 4, "An obsolete terminal request requires exact outcomes at all positions.");
        return new(request, prepared, head, complete, code, observed.AsReadOnly(), digest) {
            PreparationConfirmed = preparedConfirmed, AcceptanceConfirmed = acceptedConfirmed,
            CancellationObserved = canceled, CancellationConfirmed = cancellationConfirmed,
            ExecutionFenced = fenced, ExecutionFenceConfirmed = fenceConfirmed,
            ExecutionAbandoned = abandoned, AbandonmentConfirmed = abandonmentConfirmed
        };
    }

    private static MutationEventProjection ParseEventProjection(JsonElement value, string? signedHash, string retained,
        ref int remaining)
    {
        StrictJson.Fields(value, "State", "Generation", "Checkpoint", "OmissionCount", "Omissions");
        var state = StrictJson.Text(value, "State");
        Guid? generation = ReadSourceId("Generation"), checkpoint = ReadSourceId("Checkpoint");
        var countValue = value.GetProperty("OmissionCount");
        long? count = countValue.ValueKind == JsonValueKind.Null ? null : StrictJson.Integer(value, "OmissionCount");
        var omissions = value.GetProperty("Omissions");
        bool signedRetained = signedHash is not null && retained == "retained";
        bool coherent = state switch
        {
            "unavailable" => generation is null && checkpoint is null && count is null,
            "pending" or "deferred_dependency" or "schema_conflict" or "value_conflict" =>
                signedRetained && generation is not null && checkpoint is not null && count is null,
            "applied" => signedRetained && generation is not null && checkpoint is not null && count == 0,
            "evaluated_with_omissions" => signedRetained && generation is not null && checkpoint is not null && count is > 0,
            "obsolete_not_published" => signedHash is null && retained == state &&
                generation is not null && checkpoint is not null && count is > 0,
            _ => false
        };
        Errors.Require(coherent && (count is null || count is >= 0 and <= int.MaxValue) &&
            (retained != "obsolete_not_published" || state == retained) &&
            omissions.ValueKind == JsonValueKind.Array &&
            omissions.GetArrayLength() == Math.Min(remaining, count ?? 0),
            "SERVICE_RESPONSE_INVALID", 4, "Projection evidence conflicts with its event or observation bounds.");
        var records = new List<MutationProjectionOmission>();
        foreach (var item in omissions.EnumerateArray())
        {
            StrictJson.Fields(item, "Table", "Entity", "Column", "Reason");
            Errors.Require(StrictJson.Text(item, "Reason") == "authenticated_deletion",
                "SERVICE_RESPONSE_INVALID", 4, "Unknown projection omission reason.");
            records.Add(new(StrictJson.Uuid(StrictJson.Text(item, "Table")), Optional("Entity"), Optional("Column"),
                "authenticated_deletion"));
            Guid? Optional(string name) => item.GetProperty(name).ValueKind == JsonValueKind.Null ? null :
                StrictJson.Uuid(StrictJson.Text(item, name));
        }
        remaining -= records.Count;
        return new(state, generation, checkpoint, (int?)count, records.AsReadOnly());

        Guid? ReadSourceId(string name) => value.GetProperty(name).ValueKind == JsonValueKind.Null ? null :
            StrictJson.Uuid(StrictJson.Text(value, name));
    }

    internal static SignedBlock? HistoricalPublication(JsonElement routed, MutationCallBinding call, FrozenIntent frozen)
    {
        StrictJson.Fields(routed, "Target", "Request", "Bytes");
        Errors.Require(frozen.Count == 1 && StrictJson.Uuid(StrictJson.Text(routed, "Request")) == frozen.Request &&
            call.Request == frozen.Request, "SERVICE_RESPONSE_INVALID", 4, "Historical response changed its original correlation.");
        if (routed.GetProperty("Bytes").ValueKind == JsonValueKind.Null) return null;
        var encoded = StrictJson.Text(routed, "Bytes");
        Errors.Require(encoded.Length <= MutationPipeProtocol.MaxFrameBytes,
            "RESOURCE_LIMIT", 5, "Historical publication exceeds its bounded response.");
        byte[] raw;
        try { raw = Convert.FromBase64String(encoded); }
        catch (FormatException) { throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Invalid historical original encoding."); }
        Errors.Require(Convert.ToBase64String(raw) == encoded, "SERVICE_RESPONSE_INVALID", 4, "Noncanonical original encoding.");
        var original = BlockCodec.Parse(raw, new ResourceLimits(
            MaxRawBlockBytes: MutationPipeProtocol.MaxFrameBytes, MaxDecompressedEventBytes: FrozenIntent.MaxBody,
            MaxInflightImportBytes: 4L * MutationPipeProtocol.MaxFrameBytes, PerBlockTimeoutSeconds: 30));
        var expected = frozen.EventAt(0);
        Errors.Require(!original.IsGenesis && original.Id == expected.BlockId &&
            original.LedgerId == call.Target.LedgerId && Binary.Hex(original.Signer) == call.Target.Signer &&
            original.Compression == (expected.Compress ? 1 : 0) && original.EventBytes.AsSpan().SequenceEqual(expected.Body),
            "SERVICE_RESPONSE_INVALID", 4, "Historical original differs from the exact requested identity or content.");
        return original; // Confirmed existing history, deliberately no transaction P/A observation.
    }

    internal static MutationPublishedEvent Event(JsonElement routed, MutationCallBinding call, FrozenIntent frozen)
    {
        StrictJson.Fields(routed, "Target", "Event");
        var e = routed.GetProperty("Event");
        StrictJson.Fields(e, "Request", "Position", "Block", "Hash", "RetainedStatus", "Bytes");
        Errors.Require(call.Position >= 0 && call.Position < frozen.Count &&
            StrictJson.Uuid(StrictJson.Text(e, "Request")) == frozen.Request &&
            StrictJson.Integer(e, "Position") == call.Position &&
            StrictJson.Text(e, "RetainedStatus") == "retained",
            "SERVICE_RESPONSE_INVALID", 4, "Published bytes do not identify the requested event.");
        var expected = frozen.EventAt(call.Position);
        var id = StrictJson.Uuid(StrictJson.Text(e, "Block"));
        var hash = StrictJson.Text(e, "Hash");
        _ = StrictJson.Hex(hash, 64);
        var encoded = StrictJson.Text(e, "Bytes");
        Errors.Require(encoded.Length <= MutationPipeProtocol.MaxFrameBytes,
            "RESOURCE_LIMIT", 5, "Published event exceeds the bounded response.");
        byte[] raw;
        try { raw = Convert.FromBase64String(encoded); }
        catch (FormatException) { throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Invalid event encoding."); }
        Errors.Require(Convert.ToBase64String(raw) == encoded, "SERVICE_RESPONSE_INVALID", 4, "Noncanonical event encoding.");
        var block = BlockCodec.Parse(raw, new ResourceLimits(
            MaxRawBlockBytes: MutationPipeProtocol.MaxFrameBytes,
            MaxDecompressedEventBytes: FrozenIntent.MaxBody,
            MaxInflightImportBytes: 4L * MutationPipeProtocol.MaxFrameBytes,
            PerBlockTimeoutSeconds: 30));
        Errors.Require(id == expected.BlockId && block.Id == id && block.Hash == hash &&
            block.LedgerId == call.Target.LedgerId && Binary.Hex(block.Signer) == call.Target.Signer && block.Compression == (expected.Compress ? 1 : 0) &&
            block.EventBytes.AsSpan().SequenceEqual(expected.Body),
            "SERVICE_RESPONSE_INVALID", 4, "Signed original differs from the frozen event or original identity.");
        return new(frozen.Request, call.Position, id, hash, "retained", raw);
    }

    internal static MutationRoutedRegistration Registration(JsonElement routed, MutationDatabaseTarget target)
    {
        StrictJson.Fields(routed, "Target", "Registration", "ProjectionFileMissing");
        var r = routed.GetProperty("Registration");
        StrictJson.Fields(r, "Application", "Principal", "ImageHash", "Epoch");
        var id = StrictJson.Uuid(StrictJson.Text(r, "Application"));
        var principal = StrictJson.Text(r, "Principal");
        var digest = StrictJson.Text(r, "ImageHash");
        long epoch = StrictJson.Integer(r, "Epoch");
        Errors.Require(id == target.InstanceId && principal == "UDDL-DATABASE-KEY-v1" &&
            digest == MutationCallBinding.TargetDigest(target) && epoch > 0,
            "SERVICE_RESPONSE_INVALID", 4, "Database registration does not bind this original target.");
        return new(target, new(id, principal, digest, (ulong)epoch),
            routed.GetProperty("ProjectionFileMissing").GetBoolean());
    }

    internal static MutationReadBarrierObservation ReadBarrier(JsonElement routed, Guid correlation)
    {
        StrictJson.Fields(routed, "Target", "ReadBarrier");
        var r = routed.GetProperty("ReadBarrier");
        StrictJson.Fields(r, "Correlation", "Code", "ProjectionFileMissing");
        var observed = StrictJson.Uuid(StrictJson.Text(r, "Correlation"));
        var code = Code(r, "Code");
        bool missing = r.GetProperty("ProjectionFileMissing").GetBoolean();
        Errors.Require(observed == correlation && (code == "REPLAY_REOPEN_REQUIRED" ||
            code == (missing ? "PROJECTION_REPLAY_REQUIRED" : "PROJECTION_NOT_INSTALLED")),
            "SERVICE_RESPONSE_INVALID", 4, "Read barrier lacks a supported correlated refusal.");
        // Deliberately no ready bit or accepted generation. A newer service cannot
        // activate an older native consumer with an unchecked success assertion.
        return new(observed, code, missing);
    }

    internal static IReadOnlyList<MutationDiscoveredRequest> Discover(JsonElement routed, Guid correlation)
    {
        StrictJson.Fields(routed, "Target", "Correlation", "Requests");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(routed, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Discovery correlation differs.");
        var rows = routed.GetProperty("Requests");
        Errors.Require(rows.ValueKind == JsonValueKind.Array && rows.GetArrayLength() <= 1024,
            "RESOURCE_LIMIT", 5, "Discovery exceeds its bounded metadata inventory.");
        var result = new List<MutationDiscoveredRequest>(rows.GetArrayLength());
        var ids = new HashSet<Guid>();
        foreach (var row in rows.EnumerateArray())
        {
            StrictJson.Fields(row, "Request", "Business", "FrozenContentHash");
            var request = StrictJson.Uuid(StrictJson.Text(row, "Request"));
            var business = StrictJson.Uuid(StrictJson.Text(row, "Business"));
            var digest = StrictJson.Text(row, "FrozenContentHash");
            _ = StrictJson.Hex(digest, 32);
            Errors.Require(request != Guid.Empty && business != Guid.Empty && ids.Add(request),
                "SERVICE_RESPONSE_INVALID", 4, "Discovery has invalid or repeated request identity.");
            result.Add(new(request, business, digest));
        }
        return result.AsReadOnly();
    }

    private static string Code(JsonElement element, string name)
    {
        var code = StrictJson.Text(element, name);
        Errors.Require(code.Length is > 0 and <= 80 && code.All(c => c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_'),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid bounded outcome code.");
        return code;
    }
}
