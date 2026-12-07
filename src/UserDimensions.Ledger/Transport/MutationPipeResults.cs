using System.Text.Json;

namespace UserDimensions.Ledger;

// Decode only after the endpoint identity and exact call envelope have been
// verified. These checks establish correspondence, not independent durability
// or canonical authority. Those remain the authenticated service's obligations.
internal static class MutationPipeResults
{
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
        StrictJson.Fields(data, "Target", "Correlation", "Limits");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Correlation")) == correlation,
            "SERVICE_RESPONSE_INVALID", 4, "Configuration correlation changed.");
        var values = data.GetProperty("Limits");
        StrictJson.Fields(values, "MaxRawBlockBytes", "MaxDecompressedEventBytes",
            "MaxInflightImportBytes", "PerBlockTimeoutSeconds");
        var limits = new ResourceLimits(StrictJson.Integer(values, "MaxRawBlockBytes"),
            StrictJson.Integer(values, "MaxDecompressedEventBytes"), StrictJson.Integer(values, "MaxInflightImportBytes"),
            StrictJson.Integer(values, "PerBlockTimeoutSeconds"));
        LedgerInstance.ValidateLimits(limits);
        Errors.Require(change is null || change.Apply(limits) == limits, "SERVICE_RESPONSE_INVALID", 4,
            "Configuration result differs from the requested field value.");
        return new(target, correlation, limits);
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

    internal static MutationRoutedStatus Status(JsonElement routed, MutationDatabaseTarget target, Guid correlation)
    {
        StrictJson.Fields(routed, "Target", "Correlation", "Authorized", "RetainedCount", "PendingCount", "QuarantinedCount");
        long retained = StrictJson.Integer(routed, "RetainedCount");
        long pending = StrictJson.Integer(routed, "PendingCount");
        long quarantined = StrictJson.Integer(routed, "QuarantinedCount");
        Errors.Require(StrictJson.Uuid(StrictJson.Text(routed, "Correlation")) == correlation &&
            retained <= int.MaxValue && pending <= retained && quarantined <= retained - pending,
            "SERVICE_RESPONSE_INVALID", 4, "Invalid correlated advisory status counts.");
        return new(target, correlation, routed.GetProperty("Authorized").GetBoolean(),
            (int)retained, (int)pending, (int)quarantined);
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
        foreach (var e in events.EnumerateArray())
        {
            StrictJson.Fields(e, "Position", "Block", "Hash", "RecordedDurable", "RetainedStatus");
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
                (!durable || hash is not null), "SERVICE_RESPONSE_INVALID", 4, "Invalid event evidence.");
            allDurable &= durable;
            observed.Add(new(position++, id, hash, durable, status));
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
        return new(request, prepared, head, complete, code, observed.AsReadOnly(), digest) {
            PreparationConfirmed = preparedConfirmed, AcceptanceConfirmed = acceptedConfirmed,
            CancellationObserved = canceled, CancellationConfirmed = cancellationConfirmed,
            ExecutionFenced = fenced, ExecutionFenceConfirmed = fenceConfirmed,
            ExecutionAbandoned = abandoned, AbandonmentConfirmed = abandonmentConfirmed
        };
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
        Errors.Require(observed == correlation &&
            code == (missing ? "PROJECTION_REPLAY_REQUIRED" : "PROJECTION_NOT_INSTALLED"),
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
