using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal sealed record ProjectionReplayBusy(Guid ActiveReplayId);

internal sealed record ProjectionReplayEntry(Guid ReplayId, bool Automatic, string State, Guid? Generation, string? Reason = null,
    long? CompletedUtcMs = null, int? EvaluatedEvents = null, string? FailureCode = null, int? NativeExtendedCode = null, long? StartedUtcMs = null)
{
    internal string EffectiveReason => Reason ?? (Automatic ? "missing_database" : "manual");
    internal static bool ValidReason(bool automatic, string? reason)
        => reason is null || automatic && reason is "missing_database" or "history_change" or "recovery";

    internal static bool DeterministicBuildFailure(string? code) => code is "PROJECTION_SCHEMA_UNSUPPORTED" or
        "PROJECTION_GUID_CONFLICT" or "PROJECTION_EVENT_UNSUPPORTED" or "PROJECTION_VALUE_UNSUPPORTED";

    internal static bool ValidFailure(string? code, long? nativeExtended)
        => code == "PROJECTION_SQLITE_FAILED"
            ? nativeExtended is > 0 and <= int.MaxValue && (nativeExtended.Value & 255) is 11 or 26
            : nativeExtended is null && (code is null || DeterministicBuildFailure(code));

    internal static bool CanRecordBuildFailure(LedgerException error)
        => ValidFailure(error.Code, (error.Details as ProjectionSqliteFailure)?.ExtendedCode);
}

// One journal per original target under the existing exclusive service owner.
// Requests and terminal outcomes survive restart independently of the image.
internal sealed class ProjectionReplayJournal(string serviceRoot, MutationDatabaseTarget target,
    MutationCheckpoints checkpoints, DurableFiles files)
{
    private const int MaxEntries = 128;
    private const int MaxBytes = 64 * 1024;
    private const int MaxArchiveSegments = 4096;
    private const MutationCheckpointKind Kind = MutationCheckpointKind.ProjectionReplay;
    private readonly string path = Path.Combine(serviceRoot, "projection-replay.v1.json");
    private readonly string proposed = Path.Combine(serviceRoot, "projection-replay.v1.next");
    private readonly string binding = MutationCallBinding.TargetDigest(target);
    private readonly string archiveRoot = Path.Combine(serviceRoot, "projection-replay-retired");
    internal sealed record Segment(List<ProjectionReplayEntry> Entries, string? Previous, byte[] Bytes);

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal (ProjectionReplayEntry Entry, bool Existing) Admit(Guid id, bool automatic, string? reason,
        Action<ProjectionReplayEntry?>? requireNewAdmission, Action<ProjectionReplayEntry>? beforePublish = null)
    {
        Errors.Require(id != Guid.Empty && ProjectionReplayEntry.ValidReason(automatic, reason),
            "INVALID_ARGUMENT", 2, "Replay requires a nonzero ID and supported reason.");
        var (head, nextVersion) = Read();
        var entries = head.Entries;
        var scannedArchives = new HashSet<string>(StringComparer.Ordinal);
        var existing = entries.SingleOrDefault(entry => entry.ReplayId == id) ??
            Archived(head.Previous, scannedArchives).FirstOrDefault(entry => entry.ReplayId == id);
        if (existing is not null)
        {
            Errors.Require(existing.Automatic == automatic && existing.Reason == reason, "REPLAY_ID_CONFLICT", 4,
                "This replay ID already belongs to a different original request.");
            return (existing, true);
        }
        var active = entries.SingleOrDefault(entry => entry.State == "pending");
        if (active is not null)
            throw new LedgerException("REPLAY_BUSY", 4, "Another replay request is pending.",
                new ProjectionReplayBusy(active.ReplayId));
        requireNewAdmission?.Invoke(entries.LastOrDefault());
        string? previous = head.Previous;
        if (entries.Count == MaxEntries)
        {
            RequireArchiveCapacity(scannedArchives.Count);
            previous = Archive(head);
            entries = new();
        }
        var added = new ProjectionReplayEntry(id, automatic, "pending", null, reason);
        var candidateSource = MutationServiceStorage.ConfirmationSourceOrRefuse(proposed);
        if (MutationServiceStorage.ExistsOrRefuse(candidateSource))
        {
            MutationPrivateStorage.ValidatePrivateFile(candidateSource);
            var candidate = DecodeSegment(Paths.ReadBounded(candidateSource, MaxBytes, "REPLAY_RECOVERY_REQUIRED"), binding);
            Errors.Require(candidate.Previous == previous, "REPLAY_RECOVERY_REQUIRED", 4,
                "The staged replay candidate changes its historical archive.");
            added = MatchAdmission(entries, candidate.Entries, added);
        }
        beforePublish?.Invoke(added);
        entries.Add(added);
        Publish(entries, nextVersion, previous);
        return (added, false);
    }

    internal static ProjectionReplayEntry MatchAdmission(IReadOnlyList<ProjectionReplayEntry> previous,
        IReadOnlyList<ProjectionReplayEntry> candidate, ProjectionReplayEntry intended)
    {
        Errors.Require(candidate.Count == previous.Count + 1 &&
            candidate.Take(previous.Count).SequenceEqual(previous), "REPLAY_RECOVERY_REQUIRED", 4,
            "The retained replay candidate does not extend the exact confirmed history.");
        var original = candidate[^1];
        Errors.Require(original.ReplayId != Guid.Empty && previous.All(entry => entry.ReplayId != original.ReplayId) &&
            original.State == "pending" && original.Generation is null && original.StartedUtcMs is null &&
            original.Automatic == intended.Automatic && original.Reason == intended.Reason &&
            (intended.Automatic || original.ReplayId == intended.ReplayId),
            "REPLAY_RECOVERY_REQUIRED", 4, "Current admission does not authorize the retained replay candidate.");
        return original;
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal (ProjectionReplayEntry? Latest, ProjectionReplayEntry? Selected, Guid? LastCompletedGeneration) Observe(Guid? id)
    {
        var (head, _) = Read(reconcile: false);
        var selected = head.Entries.SingleOrDefault(entry => entry.ReplayId == id);
        var completed = head.Entries.LastOrDefault(entry => entry.State == "complete")?.Generation;
        if (completed is null || (id is not null && selected is null))
        {
            foreach (var entry in Archived(head.Previous))
            {
                if (entry.ReplayId == id) selected = entry;
                if (completed is null && entry.State == "complete") completed = entry.Generation;
                if (completed is not null && (id is null || selected is not null)) break;
            }
        }
        return (head.Entries.LastOrDefault(), selected, completed);
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void RequirePending(Guid id)
    {
        var (head, _) = Read();
        Errors.Require(head.Entries.Any(entry => entry.ReplayId == id && entry.State == "pending"),
            "REPLAY_STATUS_UNKNOWN", 4, "Projection work requires a confirmed pending replay request.");
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal ProjectionReplayEntry? ReadLatestForOwner(bool reconcile = true)
    {
        var (head, _) = Read(reconcile);
        return head.Entries.LastOrDefault();
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void MarkStarted(Guid id)
    {
        var (head, nextVersion) = Read();
        var entries = head.Entries;
        var original = entries.LastOrDefault();
        Errors.Require(original?.ReplayId == id && original.State == "pending",
            "REPLAY_STATUS_UNKNOWN", 4, "Only the original pending replay can start.");
        if (original!.StartedUtcMs is not null) return;

        var started = original with { StartedUtcMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() };
        var staged = MutationServiceStorage.ConfirmationSourceOrRefuse(proposed);
        if (MutationServiceStorage.ExistsOrRefuse(staged))
        {
            MutationPrivateStorage.ValidatePrivateFile(staged);
            var candidate = DecodeSegment(Paths.ReadBounded(staged, MaxBytes, "REPLAY_RECOVERY_REQUIRED"), binding);
            Errors.Require(candidate.Previous == head.Previous, "REPLAY_RECOVERY_REQUIRED", 4,
                "The replay start candidate changes its historical archive.");
            started = MatchStart(entries, candidate.Entries);
        }
        entries[^1] = started;
        Publish(entries, nextVersion, head.Previous);
    }

    internal static ProjectionReplayEntry MatchStart(IReadOnlyList<ProjectionReplayEntry> previous,
        IReadOnlyList<ProjectionReplayEntry> candidate)
    {
        Errors.Require(previous.Count != 0 && candidate.Count == previous.Count &&
            candidate.Take(candidate.Count - 1).SequenceEqual(previous.Take(previous.Count - 1)) &&
            previous[^1] is { State: "pending", StartedUtcMs: null } &&
            candidate[^1].StartedUtcMs is not null &&
            (candidate[^1] with { StartedUtcMs = null }) == previous[^1],
            "REPLAY_RECOVERY_REQUIRED", 4, "The staged start differs from the exact original replay.");
        return candidate[^1];
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal ProjectionReplayEntry End(Guid id, Guid? installedGeneration, int? evaluatedEvents = null,
        string? failureCode = null, int? nativeExtendedCode = null)
    {
        Errors.Require(installedGeneration != Guid.Empty &&
            (evaluatedEvents is null || (installedGeneration is not null && evaluatedEvents >= 0)) &&
            ProjectionReplayEntry.ValidFailure(failureCode, nativeExtendedCode) &&
            (failureCode is null || installedGeneration is null),
            "PROJECTION_GENERATION_UNCONFIRMED", 4,
            "Completed replay requires an installed generation.");
        var (head, nextVersion) = Read();
        var entries = head.Entries;
        var index = entries.FindIndex(entry => entry.ReplayId == id);
        Errors.Require(index >= 0, "REPLAY_STATUS_UNKNOWN", 4, "No confirmed replay evidence for this ID.");
        var original = entries[index];
        var state = installedGeneration is null ? "failed" : "complete";
        if (SameTerminal(original, state, installedGeneration, evaluatedEvents, failureCode, nativeExtendedCode)) return original;
        Errors.Require(original.State == "pending", "REPLAY_ID_CONFLICT", 4, "A terminal replay cannot be reexecuted.");
        var terminal = original with { State = state, Generation = installedGeneration,
            CompletedUtcMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), EvaluatedEvents = evaluatedEvents,
            FailureCode = failureCode, NativeExtendedCode = nativeExtendedCode };
        var staged = MutationServiceStorage.ConfirmationSourceOrRefuse(proposed);
        if (MutationServiceStorage.ExistsOrRefuse(staged))
        {
            MutationPrivateStorage.ValidatePrivateFile(staged);
            var candidate = DecodeSegment(Paths.ReadBounded(staged, MaxBytes, "REPLAY_RECOVERY_REQUIRED"), binding);
            Errors.Require(candidate.Previous == head.Previous && candidate.Entries.Count == entries.Count &&
                SameTerminal(candidate.Entries[index], state, installedGeneration, evaluatedEvents, failureCode, nativeExtendedCode),
                "REPLAY_RECOVERY_REQUIRED", 4, "The candidate does not preserve the verified terminal outcome.");
            terminal = terminal with { CompletedUtcMs = candidate.Entries[index].CompletedUtcMs,
                EvaluatedEvents = candidate.Entries[index].EvaluatedEvents, FailureCode = candidate.Entries[index].FailureCode,
                NativeExtendedCode = candidate.Entries[index].NativeExtendedCode };
        }
        entries[index] = terminal;
        Publish(entries, nextVersion, head.Previous);
        return terminal;
    }

    private static bool SameTerminal(ProjectionReplayEntry entry, string state, Guid? generation, int? evaluated, string? failure,
        int? nativeExtended)
        => entry.State == state && entry.Generation == generation &&
            (entry.EvaluatedEvents is null || entry.EvaluatedEvents == evaluated) &&
            (entry.FailureCode is null || entry.FailureCode == failure) && entry.NativeExtendedCode == nativeExtended;

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private (Segment Head, ulong NextVersion) Read(bool reconcile = true)
    {
        var witness = checkpoints.ReadProjectionReplay(target.InstanceId);
        var currentSource = MutationServiceStorage.ConfirmationSourceOrRefuse(path);
        var stagedSource = MutationServiceStorage.ConfirmationSourceOrRefuse(proposed);
        bool exists = MutationServiceStorage.ExistsOrRefuse(currentSource);
        bool staged = MutationServiceStorage.ExistsOrRefuse(stagedSource);
        if (!reconcile)
            Errors.Require(witness.Pending is null && !staged,
                "REPLAY_RECOVERY_REQUIRED", 4, "Replay transition requires owner reconciliation.");
        if (witness.Pending is { } pending && staged)
        {
            MutationPrivateStorage.ValidatePrivateFile(stagedSource);
            var proposal = Paths.ReadBounded(stagedSource, MaxBytes, "REPLAY_RECOVERY_REQUIRED");
            Errors.Require(pending.Digest == Binary.Hex(SHA256.HashData(proposal)),
                "REPLAY_RECOVERY_REQUIRED", 4, "Replay staging differs from its reserved transition.");
            Errors.Require(exists == (witness.Committed is not null), "REPLAY_RECOVERY_REQUIRED", 4,
                "Replay journal presence differs from the previous confirmed revision.");
            if (exists)
            {
                MutationPrivateStorage.ValidatePrivateFile(currentSource);
                var previous = Paths.ReadBounded(currentSource, MaxBytes, "REPLAY_RECOVERY_REQUIRED");
                Errors.Require(witness.Committed!.Digest == Binary.Hex(SHA256.HashData(previous)),
                    "REPLAY_RECOVERY_REQUIRED", 4, "Replay journal differs from the previous confirmed revision.");
                files.ConfirmNamespace(path, previous);
            }
            _ = Decode(proposal, binding);
            files.ConfirmNamespace(proposed, proposal);
            files.Move(proposed, path, replace: exists);
            exists = true;
            currentSource = path;
        }
        if (!exists)
        {
            Errors.Require(witness is { Pending: null, Committed: null }, "REPLAY_RECOVERY_REQUIRED", 4,
                "The independently witnessed replay journal is absent.");
            return (new([], null, []), 0);
        }
        MutationPrivateStorage.ValidatePrivateFile(currentSource);
        var bytes = Paths.ReadBounded(currentSource, MaxBytes, "REPLAY_RECOVERY_REQUIRED");
        var digest = Binary.Hex(SHA256.HashData(bytes));
        if (witness.Pending is { } transition)
        {
            Errors.Require(transition.Digest == digest, "REPLAY_RECOVERY_REQUIRED", 4,
                "The replay journal is behind its reserved transition.");
            var entries = DecodeSegment(bytes, binding);
            files.ConfirmNamespace(path, bytes);
            checkpoints.Commit(Kind, target.InstanceId, transition);
            return (entries, checked(transition.Version + 1));
        }
        Errors.Require(witness.Committed?.Digest == digest, "REPLAY_RECOVERY_REQUIRED", 4,
            "The replay journal does not match the independent witness.");
        if (reconcile && currentSource != path) files.ConfirmNamespace(path, bytes);
        return (DecodeSegment(bytes, binding), checked(witness.Committed!.Version + 1));
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private void Publish(List<ProjectionReplayEntry> entries, ulong version, string? previous)
    {
        var bytes = Encode(entries, binding, previous);
        var source = MutationServiceStorage.ConfirmationSourceOrRefuse(proposed);
        if (!MutationServiceStorage.ExistsOrRefuse(source))
        {
            files.Publish(proposed, bytes);
            source = proposed;
        }
        else
        {
            MutationPrivateStorage.ValidatePrivateFile(source);
            var staged = DecodeSegment(Paths.ReadBounded(source, MaxBytes, "REPLAY_RECOVERY_REQUIRED"), binding);
            Errors.Require(staged.Previous == previous && staged.Entries.SequenceEqual(entries),
                "REPLAY_RECOVERY_REQUIRED", 4, "The protected replay candidate differs from the selected transition.");
            bytes = staged.Bytes;
        }
        var next = new MutationCheckpointValue(version, Binary.Hex(SHA256.HashData(bytes)));
        MutationPrivateStorage.ValidatePrivateFile(source);
        files.ConfirmNamespace(proposed, bytes);
        checkpoints.StageProjectionReplay(target.InstanceId, next);
        files.Move(proposed, path, replace: version != 0);
        MutationPrivateStorage.ValidatePrivateFile(path);
        files.ConfirmNamespace(path, bytes);
        checkpoints.Commit(Kind, target.InstanceId, next);
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private string Archive(Segment segment)
    {
        // The exact independently witnessed bytes become an immutable segment.
        // Write and verify the archive before any new head can refer to it.
        Errors.Require(segment.Entries.Count == MaxEntries && segment.Entries.All(entry => entry.State != "pending"),
            "REPLAY_RECOVERY_REQUIRED", 4, "A replay archive segment must be full and terminal.");
        var digest = Binary.Hex(SHA256.HashData(segment.Bytes));
        files.Directory(archiveRoot);
        MutationPrivateStorage.ValidatePrivateRoot(archiveRoot);
        var file = ArchivePath(digest);
        if (!MutationServiceStorage.ExistsOrRefuse(file)) files.Publish(file, segment.Bytes);
        MutationPrivateStorage.ValidatePrivateFile(file);
        files.Confirm(file, segment.Bytes);
        return digest;
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private IEnumerable<ProjectionReplayEntry> Archived(string? digest, HashSet<string>? visited = null)
    {
        if (digest is null) yield break;
        MutationPrivateStorage.ValidatePrivateRoot(archiveRoot);
        visited ??= new HashSet<string>(StringComparer.Ordinal);
        while (digest is not null)
        {
            Errors.Require(visited.Count < MaxArchiveSegments && visited.Add(digest), "REPLAY_RECOVERY_REQUIRED", 4,
                "Replay archive exceeds its bounded scan or repeats a segment.");
            var file = ArchivePath(digest);
            MutationPrivateStorage.ValidatePrivateFile(file);
            var bytes = Paths.ReadBounded(file, MaxBytes, "REPLAY_RECOVERY_REQUIRED");
            var segment = VerifyArchive(bytes, binding, digest);
            foreach (var entry in Enumerable.Reverse(segment.Entries)) yield return entry;
            digest = segment.Previous;
        }
    }

    internal static void RequireArchiveCapacity(int existingSegments)
        => Errors.Require(existingSegments < MaxArchiveSegments, "RESOURCE_LIMIT", 5,
            "Replay journal capacity is exhausted; existing receipts remain available.");

    private string ArchivePath(string digest) => Path.Combine(archiveRoot, digest + ".json");

    internal static Segment VerifyArchive(byte[] bytes, string binding, string digest)
    {
        Errors.Require(Binary.Hex(SHA256.HashData(bytes)) == digest, "REPLAY_RECOVERY_REQUIRED", 4,
            "A retained replay archive changed its authenticated bytes.");
        var segment = DecodeSegment(bytes, binding);
        Errors.Require(segment.Entries.Count == MaxEntries && segment.Entries.All(entry => entry.State != "pending"),
            "REPLAY_RECOVERY_REQUIRED", 4, "The retained replay archive is not a complete terminal segment.");
        return segment;
    }

    internal static byte[] Encode(IReadOnlyList<ProjectionReplayEntry> entries, string binding, string? previous = null)
        => StrictJson.Write(new { format = "UDDL-PROJECTION-REPLAY", version = 7, target = binding, previous,
            entries = entries.Select(entry => new { id = entry.ReplayId, automatic = entry.Automatic,
                state = entry.State, generation = entry.Generation, reason = entry.Reason,
                completed_utc_ms = entry.CompletedUtcMs, evaluated_events = entry.EvaluatedEvents,
                failure_code = entry.FailureCode, native_extended_code = entry.NativeExtendedCode, started_utc_ms = entry.StartedUtcMs }) });

    internal static List<ProjectionReplayEntry> Decode(byte[] bytes, string binding) => DecodeSegment(bytes, binding).Entries;

    private static Segment DecodeSegment(byte[] bytes, string binding)
    {
        using var doc = StrictJson.Parse(bytes, MaxBytes);
        var root = doc.RootElement;
        var version = StrictJson.Integer(root, "version");
        StrictJson.Fields(root, version >= 3 ? ["format", "version", "target", "entries", "previous"] :
            ["format", "version", "target", "entries"]);
        string? previous = version >= 3 && root.GetProperty("previous").ValueKind != System.Text.Json.JsonValueKind.Null
            ? StrictJson.Text(root, "previous") : null;
        if (previous is not null) _ = StrictJson.Hex(previous, 32, "REPLAY_RECOVERY_REQUIRED");
        Errors.Require(StrictJson.Text(root, "format") == "UDDL-PROJECTION-REPLAY" &&
            version is >= 1 and <= 7 && StrictJson.Text(root, "target") == binding,
            "REPLAY_RECOVERY_REQUIRED", 4, "Replay journal format or target differs.");
        var entries = root.GetProperty("entries");
        Errors.Require(entries.ValueKind == System.Text.Json.JsonValueKind.Array && entries.GetArrayLength() <= MaxEntries,
            "REPLAY_RECOVERY_REQUIRED", 4, "Replay journal entries exceed the permitted shape.");
        var result = new List<ProjectionReplayEntry>();
        var ids = new HashSet<Guid>();
        bool active = false;
        foreach (var value in entries.EnumerateArray())
        {
            if (version == 1) StrictJson.Fields(value, "id", "automatic", "state", "generation");
            else if (version < 4) StrictJson.Fields(value, "id", "automatic", "state", "generation", "reason");
            else if (version == 4) StrictJson.Fields(value, "id", "automatic", "state", "generation", "reason", "completed_utc_ms", "evaluated_events");
            else if (version == 5) StrictJson.Fields(value, "id", "automatic", "state", "generation", "reason", "completed_utc_ms", "evaluated_events", "failure_code");
            else if (version == 6) StrictJson.Fields(value, "id", "automatic", "state", "generation", "reason", "completed_utc_ms", "evaluated_events", "failure_code", "native_extended_code");
            else StrictJson.Fields(value, "id", "automatic", "state", "generation", "reason", "completed_utc_ms", "evaluated_events", "failure_code", "native_extended_code", "started_utc_ms");
            var id = StrictJson.Uuid(StrictJson.Text(value, "id"));
            var state = StrictJson.Text(value, "state");
            var generation = value.GetProperty("generation");
            Guid? parsed = generation.ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : StrictJson.Uuid(StrictJson.Text(value, "generation"));
            var automatic = value.GetProperty("automatic");
            var reason = version == 1 || value.GetProperty("reason").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : StrictJson.Text(value, "reason");
            long? completed = version < 4 || value.GetProperty("completed_utc_ms").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : ReadUtcMilliseconds(value.GetProperty("completed_utc_ms"));
            long? evaluated = version < 4 || value.GetProperty("evaluated_events").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : StrictJson.Integer(value, "evaluated_events");
            string? failure = version < 5 || value.GetProperty("failure_code").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : StrictJson.Text(value, "failure_code");
            long? nativeExtended = version < 6 || value.GetProperty("native_extended_code").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : StrictJson.Integer(value, "native_extended_code");
            long? started = version < 7 || value.GetProperty("started_utc_ms").ValueKind == System.Text.Json.JsonValueKind.Null
                ? null : ReadUtcMilliseconds(value.GetProperty("started_utc_ms"));
            Errors.Require(ids.Add(id) && state is "pending" or "complete" or "failed" &&
                (state == "complete") == parsed.HasValue && !active &&
                automatic.ValueKind is System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False &&
                ProjectionReplayEntry.ValidReason(automatic.GetBoolean(), reason) &&
                (completed is null || state != "pending") &&
                (evaluated is null || (state == "complete" && completed is not null && evaluated <= int.MaxValue)) &&
                ProjectionReplayEntry.ValidFailure(failure, nativeExtended) &&
                (failure is null || (state == "failed" && completed is not null)),
                "REPLAY_RECOVERY_REQUIRED", 4, "Replay journal entry violates its state invariants.");
            active = state == "pending";
            result.Add(new(id, automatic.GetBoolean(), state, parsed, reason, completed, (int?)evaluated, failure, (int?)nativeExtended, started));
        }
        return new(result, previous, bytes);
    }

    private static long ReadUtcMilliseconds(System.Text.Json.JsonElement value)
    {
        if (value.ValueKind == System.Text.Json.JsonValueKind.Number && value.TryGetInt64(out long result) &&
            value.GetRawText() == result.ToString(System.Globalization.CultureInfo.InvariantCulture)) return result;
        throw new LedgerException("REPLAY_RECOVERY_REQUIRED", 4, "Replay timestamps require exact UTC millisecond values.");
    }
}
