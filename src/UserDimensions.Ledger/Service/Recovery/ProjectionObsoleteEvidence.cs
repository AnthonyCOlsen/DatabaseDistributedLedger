using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private witness data for a whole-event disposition. It grants no signing,
// cancellation or client cleanup authority.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed record ProjectionObsoleteEvidence(Guid Request, int Position, Guid Block, Guid Generation,
    Guid Checkpoint, string History, byte[] Bytes)
{
    internal static ProjectionObsoleteEvidence? Evaluate(MutationDatabaseTarget target, FrozenIntent intent, int position,
        ProjectionReplayPlan verifiedCut, ProjectionStagingWriter.VerifiedProgress checkpoint)
        => Evaluate(target, intent, position, verifiedCut, checkpoint, out _);

    internal static ProjectionObsoleteEvidence? Evaluate(MutationDatabaseTarget target, FrozenIntent intent, int position,
        ProjectionReplayPlan verifiedCut, ProjectionStagingWriter.VerifiedProgress checkpoint,
        out ProjectionReplayImage.UnsignedDisposition disposition)
    {
        Errors.Require(MutationCallBinding.SameTarget(target, verifiedCut.Target) &&
            verifiedCut.CutoffUtcMs == checkpoint.CutoffUtcMs &&
            verifiedCut.OrderedOriginals().SequenceEqual(checkpoint.Applied.Select(entry => (entry.Key, entry.Value))),
            "PROJECTION_CUT_CHANGED", 4, "C3 requires exact effects from the admitted checkpoint.");
        var item = intent.EventAt(position);
        Errors.Require(!checkpoint.Applied.ContainsKey(item.BlockId), "PUBLICATION_UNCERTAIN", 4,
            "An already projected original cannot have an unsigned disposition.");
        var change = EventCodec.Decode(item.Body);
        if ((checkpoint.Deferred is { Count: > 0 } || checkpoint.SchemaConflicts is { Count: > 0 } ||
            checkpoint.ValueConflicts is { Count: > 0 }) &&
            Enumerable.Range(0, verifiedCut.EventIds.Count).Any(index =>
                ((checkpoint.Deferred?.Contains(verifiedCut.EventIds[index]) == true) ||
                (checkpoint.SchemaConflicts?.Contains(verifiedCut.EventIds[index]) == true) ||
                (checkpoint.ValueConflicts?.Contains(verifiedCut.EventIds[index]) == true)) &&
                verifiedCut.ReadEvent(index).Event.TableId == change.TableId))
        {
            disposition = ProjectionReplayImage.UnsignedDisposition.Unresolved;
            return null;
        }
        var image = ProjectionReplayImage.Build(verifiedCut);
        var result = image.EvaluateUnsigned(change);
        disposition = result.Disposition;
        if (result.Disposition != ProjectionReplayImage.UnsignedDisposition.WhollyObsolete) return null;
        var bytes = StrictJson.Write(new
        {
            format = "UDDL-PROJECTION-OBSOLETE", version = 1, target = MutationCallBinding.TargetDigest(target),
            request = intent.Request, business = intent.Business, position, block = item.BlockId,
            frozen_sha256 = MutationCallBinding.ContentDigest(intent),
            generation = checkpoint.Generation, checkpoint = checkpoint.Checkpoint, image_sha512 = checkpoint.ImageHash,
            history_sha256 = checkpoint.HistoryDigest, evaluated_history_sha256 = verifiedCut.HistoryDigest,
            disposition = "obsolete_not_published",
            deletions = result.Deletions.Select(deletion => new
            {
                id = deletion.BlockId, signed_sha512 = checkpoint.Applied[deletion.BlockId],
                table = deletion.TableId, entity = deletion.EntityId
            })
        });
        return new(intent.Request, position, item.BlockId, checkpoint.Generation, checkpoint.Checkpoint,
            checkpoint.HistoryDigest, bytes);
    }

    internal static ProjectionObsoleteEvidence Read(byte[] bytes, MutationDatabaseTarget target, FrozenIntent intent, int position)
    {
        using var doc = StrictJson.Parse(bytes, 256 * 1024);
        var value = doc.RootElement;
        StrictJson.Fields(value, "format", "version", "target", "request", "business", "position", "block",
            "frozen_sha256", "generation", "checkpoint", "image_sha512", "history_sha256",
            "evaluated_history_sha256", "disposition", "deletions");
        var item = intent.BlockAt(position);
        var generation = StrictJson.Uuid(StrictJson.Text(value, "generation"));
        var checkpoint = StrictJson.Uuid(StrictJson.Text(value, "checkpoint"));
        var history = StrictJson.Text(value, "history_sha256");
        _ = StrictJson.Hex(history, 32);
        _ = StrictJson.Hex(StrictJson.Text(value, "evaluated_history_sha256"), 32);
        _ = StrictJson.Hex(StrictJson.Text(value, "image_sha512"), 64);
        Errors.Require(StrictJson.Text(value, "format") == "UDDL-PROJECTION-OBSOLETE" &&
            StrictJson.Integer(value, "version") == 1 && StrictJson.Integer(value, "position") == position &&
            StrictJson.Text(value, "target") == MutationCallBinding.TargetDigest(target) &&
            StrictJson.Uuid(StrictJson.Text(value, "request")) == intent.Request &&
            StrictJson.Uuid(StrictJson.Text(value, "business")) == intent.Business &&
            StrictJson.Uuid(StrictJson.Text(value, "block")) == item &&
            StrictJson.Text(value, "frozen_sha256") == MutationCallBinding.ContentDigest(intent) &&
            StrictJson.Text(value, "disposition") == "obsolete_not_published",
            "PROJECTION_RECOVERY_REQUIRED", 4, "Unsigned disposition differs from the original frozen event.");
        var deletions = value.GetProperty("deletions");
        Errors.Require(deletions.ValueKind == System.Text.Json.JsonValueKind.Array && deletions.GetArrayLength() > 0,
            "PROJECTION_RECOVERY_REQUIRED", 4, "Unsigned disposition lacks signed deletion evidence.");
        foreach (var deletion in deletions.EnumerateArray())
        {
            StrictJson.Fields(deletion, "id", "signed_sha512", "table", "entity");
            _ = StrictJson.Uuid(StrictJson.Text(deletion, "id"));
            _ = StrictJson.Uuid(StrictJson.Text(deletion, "table"));
            _ = StrictJson.Uuid(StrictJson.Text(deletion, "entity"));
            _ = StrictJson.Hex(StrictJson.Text(deletion, "signed_sha512"), 64);
        }
        return new(intent.Request, position, item, generation, checkpoint, history, bytes);
    }
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionObsoleteJournal(string serviceRoot, MutationDatabaseTarget target,
    MutationCheckpoints checkpoints, DurableFiles files)
{
    private const MutationCheckpointKind Kind = MutationCheckpointKind.ProjectionObsolete;
    private readonly string root = Path.Combine(serviceRoot, "projection-obsolete");
    internal enum Recovery { Wait, Confirm, Archive }

    internal static Recovery AssessCandidate(byte[] previous, byte[]? observed, bool conclusive)
    {
        if (!conclusive) return Recovery.Wait;
        return observed is not null && previous.AsSpan().SequenceEqual(observed) ? Recovery.Confirm : Recovery.Archive;
    }

    internal ProjectionObsoleteEvidence? Read(FrozenIntent intent, int position,
        Func<ProjectionObsoleteEvidence, bool, Recovery>? revalidate = null)
    {
        var block = intent.BlockAt(position);
        var witnessed = checkpoints.ReadProjectionObsolete(block);
        bool hasRoot = Paths.ExistsOrRefuse(root);
        var path = PathFor(block);
        var candidate = path + ".candidate";
        bool hasFinal = hasRoot && Paths.ExistsOrRefuse(path);
        bool hasCandidate = hasRoot && Paths.ExistsOrRefuse(candidate);
        Errors.Require(!(hasFinal && hasCandidate), "PROJECTION_RECOVERY_REQUIRED", 4,
            "Two competing files claim the original unsigned disposition.");
        if (!hasFinal && !hasCandidate)
        {
            Errors.Require(witnessed.Committed is null && witnessed.Pending is null,
                "PROJECTION_RECOVERY_REQUIRED", 4, "The witnessed unsigned disposition is missing.");
            return null;
        }
        MutationPrivateStorage.ValidatePrivateRoot(root);
        var source = hasFinal ? path : candidate;
        MutationPrivateStorage.ValidatePrivateFile(source);
        var raw = Paths.ReadBounded(source, 256 * 1024);
        var evidence = ProjectionObsoleteEvidence.Read(raw, target, intent, position);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(raw)));
        if (hasFinal && witnessed.Committed == expected && witnessed.Pending is null) return evidence;
        Errors.Require(revalidate is not null && witnessed.Committed is null &&
            (witnessed.Pending == expected || (hasCandidate && witnessed.Pending is null)),
            "PROJECTION_RECOVERY_REQUIRED", 4, "Unsigned disposition has no exact confirmed witness.");
        var recovery = revalidate!(evidence, witnessed.Pending is not null);
        Errors.Require(recovery == Recovery.Confirm ||
            (recovery == Recovery.Archive && hasCandidate && witnessed.Pending is null), "PROJECTION_RECOVERY_REQUIRED", 4,
            "Unsigned disposition could not be re-established for the original request.");
        files.Confirm(source, raw);
        if (recovery == Recovery.Archive)
        {
            var archive = Path.Combine(root, "retired", block.ToString("N") + "-" + expected.Digest + ".json");
            files.Move(candidate, archive);
            files.Confirm(archive, raw);
            return null;
        }
        if (hasCandidate)
        {
            checkpoints.StageProjectionObsolete(block, expected);
            files.Move(candidate, path);
        }
        files.Confirm(path, raw);
        checkpoints.Commit(Kind, block, expected);
        return evidence;
    }

    internal void Confirm(FrozenIntent intent, int position, ProjectionObsoleteEvidence evidence)
    {
        var exact = ProjectionObsoleteEvidence.Read(evidence.Bytes, target, intent, position);
        var block = exact.Block;
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(exact.Bytes)));
        var witness = checkpoints.ReadProjectionObsolete(block);
        Errors.Require((witness.Committed is null || witness.Committed == expected) &&
            (witness.Pending is null || witness.Pending == expected),
            "PROJECTION_RECOVERY_REQUIRED", 4, "Another disposition already owns the original block.");
        files.Directory(root);
        MutationPrivateStorage.ValidatePrivateRoot(root);
        var path = PathFor(block);
        var candidate = path + ".candidate";
        if (!Paths.ExistsOrRefuse(path))
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "PROJECTION_RECOVERY_REQUIRED", 4, "The witnessed unsigned disposition is missing.");
            if (!Paths.ExistsOrRefuse(candidate)) files.Publish(candidate, exact.Bytes);
            MutationPrivateStorage.ValidatePrivateFile(candidate);
            files.Confirm(candidate, exact.Bytes);
            checkpoints.StageProjectionObsolete(block, expected);
            files.Move(candidate, path);
        }
        else Errors.Require(witness.Committed == expected || witness.Pending == expected,
            "PROJECTION_RECOVERY_REQUIRED", 4, "The final receipt lacks its independent original witness.");
        MutationPrivateStorage.ValidatePrivateFile(path);
        files.Confirm(path, exact.Bytes);
        checkpoints.Commit(Kind, block, expected);
    }

    private string PathFor(Guid block) => Path.Combine(root, block.ToString("N") + ".json");
}
