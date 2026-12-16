using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationProjectionOmission(Guid Table, Guid? Entity, Guid? Column, string Reason);
internal sealed record MutationEventProjection(string State, Guid? Generation, Guid? Checkpoint,
    int? OmissionCount, IReadOnlyList<MutationProjectionOmission> Omissions)
{
    internal const int DetailLimit = 64;

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal static MutationEventProjection Observe(Guid block, string? signedHash, string? retained,
        ProjectionStagingWriter.VerifiedProgress? progress, ProjectionObsoleteEvidence? obsolete, ref int remaining)
    {
        if (obsolete is not null)
        {
            using var document = StrictJson.Parse(obsolete.Bytes, 256 * 1024);
            var deletions = document.RootElement.GetProperty("deletions");
            var targets = deletions.EnumerateArray().Take(remaining).Select(item => new MutationProjectionOmission(
                StrictJson.Uuid(StrictJson.Text(item, "table")), StrictJson.Uuid(StrictJson.Text(item, "entity")),
                null, "authenticated_deletion")).ToArray();
            remaining -= targets.Length;
            return new("obsolete_not_published", obsolete.Generation, obsolete.Checkpoint, deletions.GetArrayLength(), targets);
        }
        if (progress is null || signedHash is null || retained != "retained")
            return new("unavailable", null, null, null, []);
        if (progress.Applied.GetValueOrDefault(block) != signedHash)
            return new("pending", progress.Generation, progress.Checkpoint, null, []);
        if (progress.Deferred?.Contains(block) == true)
            return new("deferred_dependency", progress.Generation, progress.Checkpoint, null, []);
        if (progress.SchemaConflicts?.Contains(block) == true)
            return new("schema_conflict", progress.Generation, progress.Checkpoint, null, []);
        if (progress.ValueConflicts?.Contains(block) == true)
            return new("value_conflict", progress.Generation, progress.Checkpoint, null, []);
        var details = progress.OmissionDetails?.GetValueOrDefault(block) ?? [];
        int count = progress.OmissionCounts?.GetValueOrDefault(block) ?? 0;
        var visible = details.Take(remaining).Select(item => new MutationProjectionOmission(item.TableId,
            item.EntityId == Guid.Empty ? null : item.EntityId, item.ColumnId, "authenticated_deletion")).ToArray();
        remaining -= visible.Length;
        return new(count == 0 ? "applied" : "evaluated_with_omissions", progress.Generation, progress.Checkpoint, count, visible);
    }
}
