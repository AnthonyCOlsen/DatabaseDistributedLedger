using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionImageInstaller
{
    // Requires the caller's writer fence and independently reserved receipt.
    // Stage and destination share the registered volume and trust boundary;
    // ordinary SQLite has no access to this namespace operation.
    internal static void Publish(MutationDatabaseTarget target, ProjectionStagingWriter.Stage stage,
        ProjectionInstallEvidence? prior, DurableFiles files, bool predecessorAbsent = false)
    {
        var destination = Paths.Absolute(target.DatabasePath);
        var source = Paths.Absolute(stage.Path);
        var leaf = Path.GetFileName(source);
        var parent = Path.GetDirectoryName(destination)!;
        var stageParent = ProjectionStagingWriter.StageDirectory(target);
        Errors.Require(Path.GetDirectoryName(source)!.Equals(stageParent, Paths.Comparison) &&
            ProjectionInstallEvidence.IsStageLeaf(leaf) &&
            source != destination,
            "PROJECTION_STAGE_INVALID", 4, "The stage must be a private reserved stage of the registered database.");
        var physicalParent = ProjectionPhysicalStorage.PhysicalPath(parent);
        var physicalStageParent = ProjectionPhysicalStorage.PhysicalPath(stageParent);
        RequirePhysicalSibling(source);
        RequirePhysicalSibling(destination);
        ProjectionStagingWriter.RequireNoSidecars(source);
        ProjectionStagingWriter.RequireNoSidecars(destination);
        RequireExactFile(source, stage.ImageHash);

        bool absent = MutationLocation.ProjectionMissing(destination);
        Errors.Require(absent == (predecessorAbsent || prior is null), "PROJECTION_RECOVERY_REQUIRED", 4,
            "The projection destination's presence differs from the reserved predecessor.");
        if (prior is not null && !predecessorAbsent)
        {
            RequireExactFile(destination, prior.ImageHash);
        }

        // The owner keeps admission fenced through the write-through rename and
        // receipt confirmation. The no-replace case also detects a new arrival.
        RequirePhysicalSibling(source);
        RequirePhysicalSibling(destination);
        files.Move(source, destination, replace: !absent);
        RequirePhysicalSibling(destination);
        ProjectionStagingWriter.RequireNoSidecars(destination);
        RequireExactFile(destination, stage.ImageHash);

        void RequirePhysicalSibling(string path)
        {
            Errors.Require(ProjectionPhysicalStorage.PhysicalPath(path).Equals(
                Path.Combine(path == source ? physicalStageParent : physicalParent, Path.GetFileName(path)), Paths.Comparison),
                "SERVICE_BINDING_MISMATCH", 4, "The projection image does not resolve to the registered physical sibling.");
        }
    }

    private static void RequireExactFile(string path, string hash)
        => Errors.Require(MatchesExactFile(path, hash), "PROJECTION_RECOVERY_REQUIRED", 4,
            "Projection bytes do not match the exact installation evidence.");

    internal static bool MatchesClosedImage(string path, string hash)
    {
        _ = ProjectionPhysicalStorage.PhysicalPath(path);
        ProjectionStagingWriter.RequireNoSidecars(path);
        return !MutationLocation.ProjectionMissing(path) && MatchesExactFile(path, hash);
    }

    private static bool MatchesExactFile(string path, string hash)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return file.Length is >= 100 and <= 64 * 1024 * 1024 &&
            Binary.Hex(SHA512.HashData(file)) == hash;
    }
}
