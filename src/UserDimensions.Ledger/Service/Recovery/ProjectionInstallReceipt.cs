using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal sealed record ProjectionInstallEvidence(Guid ReplayId, Guid Generation, Guid Checkpoint,
    string ImageHash, string MapHash, string ProgressHash, string? StageLeaf = null, bool PredecessorAbsent = false)
{
#if UDDL_WAL_TARGET_READER
    // A v4 receipt binds an in-place commit, never a staged replacement.
    internal bool WalCommit { get; init; }
    // v5/v6 reserve a service-only subdirectory, never a legacy sibling.
    internal bool WalReplacement { get; init; }
#endif
    // Version 3 has the version 2 fields and witnesses an absent destination
    // at reconstruction reservation under the physical writer fence.
    internal byte[] Encode(MutationDatabaseTarget target) => StrictJson.Write(new {
        format = "UDDL-PROJECTION-INSTALL", version =
#if UDDL_WAL_TARGET_READER
            WalCommit ? 4 : WalReplacement ? (PredecessorAbsent ? 6 : 5) :
#endif
            PredecessorAbsent ? 3 : 2, target = MutationCallBinding.TargetDigest(target),
        replay_id = ReplayId, generation = Generation, checkpoint = Checkpoint,
        image_sha512 = ImageHash, map_sha512 = MapHash, progress_sha512 = ProgressHash, stage_leaf = StageLeaf
    });

    internal static ProjectionInstallEvidence Decode(byte[] bytes, MutationDatabaseTarget target)
    {
        using var doc = StrictJson.Parse(bytes);
        var value = doc.RootElement;
        var version = StrictJson.Integer(value, "version");
        if (version is 2 or 3
#if UDDL_WAL_TARGET_READER
            or 4 or 5 or 6
#endif
            )
            StrictJson.Fields(value, "format", "version", "target", "replay_id", "generation", "checkpoint",
                "image_sha512", "map_sha512", "progress_sha512", "stage_leaf");
        else
            StrictJson.Fields(value, "format", "version", "target", "replay_id", "generation", "checkpoint",
                "image_sha512", "map_sha512", "progress_sha512");
        Errors.Require(StrictJson.Text(value, "format") == "UDDL-PROJECTION-INSTALL" &&
            version is 1 or 2 or 3
#if UDDL_WAL_TARGET_READER
                or 4 or 5 or 6
#endif
            &&
            StrictJson.Text(value, "target") == MutationCallBinding.TargetDigest(target),
            "PROJECTION_RECOVERY_REQUIRED", 4, "The installation receipt differs from the registered target.");
        var evidence = new ProjectionInstallEvidence(StrictJson.Uuid(StrictJson.Text(value, "replay_id")),
            StrictJson.Uuid(StrictJson.Text(value, "generation")), StrictJson.Uuid(StrictJson.Text(value, "checkpoint")),
            StrictJson.Text(value, "image_sha512"), StrictJson.Text(value, "map_sha512"),
            StrictJson.Text(value, "progress_sha512"),
            version >= 2 && value.GetProperty("stage_leaf").ValueKind != System.Text.Json.JsonValueKind.Null
                ? StrictJson.Text(value, "stage_leaf") : null, PredecessorAbsent: version == 3);
#if UDDL_WAL_TARGET_READER
        if (version is 5 or 6)
        {
            Errors.Require(evidence.StageLeaf is not null, "PROJECTION_RECOVERY_REQUIRED", 4,
                "A WAL replacement requires its original private stage.");
            evidence = evidence with { WalReplacement = true, PredecessorAbsent = version == 6 };
        }
        if (version == 4)
        {
            Errors.Require(evidence.StageLeaf is null, "PROJECTION_RECOVERY_REQUIRED", 4,
                "A WAL checkpoint cannot refer to an installation stage.");
            evidence = evidence with { WalCommit = true };
        }
#endif
        _ = StrictJson.Hex(evidence.ImageHash, 64);
        _ = StrictJson.Hex(evidence.MapHash, 64);
        _ = StrictJson.Hex(evidence.ProgressHash, 64);
        Errors.Require(evidence.StageLeaf is null || IsStageLeaf(evidence.StageLeaf), "PROJECTION_RECOVERY_REQUIRED", 4,
            "The receipt does not identify a private stage sibling.");
        Errors.Require(!evidence.PredecessorAbsent || evidence.StageLeaf is not null, "PROJECTION_RECOVERY_REQUIRED", 4,
            "An absent predecessor requires an exact reserved stage.");
        return evidence;
    }

    internal static bool IsStageLeaf(string leaf) => leaf.Length == 55 &&
        leaf.StartsWith(".uddl-projection-", StringComparison.Ordinal) &&
        leaf.EndsWith(".stage", StringComparison.Ordinal) &&
        Guid.TryParseExact(leaf.AsSpan(17, 32), "N", out var id) && id != Guid.Empty &&
        leaf.AsSpan(17, 32).SequenceEqual(id.ToString("N"));
}

// Called only by the validated original owner. Installation must occur inside
// its separate writer fence between reservation and confirmation. No method
// here creates or replaces the relational image or grants native admission.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionInstallReceipt(string serviceRoot, MutationDatabaseTarget target,
    MutationCheckpoints checkpoints, DurableFiles files, ProjectionNativeImage native)
{
    private const MutationCheckpointKind Kind = MutationCheckpointKind.ProjectionInstall;
    private const string CandidateLeaf = "projection-install.v1.next";
    private readonly string current = Path.Combine(serviceRoot, "projection-install.v1.json");
    private readonly string candidate = Path.Combine(serviceRoot, CandidateLeaf);
    internal sealed record Recovery(ProjectionInstallEvidence Evidence, bool PendingWitness, bool CandidatePresent);

    internal static bool Unfinished(string serviceRoot, MutationDatabaseTarget target, MutationCheckpoints checkpoints)
        => checkpoints.ReadProjectionInstall(target.InstanceId).Pending is not null ||
            Paths.ExistsOrRefuse(Path.Combine(serviceRoot, CandidateLeaf));

    internal void Reserve(ProjectionInstallEvidence evidence)
    {
        var bytes = evidence.Encode(target);
        _ = ProjectionInstallEvidence.Decode(bytes, target);
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        var next = new MutationCheckpointValue(NextVersion(witness), Digest(bytes));
        Errors.Require(witness.Pending is null || witness.Pending == next, "PROJECTION_RECOVERY_REQUIRED", 4,
            "Another exact installation is already reserved.");
        RequireCurrent(witness);
        if (!Paths.ExistsOrRefuse(candidate))
            files.Publish(candidate, bytes);
        MutationPrivateStorage.ValidatePrivateFile(candidate);
        files.Confirm(candidate, bytes);
        checkpoints.StageProjectionInstall(target.InstanceId, next);
    }

    internal ProjectionStagingWriter.VerifiedProgress ConfirmReserved(Guid replayId
#if UDDL_WAL_TARGET_READER
        , ProjectionStagingWriter.VerifiedProgress? live = null
#endif
        )
    {
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        var pending = witness.Pending ?? throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4,
            "No independently reserved projection installation is available.");
        bool awaitingReplacement = Paths.ExistsOrRefuse(candidate);
        var source = awaitingReplacement ? candidate : current;
        var bytes = ReadExact(source, pending);
        var evidence = ProjectionInstallEvidence.Decode(bytes, target);
        Errors.Require(evidence.ReplayId == replayId, "PROJECTION_RECOVERY_REQUIRED", 4,
            "The installation receipt belongs to a different retained replay.");
#if UDDL_WAL_TARGET_READER
        Errors.Require(evidence.WalCommit == (live is not null) &&
            (live is null || live.WalSnapshot?.Confirms(target, live, evidence) == true),
            "PROJECTION_RECOVERY_REQUIRED", 4, "An exact independent WAL transaction witness is required.");
        var progress = live ?? VerifyImage(evidence);
#else
        var progress = VerifyImage(evidence);
#endif
        if (awaitingReplacement)
        {
            RequireCurrent(witness);
            files.Confirm(candidate, bytes);
            files.Move(candidate, current, replace: witness.Committed is not null);
        }
        files.Confirm(current, bytes);
        checkpoints.Commit(Kind, target.InstanceId, pending);
        return progress;
    }

#if UDDL_WAL_TARGET_READER
    internal ProjectionInstallEvidence WalPredecessor(ProjectionInstallEvidence reserved)
    {
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        var pending = new MutationCheckpointValue(NextVersion(witness), Digest(reserved.Encode(target)));
        Errors.Require(reserved is { WalCommit:true, WalReplacement:false, StageLeaf:null, PredecessorAbsent:false } &&
            witness.Pending == pending && checkpoints.ReadStagedProjectionAbandonment(target.InstanceId) is null &&
            ProjectionInstallEvidence.Decode(ReadExact(candidate, pending), target) == reserved,
            "PROJECTION_RECOVERY_REQUIRED", 4, "The ordinary WAL reservation is not independently witnessed.");
        var bytes = RequireCurrent(witness) ?? throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4,
            "The ordinary WAL predecessor is missing.");
        var prior = ProjectionInstallEvidence.Decode(bytes, target);
        Errors.Require(prior.ReplayId == reserved.ReplayId && prior.Generation == reserved.Generation &&
            prior.Checkpoint != reserved.Checkpoint && prior.ImageHash != reserved.ImageHash &&
            prior.ProgressHash != reserved.ProgressHash, "PROJECTION_RECOVERY_REQUIRED", 4,
            "The ordinary WAL reservation does not advance its original installation.");
        return prior;
    }

    // Only an intact, verified committed transaction view can prove noncommit.
    internal void AbandonUnusedWal(ProjectionInstallEvidence reserved, ProjectionStagingWriter.VerifiedProgress live)
    {
        var prior = WalPredecessor(reserved);
        var pending = checkpoints.ReadProjectionInstall(target.InstanceId).Pending;
        var bytes = reserved.Encode(target);
        Errors.Require(live.WalSnapshot?.Confirms(target, live, prior) == true &&
            pending is not null && pending.Digest == Digest(bytes),
            "PROJECTION_RECOVERY_REQUIRED", 4, "Cannot establish WAL noncommit.");
        files.Confirm(candidate, bytes);
        checkpoints.AbandonProjectionInstall(target.InstanceId, pending!);
        ArchiveAbandoned(bytes, pending!.Digest);
        Errors.Require(checkpoints.ReadProjectionInstall(target.InstanceId).LastAbandoned == pending &&
            ReadConfirmedEvidence() == prior, "PROJECTION_RECOVERY_REQUIRED", 4,
            "The abandoned WAL reservation did not preserve its predecessor.");
    }
#endif

    internal Recovery? ReadRecovery(Guid replayId)
    {
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        bool hasCandidate = Paths.ExistsOrRefuse(candidate);
        byte[]? bytes;
        if (witness.Pending is { } pending)
            bytes = ReadExact(hasCandidate ? candidate : current, pending);
        else if (hasCandidate)
        {
            MutationPrivateStorage.ValidatePrivateFile(candidate);
            bytes = Paths.ReadBounded(candidate, 4096, "PROJECTION_RECOVERY_REQUIRED");
        }
        else bytes = RequireCurrent(witness);
        if (bytes is null) return null;
        var evidence = ProjectionInstallEvidence.Decode(bytes, target);
        if (evidence.ReplayId == replayId) return new(evidence, witness.Pending is not null, hasCandidate);
        Errors.Require(!hasCandidate && witness.Pending is null, "PROJECTION_RECOVERY_REQUIRED", 4,
            "An unfinished installation belongs to a different original replay.");
        return null;
    }

    internal ProjectionStagingWriter.VerifiedProgress? Reconcile(Recovery recovery,
        Func<ProjectionStagingWriter.VerifiedProgress, bool> stillCurrent)
    {
        var evidence = recovery.Evidence;
#if UDDL_WAL_TARGET_READER
        Errors.Require(evidence.WalReplacement && !evidence.WalCommit, "PROJECTION_RECOVERY_REQUIRED", 4,
            "Only an original WAL replacement may enter replacement recovery.");
#endif
        if (!recovery.PendingWitness && !recovery.CandidatePresent) return VerifyImage(evidence);
#if !UDDL_WAL_PILOT
        // An unresolved receipt from the former layout may still own a
        // stage. Never adopt it, or mistake a missing mapped stage for
        // permission to abandon it. Probe only the receipt's exact leaf.
        if (evidence.StageLeaf is { } leaf)
        {
            var original = Path.GetDirectoryName(target.DatabasePath)!;
#if UDDL_WAL_TARGET_READER
            original = Path.Combine(original, ".uddl-wal-stages");
#endif
            if (Paths.ExistsOrRefuse(original))
            {
                var old = Path.Combine(original, leaf);
                Errors.Require(!Paths.ExistsOrRefuse(old), "PROJECTION_RECOVERY_REQUIRED", 4,
                    "An unresolved stage remains at the former location.");
                ProjectionStagingWriter.RequireAbsentCompanions(old);
            }
        }
#endif
        var stagedAbandonment = checkpoints.ReadStagedProjectionAbandonment(target.InstanceId);
        if (stagedAbandonment is null && ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath, evidence.ImageHash))
        {
            Errors.Require(recovery.PendingWitness, "PROJECTION_RECOVERY_REQUIRED", 4,
                "A matching file without an independently reserved installation cannot be adopted.");
            return ConfirmReserved(evidence.ReplayId);
        }
        Errors.Require(recovery.CandidatePresent && evidence.StageLeaf is not null,
            "PROJECTION_RECOVERY_REQUIRED", 4, "The exact preserved predecessor stage is unavailable.");
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        var previous = RequireCurrent(witness);
        var prior = previous is null ? null : ProjectionInstallEvidence.Decode(previous, target);
        var bytes = evidence.Encode(target);
        var reservation = new MutationCheckpointValue(NextVersion(witness), Digest(bytes));
        if (witness.LastAbandoned == reservation)
        {
            ConfirmPredecessor(prior, evidence.PredecessorAbsent);
            ArchiveAbandoned(bytes, reservation.Digest);
            return null;
        }
        if (stagedAbandonment is not null)
        {
            Errors.Require(recovery.PendingWitness && stagedAbandonment == reservation, "PROJECTION_RECOVERY_REQUIRED", 4,
                "The staged abandonment differs from the original installation reservation.");
            Abandon();
            return null;
        }
        var parent = ProjectionStagingWriter.StageDirectory(target);
        var path = Path.Combine(parent, evidence.StageLeaf!);
        ProjectionStagingWriter.RequireNoSidecars(path);
        if (MutationLocation.ProjectionMissing(path))
        {
            // The missing stage cannot be installed. Abandon only if the
            // original destination still matches the independently witnessed predecessor.
            Abandon();
            return null;
        }
        var stage = Stage(evidence, path);
        var progress = ProjectionStagingWriter.VerifyImage(path, stage, target, native);
        if (!stillCurrent(progress))
        {
            Abandon();
            return null;
        }
        if (!recovery.PendingWitness) Reserve(evidence);
        ProjectionImageInstaller.Publish(target, stage, prior, files, evidence.PredecessorAbsent);
        return ConfirmReserved(evidence.ReplayId);

        void Abandon()
        {
            ConfirmPredecessor(prior, evidence.PredecessorAbsent);
            if (!recovery.PendingWitness) Reserve(evidence);
            checkpoints.AbandonProjectionInstall(target.InstanceId, reservation);
            ArchiveAbandoned(bytes, reservation.Digest);
        }
    }

    internal void ConfirmUnreservedPredecessor() => ConfirmPredecessor(ReadConfirmedEvidence());

    private void ConfirmPredecessor(ProjectionInstallEvidence? prior, bool predecessorAbsent = false)
    {
        ProjectionStagingWriter.RequireNoSidecars(target.DatabasePath);
        if (predecessorAbsent || prior is null)
            Errors.Require(MutationLocation.ProjectionMissing(target.DatabasePath), "PROJECTION_RECOVERY_REQUIRED", 4,
                "The expected absent projection destination is occupied.");
        else _ = VerifyImage(prior);
    }

    private void ArchiveAbandoned(byte[] bytes, string digest)
    {
        MutationPrivateStorage.ValidatePrivateFile(candidate);
        files.Confirm(candidate, bytes);
        var archive = Path.Combine(serviceRoot, "projection-install-abandoned", digest + ".json");
        files.Move(candidate, archive);
        files.Confirm(archive, bytes);
    }

    internal ProjectionStagingWriter.VerifiedProgress? VerifyCommitted()
        => ReadConfirmedEvidence() is { } evidence ? VerifyImage(evidence) : null;

    // The caller holds the original application ownership and physical writer fence.
    internal ProjectionStagingWriter.VerifiedProgress PublishAppend(ProjectionInstallEvidence prior,
        ProjectionReplayPlan cut, ProjectionStagingWriter.Stage stage, Action beginReservation)
    {
        Errors.Require(OperatingSystem.IsWindows(), "PROJECTION_RECOVERY_REQUIRED", 4,
            "Ordinary closed-image installation is Windows-only.");
        Errors.Require(ReadConfirmedEvidence() == prior && stage.Generation == prior.Generation &&
            stage.Checkpoint != prior.Checkpoint, "PROJECTION_CUT_CHANGED", 4,
            "The ordinary installation no longer extends the independently witnessed checkpoint.");
        var before = VerifyImage(prior);
        var after = ProjectionStagingWriter.VerifyImage(stage.Path, stage, target, native);
        Errors.Require(MutationCallBinding.SameTarget(target, cut.Target) && after.HistoryDigest == cut.HistoryDigest &&
            after.CutoffUtcMs == cut.CutoffUtcMs &&
            after.Applied.Select(entry => (entry.Key, entry.Value)).SequenceEqual(cut.OrderedOriginals()) &&
            after.Applied.Count > before.Applied.Count && after.Applied.Take(before.Applied.Count).SequenceEqual(before.Applied),
            "PROJECTION_CUT_CHANGED", 4, "The staged projection is not the exact authorized extension.");
        beginReservation();
        Reserve(new(prior.ReplayId, stage.Generation, stage.Checkpoint, stage.ImageHash, stage.MapHash,
            stage.ProgressHash, Path.GetFileName(stage.Path)));
        ProjectionImageInstaller.Publish(target, stage, prior, files);
        return ConfirmReserved(prior.ReplayId);
    }

    internal ProjectionInstallEvidence? ReadConfirmedEvidence()
    {
        var witness = checkpoints.ReadProjectionInstall(target.InstanceId);
        Errors.Require(witness.Pending is null && !Paths.ExistsOrRefuse(candidate), "PROJECTION_RECOVERY_REQUIRED", 4,
            "An unfinished installation must be reconciled before ordinary activation.");
        var bytes = RequireCurrent(witness);
        return bytes is null ? null : ProjectionInstallEvidence.Decode(bytes, target);
    }

    private byte[]? RequireCurrent(MutationCheckpointView witness)
    {
        Errors.Require(Paths.ExistsOrRefuse(current) == (witness.Committed is not null),
            "PROJECTION_RECOVERY_REQUIRED", 4, "The installation receipt disagrees with its independent witness.");
        return witness.Committed is { } confirmed ? ReadExact(current, confirmed) : null;
    }

    private static byte[] ReadExact(string path, MutationCheckpointValue expected)
    {
        MutationPrivateStorage.ValidatePrivateFile(path);
        var bytes = Paths.ReadBounded(path, 4096, "PROJECTION_RECOVERY_REQUIRED");
        Errors.Require(Digest(bytes) == expected.Digest, "PROJECTION_RECOVERY_REQUIRED", 4,
            "The stored installation receipt differs from independently witnessed bytes.");
        return bytes;
    }

    private ProjectionStagingWriter.VerifiedProgress VerifyImage(ProjectionInstallEvidence evidence)
    {
        var expected = Stage(evidence, target.DatabasePath);
        return ProjectionStagingWriter.VerifyImage(target.DatabasePath, expected, target, native);
    }

    private static ProjectionStagingWriter.Stage Stage(ProjectionInstallEvidence evidence, string path)
        => new(path, evidence.Generation, evidence.Checkpoint, evidence.ImageHash, evidence.MapHash, evidence.ProgressHash);

    private static string Digest(byte[] bytes) => Binary.Hex(SHA256.HashData(bytes));
    private static ulong NextVersion(MutationCheckpointView witness)
        => witness.Committed is { } prior ? checked(prior.Version + 1) : 0;
}
