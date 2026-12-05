using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal static partial class MutationServiceStorage
{
    // Only a missing leaf under an accessible existing parent is absence.
    // Missing ancestors, denied access and I/O uncertainty must reach the caller.
    internal static bool ExistsOrRefuse(string path) => Paths.ExistsOrRefuse(path);

    // Strict selection for private recovery evidence; unlike File.Exists this
    // cannot turn an unreadable final/confirmation name into permission to write.
    internal static string ConfirmationSourceOrRefuse(string path)
    {
        Paths.Safe(path);
        var pending = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
        Paths.Safe(pending);
        bool original = ExistsOrRefuse(path);
        bool interrupted = ExistsOrRefuse(pending);
        Errors.Require(!(original && interrupted), "RECOVERY_REQUIRED", 4,
            "Conflicting private namespace-confirmation artifacts.");
        return interrupted ? pending : path;
    }

    private static string SetupReservationPath(string checkpointRoot)
    {
        var slot = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(checkpointRoot.ToUpperInvariant())));
        return Path.Combine(Path.GetDirectoryName(checkpointRoot)!, ".uddl-first-setup-" + slot + ".json");
    }

    private static byte[] SetupReservationBytes(LedgerInstance ledger, MutationDatabaseTarget target,
        string serviceRoot, string checkpointRoot) => StrictJson.Write(new {
        format = "UDDL-FIRST-SERVICE-SETUP", version = 1,
        target_digest = MutationCallBinding.TargetDigest(target),
        instance_sha256 = Binary.Hex(SHA256.HashData(ledger.Manifest.Encode())),
        service_root = serviceRoot, checkpoint_root = checkpointRoot
    });

    // Complete only the original final binding of an otherwise intact setup.
    // This path creates no credential, checkpoint, request store or service ID.
    // Earlier interruptions lacking retained final bytes remain recovery-required.
    private static bool CompleteRetainedSetupBinding(LedgerInstance ledger, MutationDatabaseTarget target,
        string serviceRoot, string checkpointRoot, DurableFiles files)
    {
        serviceRoot = Paths.Absolute(serviceRoot);
        checkpointRoot = Paths.Absolute(checkpointRoot);
        ValidateStorageTarget(ledger, target);
        if (ExistsOrRefuse(NewBindingPath(ledger, target)) || ExistsOrRefuse(Path.Combine(ledger.Root, BindingName)))
            return false; // Ordinary verification, never replacement or legacy migration.
        var reservation = SetupReservationPath(checkpointRoot);
        var retained = reservation + ".binding";
        var source = ConfirmationSourceOrRefuse(retained);
        if (!ExistsOrRefuse(source)) return false;

        ValidatePrivateRoot(Path.GetDirectoryName(serviceRoot)!, requireProtected: true);
        ValidatePrivateRoot(Path.GetDirectoryName(checkpointRoot)!, requireProtected: true);
        ValidatePrivateFile(reservation);
        Errors.Require(Paths.ReadBounded(reservation, 128 * 1024).AsSpan().SequenceEqual(
            SetupReservationBytes(ledger, target, serviceRoot, checkpointRoot)),
            "SERVICE_SETUP_RECOVERY_REQUIRED", 4, "Setup reservation differs from the original target and recovery roots.");
        ValidatePrivateFile(source);
        var bytes = Paths.ReadBounded(source, 8192);
        ValidateBindingBytes(ledger, serviceRoot, checkpointRoot, bytes, target);
        // Old retained v1 bytes finish at their original v1 name. New v2 bytes
        // finish only at the name derived from their verified original target.
        using var retainedDocument = StrictJson.Parse(bytes, 8192);
        var destination = NewBindingPath(ledger,
            StrictJson.Integer(retainedDocument.RootElement, "version") == 2 ? target : null);
        using (var credential = MutationCredential.Open(serviceRoot, ledger.Manifest))
        using (var checkpoints = new MutationCheckpoints(checkpointRoot, ledger.Manifest, credential.Key, files))
        using (var history = new MutationHistory(Path.Combine(serviceRoot, "history"), ledger.Manifest, credential.Key, files, checkpoints))
            history.Verify(ledger.EvaluateRetained()); // Read only: no head advancement or initialization.

        var confirmation = Path.Combine(ledger.Root, ".confirm-" + Path.GetFileName(destination));
        string? temporary = null;
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(ledger.Root))
        {
            Errors.Require(++count <= 256, "RESOURCE_LIMIT", 5, "Setup binding inventory exceeds its bound.");
            var name = Path.GetFileName(path);
            if (!name.StartsWith(".uddl-", StringComparison.Ordinal) || !name.EndsWith(".tmp", StringComparison.Ordinal)) continue;
            Errors.Require(name.Length == 42 && Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
                temporary is null, "SERVICE_SETUP_RECOVERY_REQUIRED", 4, "Unaccounted setup binding temporaries remain.");
            Paths.Safe(path);
            // The support directory need not be service-private; exact bytes must
            // match the retained service-owned artifact before this candidate moves.
            Errors.Require(Paths.ReadBounded(path, 8192).AsSpan().SequenceEqual(bytes),
                "SERVICE_SETUP_RECOVERY_REQUIRED", 4, "A setup temporary differs from the retained original binding.");
            temporary = path;
        }
        bool confirming = ExistsOrRefuse(confirmation);
        Errors.Require(!confirming || temporary is null, "SERVICE_SETUP_RECOVERY_REQUIRED", 4,
            "Multiple original-binding completion candidates remain; preserve them.");
        if (confirming)
            Errors.Require(Paths.ReadBounded(confirmation, 8192).AsSpan().SequenceEqual(bytes),
                "SERVICE_SETUP_RECOVERY_REQUIRED", 4, "Original binding confirmation differs.");

        // No writes precede complete evidence validation. Reconfirm the retained
        // artifact, then finish only the same exact original bytes at its original
        // location. Any failure preserves the original candidate for reconciliation.
        files.ConfirmNamespace(retained, bytes);
        if (temporary is not null)
        {
            files.Confirm(temporary, bytes);
            files.Move(temporary, destination);
        }
        else if (!confirming) files.Publish(destination, bytes);
        files.ConfirmNamespace(destination, bytes);
        ValidateBinding(ledger, serviceRoot, checkpointRoot, target);
        return true;
    }
}
