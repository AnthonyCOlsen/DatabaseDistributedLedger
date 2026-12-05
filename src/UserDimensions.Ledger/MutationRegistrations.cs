using System.Security.Cryptography;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Durable database binding/epoch is separate from per-call key proof and canonical
// authority. Old application records remain diagnostic evidence, not new grants.
[SupportedOSPlatform("windows")]
internal sealed class MutationRegistrations
{
    private readonly string root;
    private readonly InstanceManifest original;
    private readonly MutationCredentialAccess credential;
    private readonly DurableFiles files;
    private readonly MutationCheckpoints checkpoints;
    // The provider returns an owned copy; Seal erases it after use.
    internal delegate byte[] MutationCredentialAccess();
    internal MutationRegistrations(string root, InstanceManifest original, MutationCredentialAccess credential, DurableFiles files, MutationCheckpoints checkpoints)
        => (this.root, this.original, this.credential, this.files, this.checkpoints) = (Paths.Absolute(root), original, credential, files, checkpoints);
    private string PathFor(Guid application)
    {
        if (application == Guid.Empty) throw new ArgumentException("Empty application identity.");
        return Path.Combine(root, application.ToString("N") + ".registration");
    }
    private byte[] Seal(byte[] body)
    {
        var key = credential();
        try
        {
            if (key.Length != 32) throw new InvalidOperationException("Invalid service credential size.");
            var bytes = new byte[8 + 32 + body.Length + 32];
            "UDDLREG1"u8.CopyTo(bytes);
            SHA256.HashData(original.Encode(), bytes.AsSpan(8, 32));
            body.CopyTo(bytes, 40);
            HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
            return bytes;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    private (MutationRegistration Registration, bool Enabled) Decode(byte[] bytes)
    {
        if (bytes.Length < 72 || !bytes.AsSpan(0, 8).SequenceEqual("UDDLREG1"u8))
            throw new InvalidDataException("Invalid registration framing.");
        var body = bytes.AsSpan(40, bytes.Length - 72).ToArray();
        if (!CryptographicOperations.FixedTimeEquals(bytes, Seal(body)))
            throw new LedgerException("REGISTRATION_UNTRUSTED", 4, "Application registration cannot be authenticated.");
        using var doc = StrictJson.Parse(body);
        var r = doc.RootElement;
        StrictJson.Fields(r, "application", "principal", "image_sha256", "epoch", "enabled");
        var id = StrictJson.Uuid(StrictJson.Text(r, "application"));
        var epoch = StrictJson.Integer(r, "epoch");
        var principal = StrictJson.Text(r, "principal");
        var image = StrictJson.Text(r, "image_sha256");
        _ = StrictJson.Hex(image, 32);
        if (id == Guid.Empty || epoch < 1 || principal.Length is < 1 or > 256 || Binary.Utf8.GetByteCount(principal) > 256)
            throw new InvalidDataException("Invalid registration identity, principal or epoch.");
        return (new(id, principal, image, (ulong)epoch), r.GetProperty("enabled").GetBoolean());
    }
    private (MutationRegistration Registration, bool Enabled) Read(Guid application, bool requireCheckpoint = true)
    {
        ValidateInventory();
        var source = MutationServiceStorage.ConfirmationSourceOrRefuse(PathFor(application));
        MutationServiceStorage.ValidatePrivateFile(source);
        var bytes = Paths.ReadBounded(source, 4096);
        var record = Decode(bytes);
        Errors.Require(record.Registration.Application == application, "REGISTRATION_UNTRUSTED", 4,
            "Registration identity differs from its exact storage slot.");
        if (requireCheckpoint)
        {
            var witness = checkpoints.Read(MutationCheckpointKind.Registration, application);
            Errors.Require(witness.Pending is null && witness.Committed ==
                new MutationCheckpointValue(record.Registration.Epoch, Binary.Hex(SHA256.HashData(bytes))),
                "REGISTRATION_RECOVERY_REQUIRED", 4, "Registration epoch is unconfirmed, restored or conflicts with independent evidence.");
        }
        return record;
    }
    // Unknown update remnants invalidate permission observations. The service owner
    // also latches any write exception before releasing this operation's ownership.
    private int ValidateInventory() => ValidateInventory(false, out _);
    private int ValidateInventory(bool permitTemporary, out string? temporary)
    {
        MutationServiceStorage.ValidatePrivateRoot(root);
        int count = 0;
        temporary = null;
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            var name = Path.GetFileName(path);
            Errors.Require(++count <= 1024 && !Directory.Exists(path), "REGISTRATION_RECOVERY_REQUIRED", 4,
                "Registration capacity or unexpected directory requires diagnosis.");
            bool candidate = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                name.EndsWith(".tmp", StringComparison.Ordinal) &&
                Guid.TryParseExact(name.Substring(6, 32), "N", out var candidateId) && candidateId != Guid.Empty &&
                name.Substring(6, 32) == candidateId.ToString("N");
            if (candidate)
            {
                Errors.Require(permitTemporary && temporary is null, "REGISTRATION_RECOVERY_REQUIRED", 4,
                    "An interrupted registration requires unique exact-artifact reconciliation.");
                MutationServiceStorage.ValidatePrivateFile(path);
                temporary = path;
                continue;
            }
            if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            if (!names.Add(name) ||
                !Guid.TryParseExact(Path.GetFileNameWithoutExtension(name), "N", out var id) || id == Guid.Empty ||
                name != id.ToString("N") + ".registration")
                throw new LedgerException("REGISTRATION_RECOVERY_REQUIRED", 4, "Registration capacity or interrupted-update evidence requires diagnosis.");
            MutationServiceStorage.ValidatePrivateFile(path);
        }
        return count;
    }

    private void CompleteFirstRegistrationTemporary()
    {
        _ = ValidateInventory(true, out var temporary);
        if (temporary is null) return;
        var packet = Paths.ReadBounded(temporary, 4096);
        var record = Decode(packet); // Original instance binding and full HMAC.
        var registration = record.Registration;
        var expected = new MutationCheckpointValue(registration.Epoch, Binary.Hex(SHA256.HashData(packet)));
        var witness = checkpoints.Read(MutationCheckpointKind.Registration, registration.Application);
        Errors.Require(registration.Epoch == 1 && witness.Committed is null && witness.Pending == expected &&
            checkpoints.ReadInitial(MutationCheckpointKind.Registration, registration.Application) == expected,
            "REGISTRATION_RECOVERY_REQUIRED", 4,
            "Temporary bytes are not the exact independently reserved first registration.");
        var path = PathFor(registration.Application);
        var source = MutationServiceStorage.ConfirmationSourceOrRefuse(path);
        Errors.Require(!MutationServiceStorage.ExistsOrRefuse(source),
            "REGISTRATION_RECOVERY_REQUIRED", 4,
            "Existing registration or confirmation evidence excludes first-artifact completion.");

        // Finish only the original no-overwrite publication. Do not reconstruct
        // missing bytes, reenroll, advance an epoch, replace a prior record or
        // authorize an application from the temporary's mere existence.
        files.Confirm(temporary, packet);
        files.Move(temporary, path);
        MutationServiceStorage.ValidatePrivateFile(path);
        Errors.Require(Paths.ReadBounded(path, 4096).AsSpan().SequenceEqual(packet),
            "REGISTRATION_RECOVERY_REQUIRED", 4, "Completed registration readback differs from the reserved bytes.");
        checkpoints.Commit(MutationCheckpointKind.Registration, registration.Application, expected);
        Errors.Require(Read(registration.Application) == record, "REGISTRATION_RECOVERY_REQUIRED", 4,
            "Completed registration is not confirmed with its original exact binding.");
    }
    // Recovery can confirm only the exact authenticated local candidate reserved
    // by the independent checkpoint. It never invents a grant, advances an epoch
    // from a caller guess, or restores an older permission over pending retirement.
    internal void Reconcile()
    {
        CompleteFirstRegistrationTemporary();
        _ = ValidateInventory();
        var applications = new HashSet<Guid>(checkpoints.Identities(MutationCheckpointKind.Registration));
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            var name = Path.GetFileName(path);
            if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            applications.Add(Guid.ParseExact(name[..^13], "N"));
        }
        foreach (var application in applications.Order())
        {
            var (registration, _) = Read(application, requireCheckpoint: false);
            var path = PathFor(application);
            var packet = Paths.ReadBounded(MutationServiceStorage.ConfirmationSourceOrRefuse(path), 4096);
            var expected = new MutationCheckpointValue(registration.Epoch, Binary.Hex(SHA256.HashData(packet)));
            var witness = checkpoints.Read(MutationCheckpointKind.Registration, application);
            if (witness.Pending is not null)
            {
                Errors.Require(witness.Pending == expected, "REGISTRATION_RECOVERY_REQUIRED", 4,
                    "Pending registration lacks its exact authenticated local candidate; preserve existing evidence.");
                files.ConfirmNamespace(path, packet);
                checkpoints.Commit(MutationCheckpointKind.Registration, application, expected);
            }
            else Errors.Require(witness.Committed == expected, "REGISTRATION_RECOVERY_REQUIRED", 4,
                "Registration differs from independently confirmed permission evidence.");
            _ = Read(application);
        }
    }

    // The legacy record envelope remains readable for diagnosis; it is not
    // reinterpreted as database-key authorization. A distinct domain and exact
    // target digest identify the new stable database binding.
    private const string DatabaseDomain = "UDDL-DATABASE-KEY-v1";
    internal MutationRegistration AuthenticateDatabase(MutationDatabaseTarget target)
    {
        var (registration, enabled) = Read(target.InstanceId);
        Errors.Require(enabled && registration.Principal == DatabaseDomain &&
            registration.ImageHash == MutationCallBinding.TargetDigest(target),
            "DATABASE_BINDING_RETIRED", 4, "Original database binding is disabled, changed or belongs to a legacy application.");
        return registration;
    }

    internal void RegisterDatabase(MutationDatabaseTarget target, string requestRoot)
    {
        Reconcile();
        var path = MutationServiceStorage.ConfirmationSourceOrRefuse(PathFor(target.InstanceId));
        if (MutationServiceStorage.ExistsOrRefuse(path))
        {
            _ = AuthenticateDatabase(target);
            return;
        }
        // Registration occurs only for a fresh, validated service context. A
        // missing old record, retained request or witness is never reenrollment.
        Errors.Require(ValidateInventory() == 0 &&
            !checkpoints.Identities(MutationCheckpointKind.Registration).Any() &&
            !checkpoints.Identities(MutationCheckpointKind.Request).Any() &&
            !Directory.EnumerateFileSystemEntries(requestRoot).Any(),
            "DATABASE_BINDING_RECOVERY_REQUIRED", 4,
            "Existing custody or registration evidence requires explicit recovery; no replacement binding was created.");
        _ = Set(target.InstanceId, DatabaseDomain, MutationCallBinding.TargetDigest(target), true, 0, false, out _);
        _ = AuthenticateDatabase(target);
    }
    private MutationRegistration Set(Guid application, string principal, string imageHash, bool enabled, ulong expectedEpoch, bool repairOnly, out bool updateMayHaveEffects)
    {
        updateMayHaveEffects = false;
        if (principal.Length is < 1 or > 256 || Binary.Utf8.GetByteCount(principal) > 256) throw new ArgumentException("Invalid principal size.");
        _ = StrictJson.Hex(imageHash, 32);
        int count = ValidateInventory();
        var pathFor = PathFor(application);
        var source = MutationServiceStorage.ConfirmationSourceOrRefuse(pathFor);
        bool replace = MutationServiceStorage.ExistsOrRefuse(source);
        if (!replace && count >= 1024) throw new LedgerException("RESOURCE_LIMIT", 5, "Registration capacity exhausted.");
        var witness = checkpoints.Read(MutationCheckpointKind.Registration, application);
        if (expectedEpoch >= long.MaxValue) throw new LedgerException("RESOURCE_LIMIT", 5, "Registration epoch exhausted.");
        ulong epoch = expectedEpoch + 1;
        Errors.Require((witness.Committed?.Version ?? 0) == expectedEpoch || witness.Committed?.Version == epoch,
            "REGISTRATION_CHANGED", 4, "Registration predecessor changed; do not retry using a new epoch automatically.");
        Errors.Require(witness.Pending is null || witness.Pending.Version == epoch,
            "REGISTRATION_CHANGED", 4, "A different registration transition is pending.");
        var record = new MutationRegistration(application, principal, imageHash, epoch);
        var body = StrictJson.Write(new { application = application.ToString("D"), principal, image_sha256 = imageHash, epoch = (long)epoch, enabled });
        var packet = Seal(body);
        var target = new MutationCheckpointValue(epoch, Binary.Hex(SHA256.HashData(packet)));
        Errors.Require(!repairOnly || witness.Pending == target || witness.Committed == target,
            "REGISTRATION_RECOVERY_REQUIRED", 4, "Uncertain registration state permits only the exact existing transition to be reconciled.");
        if (witness.Pending is null && witness.Committed == target)
        {
            // Same predecessor plus identical result is an observation of the
            // original successful transition, never another epoch increment.
            var observed = Read(application);
            Errors.Require(observed == (record, enabled), "REGISTRATION_CHANGED", 4, "Retry differs from the committed registration.");
            return observed.Registration;
        }
        Errors.Require((witness.Committed?.Version ?? 0) == expectedEpoch &&
            (witness.Pending is null || witness.Pending == target), "REGISTRATION_CHANGED", 4,
            "Registration content or expected predecessor differs from the existing transition.");
        byte[]? prior = null;
        if (replace)
        {
            _ = Read(application, requireCheckpoint: false);
            prior = Paths.ReadBounded(source, 4096);
            var digest = Binary.Hex(SHA256.HashData(prior));
            Errors.Require(witness.Committed?.Digest == digest || witness.Pending == target && target.Digest == digest,
                "CHECKPOINT_ROLLBACK", 4, "Registration storage differs from its confirmed or exact pending update.");
        }
        else Errors.Require(witness.Committed is null, "CHECKPOINT_ROLLBACK", 4, "Previously confirmed registration storage is absent.");
        checkpoints.RequireTransitionCapacity(MutationCheckpointKind.Registration, application, reserveFollowingTransition: enabled);
        updateMayHaveEffects = true;
        checkpoints.Stage(MutationCheckpointKind.Registration, application, target);
        if (prior is not null && prior.AsSpan().SequenceEqual(packet)) files.ConfirmNamespace(pathFor, packet);
        else
        {
            if (source != pathFor) files.ConfirmNamespace(pathFor, prior!);
            files.Publish(pathFor, packet, replace);
        }
        if (!Paths.ReadBounded(pathFor, 4096).AsSpan().SequenceEqual(packet)) throw new IOException("Registration write differs from pending checkpoint.");
        checkpoints.Commit(MutationCheckpointKind.Registration, application, target);
        if (Read(application) != (record, enabled)) throw new IOException("Registration readback mismatch.");
        return record;
    }
}
