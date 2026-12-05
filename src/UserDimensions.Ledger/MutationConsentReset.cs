using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Request-specific local execution retirement only. An already issued signed
// consent remains immutable and may have been delivered or used elsewhere.
// This fence neither revokes it nor asserts publication/absence/expiry.
[SupportedOSPlatform("windows")]
internal sealed partial class MutationConsentStore
{
    private const int ResetFenceSize = 257;
    private sealed record ResetPacket(string Path, byte[] Bytes, MutationResetFenceRead Value);
    private string ResetRoot => Path.Combine(Path.GetDirectoryName(root)!, "reset-consents");

    private byte[] ResetBytes(Guid request, MutationResetMapping.StagedBinding mapping)
    {
        CheckOwner();
        Errors.Require(request != Guid.Empty &&
            mapping.DestinationDigest == MutationCallBinding.TargetDigest(target),
            "RESET_MAPPING_CONFLICT", 4, "Consent retirement requires the original destination.");
        var slot = Path.Combine(root, request.ToString("N"));
        MutationServiceStorage.ValidatePrivateRoot(slot);
        var (intent, result) = ReadArtifacts(request, slot, null);
        Errors.Require(intent is not null && Path.GetFileName(intent.Path) == "intent" &&
            (result is null || Path.GetFileName(result.Path) == "result"),
            "CONSENT_RESET_UNRESOLVED", 4, "Resolve original consent namespaces before retirement.");
        var input = MutationConsentInput.Decode(target, intent!.Bytes.AsSpan(72, 64).ToArray());
        if (result is not null)
        {
            var consent = RevocationConsent.Parse(result.Bytes.AsSpan(56, 229).ToArray());
            input.RequireResult(target, consent);
            Errors.Require(consent.BlockId == new Guid(intent.Bytes.AsSpan(56, 16), true),
                "CONSENT_CONFLICT", 4, "Consent retirement cannot replace its original block GUID.");
        }
        var prepared = Value(0, intent.Bytes);
        var completed = result is null ? prepared : Value(1, result.Bytes);
        var witness = checkpoints.ReadConsent(request);
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.Consent, request) == prepared &&
            witness.Committed == completed && witness.Pending is null,
            "CONSENT_RESET_UNRESOLVED", 4, "Consent preparation/result must be independently settled.");
        var bytes = new byte[ResetFenceSize];
        "UDDLCNF1"u8.CopyTo(bytes);
        StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32).CopyTo(bytes, 8);
        request.TryWriteBytes(bytes.AsSpan(40, 16), true, out _);
        mapping.Reset.TryWriteBytes(bytes.AsSpan(56, 16), true, out _);
        mapping.Replacement.TryWriteBytes(bytes.AsSpan(72, 16), true, out _);
        StrictJson.Hex(mapping.PacketDigest, 32).CopyTo(bytes, 88);
        SHA256.HashData(intent.Bytes).CopyTo(bytes, 120);
        if (result is not null) SHA256.HashData(result.Bytes).CopyTo(bytes, 152);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(184), completed.Version);
        StrictJson.Hex(completed.Digest, 32).CopyTo(bytes, 192);
        bytes[224] = result is null ? (byte)0 : (byte)1;
        HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
        return bytes;
    }

    private ResetPacket? ReadResetPacket(Guid request)
    {
        CheckOwner();
        if (request == Guid.Empty) throw new ArgumentException("Consent request identity is required.");
        var witness = checkpoints.ReadResetConsent(request);
        var slot = Path.Combine(ResetRoot, request.ToString("N"));
        Paths.Safe(slot);
        if (!MutationServiceStorage.ExistsOrRefuse(ResetRoot) || !MutationServiceStorage.ExistsOrRefuse(slot))
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "CONSENT_RESET_UNRESOLVED", 4, "Known consent retirement is missing; never resume signing.");
            return null;
        }
        MutationServiceStorage.ValidatePrivateRoot(slot);
        string? source = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(source is null, "CONSENT_RESET_UNRESOLVED", 4,
                "Multiple consent retirement artifacts require reconciliation.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "fence" or ".confirm-fence" || Temporary(name),
                "CONSENT_RESET_UNRESOLVED", 4, "Unknown consent retirement artifact.");
            source = path;
        }
        Errors.Require(source is not null, "CONSENT_RESET_UNRESOLVED", 4,
            "Empty consent retirement storage is not an unfenced request.");
        // Re-open the original mapping under this same exclusive service owner;
        // a digest or caller-supplied replacement alone is not its authority.
        var original = new InstanceManifest(target.InstanceId, target.Signer,
            new LedgerBinding(target.LedgerId, target.GenesisHash));
        using var mapping = new MutationResetMapping(Path.GetDirectoryName(root)!, original,
            target, key, checkpoints, files);
        var binding = mapping.RequireStagedBinding();
        var expectedBytes = ResetBytes(request, binding);
        var bytes = Paths.ReadBounded(source!, ResetFenceSize);
        Errors.Require(CryptographicOperations.FixedTimeEquals(bytes, expectedBytes),
            "CONSENT_RESET_CONFLICT", 4,
            "Consent retirement differs from its original intent/result, checkpoint or reset mapping.");
        var expected = Value(0, bytes);
        Errors.Require(((witness.Committed is null && witness.Pending == expected) ||
            (witness.Committed == expected && witness.Pending is null)) &&
            checkpoints.ReadInitial(MutationCheckpointKind.ResetConsent, request) == expected,
            "CONSENT_RESET_UNRESOLVED", 4, "Consent retirement lacks its exact independent witness.");
        return new(source!, bytes, new(binding.Reset, binding.Replacement, binding.PacketDigest,
            Path.GetFileName(source) == "fence" && witness.Pending is null));
    }

    internal MutationResetFenceRead? ReadResetFence(Guid request) => ReadResetPacket(request)?.Value;

    // Called only by the explicit offline reset owner after complete accounting.
    // A lost response finishes the same artifact; missing reserved bytes block.
    internal MutationResetFenceRead FenceForReset(Guid request, MutationResetMapping mapping)
    {
        var binding = mapping.RequireStagedBinding();
        var expectedBytes = ResetBytes(request, binding);
        var existing = ReadResetPacket(request);
        Errors.Require(existing is null || existing.Bytes.AsSpan().SequenceEqual(expectedBytes),
            "CONSENT_RESET_CONFLICT", 4, "A different reset cannot replace the original consent disposition.");
        var expected = Value(0, expectedBytes);
        checkpoints.StageResetConsent(request, expected);
        var slot = Path.Combine(ResetRoot, request.ToString("N"));
        var final = Path.Combine(slot, "fence");
        if (existing is null)
        {
            files.Directory(slot);
            files.Publish(final, expectedBytes);
        }
        else if (Path.GetFileName(existing.Path) is "fence" or ".confirm-fence")
            files.ConfirmNamespace(final, expectedBytes);
        else
        {
            files.Confirm(existing.Path, expectedBytes);
            files.Move(existing.Path, final);
        }
        var readback = ReadResetPacket(request);
        Errors.Require(readback is not null && Path.GetFileName(readback.Path) == "fence" &&
            readback.Bytes.AsSpan().SequenceEqual(expectedBytes), "CONSENT_RESET_UNRESOLVED", 4,
            "Consent retirement readback is not exact; preserve the original pending witness.");
        checkpoints.Commit(MutationCheckpointKind.ResetConsent, request, expected);
        var result = ReadResetFence(request);
        Errors.Require(result?.Confirmed == true, "CONSENT_RESET_UNRESOLVED", 4,
            "Consent retirement is not independently confirmed.");
        return result!;
    }

    private IReadOnlySet<Guid> ResetIdentities(Action checkBudget)
    {
        CheckOwner();
        var ids = new HashSet<Guid>();
        Paths.Safe(ResetRoot);
        if (MutationServiceStorage.ExistsOrRefuse(ResetRoot))
        {
            MutationServiceStorage.ValidatePrivateRoot(ResetRoot);
            foreach (var path in Directory.EnumerateFileSystemEntries(ResetRoot))
            {
                checkBudget();
                var name = Path.GetFileName(path);
                Errors.Require(ids.Count < MaxRequests && Guid.TryParseExact(name, "N", out var id) &&
                    id != Guid.Empty && name == id.ToString("N"), "CONSENT_RESET_UNRESOLVED", 4,
                    "Unknown or excessive consent retirement inventory.");
                MutationServiceStorage.ValidatePrivateRoot(path);
                ids.Add(Guid.ParseExact(name, "N"));
            }
        }
        foreach (var id in checkpoints.ResetConsentIdentities())
        {
            checkBudget();
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequests, "RESOURCE_LIMIT", 5,
                "Combined consent retirement inventory exceeds its bound.");
            ids.Add(id);
        }
        return ids;
    }
}
