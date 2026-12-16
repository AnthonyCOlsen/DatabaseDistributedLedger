using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private reset-operation idempotence only. Staging never changes the active
// identity, abandons requests, disposes history, grants authority or enables SQL.
// The future reset owner must separately establish every retirement/accounting
// prerequisite. No ordinary IPC/CLI operation invokes Stage.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationResetMapping : IDisposable
{
    internal sealed record Observation(string State, Guid? Reset = null,
        Guid? Replacement = null, string? ReplacementPublicKey = null);

    private sealed record Packet(string Source, byte[] Bytes, Guid Reset,
        InstanceManifest Replacement, bool Canonical);

    private const int HeaderSize = 96, MaxComponent = 4096;
    private const int MaxPacket = HeaderSize + 2 * MaxComponent + 32;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly string root, replacementRoot;
    private readonly InstanceManifest original;
    private readonly byte[] binding, destination, key;
    private readonly MutationCheckpoints checkpoints;
    private readonly DurableFiles files;
    private bool disposed;

    internal MutationResetMapping(string serviceRoot, InstanceManifest original,
        MutationDatabaseTarget target, ReadOnlySpan<byte> credential,
        MutationCheckpoints checkpoints, DurableFiles files)
    {
        Errors.Require(original == new InstanceManifest(target.InstanceId, target.Signer,
            new LedgerBinding(target.LedgerId, target.GenesisHash)), "RESET_MAPPING_CONFLICT", 4,
            "Reset mapping requires the exact original identity, genesis and destination.");
        if (credential.Length != 32) throw new ArgumentException("Invalid reset credential.");
        MutationServiceStorage.ValidatePrivateRoot(serviceRoot, requireProtected: true);
        root = Path.Combine(Paths.Absolute(serviceRoot), "reset-map-v1");
        replacementRoot = Path.Combine(Paths.Absolute(serviceRoot), "reset-replacement-v1");
        this.original = original;
        binding = SHA256.HashData(original.Encode());
        destination = StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32);
        key = credential.ToArray();
        this.checkpoints = checkpoints;
        this.files = files;
    }


    private void CheckOwner()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Reset mapping owner thread required.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }

    private static bool Temporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.AsSpan(6, 32), "N", out var id) &&
           id != Guid.Empty && name.Substring(6, 32) == id.ToString("N");

    private Packet? ReadPacket()
    {
        CheckOwner();
        Paths.Safe(root);
        if (!MutationServiceStorage.ExistsOrRefuse(root)) return null;
        MutationServiceStorage.ValidatePrivateRoot(root);
        string? source = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(source is null, "RESET_MAPPING_CONFLICT", 4,
                "Multiple reset mapping artifacts must be preserved.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "staged" or ".confirm-staged" || Temporary(name),
                "RESET_MAPPING_UNRESOLVED", 4, "Unknown reset mapping artifact.");
            source = path;
        }
        Errors.Require(source is not null, "RESET_MAPPING_UNRESOLVED", 4,
            "Empty reset staging storage cannot establish a replacement.");
        var bytes = Paths.ReadBounded(source!, MaxPacket);
        Errors.Require(bytes.Length >= HeaderSize + 32 &&
            bytes.AsSpan(0, 8).SequenceEqual("UDDLMRS1"u8) &&
            bytes.AsSpan(8, 32).SequenceEqual(binding) &&
            bytes.AsSpan(40, 32).SequenceEqual(destination) &&
            CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32),
                HMACSHA256.HashData(key, bytes.AsSpan(..^32))),
            "RESET_MAPPING_INVALID", 4, "Reset mapping authentication or original binding differs.");
        var reset = new Guid(bytes.AsSpan(72, 16), true);
        int manifestSize = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(88));
        int keySize = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(92));
        Errors.Require(reset != Guid.Empty && manifestSize is > 0 and <= MaxComponent &&
            keySize is > 0 and <= MaxComponent &&
            (long)HeaderSize + manifestSize + keySize + 32 == bytes.Length,
            "RESET_MAPPING_INVALID", 4, "Reset mapping framing is invalid.");
        var manifest = InstanceManifest.Decode(bytes.AsSpan(HeaderSize, manifestSize).ToArray());
        using var replacement = SigningIdentity.Decode(bytes.AsSpan(HeaderSize + manifestSize, keySize).ToArray());
        Errors.Require(manifest.InstanceId == replacement.InstanceId &&
            manifest.PublicKey == Binary.Hex(replacement.PublicKey) &&
            manifest.InstanceId != original.InstanceId && manifest.PublicKey != original.PublicKey &&
            manifest.Binding == original.Binding,
            "RESET_MAPPING_INVALID", 4, "Staged replacement identity/key/genesis is not exact.");
        return new(source!, bytes, reset, manifest, Path.GetFileName(source) == "staged");
    }

    private (Packet? Packet, MutationCheckpointView Witness) ReadCore()
    {
        CheckOwner();
        var witness = checkpoints.ReadReset(original.InstanceId);
        var packet = ReadPacket();
        if (packet is null)
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "RESET_MAPPING_UNRESOLVED", 4,
                "Reserved or committed reset mapping is missing; never generate another replacement.");
            var originalWitness = checkpoints.ReadResetOriginal(original.InstanceId);
            Errors.Require(originalWitness.Committed is null && originalWitness.Pending is null &&
                !MutationServiceStorage.ExistsOrRefuse(Path.Combine(Path.GetDirectoryName(root)!, "reset-original-v1")) &&
                !MutationServiceStorage.ExistsOrRefuse(replacementRoot) &&
                !MutationServiceStorage.ExistsOrRefuse(Path.Combine(Path.GetDirectoryName(root)!, "reset-activation-v1")) &&
                checkpoints.ReadResetActivation(original.InstanceId) is { Committed: null, Pending: null },
                "RESET_MAPPING_UNRESOLVED", 4,
                "Surviving original/replacement staging requires its original mapping; never mint a new identity.");
            return (null, witness);
        }
        var expected = Value(packet.Bytes);
        Errors.Require((witness.Committed is null && witness.Pending == expected) ||
            (witness.Committed == expected && witness.Pending is null),
            "RESET_MAPPING_UNRESOLVED", 4,
            "Staged replacement lacks its exact independent original reset witness.");
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.Reset, original.InstanceId) == expected,
            "RESET_MAPPING_CONFLICT", 4, "The original reset workflow mapping changed.");
        return (packet, witness);
    }

    internal Observation Read()
    {
        var (packet, witness) = ReadCore();
        if (packet is null) return new("NO_RESET_WORKFLOW_OBSERVED");
        return new(packet.Canonical && witness.Pending is null ? "REPLACEMENT_STAGED" : "STAGING_UNCONFIRMED",
            packet.Reset, packet.Replacement.InstanceId, packet.Replacement.PublicKey);
    }

    internal sealed record StagedBinding(Guid Reset, Guid Replacement, string OriginalDigest,
        string DestinationDigest, string PacketDigest);

    internal StagedBinding RequireStagedBinding()
    {
        var (packet, witness) = ReadCore();
        Errors.Require(packet is not null && packet.Canonical && witness.Pending is null &&
            witness.Committed == Value(packet.Bytes), "RESET_MAPPING_UNRESOLVED", 4,
            "Reset execution fencing requires the exact independently confirmed staged replacement.");
        return new(packet!.Reset, packet.Replacement.InstanceId, Binary.Hex(binding),
            Binary.Hex(destination), Value(packet.Bytes).Digest);
    }

    // Diagnostic correspondence only. Matching a staged replacement manifest
    // does not prove activation, possession of its key, or any master authority.
    internal StagedBinding RequireObservedReplacement(InstanceManifest observed)
    {
        var (packet, witness) = ReadCore();
        Errors.Require(packet is not null && packet.Canonical && witness.Pending is null &&
            witness.Committed == Value(packet.Bytes) && packet.Replacement == observed,
            "RESET_MAPPING_CONFLICT", 4,
            "Observed identity differs from the exact independently confirmed replacement.");
        return new(packet!.Reset, packet.Replacement.InstanceId, Binary.Hex(binding),
            Binary.Hex(destination), Value(packet.Bytes).Digest);
    }

    internal IReadOnlyDictionary<string, byte[]> CopyReplacementComponents(LedgerInstance.InstanceConfiguration original)
    {
        var (packet, witness) = ReadCore();
        Errors.Require(packet is not null && packet.Canonical && witness.Pending is null &&
            witness.Committed == Value(packet.Bytes), "RESET_MAPPING_UNRESOLVED", 4,
            "Replacement components require the exact independently confirmed reset mapping.");
        int manifestSize = BinaryPrimitives.ReadInt32LittleEndian(packet!.Bytes.AsSpan(88));
        int keySize = BinaryPrimitives.ReadInt32LittleEndian(packet.Bytes.AsSpan(92));
        // Copy the already authenticated original bytes. No Decode/Create/Encode
        // cycle may mint or rewrap a different key during materialization/retry.
        return new Dictionary<string, byte[]>(StringComparer.Ordinal) {
            ["signing-key.v1.json"] = packet.Bytes.AsSpan(HeaderSize + manifestSize, keySize).ToArray(),
            ["instance.config.json"] = LedgerInstance.EncodeRecoveryConfiguration(
                packet.Replacement.InstanceId, original.Limits,
                original.Version == 2 ? original.ProjectionDelaySeconds : null),
            ["instance.identity.json"] = packet.Bytes.AsSpan(HeaderSize, manifestSize).ToArray()
        };
    }

    internal MutationResetFiles.Observation InspectReplacementFiles(LedgerInstance.InstanceConfiguration original)
        => MutationResetFiles.Inspect(replacementRoot, CopyReplacementComponents(original));

    internal MutationResetFiles.Observation MaterializeReplacementFiles(LedgerInstance.InstanceConfiguration original, CancellationToken stop)
        => MutationResetFiles.Materialize(replacementRoot, CopyReplacementComponents(original), files, stop);

    private static MutationCheckpointValue Value(byte[] bytes)
        => new(0, Binary.Hex(SHA256.HashData(bytes)));

    // Internal preparatory operation, deliberately not wired to a public command.
    // Called only by an explicit reset owner under offline machine/root/identity/
    // service-store ownership. A lost reply resumes the SAME bytes. A pending
    // reservation without those bytes blocks; it never mints a replacement key.
    internal Observation Stage(Guid reset)
    {
        CheckOwner();
        if (reset == Guid.Empty) throw new ArgumentException("Reset identity is required.");
        var (existing, _) = ReadCore();
        byte[] bytes;
        string? source;
        if (existing is not null)
        {
            Errors.Require(existing.Reset == reset, "RESET_ALREADY_MAPPED", 4,
                "This original workflow already has a different reset ID; resolve its existing mapping.");
            bytes = existing.Bytes;
            source = existing.Source;
        }
        else
        {
            using var replacement = SigningIdentity.Create();
            var manifest = new InstanceManifest(replacement.InstanceId,
                Binary.Hex(replacement.PublicKey), original.Binding);
            var manifestBytes = manifest.Encode();
            var encodedKey = replacement.Encode();
            Errors.Require(manifestBytes.Length <= MaxComponent && encodedKey.Length <= MaxComponent,
                "RESOURCE_LIMIT", 5, "Staged replacement exceeds its private envelope bound.");
            bytes = new byte[HeaderSize + manifestBytes.Length + encodedKey.Length + 32];
            "UDDLMRS1"u8.CopyTo(bytes);
            binding.CopyTo(bytes, 8);
            destination.CopyTo(bytes, 40);
            reset.TryWriteBytes(bytes.AsSpan(72, 16), true, out _);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(88), manifestBytes.Length);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(92), encodedKey.Length);
            manifestBytes.CopyTo(bytes, HeaderSize);
            encodedKey.CopyTo(bytes, HeaderSize + manifestBytes.Length);
            HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
            source = null;
        }
        var expected = Value(bytes);
        checkpoints.StageReset(original.InstanceId, expected);
        var final = Path.Combine(root, "staged");
        if (source is null)
        {
            files.Directory(root);
            files.Publish(final, bytes); // no overwrite
        }
        else if (Path.GetFileName(source) is "staged" or ".confirm-staged")
            files.ConfirmNamespace(final, bytes);
        else
        {
            files.Confirm(source, bytes);
            files.Move(source, final); // exact existing temporary, no replacement
        }
        var readback = ReadPacket();
        Errors.Require(readback is not null && readback.Canonical &&
            readback.Bytes.AsSpan().SequenceEqual(bytes), "RESET_MAPPING_UNRESOLVED", 4,
            "Staged replacement readback differs; preserve the original reservation.");
        checkpoints.Commit(MutationCheckpointKind.Reset, original.InstanceId, expected);
        var observed = Read();
        Errors.Require(observed.State == "REPLACEMENT_STAGED", "RESET_MAPPING_UNRESOLVED", 4,
            "Replacement staging is not independently confirmed.");
        return observed;
    }

    public void Dispose()
    {
        if (disposed) return;
        CheckOwner();
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}
