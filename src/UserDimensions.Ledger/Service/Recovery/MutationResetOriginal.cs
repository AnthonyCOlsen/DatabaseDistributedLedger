using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Exact original configuration retained inside the original protected recovery
// store. This is a reset prerequisite, not replacement activation or a restore
// guarantee. No signing key or replacement credential is copied into this packet.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationResetOriginal : IDisposable
{
    internal sealed record Observation(string State, bool ConfigurationPresent = false,
        string? ConfigurationDigest = null);
    private sealed record Packet(string Source, byte[] Bytes, byte[] Configuration, bool Canonical);
    private const int HeaderSize = 124, MaxConfiguration = 4096;
    private const int MaxPacket = HeaderSize + MaxConfiguration + 32;
    private readonly int thread = Environment.CurrentManagedThreadId;
    private readonly string root, instanceRoot;
    private readonly InstanceManifest original;
    private readonly MutationResetMapping.StagedBinding mapping;
    private readonly byte[] binding, destination, key;
    private readonly MutationCheckpoints checkpoints;
    private readonly DurableFiles files;
    private bool disposed;

    internal MutationResetOriginal(MutationDatabaseRegistration registration, InstanceManifest original,
        MutationResetMapping.StagedBinding mapping, ReadOnlySpan<byte> credential,
        MutationCheckpoints checkpoints, DurableFiles files)
    {
        if (credential.Length != 32) throw new ArgumentException("Invalid original-recovery credential.");
        binding = SHA256.HashData(original.Encode());
        destination = StrictJson.Hex(MutationCallBinding.TargetDigest(registration.Target), 32);
        Errors.Require(original == new InstanceManifest(registration.Target.InstanceId, registration.Target.Signer,
            new LedgerBinding(registration.Target.LedgerId, registration.Target.GenesisHash)) &&
            mapping.Reset != Guid.Empty && mapping.OriginalDigest == Binary.Hex(binding) &&
            mapping.DestinationDigest == Binary.Hex(destination), "RESET_ORIGINAL_CONFLICT", 4,
            "Original recovery retention requires the exact staged reset and original destination.");
        _ = StrictJson.Hex(mapping.PacketDigest, 32);
        MutationServiceStorage.ValidatePrivateRoot(registration.ServiceRoot, requireProtected: true);
        root = Path.Combine(registration.ServiceRoot, "reset-original-v1");
        instanceRoot = registration.Target.InstanceRoot;
        this.original = original;
        this.mapping = mapping;
        this.checkpoints = checkpoints;
        this.files = files;
        key = credential.ToArray();
    }

    private void CheckOwner()
    {
        if (Environment.CurrentManagedThreadId != thread)
            throw new InvalidOperationException("Original-recovery owner thread required.");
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
            Errors.Require(source is null, "RESET_ORIGINAL_UNRESOLVED", 4,
                "Multiple original recovery artifacts must be preserved.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "original" or ".confirm-original" || Temporary(name),
                "RESET_ORIGINAL_UNRESOLVED", 4, "Unknown original recovery artifact.");
            source = path;
        }
        Errors.Require(source is not null, "RESET_ORIGINAL_UNRESOLVED", 4,
            "Empty original recovery storage cannot establish its prior configuration.");
        var bytes = Paths.ReadBounded(source!, MaxPacket);
        Errors.Require(bytes.Length >= HeaderSize + 32 &&
            bytes.AsSpan(0, 8).SequenceEqual("UDDLMRO1"u8) &&
            bytes.AsSpan(8, 32).SequenceEqual(binding) &&
            bytes.AsSpan(40, 32).SequenceEqual(destination) &&
            bytes.AsSpan(72, 32).SequenceEqual(StrictJson.Hex(mapping.PacketDigest, 32)) &&
            new Guid(bytes.AsSpan(104, 16), true) == mapping.Reset &&
            CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32),
                HMACSHA256.HashData(key, bytes.AsSpan(..^32))),
            "RESET_ORIGINAL_INVALID", 4, "Original recovery authentication or reset binding differs.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(120));
        Errors.Require(length is >= 0 and <= MaxConfiguration && HeaderSize + length + 32 == bytes.Length,
            "RESET_ORIGINAL_INVALID", 4, "Original recovery framing is invalid.");
        var configuration = bytes.AsSpan(HeaderSize, length).ToArray();
        _ = LedgerInstance.DecodeRecoveryLimits(configuration, original.InstanceId);
        return new(source!, bytes, configuration, Path.GetFileName(source) == "original");
    }

    private static MutationCheckpointValue Value(byte[] bytes)
        => new(0, Binary.Hex(SHA256.HashData(bytes)));

    private (Packet? Packet, MutationCheckpointView Witness) ReadCore()
    {
        CheckOwner();
        var witness = checkpoints.ReadResetOriginal(original.InstanceId);
        var packet = ReadPacket();
        if (packet is null)
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "RESET_ORIGINAL_UNRESOLVED", 4,
                "Reserved original recovery bytes are missing; do not recapture current configuration.");
            Errors.Require(!MutationServiceStorage.ExistsOrRefuse(
                Path.Combine(Path.GetDirectoryName(root)!, "reset-replacement-v1")),
                "RESET_ORIGINAL_UNRESOLVED", 4,
                "Surviving replacement staging requires the original configuration snapshot; do not recapture it.");
            return (null, witness);
        }
        var expected = Value(packet.Bytes);
        Errors.Require((witness.Committed is null && witness.Pending == expected) ||
            (witness.Committed == expected && witness.Pending is null),
            "RESET_ORIGINAL_UNRESOLVED", 4, "Original recovery lacks its exact independent witness.");
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.ResetOriginal, original.InstanceId) == expected,
            "RESET_ORIGINAL_CONFLICT", 4, "The original recovery snapshot changed.");
        return (packet, witness);
    }

    internal Observation Read()
    {
        var (packet, witness) = ReadCore();
        if (packet is null) return new("NO_ORIGINAL_RECOVERY_SNAPSHOT");
        return new(packet.Canonical && witness.Pending is null
            ? "ORIGINAL_RECOVERY_RETAINED" : "ORIGINAL_RECOVERY_SNAPSHOT_UNCONFIRMED",
            packet.Configuration.Length != 0, Binary.Hex(SHA256.HashData(packet.Configuration)));
    }

    // Read only, including while active identity/configuration files are in a
    // partial reset transition. The protected original registration, mapping,
    // credential and independent witness remain mandatory at the owner boundary.
    internal byte[] CopyRetainedConfiguration()
    {
        var (packet, witness) = ReadCore();
        Errors.Require(packet is not null && packet.Canonical && witness.Pending is null &&
            witness.Committed == Value(packet.Bytes), "RESET_ORIGINAL_UNRESOLVED", 4,
            "Original configuration requires its exact independent witness.");
        return packet!.Configuration.ToArray();
    }

    internal ResourceLimits RequireRetainedLimits()
        => RequireRetainedConfiguration().Limits;

    internal LedgerInstance.InstanceConfiguration RequireRetainedConfiguration()
    {
        var (packet, witness) = ReadCore();
        Errors.Require(packet is not null && packet.Canonical && witness.Pending is null &&
            witness.Committed == Value(packet.Bytes), "RESET_ORIGINAL_UNRESOLVED", 4,
            "Original recovery requires its exact independently confirmed configuration.");
        return LedgerInstance.DecodeInstanceConfiguration(packet!.Configuration, original.InstanceId);
    }

    // Only the explicit offline reset owner calls this, after complete accounting
    // and confirmed request abandonment. An existing packet is never replaced.
    internal Observation Retain(ResourceLimits observedLimits, CancellationToken stop)
    {
        CheckOwner();
        stop.ThrowIfCancellationRequested();
        var (existing, _) = ReadCore();
        var configuration = LedgerInstance.ReadRecoveryConfiguration(instanceRoot, original.InstanceId);
        Errors.Require(LedgerInstance.DecodeRecoveryLimits(configuration, original.InstanceId) == observedLimits,
            "RESET_ORIGINAL_CONFLICT", 4, "Configuration changed since original recovery accounting.");
        byte[] bytes;
        if (existing is not null)
        {
            Errors.Require(existing.Configuration.AsSpan().SequenceEqual(configuration),
                "RESET_ORIGINAL_CONFLICT", 4, "Current configuration differs from the retained original.");
            bytes = existing.Bytes;
        }
        else
        {
            bytes = new byte[HeaderSize + configuration.Length + 32];
            "UDDLMRO1"u8.CopyTo(bytes);
            binding.CopyTo(bytes, 8);
            destination.CopyTo(bytes, 40);
            StrictJson.Hex(mapping.PacketDigest, 32).CopyTo(bytes, 72);
            mapping.Reset.TryWriteBytes(bytes.AsSpan(104, 16), true, out _);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(120), configuration.Length);
            configuration.CopyTo(bytes, HeaderSize);
            HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
        }
        stop.ThrowIfCancellationRequested();
        checkpoints.StageResetOriginal(original.InstanceId, Value(bytes));
        var final = Path.Combine(root, "original");
        if (existing is null)
        {
            files.Directory(root);
            files.Publish(final, bytes);
        }
        else if (Path.GetFileName(existing.Source) is "original" or ".confirm-original")
            files.ConfirmNamespace(final, bytes);
        else
        {
            files.Confirm(existing.Source, bytes);
            files.Move(existing.Source, final);
        }
        stop.ThrowIfCancellationRequested();
        var readback = ReadPacket();
        Errors.Require(readback is not null && readback.Canonical && readback.Bytes.AsSpan().SequenceEqual(bytes) &&
            LedgerInstance.ReadRecoveryConfiguration(instanceRoot, original.InstanceId).AsSpan().SequenceEqual(configuration),
            "RESET_ORIGINAL_UNRESOLVED", 4, "Original recovery readback or current configuration differs.");
        checkpoints.Commit(MutationCheckpointKind.ResetOriginal, original.InstanceId, Value(bytes));
        var result = Read();
        Errors.Require(result.State == "ORIGINAL_RECOVERY_RETAINED", "RESET_ORIGINAL_UNRESOLVED", 4,
            "Original recovery snapshot is not independently confirmed.");
        return result;
    }

    public void Dispose()
    {
        if (disposed) return;
        CheckOwner();
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}
