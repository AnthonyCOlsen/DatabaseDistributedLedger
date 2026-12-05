using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;

namespace UserDimensions.Ledger;

// Private retained installation intent. Version 0 witnesses exact activation
// inputs, not an active route. Version 1 may be committed only by the offline
// activation owner after installation and readback of the complete generation.
// Neither version grants master authority or establishes SQL publication.
[SupportedOSPlatform("windows")]
internal sealed class MutationResetActivation : IDisposable
{
    internal sealed record Observation(string State, Guid Reset, Guid Replacement, string Digest);
    internal sealed record Prepared(byte[] Packet, InstanceManifest Replacement,
        MutationDatabaseRegistration Registration, IReadOnlyDictionary<string, byte[]> Components,
        MutationCheckpointView Witness, string Source);
    private static readonly string[] Names = [
        "manifest", "signing-key", "configuration", "journal-credential",
        "checkpoint-identity", "service-binding", "history-state"
    ];
    private const int Header = 92, MaxHistory = 76 + 32768 * 64, MaxPacket = MaxHistory + 64 * 1024;
    private readonly int thread = Environment.CurrentManagedThreadId;
    private readonly MutationDatabaseRegistration originalRegistration;
    private readonly InstanceManifest original;
    private readonly MutationResetMapping mapping;
    private readonly MutationResetOriginal snapshot;
    private readonly MutationCheckpoints checkpoints;
    private readonly DurableFiles files;
    private readonly byte[] key;
    private readonly string root;
    private bool disposed;

    internal MutationResetActivation(MutationDatabaseRegistration registration, InstanceManifest original,
        MutationResetMapping mapping, MutationResetOriginal snapshot, ReadOnlySpan<byte> credential,
        MutationCheckpoints checkpoints, DurableFiles files)
    {
        Errors.Require(credential.Length == 32 && original == new InstanceManifest(
            registration.Target.InstanceId, registration.Target.Signer,
            new(registration.Target.LedgerId, registration.Target.GenesisHash)),
            "RESET_ACTIVATION_CONFLICT", 4, "Activation requires the exact original registered identity.");
        originalRegistration = registration;
        this.original = original;
        this.mapping = mapping;
        this.snapshot = snapshot;
        this.checkpoints = checkpoints;
        this.files = files;
        key = credential.ToArray();
        root = Path.Combine(registration.ServiceRoot, "reset-activation-v1");
    }

    private void CheckOwner()
    {
        if (thread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Activation requires its acquiring thread.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }

    internal static string ReplacementServiceRoot(MutationDatabaseRegistration original)
        => Path.Combine(original.ServiceRoot, "reset-runtime-v1");
    internal static string ReplacementCheckpointRoot(MutationDatabaseRegistration original)
        => Path.Combine(original.CheckpointRoot, "reset-runtime-v1");

    private static MutationCheckpointValue Value(byte[] bytes, ulong version = 0)
        => new(version, Binary.Hex(SHA256.HashData(bytes)));

    private static bool Temporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.AsSpan(6, 32), "N", out var id) &&
           id != Guid.Empty && name.Substring(6, 32) == id.ToString("N");

    internal Prepared? Read()
    {
        CheckOwner();
        var witness = checkpoints.ReadResetActivation(original.InstanceId);
        Paths.Safe(root);
        if (!MutationServiceStorage.ExistsOrRefuse(root))
        {
            Errors.Require(witness.Committed is null && witness.Pending is null &&
                !MutationServiceStorage.ExistsOrRefuse(ReplacementServiceRoot(originalRegistration)) &&
                !MutationServiceStorage.ExistsOrRefuse(ReplacementCheckpointRoot(originalRegistration)),
                "RESET_ACTIVATION_UNRESOLVED", 4,
                "Activation evidence is missing; never regenerate an uncertain replacement credential.");
            return null;
        }
        MutationServiceStorage.ValidatePrivateRoot(root);
        string? source = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(source is null, "RESET_ACTIVATION_UNRESOLVED", 4,
                "Multiple activation intent artifacts must be preserved.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "intent" or ".confirm-intent" || Temporary(name),
                "RESET_ACTIVATION_UNRESOLVED", 4, "Unrecognized activation intent artifact.");
            source = path;
        }
        Errors.Require(source is not null, "RESET_ACTIVATION_UNRESOLVED", 4,
            "Empty activation intent storage cannot authorize regeneration.");
        var bytes = Paths.ReadBounded(source!, MaxPacket);
        var staged = mapping.RequireStagedBinding();
        Errors.Require(bytes.Length >= Header + 32 && bytes.AsSpan(0, 8).SequenceEqual("UDDLMRA2"u8) &&
            bytes.AsSpan(8, 32).SequenceEqual(StrictJson.Hex(staged.PacketDigest, 32)) &&
            bytes.AsSpan(40, 32).SequenceEqual(StrictJson.Hex(staged.DestinationDigest, 32)) &&
            new Guid(bytes.AsSpan(72, 16), true) == staged.Reset &&
            BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(88)) == Names.Length &&
            CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32), HMACSHA256.HashData(key, bytes.AsSpan(..^32))),
            "RESET_ACTIVATION_INVALID", 4, "Activation intent framing/authentication differs from its original reset.");
        var components = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        int cursor = Header;
        foreach (var name in Names)
        {
            Errors.Require(cursor <= bytes.Length - 36, "RESET_ACTIVATION_INVALID", 4, "Truncated activation component.");
            int size = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(cursor));
            cursor += 4;
            int bound = name == "history-state" ? MaxHistory : name == "service-binding" ? 8192 : 4096;
            Errors.Require(size > 0 && size <= bound && size <= bytes.Length - 32 - cursor,
                "RESET_ACTIVATION_INVALID", 4, "Invalid bounded activation component.");
            components.Add(name, bytes.AsSpan(cursor, size).ToArray());
            cursor += size;
        }
        Errors.Require(cursor == bytes.Length - 32, "RESET_ACTIVATION_INVALID", 4, "Trailing activation bytes.");
        var replacement = InstanceManifest.Decode(components["manifest"]);
        _ = mapping.RequireObservedReplacement(replacement);
        var expected = mapping.CopyReplacementComponents(snapshot.RequireRetainedLimits());
        Errors.Require(components["manifest"].AsSpan().SequenceEqual(expected["instance.identity.json"]) &&
            components["signing-key"].AsSpan().SequenceEqual(expected["signing-key.v1.json"]) &&
            components["configuration"].AsSpan().SequenceEqual(expected["instance.config.json"]),
            "RESET_ACTIVATION_CONFLICT", 4, "Activation identity/configuration differs from original exact staging.");
        var registration = new MutationDatabaseRegistration(originalRegistration.Target with {
            InstanceId = replacement.InstanceId, Signer = replacement.PublicKey
        }, ReplacementServiceRoot(originalRegistration), ReplacementCheckpointRoot(originalRegistration));
        using (var credential = MutationCredential.OpenPacket(components["journal-credential"], replacement))
        {
            Errors.Require(components["checkpoint-identity"].AsSpan().SequenceEqual(
                MutationCheckpoints.Identity(SHA256.HashData(replacement.Encode()), credential.Key)),
                "RESET_ACTIVATION_CONFLICT", 4, "Replacement witness belongs to different credential bytes.");
            ValidateHistory(components["history-state"], replacement, credential.Key);
        }
        using (var binding = StrictJson.Parse(components["service-binding"], 8192))
        {
            var serviceId = StrictJson.Uuid(StrictJson.Text(binding.RootElement, "service_id"));
            var expectedBinding = MutationServiceStorage.EncodeServiceBinding(replacement,
                registration.ServiceRoot, registration.CheckpointRoot,
                WindowsIdentity.GetCurrent().User?.Value ?? throw new UnauthorizedAccessException("No service identity."),
                registration.Target, serviceId.ToString("D"),
                Binary.Hex(SHA256.HashData(components["journal-credential"])));
            Errors.Require(expectedBinding.AsSpan().SequenceEqual(components["service-binding"]),
                "RESET_ACTIVATION_CONFLICT", 4, "Replacement service binding differs from its exact retained roots and identity.");
        }
        var initial = Value(bytes);
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.ResetActivation, original.InstanceId) == initial &&
            (witness.Committed is null || witness.Committed == initial || witness.Committed == Value(bytes, 1)) &&
            (witness.Pending is null || witness.Pending == initial || witness.Pending == Value(bytes, 1)) &&
            (witness.Committed is not null || witness.Pending == initial) &&
            !(witness.Committed == Value(bytes, 1) && witness.Pending is not null),
            "RESET_ACTIVATION_UNRESOLVED", 4, "Activation intent lacks its exact independent lifecycle witness.");
        return new(bytes, replacement, registration, components, witness, source!);
    }

    private static void ValidateHistory(byte[] bytes, InstanceManifest replacement, ReadOnlySpan<byte> credential)
    {
        Errors.Require(bytes.Length is >= 140 and <= MaxHistory &&
            bytes.AsSpan(0, 8).SequenceEqual("UDDLMHS1"u8) &&
            bytes.AsSpan(8, 32).SequenceEqual(SHA256.HashData(replacement.Encode())) &&
            CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32), HMACSHA256.HashData(credential, bytes.AsSpan(..^32))),
            "RESET_ACTIVATION_INVALID", 4, "Initial replacement history authentication differs.");
        int count = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(40));
        Errors.Require(count is > 0 and <= 32768 && bytes.Length == 76 + count * 64,
            "RESET_ACTIVATION_INVALID", 4, "Initial history length differs.");
        bool genesis = false;
        for (int i = 0; i < count; i++)
        {
            var hash = bytes.AsSpan(44 + i * 64, 64);
            genesis |= hash.SequenceEqual(StrictJson.Hex(replacement.Binding!.GenesisHash, 64));
            Errors.Require(i == 0 || bytes.AsSpan(44 + (i - 1) * 64, 64).SequenceCompareTo(hash) < 0,
                "RESET_ACTIVATION_INVALID", 4, "Initial history is not canonical.");
        }
        Errors.Require(genesis, "RESET_ACTIVATION_INVALID", 4, "Initial history omits the pinned genesis.");
    }

    // Caller holds machine/root/original identity/store ownership and has already
    // verified complete original accounting plus all required request dispositions.
    // No active files, replacement runtime roots or routing are changed here.
    internal Prepared Retain(AuthorizationSnapshot accountedHistory, CancellationToken stop)
    {
        CheckOwner();
        stop.ThrowIfCancellationRequested();
        var existing = Read();
        byte[] bytes;
        string? source = existing?.Source;
        if (existing is not null) bytes = existing.Packet;
        else
        {
            var staged = mapping.RequireStagedBinding();
            var exact = mapping.CopyReplacementComponents(snapshot.RequireRetainedLimits());
            var replacement = InstanceManifest.Decode(exact["instance.identity.json"]);
            var target = originalRegistration.Target with { InstanceId = replacement.InstanceId, Signer = replacement.PublicKey };
            var packet = MutationCredential.CreatePacket(replacement);
            using var credential = MutationCredential.OpenPacket(packet, replacement);
            var components = new Dictionary<string, byte[]>(StringComparer.Ordinal) {
                ["manifest"] = exact["instance.identity.json"],
                ["signing-key"] = exact["signing-key.v1.json"],
                ["configuration"] = exact["instance.config.json"],
                ["journal-credential"] = packet,
                ["checkpoint-identity"] = MutationCheckpoints.Identity(SHA256.HashData(replacement.Encode()), credential.Key),
                ["service-binding"] = MutationServiceStorage.EncodeServiceBinding(replacement,
                    ReplacementServiceRoot(originalRegistration), ReplacementCheckpointRoot(originalRegistration),
                    WindowsIdentity.GetCurrent().User?.Value ?? throw new UnauthorizedAccessException("No service identity."),
                    target, Guid.NewGuid().ToString("D"), Binary.Hex(SHA256.HashData(packet))),
                ["history-state"] = MutationHistory.EncodeInitial(replacement, credential.Key, accountedHistory)
            };
            int size = checked(Header + 32 + Names.Sum(name => 4 + components[name].Length));
            Errors.Require(size <= MaxPacket, "RESOURCE_LIMIT", 5, "Activation intent exceeds its bound.");
            bytes = new byte[size];
            "UDDLMRA2"u8.CopyTo(bytes);
            StrictJson.Hex(staged.PacketDigest, 32).CopyTo(bytes, 8);
            StrictJson.Hex(staged.DestinationDigest, 32).CopyTo(bytes, 40);
            staged.Reset.TryWriteBytes(bytes.AsSpan(72, 16), true, out _);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(88), Names.Length);
            int cursor = Header;
            foreach (var name in Names)
            {
                var value = components[name];
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(cursor), value.Length);
                cursor += 4;
                value.CopyTo(bytes, cursor);
                cursor += value.Length;
            }
            HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
        }
        // A completed route is observation-only on retry. Never rewrite its
        // initial history or recreate runtime roots that may hold later custody.
        if (existing?.Witness.Committed?.Version == 1) return existing;
        var initial = Value(bytes);
        if (existing?.Witness.Pending?.Version != 1)
            checkpoints.StageResetActivation(original.InstanceId, initial);
        var final = Path.Combine(root, "intent");
        if (source is null) { files.Directory(root); files.Publish(final, bytes); }
        else if (Path.GetFileName(source) is "intent" or ".confirm-intent")
            files.ConfirmNamespace(final, bytes);
        else { files.Confirm(source, bytes); files.Move(source, final); }
        var readback = Read() ?? throw new LedgerException("RESET_ACTIVATION_UNRESOLVED", 4, "Activation intent disappeared.");
        Errors.Require(readback.Source == final && readback.Packet.AsSpan().SequenceEqual(bytes),
            "RESET_ACTIVATION_UNRESOLVED", 4, "Activation intent readback differs.");
        if (readback.Witness.Pending?.Version != 1)
            checkpoints.Commit(MutationCheckpointKind.ResetActivation, original.InstanceId, initial);
        return Read()!;
    }

    internal void BeginInstallation(Prepared prepared)
    {
        CheckOwner();
        var current = Read() ?? throw new LedgerException("RESET_ACTIVATION_UNRESOLVED", 4, "Missing retained activation.");
        Errors.Require(current.Packet.AsSpan().SequenceEqual(prepared.Packet) &&
            Path.GetFileName(current.Source) == "intent" && current.Witness.Committed is not null,
            "RESET_ACTIVATION_UNRESOLVED", 4, "Installation requires the confirmed exact original activation.");
        checkpoints.StageResetActivation(original.InstanceId, Value(current.Packet, 1));
    }

    internal Observation ConfirmInstallation(Prepared prepared, AuthorizationSnapshot accountedHistory)
    {
        CheckOwner();
        var current = Read() ?? throw new LedgerException("RESET_ACTIVATION_UNRESOLVED", 4, "Missing retained activation.");
        Errors.Require(current.Packet.AsSpan().SequenceEqual(prepared.Packet) &&
            Path.GetFileName(current.Source) == "intent" &&
            current.Witness.Committed == Value(current.Packet) && current.Witness.Pending == Value(current.Packet, 1),
            "RESET_ACTIVATION_UNRESOLVED", 4, "Activation confirmation requires the exact pending installation.");
        var registration = current.Registration;
        MutationClientConnection.VerifyTargetIdentity(registration.Target);
        Errors.Require(Paths.ReadBounded(Path.Combine(registration.Target.InstanceRoot, "instance.config.json"), 4096)
            .AsSpan().SequenceEqual(current.Components["configuration"]),
            "RESET_ACTIVATION_UNRESOLVED", 4, "Replacement configuration readback differs.");
        MutationServiceStorage.ValidateRecoveryBinding(current.Replacement, registration);
        using (var credential = MutationCredential.Open(registration.ServiceRoot, current.Replacement))
        using (var replacementCheckpoints = new MutationCheckpoints(registration.CheckpointRoot, current.Replacement, credential.Key, files))
        using (var history = new MutationHistory(Path.Combine(registration.ServiceRoot, "history"),
            current.Replacement, credential.Key, files, replacementCheckpoints))
            history.Verify(accountedHistory);
        checkpoints.Commit(MutationCheckpointKind.ResetActivation, original.InstanceId, Value(current.Packet, 1));
        var confirmed = Read()!;
        Errors.Require(confirmed.Witness.Pending is null && confirmed.Witness.Committed == Value(current.Packet, 1),
            "RESET_ACTIVATION_UNRESOLVED", 4, "Activation route confirmation readback differs.");
        var staged = mapping.RequireStagedBinding();
        return new("REPLACEMENT_GENERATION_CONFIRMED", staged.Reset, current.Replacement.InstanceId, Value(current.Packet).Digest);
    }

    public void Dispose()
    {
        if (disposed) return;
        CheckOwner();
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}

