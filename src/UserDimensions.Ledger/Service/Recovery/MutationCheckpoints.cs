using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal enum MutationCheckpointKind : byte { Request, Registration, History, Reset, ResetRequest, Consent, ResetAbandonment, ResetConsent, ResetOriginal, ResetActivation, ProjectionReplay, ProjectionInstall, ProjectionObsolete }
internal sealed record MutationCheckpointValue(ulong Version, string Digest);
internal sealed record MutationCheckpointView(MutationCheckpointValue? Committed, MutationCheckpointValue? Pending,
    MutationCheckpointValue? LastAbandoned = null);

// Independent service-owned freshness witness, deliberately outside both instance
// and request-store backups. Rolling back every witness is not locally detectable.
// Each transition has a durable pending record BEFORE the local effect, followed
// by a durable commit record AFTER exact local persistence. History and projection
// install chains can compact the bounded active chain while retaining covered records.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationCheckpoints : IDisposable
{
    private const int BodySize = 8 + 32 + 1 + 16 + 4 + 1 + 8 + 32 + 32;
    private const int RecordSize = BodySize + 32;
    private const int MaxRecords = 512;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly string root;
    private readonly byte[] binding, key;
    private readonly DurableFiles files;
    private bool disposed;

    internal MutationCheckpoints(string root, InstanceManifest original, ReadOnlySpan<byte> credential, DurableFiles files)
    {
        this.root = Paths.Absolute(root);
        if (credential.Length != 32) throw new ArgumentException("Invalid checkpoint credential.");
        binding = SHA256.HashData(original.Encode());
        this.files = files;
        key = credential.ToArray();
        try
        {
            MutationPrivateStorage.ValidatePrivateRoot(this.root, requireProtected: true);
            var identityPath = Path.Combine(this.root, "identity");
            MutationPrivateStorage.ValidatePrivateFile(identityPath);
            Errors.Require(Paths.ReadBounded(identityPath, 72).AsSpan().SequenceEqual(Identity(binding, key)),
                "CHECKPOINT_IDENTITY_MISMATCH", 4, "Independent checkpoint belongs to another service credential or original identity.");
            foreach (var kind in new[] { "requests", "registrations", "history" })
                MutationPrivateStorage.ValidatePrivateRoot(Path.Combine(this.root, kind));
        }
        catch { CryptographicOperations.ZeroMemory(key); throw; }
    }

    internal static void Provision(string root, InstanceManifest original, ReadOnlySpan<byte> credential, DurableFiles files)
    {
        if (credential.Length != 32) throw new ArgumentException("Invalid checkpoint credential.");
        files.Publish(Path.Combine(root, "identity"), Identity(SHA256.HashData(original.Encode()), credential));
        files.Directory(Path.Combine(root, "requests"));
        files.Directory(Path.Combine(root, "registrations"));
        files.Directory(Path.Combine(root, "history"));
    }
    internal static byte[] Identity(ReadOnlySpan<byte> binding, ReadOnlySpan<byte> key)
    {
        var bytes = new byte[72];
        "UDDLMCI1"u8.CopyTo(bytes);
        binding.CopyTo(bytes.AsSpan(8, 32));
        HMACSHA256.HashData(key, bytes.AsSpan(0, 40), bytes.AsSpan(40));
        return bytes;
    }
    private void CheckOwner()
    {
        if (ownerThread != Environment.CurrentManagedThreadId) throw new InvalidOperationException("Checkpoint owner thread required.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }
    private static string DirectoryName(MutationCheckpointKind kind) => kind switch
    {
        MutationCheckpointKind.Request => "requests",
        MutationCheckpointKind.Registration => "registrations",
        MutationCheckpointKind.History => "history",
        MutationCheckpointKind.Reset => "resets",
        MutationCheckpointKind.ResetRequest => "reset-requests",
        MutationCheckpointKind.Consent => "consents",
        MutationCheckpointKind.ResetAbandonment => "reset-abandonments",
        MutationCheckpointKind.ResetConsent => "reset-consents",
        MutationCheckpointKind.ResetOriginal => "reset-originals",
        MutationCheckpointKind.ResetActivation => "reset-activations",
        MutationCheckpointKind.ProjectionReplay => "projection-replay",
        MutationCheckpointKind.ProjectionInstall => "projection-install",
        MutationCheckpointKind.ProjectionObsolete => "projection-obsolete",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    internal MutationCheckpointView ReadProjectionReplay(Guid originalId)
        => ReadProjectionWitness(MutationCheckpointKind.ProjectionReplay, originalId);

    internal MutationCheckpointView ReadProjectionInstall(Guid originalId)
        => ReadProjectionWitness(MutationCheckpointKind.ProjectionInstall, originalId);

    private MutationCheckpointView ReadProjectionWitness(MutationCheckpointKind kind, Guid originalId)
    {
        CheckOwner();
        var directory = Path.Combine(root, DirectoryName(kind));
        if (!MutationServiceStorage.ExistsOrRefuse(directory)) return new(null, null);
        MutationServiceStorage.ValidatePrivateRoot(directory);
        Errors.Require(Identities(kind).All(id => id == originalId),
            "PROJECTION_RECOVERY_REQUIRED", 4, "Projection witness contains another original identity.");
        return Read(kind, originalId);
    }

    internal void StageProjectionReplay(Guid originalId, MutationCheckpointValue expected)
    {
        _ = ReadProjectionReplay(originalId);
        files.Directory(Path.Combine(root, "projection-replay"));
        Stage(MutationCheckpointKind.ProjectionReplay, originalId, expected);
    }

    internal void StageProjectionInstall(Guid originalId, MutationCheckpointValue expected)
    {
        _ = ReadProjectionInstall(originalId);
        files.Directory(Path.Combine(root, DirectoryName(MutationCheckpointKind.ProjectionInstall)));
        Stage(MutationCheckpointKind.ProjectionInstall, originalId, expected);
    }

    internal MutationCheckpointView ReadProjectionObsolete(Guid block)
    {
        var path = Path.Combine(root, DirectoryName(MutationCheckpointKind.ProjectionObsolete));
        if (!MutationServiceStorage.ExistsOrRefuse(path)) return new(null, null);
        MutationServiceStorage.ValidatePrivateRoot(path);
        return Read(MutationCheckpointKind.ProjectionObsolete, block);
    }

    internal void StageProjectionObsolete(Guid block, MutationCheckpointValue expected)
    {
        files.Directory(Path.Combine(root, DirectoryName(MutationCheckpointKind.ProjectionObsolete)));
        Stage(MutationCheckpointKind.ProjectionObsolete, block, expected);
    }
    // Optional private domain for an explicitly requested reset workflow.
    // Ordinary opens never create it. Absence of BOTH mapping and independent
    // evidence means no observed workflow, not permission to activate a new key.
    internal MutationCheckpointView ReadResetActivation(Guid originalId)
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-activations");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        Errors.Require(Identities(MutationCheckpointKind.ResetActivation).All(id => id == originalId),
            "RESET_ACTIVATION_CONFLICT", 4, "Activation witness contains another original identity.");
        return Read(MutationCheckpointKind.ResetActivation, originalId);
    }

    internal void StageResetActivation(Guid originalId, MutationCheckpointValue expected)
    {
        _ = ReadResetActivation(originalId);
        files.Directory(Path.Combine(root, "reset-activations"));
        Stage(MutationCheckpointKind.ResetActivation, originalId, expected);
    }

    internal MutationCheckpointView ReadReset(Guid originalId)
    {
        CheckOwner();
        var directory = Path.Combine(root, "resets");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        var ids = Identities(MutationCheckpointKind.Reset);
        Errors.Require(ids.All(id => id == originalId), "RESET_MAPPING_CONFLICT", 4,
            "Reset witness contains an unrelated original identity.");
        return Read(MutationCheckpointKind.Reset, originalId);
    }

    internal void StageReset(Guid originalId, MutationCheckpointValue expected)
    {
        _ = ReadReset(originalId);
        files.Directory(Path.Combine(root, "resets"));
        Stage(MutationCheckpointKind.Reset, originalId, expected);
    }

    internal MutationCheckpointView ReadResetRequest(Guid request)
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-requests");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        return Read(MutationCheckpointKind.ResetRequest, request);
    }

    internal IReadOnlyList<Guid> ResetRequestIdentities()
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-requests");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return Array.Empty<Guid>();
        return Identities(MutationCheckpointKind.ResetRequest);
    }

    internal void StageResetRequest(Guid request, MutationCheckpointValue expected)
    {
        _ = ReadResetRequest(request);
        files.Directory(Path.Combine(root, "reset-requests"));
        Stage(MutationCheckpointKind.ResetRequest, request, expected);
    }

    internal MutationCheckpointView ReadResetAbandonment(Guid request)
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-abandonments");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        return Read(MutationCheckpointKind.ResetAbandonment, request);
    }

    internal IReadOnlyList<Guid> ResetAbandonmentIdentities()
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-abandonments");
        Paths.Safe(directory);
        return Paths.ExistsOrRefuse(directory)
            ? Identities(MutationCheckpointKind.ResetAbandonment) : Array.Empty<Guid>();
    }

    internal void StageResetAbandonment(Guid request, MutationCheckpointValue expected)
    {
        _ = ReadResetAbandonment(request);
        files.Directory(Path.Combine(root, "reset-abandonments"));
        Stage(MutationCheckpointKind.ResetAbandonment, request, expected);
    }

    internal MutationCheckpointView ReadResetConsent(Guid request)
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-consents");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        return Read(MutationCheckpointKind.ResetConsent, request);
    }

    internal IReadOnlyList<Guid> ResetConsentIdentities()
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-consents");
        Paths.Safe(directory);
        return Paths.ExistsOrRefuse(directory)
            ? Identities(MutationCheckpointKind.ResetConsent) : Array.Empty<Guid>();
    }

    internal void StageResetConsent(Guid request, MutationCheckpointValue expected)
    {
        _ = ReadResetConsent(request);
        files.Directory(Path.Combine(root, "reset-consents"));
        Stage(MutationCheckpointKind.ResetConsent, request, expected);
    }

    internal MutationCheckpointView ReadResetOriginal(Guid originalId)
    {
        CheckOwner();
        var directory = Path.Combine(root, "reset-originals");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        Errors.Require(Identities(MutationCheckpointKind.ResetOriginal).All(id => id == originalId),
            "RESET_ORIGINAL_CONFLICT", 4, "Original recovery witness contains an unrelated identity.");
        return Read(MutationCheckpointKind.ResetOriginal, originalId);
    }

    internal void StageResetOriginal(Guid originalId, MutationCheckpointValue expected)
    {
        _ = ReadResetOriginal(originalId);
        files.Directory(Path.Combine(root, "reset-originals"));
        Stage(MutationCheckpointKind.ResetOriginal, originalId, expected);
    }

    internal MutationCheckpointView ReadConsent(Guid request)
    {
        CheckOwner();
        var directory = Path.Combine(root, "consents");
        Paths.Safe(directory);
        if (!Paths.ExistsOrRefuse(directory)) return new(null, null);
        return Read(MutationCheckpointKind.Consent, request);
    }

    internal IReadOnlyList<Guid> ConsentIdentities()
    {
        CheckOwner();
        var directory = Path.Combine(root, "consents");
        Paths.Safe(directory);
        return Paths.ExistsOrRefuse(directory)
            ? Identities(MutationCheckpointKind.Consent) : Array.Empty<Guid>();
    }

    internal void StageConsent(Guid request, MutationCheckpointValue expected)
    {
        _ = ReadConsent(request);
        files.Directory(Path.Combine(root, "consents"));
        Stage(MutationCheckpointKind.Consent, request, expected);
    }

    private string Slot(MutationCheckpointKind kind, Guid id)
    {
        CheckOwner();
        if (id == Guid.Empty) throw new ArgumentException("Empty checkpoint identity.");
        return Path.Combine(root, DirectoryName(kind), id.ToString("N"));
    }
    private static string Name(int sequence) => sequence.ToString("D4", System.Globalization.CultureInfo.InvariantCulture) + ".checkpoint";
    private byte[] Record(MutationCheckpointKind kind, Guid id, int sequence, bool committed,
        MutationCheckpointValue value, byte[] predecessor, bool abandoned = false)
    {
        var bytes = new byte[RecordSize];
        "UDDLMCP1"u8.CopyTo(bytes);
        binding.CopyTo(bytes, 8);
        bytes[40] = (byte)kind;
        id.TryWriteBytes(bytes.AsSpan(41, 16), true, out _);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(57), sequence);
        bytes[61] = abandoned ? (byte)2 : committed ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(62), value.Version);
        StrictJson.Hex(value.Digest, 32).CopyTo(bytes, 70);
        predecessor.CopyTo(bytes, 102);
        HMACSHA256.HashData(key, bytes.AsSpan(0, BodySize), bytes.AsSpan(BodySize));
        return bytes;
    }

    private (MutationCheckpointView View, List<byte[]> Records) ReadCore(MutationCheckpointKind kind, Guid id)
        => ReadCore(kind, id, out _);

    private (MutationCheckpointView View, List<byte[]> Records) ReadCore(MutationCheckpointKind kind, Guid id,
        out CompactionCandidate? compaction)
        => ReadCore(kind, id, out compaction, out _);

    private (MutationCheckpointView View, List<byte[]> Records) ReadCore(MutationCheckpointKind kind, Guid id,
        out CompactionCandidate? compaction, out MutationCheckpointValue? stagedProjectionAbandonment)
    {
        compaction = null;
        stagedProjectionAbandonment = null;
        var slot = Slot(kind, id);
        if (!Paths.ExistsOrRefuse(slot))
            return (new(null, null), new());
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var compact = ReadBase(kind, id);
        var names = new HashSet<string>(StringComparer.Ordinal);
        string? temporaryName = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            if (names.Count >= 2 * MaxRecords + 2) throw new InvalidDataException("Excessive checkpoint inventory.");
            var name = Path.GetFileName(path);
            if (name == "retired" && compact is not null)
            {
                MutationPrivateStorage.ValidatePrivateRoot(path);
                continue; // Covered evidence is not current authority or recovery input.
            }
            if (Directory.Exists(path)) throw new InvalidDataException("Invalid checkpoint inventory.");
            MutationPrivateStorage.ValidatePrivateFile(path);
            if (IsPublishTemporary(name))
            {
                if (temporaryName is not null) throw new InvalidDataException("Multiple unconfirmed checkpoint artifacts.");
                temporaryName = name;
            }
            else if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            if (!names.Add(name)) throw new InvalidDataException("Conflicting checkpoint namespace.");
        }
        if (compact is not null && !names.Remove(BaseName))
            throw new InvalidDataException("Compact checkpoint disappeared.");
        var records = new List<byte[]>();
        MutationCheckpointValue? committed = compact?.Committed, pending = null, abandoned = compact?.LastAbandoned;
        var previous = compact?.LastDigest ?? new byte[32];
        int next = compact?.NextSequence ?? 0;
        var active = new SortedDictionary<int, string>();
        byte[]? compactCandidateBytes = null;
        foreach (var name in names)
        {
            int sequence;
            if (name == temporaryName)
            {
                var candidate = Paths.ReadBounded(Path.Combine(slot, name), MaxBaseBytes);
                if (candidate.AsSpan().StartsWith("UDDLMCB1"u8) || candidate.AsSpan().StartsWith("UDDLMCB2"u8))
                {
                    Errors.Require(SupportsCompaction(kind), "CHECKPOINT_INVALID", 4,
                        "This checkpoint kind cannot have a compact temporary.");
                    compactCandidateBytes = candidate;
                    continue; // Validate against the complete OLD committed chain below.
                }
                if (candidate.Length != RecordSize) throw new InvalidDataException("Incomplete checkpoint temporary.");
                sequence = BinaryPrimitives.ReadInt32LittleEndian(candidate.AsSpan(57));
                if (sequence < next) throw new InvalidDataException("Temporary checkpoint precedes its authenticated base.");
            }
            else if (!CheckpointSequence(name, out sequence))
                throw new InvalidDataException("Unexplained checkpoint record.");
            if (compact is not null && sequence < compact.NextSequence)
            {
                if (sequence < compact.FirstSequence) throw new InvalidDataException("Unaccounted old checkpoint record.");
                var covered = Paths.ReadBounded(DurableFiles.ConfirmationSource(Path.Combine(slot, name)), RecordSize);
                if (covered.Length != RecordSize || !SHA256.HashData(covered).AsSpan()
                    .SequenceEqual(compact.CoveredDigests[sequence - compact.FirstSequence]))
                    throw new InvalidDataException("Covered checkpoint differs from its compact base.");
                continue;
            }
            if (active.Count >= MaxRecords || !active.TryAdd(sequence, name))
                throw new InvalidDataException("Excessive or duplicate active checkpoint records.");
        }
        foreach (var pair in active)
        {
            int sequence = pair.Key;
            if (sequence != next) throw new InvalidDataException("Missing committed checkpoint record.");
            bool temporary = pair.Value == temporaryName;
            if (temporary && sequence != active.Keys.Last())
                throw new InvalidDataException("A temporary checkpoint is not the unique next tail.");
            var path = temporary ? Path.Combine(slot, pair.Value) :
                DurableFiles.ConfirmationSource(Path.Combine(slot, pair.Value));
            var bytes = Paths.ReadBounded(path, RecordSize);
            if (bytes.Length != RecordSize) throw new InvalidDataException("Truncated checkpoint record.");
            bool isCommit = (sequence & 1) != 0;
            bool isAbandonment = isCommit && kind == MutationCheckpointKind.ProjectionInstall && bytes[61] == 2;
            var value = new MutationCheckpointValue(BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(62)), Binary.Hex(bytes.AsSpan(70, 32)));
            if (!CryptographicOperations.FixedTimeEquals(bytes, Record(kind, id, sequence, isCommit, value, previous, isAbandonment)))
                throw new InvalidDataException("Checkpoint authentication, identity or chain mismatch.");
            if (isCommit)
            {
                if (pending != value) throw new InvalidDataException("Checkpoint commit differs from reserved transition.");
                // A complete temporary commit is authenticated candidate evidence,
                // not a confirmed checkpoint. Commit must finish its exact durable
                // namespace transition before any action can rely on the advance.
                if (temporary)
                {
                    if (isAbandonment) stagedProjectionAbandonment = value;
                    break;
                }
                if (isAbandonment) abandoned = value;
                else committed = value;
                pending = null;
            }
            else
            {
                if (committed is not null && (committed.Version == ulong.MaxValue || value.Version != committed.Version + 1))
                    throw new InvalidDataException("Checkpoint version is not the next transition.");
                if (committed is null && value.Version != (kind == MutationCheckpointKind.Registration ? 1UL : 0UL))
                    throw new InvalidDataException("Invalid initial checkpoint version.");
                pending = value;
                abandoned = null;
            }
            previous = SHA256.HashData(bytes);
            records.Add(bytes);
            next = checked(sequence + 1);
        }
        if (compactCandidateBytes is not null)
        {
            Errors.Require(pending is null && (committed is not null || abandoned is not null) && records.Count >= 2,
                "CHECKPOINT_INVALID", 4, "A compact temporary cannot cover pending or absent history.");
            var initial = compact?.Initial ?? new MutationCheckpointValue(
                BinaryPrimitives.ReadUInt64LittleEndian(records[0].AsSpan(62)),
                Binary.Hex(records[0].AsSpan(70, 32)));
            var expected = EncodeBase(kind, id, records, initial, new(committed, pending, abandoned), compact);
            Errors.Require(CryptographicOperations.FixedTimeEquals(compactCandidateBytes, expected),
                "CHECKPOINT_CONFLICT", 4,
                "Compact temporary does not exactly cover this authenticated committed chain and predecessor.");
            compaction = new(Path.Combine(slot, temporaryName!), compactCandidateBytes);
        }
        // Merely finding an exact compact temporary never promotes it. The old
        // authenticated view remains the observation until an owned confirmation.
        return (new(committed, pending, abandoned), records);
    }
    internal MutationCheckpointView Read(MutationCheckpointKind kind, Guid id) => ReadCore(kind, id).View;

    internal MutationCheckpointValue? ReadInitial(MutationCheckpointKind kind, Guid id)
    {
        var slot = Slot(kind, id);
        if (!Paths.ExistsOrRefuse(slot)) return null;
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var compact = ReadBase(kind, id);
        if (compact is not null) return compact.Initial;
        var (_, records) = ReadCore(kind, id);
        if (records.Count == 0 || BinaryPrimitives.ReadInt32LittleEndian(records[0].AsSpan(57)) != 0)
            throw new InvalidDataException("Missing initial checkpoint binding.");
        var bytes = records[0];
        var value = new MutationCheckpointValue(BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(62)), Binary.Hex(bytes.AsSpan(70, 32)));
        if (value.Version != (kind == MutationCheckpointKind.Registration ? 1UL : 0UL) ||
            !CryptographicOperations.FixedTimeEquals(bytes, Record(kind, id, 0, false, value, new byte[32])))
            throw new InvalidDataException("Initial checkpoint binding is untrusted.");
        return value;
    }

    internal void ConfirmObserved(MutationCheckpointKind kind, Guid id)
    {
        CompleteCompactionCandidate(kind, id);
        var (_, records) = ReadCore(kind, id);
        Errors.Require(records.Count != 0 || ReadBase(kind, id) is not null, "CHECKPOINT_UNKNOWN", 6, "Checkpoint evidence is absent.");
        ConfirmRecords(kind, id, records);
    }

    internal IReadOnlyList<Guid> Identities(MutationCheckpointKind kind)
    {
        CheckOwner();
        var directory = Path.Combine(root, DirectoryName(kind));
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        var ids = new List<Guid>();
        foreach (var path in Directory.EnumerateFileSystemEntries(directory))
        {
            var name = Path.GetFileName(path);
            if (ids.Count >= 1024 || !Directory.Exists(path) || !Guid.TryParseExact(name, "N", out var id) ||
                id == Guid.Empty || name != id.ToString("N"))
                throw new InvalidDataException("Checkpoint catalog has unknown or excessive entries.");
            MutationPrivateStorage.ValidatePrivateRoot(path);
            ids.Add(id);
        }
        return ids.AsReadOnly();
    }
    private void ConfirmRecords(MutationCheckpointKind kind, Guid id, List<byte[]> records)
    {
        var slot = Slot(kind, id);
        var compact = ReadBase(kind, id);
        if (compact is not null) files.ConfirmNamespace(Path.Combine(slot, BaseName), compact.Bytes);
        foreach (var record in records)
            PublishOrConfirmRecord(Path.Combine(slot, Name(BinaryPrimitives.ReadInt32LittleEndian(record.AsSpan(57)))), record);
    }

    private static bool IsPublishTemporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
           name.Substring(6, 32) == id.ToString("N");

    // Called only after ReadCore authenticated the full chain and unique tail.
    // Never replace a final record or discard a partial/conflicting temporary.
    private void PublishOrConfirmRecord(string path, byte[] expected)
    {
        var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(path);
        if (Paths.ExistsOrRefuse(source))
        {
            files.ConfirmNamespace(path, expected);
            return;
        }
        string? temporary = null;
        foreach (var candidate in Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(path)!))
        {
            if (!IsPublishTemporary(Path.GetFileName(candidate))) continue;
            MutationPrivateStorage.ValidatePrivateFile(candidate);
            Errors.Require(temporary is null && Paths.ReadBounded(candidate, RecordSize).AsSpan().SequenceEqual(expected),
                "CHECKPOINT_CONFLICT", 4, "The unresolved checkpoint artifact differs from this exact transition.");
            temporary = candidate;
        }
        if (temporary is null) files.Publish(path, expected);
        else
        {
            files.Confirm(temporary, expected);
            files.Move(temporary, path); // Existing exact bytes; no overwrite.
            Errors.Require(Paths.ReadBounded(path, RecordSize).AsSpan().SequenceEqual(expected),
                "CHECKPOINT_UNKNOWN", 6, "Completed checkpoint tail failed exact readback.");
        }
    }
    internal void RequireTransitionCapacityCount(MutationCheckpointKind kind, Guid id, int transitions)
    {
        EnsureCapacity(kind, id, transitions);
    }
    internal void RequireTransitionCapacity(MutationCheckpointKind kind, Guid id, bool reserveFollowingTransition)
    {
        EnsureCapacity(kind, id, reserveFollowingTransition ? 2 : 1);
    }
    internal void Stage(MutationCheckpointKind kind, Guid id, MutationCheckpointValue expected)
    {
        CompleteCompactionCandidate(kind, id);
        var (view, records) = ReadCore(kind, id);
        if (view.Pending is not null)
        {
            Errors.Require(view.Pending == expected, "CHECKPOINT_CONFLICT", 4, "A different transition is already reserved.");
            ConfirmRecords(kind, id, records);
            return;
        }
        if (view.Committed == expected)
        {
            ConfirmRecords(kind, id, records);
            return;
        }
        Errors.Require(expected.Version == (view.Committed is null ? (kind == MutationCheckpointKind.Registration ? 1UL : 0UL) : checked(view.Committed.Version + 1)),
            "CHECKPOINT_ROLLBACK", 4, "Local state does not match the next independently witnessed transition.");
        EnsureCapacity(kind, id, 1);
        (view, records) = ReadCore(kind, id);
        var compact = ReadBase(kind, id);
        if (compact is not null) RetireCovered(kind, id, compact);
        var slot = Slot(kind, id);
        if (!Paths.ExistsOrRefuse(slot))
        {
            Errors.Require(Identities(kind).Count < 1024, "RESOURCE_LIMIT", 5, "Checkpoint catalog capacity exhausted.");
            files.Directory(slot);
        }
        ConfirmRecords(kind, id, records);
        int sequence = records.Count == 0 ? compact?.NextSequence ?? 0 :
            checked(BinaryPrimitives.ReadInt32LittleEndian(records[^1].AsSpan(57)) + 1);
        Errors.Require(sequence < int.MaxValue - 1, "RESOURCE_LIMIT", 5, "Checkpoint sequence exhausted.");
        var bytes = Record(kind, id, sequence, false, expected,
            records.Count == 0 ? compact?.LastDigest ?? new byte[32] : SHA256.HashData(records[^1]));
        PublishOrConfirmRecord(Path.Combine(slot, Name(sequence)), bytes);
        Errors.Require(Read(kind, id).Pending == expected, "CHECKPOINT_UNKNOWN", 6, "Checkpoint reservation readback failed.");
    }
    internal void Commit(MutationCheckpointKind kind, Guid id, MutationCheckpointValue expected)
    {
        CompleteCompactionCandidate(kind, id);
        var (view, records) = ReadCore(kind, id);
        if (view.Pending is null && view.Committed == expected)
        {
            ConfirmRecords(kind, id, records);
            return;
        }
        Errors.Require(view.Pending == expected, "CHECKPOINT_UNKNOWN", 6, "The exact pending transition is not established.");
        ConfirmRecords(kind, id, records);
        int sequence = checked(BinaryPrimitives.ReadInt32LittleEndian(records[^1].AsSpan(57)) + 1);
        var bytes = Record(kind, id, sequence, true, expected, SHA256.HashData(records[^1]));
        PublishOrConfirmRecord(Path.Combine(Slot(kind, id), Name(sequence)), bytes);
        var readback = Read(kind, id);
        Errors.Require(readback.Pending is null && readback.Committed == expected, "CHECKPOINT_UNKNOWN", 6, "Checkpoint commit readback failed.");
    }

    internal MutationCheckpointValue? ReadStagedProjectionAbandonment(Guid id)
    {
        _ = ReadCore(MutationCheckpointKind.ProjectionInstall, id, out _, out var staged);
        return staged;
    }

    internal void AbandonProjectionInstall(Guid id, MutationCheckpointValue expected)
    {
        const MutationCheckpointKind kind = MutationCheckpointKind.ProjectionInstall;
        var (view, records) = ReadCore(kind, id);
        if (view.Pending is null && view.LastAbandoned == expected)
        {
            ConfirmRecords(kind, id, records);
            return;
        }
        Errors.Require(view.Pending == expected, "CHECKPOINT_UNKNOWN", 6,
            "The exact unpublished projection reservation is not established.");
        ConfirmRecords(kind, id, records);
        int sequence = checked(BinaryPrimitives.ReadInt32LittleEndian(records[^1].AsSpan(57)) + 1);
        var bytes = Record(kind, id, sequence, true, expected, SHA256.HashData(records[^1]), abandoned: true);
        PublishOrConfirmRecord(Path.Combine(Slot(kind, id), Name(sequence)), bytes);
        var readback = Read(kind, id);
        Errors.Require(readback.Pending is null && readback.LastAbandoned == expected && readback.Committed == view.Committed,
            "CHECKPOINT_UNKNOWN", 6, "Projection abandonment changed or lost the prior committed checkpoint.");
    }
    public void Dispose()
    {
        if (ownerThread != Environment.CurrentManagedThreadId) throw new InvalidOperationException("Dispose checkpoint on owner thread.");
        if (disposed) return;
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}
