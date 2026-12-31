using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Historical field names are retained for exact custody compatibility. New
// database bindings use instance GUID, a distinct domain and exact target digest;
// per-call proof is separate. Legacy application bindings are never upgraded.
internal sealed record MutationRegistration(Guid Application, string Principal, string ImageHash, ulong Epoch);
internal sealed record MutationRecordedPublication(int Position, Guid Block, string Hash);
// Immutable ownership metadata. The full authenticated packet is validated before
// constructing this view; it is not retained by the shared request index.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationIntentRead
{
    private readonly Guid[] blocks;
    internal Guid Request { get; }
    internal Guid Business { get; }
    internal MutationRegistration Registration { get; }
    internal string FrozenContentHash { get; }
    internal int EncodedSize { get; } // Preserve the existing admission budget.
    internal int Count => blocks.Length;
    internal Guid BlockAt(int position) => blocks[position];

    internal MutationIntentRead(FrozenIntent intent, MutationRegistration registration)
    {
        Request = intent.Request;
        Business = intent.Business;
        Registration = registration;
        FrozenContentHash = MutationCallBinding.ContentDigest(intent);
        EncodedSize = intent.EncodedSize;
        blocks = new Guid[intent.Count];
        for (int i = 0; i < blocks.Length; i++)
            blocks[i] = intent.BlockAt(i);
    }
}
internal sealed record MutationCancellationRead(Guid Request, Guid Business, MutationRegistration Registration,
    string PacketDigest, string FrozenContentHash, IReadOnlyList<Guid> Blocks, bool Confirmed);
internal sealed record MutationJournalRead(FrozenIntent Intent, MutationRegistration Registration,
    bool HeadPresent, int ConfirmedPublicationCount, IReadOnlyList<MutationRecordedPublication> RecordedPublications, MutationRecordedPublication? Ahead)
{
    internal bool PreparationConfirmed { get; init; }
    internal bool AcceptanceConfirmed { get; init; }
    internal bool CompletionRetired { get; init; }
    internal bool PayloadRetired { get; init; }
}

// Private, versioned request storage. This does not change signed Protocol 1.03.
// The service serializes all calls for this request. Complete publication journals
// may compact against their existing independent final head and retain exact
// original payloads in a lossless authenticated packed copy. Expiry, secure erasure,
// silent credential regeneration and all-witness rollback guarantees are absent.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal : IDisposable
{
    private const int MaxPrincipal = 256, MaxPacket = FrozenIntent.MaxTotal + 8192;
    private const int HeadSize = 8 + 16 + 32 + 4 + 32 + 32;
    private const int ReceiptSize = 8 + 16 + 32 + 4 + 4 + 16 + 64 + 32 + 32;
    private readonly string root;
    private readonly InstanceManifest original;
    private readonly byte[] key;
    private readonly DurableFiles files;
    private readonly MutationCheckpoints checkpoints;
    private bool disposed;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly Dictionary<Guid, Acceptance> confirmations = new();
    internal Func<FrozenIntent, IReadOnlyList<(int Position, Guid Block)>>? ConfirmedUnsignedTerminals { private get; set; }

    internal MutationJournal(string root, InstanceManifest original, ReadOnlySpan<byte> credential, DurableFiles files, MutationCheckpoints checkpoints)
    {
        this.root = Paths.Absolute(root);
        if (!Directory.Exists(this.root) || credential.Length != 32 || original.Binding is null)
            throw new ArgumentException("An initialized request root, credential and original binding are required.");
        this.original = original;
        key = credential.ToArray();
        this.files = files;
        this.checkpoints = checkpoints;
    }

    private string Slot(Guid id)
    {
        if (Environment.CurrentManagedThreadId != ownerThread) throw new InvalidOperationException("Request journal accessed outside its owner thread.");
        ObjectDisposedException.ThrowIf(disposed, this);
        if (id == Guid.Empty) throw new ArgumentException("Empty request identity.");
        return Path.Combine(root, id.ToString("N"));
    }
    private static string ReceiptName(int position) => position.ToString("D4", System.Globalization.CultureInfo.InvariantCulture) + ".event";
    private byte[] Authenticate(byte[] body)
    {
        var result = new byte[body.Length + 32];
        body.CopyTo(result, 0);
        HMACSHA256.HashData(key, body, result.AsSpan(body.Length));
        return result;
    }
    private byte[] ReadAuthenticated(string path, int maximum)
    {
        var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(path);
        MutationPrivateStorage.ValidatePrivateFile(source);
        var bytes = Paths.ReadBounded(source, maximum);
        bool authenticated=bytes.Length >= 40 && CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32),
            HMACSHA256.HashData(key, bytes.AsSpan(..^32)));
        if(!authenticated)ProductStorageEventLog.Corrupt(path,"REQUEST_EVIDENCE_INVALID");
        Errors.Require(authenticated, "REQUEST_EVIDENCE_INVALID", 4, "Request evidence cannot be authenticated.");
        return bytes;
    }
    private byte[] Packet(FrozenIntent intent, MutationRegistration registration)
    {
        if (registration.Principal.Length is < 1 or > MaxPrincipal ||
            new UTF8Encoding(false, true).GetByteCount(registration.Principal) > MaxPrincipal)
            throw new ArgumentException("Invalid principal bound.");
        var principal = new UTF8Encoding(false, true).GetBytes(registration.Principal);
        _ = FrozenIntent.Restore(intent.ManifestCopy(), intent.PayloadCopy(), original);
        if (BinaryPrimitives.ReadUInt64LittleEndian(intent.ManifestCopy().AsSpan(184)) != registration.Epoch)
            throw new ArgumentException("Frozen intent and registration epochs differ.");
        var image = StrictJson.Hex(registration.ImageHash, 32);
        if (registration.Application == Guid.Empty || registration.Epoch == 0 || principal.Length is < 1 or > MaxPrincipal)
            throw new ArgumentException("Invalid application registration.");
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write("UDDLMRQ1"u8);
        writer.Write(Binary.GuidBytes(registration.Application));
        writer.Write(registration.Epoch);
        writer.Write(principal.Length);
        writer.Write(principal);
        writer.Write(image);
        var manifest = intent.ManifestCopy();
        var payload = intent.PayloadCopy();
        writer.Write(manifest.Length); writer.Write(manifest);
        writer.Write(payload.Length); writer.Write(payload);
        return Authenticate(stream.ToArray());
    }
    private (FrozenIntent Intent, MutationRegistration Registration) Decode(byte[] packet)
    {
        using var stream = new MemoryStream(packet, 0, packet.Length - 32, false);
        using var reader = new BinaryReader(stream, new UTF8Encoding(false, true));
        byte[] Bytes(int n)
        {
            if (n < 0 || n > stream.Length - stream.Position) throw new InvalidDataException("Truncated request packet.");
            return reader.ReadBytes(n);
        }
        if (!Bytes(8).AsSpan().SequenceEqual("UDDLMRQ1"u8)) throw new InvalidDataException("Unsupported request version.");
        var application = new Guid(Bytes(16), true);
        var epoch = reader.ReadUInt64();
        int size = reader.ReadInt32();
        if (size is < 1 or > MaxPrincipal) throw new InvalidDataException("Invalid principal length.");
        var principal = new UTF8Encoding(false, true).GetString(Bytes(size));
        var image = Binary.Hex(Bytes(32));
        size = reader.ReadInt32();
        if (size is < 196 or > FrozenIntent.MaxManifestBytes) throw new InvalidDataException("Invalid manifest size.");
        var manifest = Bytes(size);
        size = reader.ReadInt32();
        if (size is < 1 or > FrozenIntent.MaxTotal) throw new InvalidDataException("Invalid payload size.");
        var payload = Bytes(size);
        if (BinaryPrimitives.ReadUInt64LittleEndian(manifest.AsSpan(184)) != epoch)
            throw new InvalidDataException("Frozen intent and registration epochs differ.");
        if (stream.Position != stream.Length || application == Guid.Empty || epoch == 0)
            throw new InvalidDataException("Invalid request binding or trailing data.");
        return (FrozenIntent.Restore(manifest, payload, original), new(application, principal, image, epoch));
    }
    private byte[] Head(Guid request, byte[] packetDigest, int count, byte[] last)
    {
        var body = new byte[HeadSize - 32];
        "UDDLMHD1"u8.CopyTo(body);
        request.TryWriteBytes(body.AsSpan(8, 16), true, out _);
        packetDigest.CopyTo(body, 24);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(56), count);
        last.CopyTo(body, 60);
        return Authenticate(body);
    }
    private byte[] Receipt(FrozenIntent intent, byte[] packetDigest, int sequence, int position, string hash, byte[] previous)
    {
        var body = new byte[ReceiptSize - 32];
        "UDDLMRC1"u8.CopyTo(body);
        intent.Request.TryWriteBytes(body.AsSpan(8, 16), true, out _);
        packetDigest.CopyTo(body, 24);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(56), sequence);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(60), position);
        intent.EventAt(position).BlockId.TryWriteBytes(body.AsSpan(64, 16), true, out _);
        StrictJson.Hex(hash, 64).CopyTo(body, 80);
        previous.CopyTo(body, 144);
        return Authenticate(body);
    }

    // A shared ownership index needs immutable request/GUID bindings, not another
    // request's progress head. Its damaged progress must not block independent work.
    private (FrozenIntent Intent, MutationRegistration Registration) ReadOriginalIntent(Guid request)
    {
        var slot = Slot(request);
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var packet = ReadPacket(slot, request);
        RequireInitialCheckpoint(request, packet);
        var (intent, registration) = Decode(packet);
        if (intent.Request != request) throw new InvalidDataException("Request directory mismatch.");
        // This metadata/payload read establishes only the original P binding.
        // Read() separately validates current custody/progress and a terminal base;
        // a packed encoding must never itself establish acceptance/publication.
        return (intent, registration);
    }
    internal MutationIntentRead ReadIntent(Guid request)
    {
        var (intent, registration) = ReadOriginalIntent(request);
        return new(intent, registration);
    }
    internal FrozenIntent ReadFrozenIntent(Guid request) => ReadOriginalIntent(request).Intent;
    // Callers must distinguish an authenticated observation from a current-call
    // persistence confirmation. Mere existence is never returned as new acceptance.
    internal MutationJournalRead Read(Guid request)
    {
        var slot = Slot(request);
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var packet = ReadPacket(slot, request);
        RequireInitialCheckpoint(request, packet);
        var (intent, registration) = Decode(packet);
        if (intent.Request != request) throw new InvalidDataException("Request directory mismatch.");
        var digest = SHA256.HashData(packet);
        if (ReadCompletion(slot, intent, digest) is { } completed)
            return new(intent, registration, true, intent.Count, completed.Publications, null) {
                PreparationConfirmed = true, AcceptanceConfirmed = true,
                CompletionRetired = completed.RetirementComplete,
                PayloadRetired = completed.PayloadRetired
            };
        // Packing preserves the authenticated original packet, not lifecycle
        // state. A partial-publication request may use it after independently
        // confirmed abandonment; P/A/progress still come from their own records.
        var payloadSources = PacketSources(slot);
        bool payloadRetired = payloadSources.Original is null && payloadSources.Packed is not null &&
            Path.GetFileName(payloadSources.Packed) == PackedIntentName;
        var names = new HashSet<string>(StringComparer.Ordinal);
        string? temporaryPath = null, temporaryReceipt = null;
        byte[]? temporaryHead = null;
        int artifactCount = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            if (++artifactCount > intent.Count + 5 || (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidDataException("Unexpected or excessive request artifacts.");
            MutationPrivateStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            if (IsPublishTemporary(name))
            {
                if (temporaryPath is not null) throw new InvalidDataException("Multiple interrupted request publications.");
                temporaryPath = path;
                if (HasPackedPrefix(path))
                {
                    Errors.Require(UnpackIntent(path, request).AsSpan().SequenceEqual(packet),
                        "REQUEST_EVIDENCE_INVALID", 4, "Packed temporary differs from the exact original request.");
                    payloadRetired = false;
                    continue; // No acceptance, receipt or compaction confirmation follows.
                }
                var bytes = ReadAuthenticated(path, Math.Max(HeadSize, ReceiptSize));
                if (bytes.Length == HeadSize && bytes.AsSpan(0, 8).SequenceEqual("UDDLMHD1"u8))
                {
                    temporaryHead = bytes;
                    continue;
                }
                if (bytes.Length != ReceiptSize || !bytes.AsSpan(0, 8).SequenceEqual("UDDLMRC1"u8))
                    throw new InvalidDataException("Unrecognized or incomplete request temporary.");
                int sequence = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(56));
                if (sequence < 0 || sequence >= intent.Count) throw new InvalidDataException("Invalid temporary receipt sequence.");
                temporaryReceipt = name = ReceiptName(sequence);
            }
            else if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            if (name == PackedIntentName) continue; // ReadPacket authenticated and compared every copy.
            if (!names.Add(name)) throw new InvalidDataException("Conflicting namespace evidence.");
        }
        if (!names.Remove("intent") && payloadSources.Packed is null)
            throw new InvalidDataException("Missing intent.");
        if (!names.Remove("head"))
        {
            if (names.Count != 0) throw new InvalidDataException("Artifacts without an acceptance head.");
            var preparation = CheckFreshness(request, digest, null, new[] { new byte[32] }, null, intent);
            if (temporaryHead is not null)
            {
                var initialHead = Head(request, digest, 0, new byte[32]);
                var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
                Errors.Require(temporaryHead.AsSpan().SequenceEqual(initialHead) &&
                    witness.Committed == new MutationCheckpointValue(0, Binary.Hex(digest)) &&
                    witness.Pending == new MutationCheckpointValue(1, Binary.Hex(SHA256.HashData(initialHead))),
                    "CHECKPOINT_CONFLICT", 4, "Temporary acceptance head lacks its exact pending transition.");
            }
            return new(intent, registration, false, 0, Array.Empty<MutationRecordedPublication>(), null) {
                PreparationConfirmed = preparation.Prepared, PayloadRetired = payloadRetired
            };
        }
        var head = ReadAuthenticated(Path.Combine(slot, "head"), HeadSize);
        if (head.Length != HeadSize || !head.AsSpan(0, 8).SequenceEqual("UDDLMHD1"u8) ||
            new Guid(head.AsSpan(8, 16), true) != request || !head.AsSpan(24, 32).SequenceEqual(digest))
            throw new InvalidDataException("Invalid acceptance head.");
        int count = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(56));
        if (count < 0 || count > intent.Count) throw new InvalidDataException("Invalid progress count.");
        if (temporaryReceipt is not null && temporaryReceipt != ReceiptName(count))
            throw new InvalidDataException("A temporary receipt cannot substitute for a committed prefix record.");
        var recorded = new List<MutationRecordedPublication>();
        var positions = new HashSet<int>();
        var previous = new byte[32];
        var prefixDigests = new List<byte[]> { previous };
        for (int i = 0; i < count; i++)
        {
            var name = ReceiptName(i);
            if (!names.Remove(name)) throw new InvalidDataException("Missing committed event evidence.");
            var record = ReadAuthenticated(Path.Combine(slot, name), ReceiptSize);
            int position = record.Length == ReceiptSize ? BinaryPrimitives.ReadInt32LittleEndian(record.AsSpan(60)) : -1;
            if (position < 0 || position >= intent.Count || !positions.Add(position) ||
                !record.AsSpan().SequenceEqual(Receipt(intent, digest, i, position, Binary.Hex(record.AsSpan(80, 64)), previous)))
                throw new InvalidDataException("Invalid event evidence, duplicate position or predecessor.");
            recorded.Add(new(position, intent.EventAt(position).BlockId, Binary.Hex(record.AsSpan(80, 64))));
            previous = SHA256.HashData(record);
            prefixDigests.Add(previous);
        }
        if (!head.AsSpan(60, 32).SequenceEqual(previous)) throw new InvalidDataException("Head does not confirm the committed prefix.");
        if (names.Count > 1 || (names.Count == 1 && (count == intent.Count || !names.Contains(ReceiptName(count)))))
            throw new InvalidDataException("Unexplained request artifact; preserve for diagnosis.");
        MutationRecordedPublication? ahead = null;
        if (names.Count == 1)
        {
            var next = ReadAuthenticated(temporaryReceipt is not null ? temporaryPath! : Path.Combine(slot, ReceiptName(count)), ReceiptSize);
            int position = next.Length == ReceiptSize ? BinaryPrimitives.ReadInt32LittleEndian(next.AsSpan(60)) : -1;
            if (position < 0 || position >= intent.Count || positions.Contains(position) ||
                !next.AsSpan().SequenceEqual(Receipt(intent, digest, count, position, Binary.Hex(next.AsSpan(80, 64)), previous)))
                throw new InvalidDataException("Untrusted unconfirmed journal tail.");
            ahead = new(position, intent.EventAt(position).BlockId, Binary.Hex(next.AsSpan(80, 64)));
        }
        var custody = CheckFreshness(request, digest, head, prefixDigests, ahead, intent);
        if (temporaryHead is not null)
        {
            var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
            if (temporaryHead.AsSpan().SequenceEqual(head))
            {
                var value = new MutationCheckpointValue((ulong)count + 1, Binary.Hex(SHA256.HashData(head)));
                Errors.Require(witness.Committed == value || witness.Pending == value,
                    "CHECKPOINT_CONFLICT", 4, "Repeated head confirmation differs from its witness.");
            }
            else
            {
                Errors.Require(ahead is not null, "CHECKPOINT_CONFLICT", 4, "Temporary head skips an unproved publication.");
                var receipt = Receipt(intent, digest, count, ahead!.Position, ahead.Hash, previous);
                var expected = Head(request, digest, count + 1, SHA256.HashData(receipt));
                Errors.Require(temporaryHead.AsSpan().SequenceEqual(expected) &&
                    witness.Pending == new MutationCheckpointValue((ulong)count + 2, Binary.Hex(SHA256.HashData(expected))),
                    "CHECKPOINT_CONFLICT", 4, "Temporary head is not the unique reserved next publication.");
            }
        }
        return new(intent, registration, true, custody.Publications, recorded.AsReadOnly(), ahead) {
            PreparationConfirmed = custody.Prepared, AcceptanceConfirmed = custody.Accepted,
            PayloadRetired = payloadRetired
        };
    }

    private static bool IsPublishTemporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
           name.Substring(6, 32) == id.ToString("N");

    // Read has already verified complete request/record/head correspondence.
    // Complete only the one exact temporary, or use the existing publication
    // primitive when there is no temporary. Never discard a failed tail.
    private void PublishRequestArtifact(string path, byte[] expected, bool replace, bool existingOnly = false)
    {
        string? temporary = null;
        int count = 0;
        foreach (var candidate in Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(path)!))
        {
            Errors.Require(++count <= FrozenIntent.MaxEvents + 3, "RESOURCE_LIMIT", 5, "Request artifact inventory exceeds its bound.");
            if (!IsPublishTemporary(Path.GetFileName(candidate))) continue;
            Errors.Require(temporary is null && ReadAuthenticated(candidate, Math.Max(expected.Length, Math.Max(HeadSize, ReceiptSize))).AsSpan().SequenceEqual(expected),
                "REQUEST_EVIDENCE_INVALID", 4, "Unresolved request artifact differs from the exact intended transition.");
            temporary = candidate;
        }
        if (temporary is not null)
        {
            Errors.Require(!Paths.ExistsOrRefuse(Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path))),
                "REQUEST_RECOVERY_REQUIRED", 4, "Complete prior namespace confirmation before its next transition.");
            files.Confirm(temporary, expected);
            files.Move(temporary, path, replace);
            Errors.Require(ReadAuthenticated(path, expected.Length).AsSpan().SequenceEqual(expected),
                "DURABILITY_UNCERTAIN", 6, "Recovered request artifact failed exact readback.");
        }
        else if (existingOnly) files.ConfirmNamespace(path, expected);
        else files.Publish(path, expected, replace);
    }

    private void RequireInitialCheckpoint(Guid request, byte[] packet)
    {
        var initial = checkpoints.ReadInitial(MutationCheckpointKind.Request, request);
        Errors.Require(initial == new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(packet))),
            "CHECKPOINT_MISSING", 4, "Original request binding is absent or differs in the independent checkpoint.");
    }

    private (bool Prepared, bool Accepted, int Publications) CheckFreshness(Guid request, byte[] packetDigest, byte[]? head,
        IReadOnlyList<byte[]> prefix, MutationRecordedPublication? ahead, FrozenIntent intent)
    {
        var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
        var prepared = new MutationCheckpointValue(0, Binary.Hex(packetDigest));
        Errors.Require(witness.Committed is not { Version: 0 } || witness.Committed == prepared,
            "CHECKPOINT_CONFLICT", 4, "Confirmed preparation differs from the original exact intent.");
        if (head is null)
        {
            Errors.Require(witness.Committed is null || witness.Committed == prepared,
                "CHECKPOINT_ROLLBACK", 4, "Confirmed acceptance is missing from local request state.");
            if (witness.Pending is not null)
                Errors.Require(witness.Pending == prepared || (witness.Committed == prepared && witness.Pending ==
                    new MutationCheckpointValue(1, Binary.Hex(SHA256.HashData(Head(request, packetDigest, 0, new byte[32]))))),
                    "CHECKPOINT_CONFLICT", 4, "Unresolved checkpoint does not match initial acceptance.");
            return (witness.Committed == prepared, false, 0);
        }
        int count = prefix.Count - 1;
        var actual = new MutationCheckpointValue((ulong)count + 1, Binary.Hex(SHA256.HashData(head)));
        Errors.Require(witness.Committed == actual || witness.Pending == actual,
            "CHECKPOINT_ROLLBACK", 4, "Local request head is missing, regressed or conflicts with independent evidence.");
        if (witness.Committed is { Version: > 0 } committed)
        {
            int oldCount = checked((int)committed.Version - 1);
            Errors.Require(oldCount <= count && committed.Digest == Binary.Hex(SHA256.HashData(Head(request, packetDigest, oldCount, prefix[oldCount]))),
                "CHECKPOINT_CONFLICT", 4, "Local journal no longer contains the independently confirmed prefix.");
        }
        if (witness.Pending is not null && witness.Pending != actual)
        {
            Errors.Require(ahead is not null, "CHECKPOINT_UNKNOWN", 6, "A reserved next head has no matching local event evidence.");
            var next = Receipt(intent, packetDigest, count, ahead!.Position, ahead.Hash, prefix[^1]);
            Errors.Require(witness.Pending == new MutationCheckpointValue((ulong)count + 2,
                Binary.Hex(SHA256.HashData(Head(request, packetDigest, count + 1, SHA256.HashData(next))))),
                "CHECKPOINT_CONFLICT", 4, "The pending checkpoint differs from the unique local next record.");
        }
        // Only independently committed, correspondence-checked evidence proves
        // historical P/A. A pending head or authenticated local bytes do not.
        bool accepted = witness.Committed is { Version: > 0 };
        return (witness.Committed is not null, accepted,
            accepted ? checked((int)witness.Committed!.Version - 1) : 0);
    }

    // C and P compete for the SAME initial checkpoint slot/version. Their
    // domain-separated digests cannot both win. A pending different transition
    // is unresolved, never permission to substitute cancellation or preparation.
    // This compact C record omits payload bytes and is not prepared custody.
    private byte[] Cancellation(FrozenIntent intent, MutationRegistration registration)
    {
        var packet = Packet(intent, registration); // Validate exact original F/epoch.
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Binary.Utf8, true);
        writer.Write("UDDLMCN1"u8);
        writer.Write(SHA256.HashData(original.Encode()));
        writer.Write(Binary.GuidBytes(intent.Request));
        writer.Write(Binary.GuidBytes(intent.Business));
        writer.Write(Binary.GuidBytes(registration.Application));
        writer.Write(registration.Epoch);
        var principal = Binary.Utf8.GetBytes(registration.Principal);
        writer.Write(principal.Length);
        writer.Write(principal);
        writer.Write(StrictJson.Hex(registration.ImageHash, 32));
        writer.Write(SHA256.HashData(packet));
        writer.Write(StrictJson.Hex(MutationCallBinding.ContentDigest(intent), 32));
        writer.Write(intent.Count);
        for (int i = 0; i < intent.Count; i++) writer.Write(Binary.GuidBytes(intent.EventAt(i).BlockId));
        return Authenticate(stream.ToArray());
    }

    private string? CancellationSource(string slot)
    {
        var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(Path.Combine(slot, "canceled"));
        if (Paths.ExistsOrRefuse(source)) return source;
        string? only = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            if (only is not null) return null; // Existing prepared requests have their own inventory validation.
            only = path;
        }
        if (only is null || !IsPublishTemporary(Path.GetFileName(only))) return null;
        MutationPrivateStorage.ValidatePrivateFile(only);
        // This prefix only dispatches the bounded parser. It establishes no
        // authenticity or absence; a preparation temporary is checked by its
        // exact-F recovery route, including payloads larger than a C record.
        using (var input = new FileStream(only, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Span<byte> prefix = stackalloc byte[8];
            input.ReadExactly(prefix);
            if (!prefix.SequenceEqual("UDDLMCN1"u8)) return null;
        }
        _ = ReadAuthenticated(only, 512 + 16 * FrozenIntent.MaxEvents);
        return only;
    }

    private static void CancellationInventory(string slot, string source)
    {
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(++count == 1 && path == source, "REQUEST_RECOVERY_REQUIRED", 4,
                "Cancellation cannot hide prepared, signed, partial or unexplained artifacts.");
            MutationPrivateStorage.ValidatePrivateFile(path);
        }
        Errors.Require(count == 1, "REQUEST_RECOVERY_REQUIRED", 4, "Cancellation evidence is absent.");
    }

    internal MutationCancellationRead? ReadCancellation(Guid request)
    {
        var slot = Slot(request);
        if (!Paths.ExistsOrRefuse(slot)) return null;
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var source = CancellationSource(slot);
        if (source is null) return null;
        CancellationInventory(slot, source);
        bool temporary = IsPublishTemporary(Path.GetFileName(source));
        var bytes = ReadAuthenticated(source, 512 + 16 * FrozenIntent.MaxEvents);
        using var stream = new MemoryStream(bytes, 0, bytes.Length - 32, false);
        using var reader = new BinaryReader(stream, Binary.Utf8);
        byte[] Bytes(int size)
        {
            if (size < 0 || size > stream.Length - stream.Position) throw new InvalidDataException("Incomplete cancellation evidence.");
            return reader.ReadBytes(size);
        }
        Errors.Require(Bytes(8).AsSpan().SequenceEqual("UDDLMCN1"u8) &&
            Bytes(32).AsSpan().SequenceEqual(SHA256.HashData(original.Encode())),
            "REQUEST_EVIDENCE_INVALID", 4, "Cancellation version or original identity differs.");
        var id = new Guid(Bytes(16), true);
        var business = new Guid(Bytes(16), true);
        var application = new Guid(Bytes(16), true);
        ulong epoch = reader.ReadUInt64();
        int principalSize = reader.ReadInt32();
        Errors.Require(principalSize is > 0 and <= MaxPrincipal, "REQUEST_EVIDENCE_INVALID", 4, "Invalid cancellation principal.");
        var principal = Binary.Utf8.GetString(Bytes(principalSize));
        var image = Binary.Hex(Bytes(32));
        var packetDigest = Binary.Hex(Bytes(32));
        var content = Binary.Hex(Bytes(32));
        int count = reader.ReadInt32();
        Errors.Require(id == request && business != Guid.Empty && application != Guid.Empty && epoch != 0 &&
            count is > 0 and <= FrozenIntent.MaxEvents,
            "REQUEST_EVIDENCE_INVALID", 4, "Invalid cancellation identity or event bound.");
        var blocks = new List<Guid>(count);
        var unique = new HashSet<Guid>();
        for (int i = 0; i < count; i++)
        {
            var block = new Guid(Bytes(16), true);
            Errors.Require(block != Guid.Empty && unique.Add(block), "REQUEST_EVIDENCE_INVALID", 4, "Invalid cancellation event identity.");
            blocks.Add(block);
        }
        Errors.Require(stream.Position == stream.Length, "REQUEST_EVIDENCE_INVALID", 4, "Trailing cancellation evidence.");
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.Request, request) == expected &&
            (!temporary || witness.Committed is null) &&
            (witness.Committed == expected && witness.Pending is null ||
             witness.Committed is null && witness.Pending == expected),
            "CHECKPOINT_ROLLBACK", 4, "Cancellation lacks its exact independent execution fence.");
        return new(id, business, new(application, principal, image, epoch), packetDigest, content,
            blocks.AsReadOnly(), witness.Committed == expected);
    }

    // Finish only an existing authenticated C artifact. No client payload is
    // reconstructed, and a bare pending digest is insufficient here. The caller
    // must revalidate complete original/GUID/artifact accounting under ownership
    // before presenting the confirmed result as terminal zero.
    internal MutationCancellationRead ConfirmCancellation(Guid request)
    {
        RequireExecutionAllowed(request);
        var retained = ReadCancellation(request)
            ?? throw new LedgerException("REQUEST_RECOVERY_REQUIRED", 4, "Exact cancellation evidence is absent.");
        var slot = Slot(request);
        var source = CancellationSource(slot)
            ?? throw new LedgerException("REQUEST_RECOVERY_REQUIRED", 4, "Cancellation source is unavailable.");
        var bytes = ReadAuthenticated(source, 512 + 16 * FrozenIntent.MaxEvents);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        checkpoints.Stage(MutationCheckpointKind.Request, request, expected);
        PublishRequestArtifact(Path.Combine(slot, "canceled"), bytes, replace: false, existingOnly: true);
        checkpoints.Commit(MutationCheckpointKind.Request, request, expected);
        var result = ReadCancellation(request);
        Errors.Require(result?.Confirmed == true && result.PacketDigest == retained.PacketDigest &&
            result.FrozenContentHash == retained.FrozenContentHash,
            "CHECKPOINT_UNKNOWN", 6, "Cancellation recovery did not confirm the original exact fence.");
        return result!;
    }

    // Read-only exact checkpoint check; never repairs or publishes evidence.
    internal bool CanCompleteEmptyCancellation(FrozenIntent intent, MutationRegistration registration)
    {
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(Cancellation(intent, registration))));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
        if (witness.Committed is not null || witness.Pending != expected) return false;
        RequirePendingAllocation(intent.Request, expected);
        var allocation = InspectAllocation(intent.Request);
        if (allocation.Slot && Directory.EnumerateFileSystemEntries(Slot(intent.Request)).Any()) return false;
        if (allocation.Staging) RequireEmptyAllocation(Allocation(intent.Request));
        // Exact pending C also survives interruption before directory creation.
        // Neither absence nor an empty directory supplies that execution fence.
        return true;
    }

    // Caller must hold the service owner and establish complete authenticated
    // no-publication/no-candidate accounting for every supplied block FIRST.
    // This method establishes only the durable C fence and exact correlation;
    // its return alone is not a terminal-zero result or a signing permission.
    internal MutationCancellationRead CancelUnprepared(FrozenIntent intent, MutationRegistration registration)
    {
        RequireExecutionAllowed(intent.Request);
        var slot = Slot(intent.Request);
        var bytes = Cancellation(intent, registration);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
        Errors.Require((witness.Committed is null || witness.Committed == expected) &&
            (witness.Pending is null || witness.Pending == expected),
            "REQUEST_CUSTODY_UNRESOLVED", 4, "Preparation or another unresolved transition excludes cancellation.");
        var path = Path.Combine(slot, "canceled");
        if (Paths.ExistsOrRefuse(slot))
        {
            var retained = ReadCancellation(intent.Request);
            if (retained is null && CanCompleteEmptyCancellation(intent, registration))
            {
                checkpoints.Stage(MutationCheckpointKind.Request, intent.Request, expected);
                AllocateRequestSlot(intent.Request, expected);
                files.Publish(path, bytes);
                Errors.Require(ReadAuthenticated(path, bytes.Length).AsSpan().SequenceEqual(bytes),
                    "REQUEST_EVIDENCE_INVALID", 4, "Cancellation readback differs.");
            }
            else
            {
                var source = CancellationSource(slot);
                Errors.Require(retained is not null && source is not null &&
                    ReadAuthenticated(source, bytes.Length).AsSpan().SequenceEqual(bytes),
                    "REQUEST_CUSTODY_UNRESOLVED", 4, "Existing work or artifacts cannot be replaced by cancellation.");
                checkpoints.Stage(MutationCheckpointKind.Request, intent.Request, expected);
                PublishRequestArtifact(path, bytes, replace: false, existingOnly: true);
            }
        }
        else
        {
            Errors.Require(witness.Committed is null, "CHECKPOINT_ROLLBACK", 4,
                "Committed cancellation evidence is missing; restore it rather than reconstructing from absence.");
            // Reserve C before allocating its local slot. A crash before the
            // record leaves a C-only pending digest; P cannot take that slot.
            checkpoints.Stage(MutationCheckpointKind.Request, intent.Request, expected);
            AllocateRequestSlot(intent.Request, expected);
            files.Publish(path, bytes);
            Errors.Require(ReadAuthenticated(path, bytes.Length).AsSpan().SequenceEqual(bytes),
                "REQUEST_EVIDENCE_INVALID", 4, "Cancellation readback differs.");
        }
        checkpoints.Commit(MutationCheckpointKind.Request, intent.Request, expected);
        var result = ReadCancellation(intent.Request);
        Errors.Require(result?.Confirmed == true, "CHECKPOINT_UNKNOWN", 6, "Cancellation is not independently confirmed.");
        return result!;
    }


    private sealed record PreparationRepair(string Slot, byte[] Packet, string? Temporary);

    // Read-only reconciliation of an initial P reservation whose exact payload
    // publication was interrupted. The independently authenticated digest binds
    // all bytes and the original database registration. Missing evidence alone
    // never establishes a reservation or permission to create another request.
    private PreparationRepair? FindPreparationRepair(FrozenIntent intent, MutationRegistration registration)
    {
        var slot = Slot(intent.Request);
        if (Paths.ExistsOrRefuse(slot))
        {
            MutationPrivateStorage.ValidatePrivateRoot(slot);
            var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(Path.Combine(slot, "intent"));
            if (Paths.ExistsOrRefuse(source)) return null;
        }
        var packet = Packet(intent, registration);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(packet)));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
        if (witness.Committed is not null || witness.Pending != expected) return null;
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.Request, intent.Request) == expected,
            "CHECKPOINT_CONFLICT", 4, "The reservation does not bind the original exact preparation.");
        string? temporary = null;
        var allocation = InspectAllocation(intent.Request);
        if (allocation.Staging) RequireEmptyAllocation(Allocation(intent.Request));
        if (allocation.Slot)
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(slot))
            {
                var name = Path.GetFileName(path);
                bool knownName = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                    name.EndsWith(".tmp", StringComparison.Ordinal) &&
                    Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
                    name.Substring(6, 32) == id.ToString("N");
                Errors.Require(temporary is null && knownName, "REQUEST_RECOVERY_REQUIRED", 4,
                    "Unexplained or multiple preparation artifacts must be preserved for diagnosis.");
                MutationPrivateStorage.ValidatePrivateFile(path);
                Errors.Require(ReadAuthenticated(path, MaxPacket).AsSpan().SequenceEqual(packet),
                    "REQUEST_EVIDENCE_INVALID", 4, "Incomplete or conflicting preparation bytes cannot be replaced.");
                temporary = path;
            }
        }
        return new(slot, packet, temporary);
    }

    internal bool HasRecoverablePreparation(FrozenIntent intent, MutationRegistration registration)
        => FindPreparationRepair(intent, registration) is not null;

    // Only same-request recovery calls this after the service validates the
    // complete request/GUID/artifact inventory under its existing owner. It may
    // finish the unique reserved P, but never establishes A or signs an event.
    internal void RecoverPreparation(FrozenIntent intent, MutationRegistration registration)
    {
        RequireExecutionAllowed(intent.Request);
        var repair = FindPreparationRepair(intent, registration)
            ?? throw new LedgerException("REQUEST_RECOVERY_REQUIRED", 4, "No exact pending preparation can be completed.");
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(repair.Packet)));
        // A complete witness temporary is only pending evidence until its own
        // namespace transition is confirmed, before any dependent local effect.
        checkpoints.Stage(MutationCheckpointKind.Request, intent.Request, expected);
        if (repair.Temporary is null) AllocateRequestSlot(intent.Request, expected);
        var path = Path.Combine(repair.Slot, "intent");
        if (repair.Temporary is not null)
        {
            files.Confirm(repair.Temporary, repair.Packet);
            files.Move(repair.Temporary, path); // Same original bytes; no overwrite.
        }
        else files.Publish(path, repair.Packet);
        Errors.Require(ReadAuthenticated(path, MaxPacket).AsSpan().SequenceEqual(repair.Packet),
            "REQUEST_EVIDENCE_INVALID", 4, "Recovered preparation differs from the reserved exact intent.");
        checkpoints.Commit(MutationCheckpointKind.Request, intent.Request, expected);
        var read = Read(intent.Request);
        Errors.Require(read.PreparationConfirmed && !read.HeadPresent && !read.AcceptanceConfirmed,
            "CHECKPOINT_UNKNOWN", 6, "Preparation recovery did not establish the expected P-only state.");
    }

    internal void Prepare(FrozenIntent intent, MutationRegistration registration)
    {
        RequireExecutionAllowed(intent.Request);
        var slot = Slot(intent.Request);
        Errors.Require(ReadCancellation(intent.Request) is null, "REQUEST_CANCELED", 4,
            "A canceled request cannot be prepared or reinterpreted as new work.");
        var packet = Packet(intent, registration);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(packet)));
        if (Paths.ExistsOrRefuse(slot))
        {
            var existing = ReadPacket(slot, intent.Request);
            Errors.Require(existing.AsSpan().SequenceEqual(packet), "REQUEST_CONFLICT", 4, "The request identity is already bound to different content.");
            RequireInitialCheckpoint(intent.Request, packet);
            var witness = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
            if (witness.Committed is null)
            {
                Errors.Require(witness.Pending == expected, "CHECKPOINT_UNKNOWN", 6, "Preparation is not independently reserved.");
                files.ConfirmNamespace(Path.Combine(slot, "intent"), packet);
                checkpoints.Commit(MutationCheckpointKind.Request, intent.Request, expected);
            }
            _ = Read(intent.Request);
            return;
        }
        var prior = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
        Errors.Require(prior.Committed is null, "CHECKPOINT_ROLLBACK", 4, "Previously committed request storage is absent; it will not be recreated.");
        checkpoints.Stage(MutationCheckpointKind.Request, intent.Request, expected);
        AllocateRequestSlot(intent.Request, expected);
        files.Publish(Path.Combine(slot, "intent"), packet);
        if (!ReadAuthenticated(Path.Combine(slot, "intent"), MaxPacket).AsSpan().SequenceEqual(packet))
            throw new IOException("Prepared intent readback mismatch.");
        checkpoints.Commit(MutationCheckpointKind.Request, intent.Request, expected);
    }
    // Irreversible preparation precedes the separately confirmed acceptance head.
    // On restart only exact authenticated evidence can repair this checkpoint.
    internal sealed class Acceptance
    {
        internal MutationJournal Owner { get; }
        internal Guid Request { get; }
        private readonly byte[] packetDigest;
        internal ReadOnlySpan<byte> PacketDigest => packetDigest;
        internal Acceptance(MutationJournal owner, Guid request, byte[] digest)
            => (Owner, Request, packetDigest) = (owner, request, digest.ToArray());

        // Read-only revalidation at the actual signer/namespace boundary. Holding
        // this object alone never substitutes for current durable custody evidence.
        internal void RequireEvent(InstanceManifest original, string publicationRoot, MutationDatabaseTarget target,
            int position, Guid block, ReadOnlySpan<byte> body, bool compress = false)
            => Owner.RequirePublicationCustody(this, original, publicationRoot, target, position, block, body, compress);
    }
    private void RequirePublicationCustody(Acceptance acceptance, InstanceManifest publisher,
        string publicationRoot, MutationDatabaseTarget target, int position, Guid block, ReadOnlySpan<byte> body, bool compress)
    {
        _ = Slot(acceptance.Request);
        RequireExecutionAllowed(acceptance.Request);
        Errors.Require(ReferenceEquals(acceptance.Owner, this) && publisher == original &&
            confirmations.TryGetValue(acceptance.Request, out var current) &&
            ReferenceEquals(current, acceptance), "ACCEPTANCE_UNESTABLISHED", 4,
            "Publication requires the current original journal's unconsumed acceptance receipt.");
        var read = Read(acceptance.Request);
        Errors.Require(publisher == new InstanceManifest(target.InstanceId, target.Signer,
                new LedgerBinding(target.LedgerId, target.GenesisHash)) &&
            publicationRoot.Equals(target.InstanceRoot, StringComparison.OrdinalIgnoreCase) &&
            read.Registration.Application == target.InstanceId &&
            read.Registration.Principal == "UDDL-DATABASE-KEY-v1" && read.Registration.Epoch > 0 &&
            read.Registration.ImageHash == MutationCallBinding.TargetDigest(target),
            "REQUEST_DESTINATION_MISMATCH", 4,
            "Publication must use the original frozen request's exact database destination and identity.");
        // Receipt sequence counts durable observations, not frozen event positions.
        // A later event may already have an authenticated publication receipt;
        // preserve that subset while checking the missing event's prerequisites.
        var terminalPositions = read.RecordedPublications.Select(x => x.Position).ToHashSet();
        var unsigned = ConfirmedUnsignedTerminals?.Invoke(read.Intent) ?? [];
        _ = new MutationTerminalProgress(read.Intent, read.RecordedPublications, unsigned);
        terminalPositions.UnionWith(unsigned.Select(item => item.Position));
        Errors.Require(read.PreparationConfirmed && read.AcceptanceConfirmed && read.Ahead is null &&
            read.RecordedPublications.Count == read.ConfirmedPublicationCount &&
            position >= 0 && position < read.Intent.Count && !terminalPositions.Contains(position) &&
            Enumerable.Range(0, position).All(terminalPositions.Contains),
            "ACCEPTANCE_UNESTABLISHED", 4,
            "Exact preparation, acceptance, recorded subset and earlier event prerequisites must remain confirmed.");
        var packet = ReadPacket(Slot(acceptance.Request), acceptance.Request);
        Errors.Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(packet), acceptance.PacketDigest),
            "REQUEST_CONFLICT", 4, "Acceptance no longer identifies the original frozen request.");
        var frozen = read.Intent.EventAt(position);
        Errors.Require(frozen.BlockId == block && frozen.Compress == compress && frozen.Body.AsSpan().SequenceEqual(body),
            "REQUEST_CONFLICT", 4, "Publication differs from the exact accepted event identity or bytes.");
    }

    internal Acceptance ConfirmAcceptance(Guid request)
    {
        RequireExecutionAllowed(request);
        _ = Slot(request);
        confirmations.Remove(request);
        var read = Read(request);
        Errors.Require(read.ConfirmedPublicationCount < read.Intent.Count, "REQUEST_COMPLETE", 4,
            "A completely published request cannot receive another publication permit.");
        var slot = Slot(request);
        var packet = ReadPacket(slot, request);
        files.ConfirmNamespace(Path.Combine(slot, "intent"), packet);
        var preparedValue = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(packet)));
        if (checkpoints.Read(MutationCheckpointKind.Request, request).Committed is null) checkpoints.Commit(MutationCheckpointKind.Request, request, preparedValue);
        var head = read.HeadPresent ? ReadAuthenticated(Path.Combine(slot, "head"), HeadSize)
            : Head(request, SHA256.HashData(packet), 0, new byte[32]);
        for (int i = 0; i < read.RecordedPublications.Count; i++)
        {
            var recordPath = Path.Combine(slot, ReceiptName(i));
            files.ConfirmNamespace(recordPath, ReadAuthenticated(recordPath, ReceiptSize));
        }
        if (read.HeadPresent) files.ConfirmNamespace(Path.Combine(slot, "head"), head);
        var headValue = new MutationCheckpointValue((ulong)read.RecordedPublications.Count + 1, Binary.Hex(SHA256.HashData(head)));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
        if (witness.Committed != headValue) checkpoints.Stage(MutationCheckpointKind.Request, request, headValue);
        else checkpoints.ConfirmObserved(MutationCheckpointKind.Request, request);
        // Re-publish the exact head with the supported namespace protocol. Observing
        // an old head or flushing its data is not a current acceptance receipt.
        PublishRequestArtifact(Path.Combine(slot, "head"), head, replace: read.HeadPresent);
        if (!ReadAuthenticated(Path.Combine(slot, "head"), HeadSize).AsSpan().SequenceEqual(head) || !Read(request).HeadPresent)
            throw new IOException("Acceptance confirmation failed.");
        if (witness.Committed != headValue) checkpoints.Commit(MutationCheckpointKind.Request, request, headValue);
        var confirmation = new Acceptance(this, request, SHA256.HashData(packet));
        confirmations.Add(request, confirmation);
        return confirmation;
    }

    // Complete only a receipt already authored by this journal after the publisher
    // returned its durability acknowledgment. A candidate or block's mere presence
    // is insufficient. The service must independently match each asserted receipt
    // to the exact retained original while holding the same context ownership.
    internal void ReconcilePublicationProgress(Guid request, Action<IReadOnlyList<MutationRecordedPublication>> verifyOriginals)
    {
        RequireExecutionAllowed(request);
        ArgumentNullException.ThrowIfNull(verifyOriginals);
        var read = Read(request);
        if (!read.HeadPresent) return;
        if (read.RecordedPublications.Count != 0) verifyOriginals(read.RecordedPublications);
        if (read.Ahead is null) return;
        // Never carry the recorded prefix's inventory into recovery of an ahead receipt.
        verifyOriginals([read.Ahead]);
        var slot = Slot(request);
        var packet = ReadPacket(slot, request);
        var digest = SHA256.HashData(packet);
        var head = ReadAuthenticated(Path.Combine(slot, "head"), HeadSize);
        int sequence = read.RecordedPublications.Count;
        var receiptPath = Path.Combine(slot, ReceiptName(sequence));
        var expected = Receipt(read.Intent, digest, sequence, read.Ahead.Position, read.Ahead.Hash, head.AsSpan(60, 32).ToArray());
        // Read may have authenticated this exact receipt in the one private
        // temporary. Promote it unchanged only after independent original checks.
        if (!Paths.ExistsOrRefuse(MutationPrivateStorage.ConfirmationSourceOrRefuse(receiptPath)))
            PublishRequestArtifact(receiptPath, expected, replace: false, existingOnly: true);
        var receiptBytes = ReadAuthenticated(receiptPath, ReceiptSize);
        Errors.Require(receiptBytes.AsSpan().SequenceEqual(expected), "REQUEST_EVIDENCE_INVALID", 4,
            "The unique unconfirmed receipt changed during recovery.");
        files.ConfirmNamespace(Path.Combine(slot, "intent"), packet);
        for (int i = 0; i <= sequence; i++)
        {
            var path = Path.Combine(slot, ReceiptName(i));
            files.ConfirmNamespace(path, ReadAuthenticated(path, ReceiptSize));
        }
        files.ConfirmNamespace(Path.Combine(slot, "head"), head);
        var nextHead = Head(request, digest, sequence + 1, SHA256.HashData(receiptBytes));
        var value = new MutationCheckpointValue((ulong)sequence + 2, Binary.Hex(SHA256.HashData(nextHead)));
        // Stage verifies the predecessor and an existing pending value; it cannot
        // replace a conflicting witness. No publication or fresh signature occurs.
        checkpoints.Stage(MutationCheckpointKind.Request, request, value);
        PublishRequestArtifact(Path.Combine(slot, "head"), nextHead, replace: true);
        checkpoints.Commit(MutationCheckpointKind.Request, request, value);
        var confirmed = Read(request);
        Errors.Require(confirmed.Ahead is null && confirmed.ConfirmedPublicationCount == sequence + 1,
            "DURABILITY_UNCERTAIN", 6, "Recovered publication progress has not been independently confirmed.");
    }
    // The caller independently verifies signed bytes and qualified publication.
    // These authenticated records retain the resulting service assertions; they
    // never prove absence of unrecorded publications or historical applicability.
    internal MutationJournalRead RecordPublication(Acceptance acceptance, int position, string hash)
    {
        RequireExecutionAllowed(acceptance.Request);
        _ = Slot(acceptance.Request);
        if (!ReferenceEquals(acceptance.Owner, this)) throw new InvalidOperationException("Foreign acceptance receipt.");
        var request = acceptance.Request;
        // A receipt is single-use. Failure at any following boundary cannot revive it
        // by reading an observed head; the owner must confirm acceptance again.
        if (!confirmations.Remove(request, out var current) || !ReferenceEquals(current, acceptance))
            throw new InvalidOperationException("Acceptance confirmation is stale or already consumed.");
        var read = Read(request);
        int sequence = read.RecordedPublications.Count;
        if (!read.HeadPresent || position < 0 || position >= read.Intent.Count ||
            sequence >= read.Intent.Count || read.RecordedPublications.Any(x => x.Position == position))
            throw new InvalidOperationException("Invalid or duplicate event checkpoint.");
        var slot = Slot(request);
        var packet = ReadPacket(slot, request);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(packet), acceptance.PacketDigest))
            throw new InvalidDataException("Acceptance no longer matches the exact request.");
        var head = ReadAuthenticated(Path.Combine(slot, "head"), HeadSize);
        var record = Receipt(read.Intent, acceptance.PacketDigest.ToArray(), sequence, position, hash, head.AsSpan(60, 32).ToArray());
        var path = Path.Combine(slot, ReceiptName(sequence));
        if (read.Ahead is not null)
        {
            if (read.Ahead != new MutationRecordedPublication(position, read.Intent.EventAt(position).BlockId, hash))
                throw new InvalidDataException("Unconfirmed receipt conflicts with independently verified publication.");
            PublishRequestArtifact(path, record, replace: false, existingOnly: true);
        }
        else PublishRequestArtifact(path, record, replace: false);
        var nextHead = Head(request, acceptance.PacketDigest.ToArray(), sequence + 1, SHA256.HashData(record));
        var nextValue = new MutationCheckpointValue((ulong)sequence + 2, Binary.Hex(SHA256.HashData(nextHead)));
        checkpoints.Stage(MutationCheckpointKind.Request, request, nextValue);
        PublishRequestArtifact(Path.Combine(slot, "head"), nextHead, replace: true);
        checkpoints.Commit(MutationCheckpointKind.Request, request, nextValue);
        var confirmed = Read(request);
        if (confirmed.RecordedPublications.Count != sequence + 1 ||
            confirmed.RecordedPublications[sequence] != new MutationRecordedPublication(position, read.Intent.EventAt(position).BlockId, hash) || confirmed.Ahead is not null)
            throw new IOException("Publication checkpoint confirmation failed.");
        return confirmed;
    }
    public void Dispose()
    {
        if (Environment.CurrentManagedThreadId != ownerThread) throw new InvalidOperationException("Dispose request journal on its owner thread.");
        if (disposed) return;
        disposed = true;
        confirmations.Clear();
        CryptographicOperations.ZeroMemory(key);
    }
}
