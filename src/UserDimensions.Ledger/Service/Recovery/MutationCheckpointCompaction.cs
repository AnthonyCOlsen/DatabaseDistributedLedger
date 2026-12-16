using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal sealed partial class MutationCheckpoints
{
    private const string BaseName = "base";
    private const int BaseHeaderBytes = 245;
    private const int ProjectionStateBytes = 42;
    private const int MaxBaseBytes = BaseHeaderBytes + ProjectionStateBytes + MaxRecords * 32;
    private sealed record CompactionCandidate(string Path, byte[] Bytes);
    private sealed record CompactBase(byte[] Bytes, int FirstSequence, int NextSequence,
        MutationCheckpointValue Initial, MutationCheckpointValue? Committed,
        byte[] LastDigest, byte[][] CoveredDigests, MutationCheckpointValue? LastAbandoned);

    private static bool SupportsCompaction(MutationCheckpointKind kind) =>
        kind is MutationCheckpointKind.History or MutationCheckpointKind.ProjectionInstall or MutationCheckpointKind.ProjectionReplay;

    // History and projection install chains advance independently over time.
    // Request and registration lifecycles keep their existing bounds.
    // This is an authenticated witness base, not a publication or acceptance.
    private CompactBase? ReadBase(MutationCheckpointKind kind, Guid id)
    {
        var slot = Slot(kind, id);
        if (!Paths.ExistsOrRefuse(slot)) return null;
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        var path = Path.Combine(slot, BaseName);
        var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(path);
        if (!Paths.ExistsOrRefuse(source)) return null;
        Errors.Require(SupportsCompaction(kind), "CHECKPOINT_INVALID", 4,
            "A compact base is not supported for this checkpoint kind.");
        MutationPrivateStorage.ValidatePrivateFile(source);
        var bytes = Paths.ReadBounded(source, MaxBaseBytes);
        Errors.Require(bytes.Length >= 309 && CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32),
            HMACSHA256.HashData(key, bytes.AsSpan(..^32))), "CHECKPOINT_INVALID", 4,
            "Compact checkpoint authentication failed.");
        using var stream = new MemoryStream(bytes, 0, bytes.Length - 32, false);
        using var reader = new BinaryReader(stream);
        byte[] Read(int count)
        {
            if (count < 0 || count > stream.Length - stream.Position)
                throw new InvalidDataException("Truncated compact checkpoint.");
            return reader.ReadBytes(count);
        }
        bool projection = kind == MutationCheckpointKind.ProjectionInstall;
        if (!Read(8).AsSpan().SequenceEqual(projection ? "UDDLMCB2"u8 : "UDDLMCB1"u8) ||
            !Read(32).AsSpan().SequenceEqual(binding) || reader.ReadByte() != (byte)kind ||
            new Guid(Read(16), true) != id)
            throw new InvalidDataException("Compact checkpoint identity differs.");
        int first = reader.ReadInt32(), next = reader.ReadInt32();
        var initial = new MutationCheckpointValue(reader.ReadUInt64(), Binary.Hex(Read(32)));
        MutationCheckpointValue? committed = new(reader.ReadUInt64(), Binary.Hex(Read(32)));
        MutationCheckpointValue? abandoned = null;
        if (projection)
        {
            bool committedPresent = ReadPresence();
            if (!committedPresent)
            {
                if (committed.Version != 0 || !StrictJson.Hex(committed.Digest, 32).AsSpan().SequenceEqual(new byte[32]))
                    throw new InvalidDataException("Invalid empty compact projection commitment.");
                committed = null;
            }
            bool present = ReadPresence();
            ulong version = reader.ReadUInt64();
            var digest = Read(32);
            if (present && (committed is null ? version == 0 :
                committed.Version < ulong.MaxValue && version == committed.Version + 1))
                abandoned = new(version, Binary.Hex(digest));
            else if (present || version != 0 || !digest.AsSpan().SequenceEqual(new byte[32]))
                throw new InvalidDataException("Invalid compact projection abandonment.");
        }
        var last = Read(32);
        _ = Read(32); // Digest of the preserved previous base, or zero initially.
        int count = reader.ReadInt32();
        if (first < 0 || (first & 1) != 0 || next <= first || (next & 1) != 0 ||
            count is < 2 or > MaxRecords || next - first != count || initial.Version != 0 ||
            (projection ? committed?.Version > (ulong)next / 2 - 1 : committed!.Version != (ulong)next / 2 - 1) ||
            (projection && committed is null && abandoned is null) ||
            (abandoned is not null && abandoned.Version > (ulong)next / 2 - 1) ||
            bytes.Length != BaseHeaderBytes + (projection ? ProjectionStateBytes : 0) + count * 32)
            throw new InvalidDataException("Invalid compact checkpoint range or version.");
        var digests = new byte[count][];
        for (int i = 0; i < count; i++) digests[i] = Read(32);
        if (stream.Position != stream.Length || !last.AsSpan().SequenceEqual(digests[^1]))
            throw new InvalidDataException("Compact checkpoint does not bind its covered tail.");
        return new(bytes, first, next, initial, committed, last, digests, abandoned);

        bool ReadPresence() => reader.ReadByte() switch
        {
            0 => false, 1 => true, _ => throw new InvalidDataException("Invalid compact projection field presence.")
        };
    }

    private byte[] EncodeBase(MutationCheckpointKind kind, Guid id, List<byte[]> records,
        MutationCheckpointValue initial, MutationCheckpointView view, CompactBase? previous)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Binary.Utf8, true))
        {
            bool projection = kind == MutationCheckpointKind.ProjectionInstall;
            writer.Write(projection ? "UDDLMCB2"u8 : "UDDLMCB1"u8);
            writer.Write(binding); writer.Write((byte)kind); writer.Write(Binary.GuidBytes(id));
            writer.Write(BinaryPrimitives.ReadInt32LittleEndian(records[0].AsSpan(57)));
            writer.Write(checked(BinaryPrimitives.ReadInt32LittleEndian(records[^1].AsSpan(57)) + 1));
            writer.Write(initial.Version); writer.Write(StrictJson.Hex(initial.Digest, 32));
            writer.Write(view.Committed?.Version ?? 0);
            writer.Write(view.Committed is { } committed ? StrictJson.Hex(committed.Digest, 32) : new byte[32]);
            if (projection)
            {
                writer.Write((byte)(view.Committed is null ? 0 : 1));
                writer.Write((byte)(view.LastAbandoned is null ? 0 : 1));
                writer.Write(view.LastAbandoned?.Version ?? 0);
                writer.Write(view.LastAbandoned is { } abandoned ? StrictJson.Hex(abandoned.Digest, 32) : new byte[32]);
            }
            writer.Write(SHA256.HashData(records[^1]));
            writer.Write(previous is null ? new byte[32] : SHA256.HashData(previous.Bytes));
            writer.Write(records.Count);
            foreach (var record in records) writer.Write(SHA256.HashData(record));
        }
        var body = stream.ToArray();
        return [.. body, .. HMACSHA256.HashData(key, body)];
    }

    private static bool CheckpointSequence(string name, out int sequence)
    {
        sequence = -1;
        return name.EndsWith(".checkpoint", StringComparison.Ordinal) &&
            int.TryParse(name.AsSpan(0, name.Length - 11), NumberStyles.None,
                CultureInfo.InvariantCulture, out sequence) && sequence >= 0 && Name(sequence) == name;
    }

    // A compact base retains the exact covered digests, so interrupted moves
    // can be resumed without treating an unexplained file as old or disposable.
    // Retired records are preserved outside the active scan, never consulted to
    // recreate a missing current base or claim a later committed transition.
    private void RetireCovered(MutationCheckpointKind kind, Guid id, CompactBase compact)
    {
        var slot = Slot(kind, id);
        files.ConfirmNamespace(Path.Combine(slot, BaseName), compact.Bytes);
        var archive = Path.Combine(slot, "retired");
        files.Directory(archive);
        MutationPrivateStorage.ValidatePrivateRoot(archive);
        archive = Path.Combine(archive, compact.NextSequence.ToString("D10", CultureInfo.InvariantCulture));
        files.Directory(archive);
        MutationPrivateStorage.ValidatePrivateRoot(archive);
        for (int i = compact.FirstSequence; i < compact.NextSequence; i++)
        {
            var path = Path.Combine(slot, Name(i));
            var destination = Path.Combine(archive, Name(i));
            var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(path);
            if (!Paths.ExistsOrRefuse(source))
            {
                // Absence alone never proves that retirement completed.
                MutationPrivateStorage.ValidatePrivateFile(destination);
                var retained = Paths.ReadBounded(destination, RecordSize);
                Errors.Require(retained.Length == RecordSize && SHA256.HashData(retained).AsSpan()
                    .SequenceEqual(compact.CoveredDigests[i - compact.FirstSequence]),
                    "CHECKPOINT_INVALID", 4, "Retired checkpoint evidence is missing or differs.");
                continue;
            }
            MutationPrivateStorage.ValidatePrivateFile(source);
            var bytes = Paths.ReadBounded(source, RecordSize);
            Errors.Require(bytes.Length == RecordSize && SHA256.HashData(bytes).AsSpan()
                .SequenceEqual(compact.CoveredDigests[i - compact.FirstSequence]),
                "CHECKPOINT_INVALID", 4, "Covered checkpoint bytes differ; preserve them.");
            Errors.Require(!Paths.ExistsOrRefuse(destination),
                "CHECKPOINT_CONFLICT", 4, "Both active and retired evidence exist; preserve both.");
            files.ConfirmNamespace(path, bytes);
            files.Move(path, destination);
            MutationPrivateStorage.ValidatePrivateFile(destination);
            Errors.Require(Paths.ReadBounded(destination, RecordSize).AsSpan().SequenceEqual(bytes),
                "CHECKPOINT_UNKNOWN", 6, "Retired checkpoint readback differs.");
        }
    }


    // Preserve exact preceding evidence before replacing the active compact
    // name. A complete interrupted archive copy can finish; torn or conflicting
    // candidates remain untouched. Archived files never reconstruct a lost head.
    private void PreservePreviousBase(MutationCheckpointKind kind, Guid id, CompactBase previous)
    {
        var archive = Path.Combine(Slot(kind, id), "retired");
        files.Directory(archive);
        MutationPrivateStorage.ValidatePrivateRoot(archive);
        var path = Path.Combine(archive, "base-" + Binary.Hex(SHA256.HashData(previous.Bytes)));
        var source = MutationPrivateStorage.ConfirmationSourceOrRefuse(path);
        if (Paths.ExistsOrRefuse(source))
        {
            MutationPrivateStorage.ValidatePrivateFile(source);
            Errors.Require(Paths.ReadBounded(source, MaxBaseBytes).AsSpan().SequenceEqual(previous.Bytes),
                "CHECKPOINT_CONFLICT", 4, "Retained compact base differs.");
        }
        else
        {
            string? temporary = null;
            int count = 0;
            foreach (var candidate in Directory.EnumerateFileSystemEntries(archive))
            {
                Errors.Require(++count <= 65536, "RESOURCE_LIMIT", 5,
                    "Checkpoint archive inventory exceeds the bounded recovery scan.");
                if (!IsPublishTemporary(Path.GetFileName(candidate))) continue;
                MutationPrivateStorage.ValidatePrivateFile(candidate);
                Errors.Require(temporary is null &&
                    Paths.ReadBounded(candidate, MaxBaseBytes).AsSpan().SequenceEqual(previous.Bytes),
                    "CHECKPOINT_CONFLICT", 4, "Preserved-base temporary is ambiguous, incomplete or different.");
                temporary = candidate;
            }
            if (temporary is null) files.Publish(path, previous.Bytes);
            else
            {
                files.Confirm(temporary, previous.Bytes);
                files.Move(temporary, path); // Exact original bytes, no overwrite.
            }
        }
        files.ConfirmNamespace(path, previous.Bytes);
        MutationPrivateStorage.ValidatePrivateFile(path);
        Errors.Require(Paths.ReadBounded(path, MaxBaseBytes).AsSpan().SequenceEqual(previous.Bytes),
            "CHECKPOINT_UNKNOWN", 6, "Preserved compact base failed exact readback.");
    }

    // This is an owned recovery action, never a read-side promotion. Compaction
    // changes representation only: it cannot advance the logical history head.
    private void CompleteCompactionCandidate(MutationCheckpointKind kind, Guid id)
    {
        if (!SupportsCompaction(kind)) return;
        var (view, records) = ReadCore(kind, id, out var candidate);
        if (candidate is null) return;
        var previous = ReadBase(kind, id);
        if (previous is not null)
        {
            RetireCovered(kind, id, previous);
            PreservePreviousBase(kind, id, previous);
        }
        ConfirmRecords(kind, id, records);
        var path = Path.Combine(Slot(kind, id), BaseName);
        files.Confirm(candidate.Path, candidate.Bytes);
        // Only the authenticated compact-base name is replaceable. No immutable
        // checkpoint record, frozen payload or signed original is replaced.
        files.Move(candidate.Path, path, previous is not null);
        files.ConfirmNamespace(path, candidate.Bytes);
        var compact = ReadBase(kind, id) ?? throw new InvalidDataException("Recovered compact base is absent.");
        Errors.Require(compact.Bytes.AsSpan().SequenceEqual(candidate.Bytes),
            "CHECKPOINT_UNKNOWN", 6, "Recovered compact base failed exact readback.");
        var check = ReadCore(kind, id, out var remaining);
        Errors.Require(remaining is null && check.View == view && check.Records.Count == 0,
            "CHECKPOINT_UNKNOWN", 6, "Compaction recovery changed the authenticated history view.");
        RetireCovered(kind, id, compact);
    }

    private void EnsureCapacity(MutationCheckpointKind kind, Guid id, int transitions)
    {
        if (transitions < 1) throw new ArgumentOutOfRangeException(nameof(transitions));
        CompleteCompactionCandidate(kind, id);
        var (view, records) = ReadCore(kind, id);
        long needed = 2L * transitions - (view.Pending is null ? 0 : 1);
        if (records.Count + needed <= MaxRecords) return;
        Errors.Require(SupportsCompaction(kind) && view.Pending is null &&
            (view.Committed is not null || view.LastAbandoned is not null) && records.Count >= 2 && needed <= MaxRecords,
            "RESOURCE_LIMIT", 5, "Checkpoint capacity must preserve existing obligations and authority processing.");
        var previous = ReadBase(kind, id);
        if (previous is not null) RetireCovered(kind, id, previous);
        ConfirmRecords(kind, id, records);
        var initial = ReadInitial(kind, id) ??
            throw new InvalidDataException("Initial checkpoint binding is absent.");
        var bytes = EncodeBase(kind, id, records, initial, view, previous);
        var slot = Slot(kind, id);
        if (previous is not null) PreservePreviousBase(kind, id, previous);
        files.Publish(Path.Combine(slot, BaseName), bytes, previous is not null);
        var compact = ReadBase(kind, id) ?? throw new InvalidDataException("Compact base is absent.");
        Errors.Require(compact.Bytes.AsSpan().SequenceEqual(bytes), "CHECKPOINT_UNKNOWN", 6,
            "Compact checkpoint readback differs.");
        files.ConfirmNamespace(Path.Combine(slot, BaseName), bytes);
        var check = ReadCore(kind, id);
        Errors.Require(check.View == view && check.Records.Count == 0, "CHECKPOINT_UNKNOWN", 6,
            "Compact recovery changed the committed checkpoint.");
        RetireCovered(kind, id, compact);
    }
}
