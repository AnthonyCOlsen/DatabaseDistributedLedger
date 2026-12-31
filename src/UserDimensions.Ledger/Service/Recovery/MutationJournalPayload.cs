using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal
{
    private const string PackedIntentName = "packed-intent";
    private const int PackedHeader = 64, MaxPackedIntent = MaxPacket + 65536;

    // Private storage encoding only. The decoded result is the ORIGINAL complete
    // authenticated packet, including exact frozen bytes. No SQL/event re-encoding,
    // new lifecycle transition, signed-wire change or credential change occurs.
    private byte[] PackIntent(Guid request, byte[] packet)
    {
        var compressed = new byte[BrotliEncoder.GetMaxCompressedLength(packet.Length)];
        Errors.Require(BrotliEncoder.TryCompress(packet, compressed, out int count, quality: 4, window: 22),
            "REQUEST_COMPACTION_FAILED", 6, "Exact request payload could not be packed.");
        Errors.Require(count <= MaxPackedIntent - PackedHeader - 32, "RESOURCE_LIMIT", 5,
            "Packed request would exceed the bounded private envelope; preserve the original.");
        var body = new byte[PackedHeader + count];
        "UDDLMPK1"u8.CopyTo(body);
        request.TryWriteBytes(body.AsSpan(8, 16), true, out _);
        SHA256.HashData(packet).CopyTo(body, 24);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(56), packet.Length);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(60), count);
        compressed.AsSpan(0, count).CopyTo(body.AsSpan(PackedHeader));
        return Authenticate(body);
    }

    private byte[] UnpackIntent(string source, Guid request)
    {
        var packed = ReadAuthenticated(source, MaxPackedIntent);
        Errors.Require(packed.Length >= PackedHeader + 33 &&
            packed.AsSpan(0, 8).SequenceEqual("UDDLMPK1"u8) &&
            new Guid(packed.AsSpan(8, 16), true) == request,
            "REQUEST_EVIDENCE_INVALID", 4, "Invalid packed-request framing or identity.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(packed.AsSpan(56));
        int count = BinaryPrimitives.ReadInt32LittleEndian(packed.AsSpan(60));
        Errors.Require(length is >= 40 and <= MaxPacket && count > 0 &&
            count == packed.Length - PackedHeader - 32,
            "REQUEST_EVIDENCE_INVALID", 4, "Invalid packed-request allocation or compressed length.");
        var packet = new byte[length];
        var decoder = new BrotliDecoder();
        try
        {
            var result = decoder.Decompress(packed.AsSpan(PackedHeader, count), packet, out int consumed, out int written);
            Errors.Require(result == OperationStatus.Done && consumed == count && written == length,
                "REQUEST_EVIDENCE_INVALID", 4, "Incomplete, excessive or trailing compressed request data.");
        }
        finally { decoder.Dispose(); }
        Errors.Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(packet), packed.AsSpan(24, 32)) &&
            CryptographicOperations.FixedTimeEquals(packet.AsSpan(^32), HMACSHA256.HashData(key, packet.AsSpan(..^32))),
            "REQUEST_EVIDENCE_INVALID", 4, "Packed payload does not restore the exact authenticated original packet.");
        RequireInitialCheckpoint(request, packet);
        return packet;
    }

    // Select payload artifacts from one bounded inventory. Existence helpers
    // cannot distinguish an absent copy from inaccessible namespace evidence.
    // Progress bytes are deliberately not read here: original-intent ownership
    // does not acquire another request's progress/acceptance observation.
    private static (string? Original, string? Packed) PacketSources(string slot)
    {
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        string? original = null, packed = null;
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(++count <= FrozenIntent.MaxEvents + 5, "REQUEST_EVIDENCE_INVALID", 4,
                "Request payload inventory exceeds its bound.");
            var name = Path.GetFileName(path);
            if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            if (name is not ("intent" or PackedIntentName)) continue;
            MutationPrivateStorage.ValidatePrivateFile(path);
            if (name == "intent")
            {
                Errors.Require(original is null, "REQUEST_EVIDENCE_INVALID", 4,
                    "Original payload has conflicting namespace evidence; preserve both.");
                original = path;
            }
            else
            {
                Errors.Require(packed is null, "REQUEST_EVIDENCE_INVALID", 4,
                    "Packed payload has conflicting namespace evidence; preserve both.");
                packed = path;
            }
        }
        return (original, packed);
    }

    private byte[] ReadPacket(string slot, Guid request)
    {
        var sources = PacketSources(slot);
        if (sources.Packed is null)
        {
            Errors.Require(sources.Original is not null, "REQUEST_RECOVERY_REQUIRED", 4,
                "Original request payload is missing; no replacement or zero outcome is implied.");
            return ReadAuthenticated(sources.Original!, MaxPacket);
        }
        var packet = UnpackIntent(sources.Packed, request);
        if (sources.Original is not null)
            Errors.Require(ReadAuthenticated(sources.Original, MaxPacket).AsSpan().SequenceEqual(packet),
                "REQUEST_EVIDENCE_INVALID", 4, "Original and packed request payloads conflict; preserve both.");
        return packet;
    }

    private static bool HasPackedPrefix(string path)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Span<byte> prefix = stackalloc byte[8];
        input.ReadExactly(prefix);
        return prefix.SequenceEqual("UDDLMPK1"u8);
    }

    // Abandonment retains all original progress records and publication receipts.
    // Only the redundant uncompressed F copy is retired, using the same exact-byte
    // envelope as completed requests. No completed-publication base is fabricated.
    internal bool CompactAbandoned(Guid request, Action<IReadOnlyList<MutationRecordedPublication>> verifyOriginals)
    {
        ArgumentNullException.ThrowIfNull(verifyOriginals);
        var disposition = ReadResetAbandonment(request);
        Errors.Require(disposition?.Confirmed == true, "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Payload packing requires independently confirmed execution abandonment.");
        var stored = Read(request);
        if (stored.RecordedPublications.Count > 0) verifyOriginals(stored.RecordedPublications);
        if (stored.PayloadRetired) return false;
        RetirePlaintextPacket(request, disposition!.PacketDigest);
        return true;
    }

    private void RequirePayloadRetirement(Guid request, string? abandonmentDigest)
    {
        if (abandonmentDigest is not null)
        {
            var disposition = ReadResetAbandonment(request);
            Errors.Require(disposition?.Confirmed == true && disposition.PacketDigest == abandonmentDigest,
                "RESET_ABANDONMENT_UNRESOLVED", 4, "Original execution disposition changed before payload retirement.");
            return;
        }
        var stored = Read(request);
        Errors.Require(stored.CompletionRetired && stored.AcceptanceConfirmed &&
            stored.ConfirmedPublicationCount == stored.Intent.Count && stored.Ahead is null,
            "REQUEST_NOT_COMPLETE", 4, "Payload retirement requires the complete independently witnessed terminal base.");
    }

    // Only under the service owner after either full publication retirement or
    // exact confirmed abandonment, with every retained publication checked.
    // A temporary cannot substitute for a missing original/canonical packed F.
    private void RetirePlaintextPacket(Guid request, string? abandonmentDigest = null)
    {
        RequirePayloadRetirement(request, abandonmentDigest);
        var slot = Slot(request);
        var packet = ReadPacket(slot, request);
        var path = Path.Combine(slot, PackedIntentName);
        var existing = PacketSources(slot).Packed;
        string? temporary = null;
        foreach (var candidate in Directory.EnumerateFileSystemEntries(slot))
        {
            if (!IsPublishTemporary(Path.GetFileName(candidate))) continue;
            Errors.Require(temporary is null && HasPackedPrefix(candidate), "REQUEST_RECOVERY_REQUIRED", 4,
                "Unexpected or multiple payload-compaction temporaries.");
            temporary = candidate;
        }
        if (existing is not null)
        {
            Errors.Require(temporary is null && UnpackIntent(existing, request).AsSpan().SequenceEqual(packet),
                "REQUEST_EVIDENCE_INVALID", 4, "Packed request publication conflicts with its original.");
        }
        else if (temporary is not null)
        {
            Errors.Require(UnpackIntent(temporary, request).AsSpan().SequenceEqual(packet),
                "REQUEST_EVIDENCE_INVALID", 4, "Interrupted packing differs from the exact retained original.");
            var candidate = ReadAuthenticated(temporary, MaxPackedIntent);
            files.Confirm(temporary, candidate);
            files.Move(temporary, path);
        }
        else files.Publish(path, PackIntent(request, packet));

        // An interrupted namespace confirmation may leave only .confirm-<name>.
        // Authenticate that preserved source before restoring the final name.
        var published = PacketSources(slot).Packed;
        Errors.Require(published is not null, "DURABILITY_UNCERTAIN", 6,
            "Packed payload publication is unavailable; preserve original evidence.");
        var bytes = ReadAuthenticated(published!, MaxPackedIntent);
        files.ConfirmNamespace(path, bytes);
        Errors.Require(UnpackIntent(path, request).AsSpan().SequenceEqual(packet),
            "DURABILITY_UNCERTAIN", 6, "Packed publication differs from the exact original request.");
        RequirePayloadRetirement(request, abandonmentDigest);

        // The independent terminal fence and recoverable packed payload are already
        // durable. Deleting this redundant local copy is idempotent housekeeping;
        // it is NOT a claim of durable erasure from media, snapshots or backups.
        // A failed/lost delete may leave the original, which restart compares again.
        var original = PacketSources(slot).Original;
        if (original is not null)
        {
            MutationPrivateStorage.ValidatePrivateFile(original);
            Errors.Require(ReadAuthenticated(original, MaxPacket).AsSpan().SequenceEqual(packet),
                "REQUEST_EVIDENCE_INVALID", 4, "Original payload changed before retirement.");
            files.Checkpoint("before-request-payload-retirement");
            File.Delete(original);
            files.Checkpoint("after-request-payload-retirement");
        }
        Errors.Require(Read(request).PayloadRetired, "REQUEST_RETIREMENT_UNCERTAIN", 6,
            "Redundant payload removal is not currently established; preserve the original request.");
    }
}
