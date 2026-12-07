using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal
{
    private const string CompletionName = "completed", RetiredPrefix = "retired-";
    private const int CompletionHeader = 92, CompletionEntry = 84;
    private const int MaxCompletion = CompletionHeader + FrozenIntent.MaxEvents * CompletionEntry + 32;

    private sealed record CompletionView(string Source, byte[] Bytes, bool Temporary,
        IReadOnlyList<MutationRecordedPublication> Publications, Dictionary<string, byte[]> Covered,
        bool RetirementComplete, bool PayloadRetired);

    // A terminal base summarizes an ALREADY independently committed complete head.
    // It is not another acceptance/publication transition. Reconstructing that
    // exact head binds every sequence, position, GUID, hash and predecessor to the
    // existing independent witness; authenticated content alone is insufficient.
    private byte[] Completion(FrozenIntent intent, byte[] digest,
        IReadOnlyList<MutationRecordedPublication> publications)
    {
        Errors.Require(publications.Count == intent.Count, "REQUEST_NOT_COMPLETE", 4,
            "Only a complete publication record set can be compacted.");
        var body = new byte[CompletionHeader + publications.Count * CompletionEntry];
        "UDDLMTC1"u8.CopyTo(body);
        intent.Request.TryWriteBytes(body.AsSpan(8, 16), true, out _);
        digest.CopyTo(body, 24);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(56), publications.Count);
        var previous = new byte[32];
        var positions = new HashSet<int>();
        for (int sequence = 0; sequence < publications.Count; sequence++)
        {
            var publication = publications[sequence];
            Errors.Require(publication.Position >= 0 && publication.Position < intent.Count &&
                positions.Add(publication.Position) &&
                intent.EventAt(publication.Position).BlockId == publication.Block,
                "REQUEST_EVIDENCE_INVALID", 4, "Terminal evidence has a duplicate or mismatched event.");
            int offset = CompletionHeader + sequence * CompletionEntry;
            BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(offset), publication.Position);
            publication.Block.TryWriteBytes(body.AsSpan(offset + 4, 16), true, out _);
            StrictJson.Hex(publication.Hash, 64).CopyTo(body, offset + 20);
            previous = SHA256.HashData(Receipt(intent, digest, sequence, publication.Position, publication.Hash, previous));
        }
        SHA256.HashData(Head(intent.Request, digest, publications.Count, previous)).CopyTo(body, 60);
        return Authenticate(body);
    }

    private CompletionView? ReadCompletion(string slot, FrozenIntent intent, byte[] digest, bool verifyRetired = false)
    {
        string final = Path.Combine(slot, CompletionName);
        string source = MutationServiceStorage.ConfirmationSourceOrRefuse(final);
        bool present = MutationServiceStorage.ExistsOrRefuse(source);
        string? temporary = null;
        var paths = new List<string>();
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(paths.Count < intent.Count + 5, "REQUEST_EVIDENCE_INVALID", 4,
                "Completed-request artifact inventory exceeds its bound.");
            MutationServiceStorage.ValidatePrivateFile(path);
            paths.Add(path);
            if (IsPublishTemporary(Path.GetFileName(path)))
            {
                Errors.Require(temporary is null, "REQUEST_RECOVERY_REQUIRED", 4,
                    "Multiple interrupted request artifacts remain unexplained.");
                temporary = path;
            }
        }
        if (!present)
        {
            if (temporary is null) return null;
            // Dispatch only. The full bounded authenticated parser below decides
            // whether this is the unique exact terminal compaction candidate.
            using var input = new FileStream(temporary, FileMode.Open, FileAccess.Read, FileShare.Read);
            Span<byte> magic = stackalloc byte[8];
            input.ReadExactly(magic);
            if (!magic.SequenceEqual("UDDLMTC1"u8)) return null;
            source = temporary;
        }
        else Errors.Require(temporary is null || HasPackedPrefix(temporary), "REQUEST_RECOVERY_REQUIRED", 4,
            "A completed base cannot hide an unrelated unresolved temporary.");

        bool isTemporary = !present;
        var bytes = ReadAuthenticated(source, MaxCompletion);
        Errors.Require(bytes.Length == CompletionHeader + intent.Count * CompletionEntry + 32 &&
            bytes.AsSpan(0, 8).SequenceEqual("UDDLMTC1"u8) &&
            new Guid(bytes.AsSpan(8, 16), true) == intent.Request &&
            bytes.AsSpan(24, 32).SequenceEqual(digest) &&
            BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(56)) == intent.Count,
            "REQUEST_EVIDENCE_INVALID", 4, "Completed base differs from the exact original request.");
        var publications = new List<MutationRecordedPublication>(intent.Count);
        var covered = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var previous = new byte[32];
        for (int sequence = 0; sequence < intent.Count; sequence++)
        {
            int offset = CompletionHeader + sequence * CompletionEntry;
            int position = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(offset));
            Errors.Require(position >= 0 && position < intent.Count, "REQUEST_EVIDENCE_INVALID", 4,
                "Invalid completed event position.");
            var publication = new MutationRecordedPublication(position,
                new Guid(bytes.AsSpan(offset + 4, 16), true), Binary.Hex(bytes.AsSpan(offset + 20, 64)));
            publications.Add(publication);
            var receipt = Receipt(intent, digest, sequence, position, publication.Hash, previous);
            covered.Add(ReceiptName(sequence), receipt);
            previous = SHA256.HashData(receipt);
        }
        // Canonical re-encoding also rejects duplicate positions and changed GUIDs.
        Errors.Require(bytes.AsSpan().SequenceEqual(Completion(intent, digest, publications)),
            "REQUEST_EVIDENCE_INVALID", 4, "Completed base is not the exact bounded publication summary.");
        var head = Head(intent.Request, digest, intent.Count, previous);
        covered.Add("head", head);
        var expected = new MutationCheckpointValue((ulong)intent.Count + 1, Binary.Hex(SHA256.HashData(head)));
        var witness = checkpoints.Read(MutationCheckpointKind.Request, intent.Request);
        Errors.Require(witness.Committed == expected && witness.Pending is null,
            "CHECKPOINT_ROLLBACK", 4, "Completed base lacks its exact independently committed final head.");

        bool retirementComplete = !isTemporary && source == final;
        bool sawIntent = false, sawCompletion = false, sawPacked = false, packedFinal = false, packedCanonical = false;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in paths)
        {
            if (path == source) { sawCompletion = true; continue; }
            string name = Path.GetFileName(path);
            bool confirmation = name.StartsWith(".confirm-", StringComparison.Ordinal);
            if (confirmation) name = name[9..];
            if (name == "intent")
            {
                Errors.Require(!sawIntent, "REQUEST_EVIDENCE_INVALID", 4, "Conflicting original intent namespace.");
                sawIntent = true;
                continue; // Read() already authenticated this exact packet and P binding.
            }
            if (name == PackedIntentName || (!isTemporary && path == temporary))
            {
                Errors.Require(!isTemporary && !sawPacked, "REQUEST_EVIDENCE_INVALID", 4,
                    "Payload packing cannot precede the terminal base or have conflicting publications.");
                var packet = UnpackIntent(path, intent.Request);
                Errors.Require(SHA256.HashData(packet).AsSpan().SequenceEqual(digest),
                    "REQUEST_EVIDENCE_INVALID", 4, "Packed payload differs from the completed original request.");
                sawPacked = true;
                packedFinal = path != temporary;
                packedCanonical = packedFinal && !confirmation;
                continue;
            }
            bool retired = name.StartsWith(RetiredPrefix, StringComparison.Ordinal);
            if (retired) name = name[RetiredPrefix.Length..];
            Errors.Require(covered.TryGetValue(name, out var exact) && seen.Add(name) &&
                (!isTemporary || !retired), "REQUEST_RECOVERY_REQUIRED", 4,
                "Unexplained, duplicate or prematurely retired completed-request artifact.");
            retirementComplete &= retired && !confirmation;
            // Retired artifacts are not current authority or a fallback for a
            // missing base. Their bounded names remain accounted; retirement
            // itself verifies every exact byte, including after interruption.
            if (!retired || verifyRetired)
                Errors.Require(Paths.ReadBounded(path, exact!.Length).AsSpan().SequenceEqual(exact),
                    "REQUEST_EVIDENCE_INVALID", 4, "Covered request artifact differs; preserve it for diagnosis.");
        }
        Errors.Require((sawIntent || packedFinal) && sawCompletion && seen.Count == covered.Count,
            "REQUEST_EVIDENCE_INVALID", 4, "Completed-request artifact accounting is incomplete.");
        return new(source, bytes, isTemporary, publications.AsReadOnly(), covered, retirementComplete,
            packedCanonical && !sawIntent);
    }

    // Background bookkeeping only. Caller-visible publication does not wait for
    // compaction, and a failure here cannot turn a published request into new work.
    // Exact payloads (optionally packed), original P, business/GUID ownership,
    // diagnostics and covered artifacts remain. This is not expiry/secure erasure.
    internal bool CompactCompleted(Guid request, Action<MutationRecordedPublication> verifyOriginal)
    {
        ArgumentNullException.ThrowIfNull(verifyOriginal);
        var read = Read(request);
        Errors.Require(read.PreparationConfirmed && read.AcceptanceConfirmed && read.Ahead is null &&
            read.ConfirmedPublicationCount == read.Intent.Count,
            "REQUEST_NOT_COMPLETE", 4, "Unresolved publication/custody cannot be compacted.");
        if (read.CompletionRetired && read.PayloadRetired) return false;
        foreach (var publication in read.RecordedPublications) verifyOriginal(publication);
        if (read.CompletionRetired)
        {
            RetirePlaintextPacket(request);
            return true;
        }
        var slot = Slot(request);
        var packet = ReadPacket(slot, request);
        RequireInitialCheckpoint(request, packet);
        var digest = SHA256.HashData(packet);
        var exact = Completion(read.Intent, digest, read.RecordedPublications);
        var existing = ReadCompletion(slot, read.Intent, digest, verifyRetired: true);
        var path = Path.Combine(slot, CompletionName);
        confirmations.Remove(request);
        if (existing is { Temporary: true })
        {
            Errors.Require(existing.Bytes.AsSpan().SequenceEqual(exact), "REQUEST_EVIDENCE_INVALID", 4,
                "Interrupted compaction differs from the existing complete request.");
            files.Confirm(existing.Source, exact);
            files.Move(existing.Source, path);
        }
        else if (existing is null) files.Publish(path, exact);
        else Errors.Require(existing.Bytes.AsSpan().SequenceEqual(exact), "REQUEST_EVIDENCE_INVALID", 4,
            "Completed base changed; it cannot be replaced.");

        files.ConfirmNamespace(path, exact);
        var promoted = ReadCompletion(slot, read.Intent, digest, verifyRetired: true);
        Errors.Require(promoted is { Temporary: false }, "DURABILITY_UNCERTAIN", 6,
            "Terminal base has not survived exact recovery validation.");
        // No extra directories or anonymous allocation markers are necessary.
        // Each no-overwrite, write-through rename has a deterministic destination.
        foreach (var pair in promoted!.Covered)
        {
            var active = Path.Combine(slot, pair.Key);
            var retired = Path.Combine(slot, RetiredPrefix + pair.Key);
            var activeSource = MutationServiceStorage.ConfirmationSourceOrRefuse(active);
            var retiredSource = MutationServiceStorage.ConfirmationSourceOrRefuse(retired);
            bool hasActive = MutationServiceStorage.ExistsOrRefuse(activeSource), hasRetired = MutationServiceStorage.ExistsOrRefuse(retiredSource);
            Errors.Require(hasActive != hasRetired, "REQUEST_RECOVERY_REQUIRED", 4,
                "Covered artifact has missing or conflicting retirement evidence.");
            if (hasActive)
            {
                files.ConfirmNamespace(active, pair.Value);
                files.Move(active, retired);
            }
            else files.ConfirmNamespace(retired, pair.Value);
            MutationServiceStorage.ValidatePrivateFile(retired);
            Errors.Require(Paths.ReadBounded(retired, pair.Value.Length).AsSpan().SequenceEqual(pair.Value),
                "DURABILITY_UNCERTAIN", 6, "Retired request artifact failed exact readback.");
        }
        Errors.Require(Read(request).CompletionRetired, "DURABILITY_UNCERTAIN", 6,
            "Completed request retirement is not yet established.");
        RetirePlaintextPacket(request);
        return true;
    }
}
