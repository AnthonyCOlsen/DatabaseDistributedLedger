using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Terminal execution disposition, not terminal zero or all-events-published
// success. Retain every frozen byte, signed original, receipt and execution fence.
internal sealed record MutationResetAbandonmentRead(bool Confirmed, int PreservedPublications,
    int AbandonedExecutions, string PacketDigest);

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal
{
    private const int AbandonmentHeaderSize = 136, AbandonmentReceiptSize = 84;
    private const int MaxAbandonmentBytes = AbandonmentHeaderSize +
        FrozenIntent.MaxEvents * AbandonmentReceiptSize + 32;
    private sealed record AbandonmentPacket(string Source, byte[] Bytes, MutationResetAbandonmentRead Value);

    private string AbandonmentSlot(Guid request)
    {
        _ = Slot(request);
        return Path.Combine(Path.GetDirectoryName(root)!, "reset-abandonments", request.ToString("N"));
    }

    private byte[] AbandonmentBytes(Guid request, ResetFencePacket fence,
        out int published, out int abandoned)
    {
        Errors.Require(fence.Value.Confirmed, "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Execution abandonment requires its original confirmed execution fence.");
        var stored = Read(request);
        var head = checkpoints.Read(MutationCheckpointKind.Request, request);
        Errors.Require(stored.PreparationConfirmed && stored.Ahead is null &&
            (!stored.HeadPresent || stored.AcceptanceConfirmed) &&
            head.Committed is not null && head.Pending is null &&
            stored.ConfirmedPublicationCount == stored.RecordedPublications.Count &&
            stored.ConfirmedPublicationCount < stored.Intent.Count,
            "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Preserve the exact settled publication subset; completed or uncertain work cannot be reinterpreted.");
        published = stored.ConfirmedPublicationCount;
        abandoned = stored.Intent.Count - published;
        var body = new byte[AbandonmentHeaderSize + published * AbandonmentReceiptSize];
        "UDDLMRA1"u8.CopyTo(body);
        SHA256.HashData(original.Encode()).CopyTo(body, 8);
        request.TryWriteBytes(body.AsSpan(40, 16), true, out _);
        SHA256.HashData(fence.Bytes).CopyTo(body, 56); // also binds F, destination and reset mapping
        BinaryPrimitives.WriteUInt64LittleEndian(body.AsSpan(88), head.Committed!.Version);
        StrictJson.Hex(head.Committed.Digest, 32).CopyTo(body, 96);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(128), published);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(132), stored.Intent.Count);
        int offset = AbandonmentHeaderSize;
        foreach (var receipt in stored.RecordedPublications)
        {
            BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(offset), receipt.Position);
            receipt.Block.TryWriteBytes(body.AsSpan(offset + 4, 16), true, out _);
            StrictJson.Hex(receipt.Hash, 64).CopyTo(body, offset + 20);
            offset += AbandonmentReceiptSize;
        }
        return Authenticate(body);
    }

    private AbandonmentPacket? ReadResetAbandonmentPacket(Guid request)
    {
        var slot = AbandonmentSlot(request);
        var witness = checkpoints.ReadResetAbandonment(request);
        Paths.Safe(slot);
        if (!Paths.ExistsOrRefuse(Path.GetDirectoryName(slot)!) ||
            !Paths.ExistsOrRefuse(slot))
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "RESET_ABANDONMENT_UNRESOLVED", 4,
                "Known or pending abandonment is missing; retain its original request and fence.");
            return null;
        }
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        string? source = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(source is null, "RESET_ABANDONMENT_UNRESOLVED", 4,
                "Multiple abandonment artifacts require exact reconciliation.");
            MutationPrivateStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "abandoned" or ".confirm-abandoned" || IsPublishTemporary(name),
                "RESET_ABANDONMENT_UNRESOLVED", 4, "Unexplained abandonment artifact.");
            source = path;
        }
        Errors.Require(source is not null, "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Empty abandonment storage is not proof of an unretired request.");
        var fence = ReadResetFencePacket(request);
        Errors.Require(fence is not null, "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Abandonment lost its exact original execution fence.");
        var expectedBytes = AbandonmentBytes(request, fence!, out var published, out var abandoned);
        var bytes = Paths.ReadBounded(source!, MaxAbandonmentBytes);
        Errors.Require(CryptographicOperations.FixedTimeEquals(bytes, expectedBytes),
            "RESET_ABANDONMENT_INVALID", 4,
            "Abandonment differs from its authenticated original fence, F or publication subset.");
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        Errors.Require(((witness.Committed is null && witness.Pending == expected) ||
            (witness.Committed == expected && witness.Pending is null)) &&
            checkpoints.ReadInitial(MutationCheckpointKind.ResetAbandonment, request) == expected,
            "RESET_ABANDONMENT_UNRESOLVED", 4, "Abandonment lacks its exact original independent witness.");
        bool confirmed = Path.GetFileName(source) == "abandoned" && witness.Pending is null;
        return new(source!, bytes, new(confirmed, published, abandoned, expected.Digest));
    }

    internal MutationResetAbandonmentRead? ReadResetAbandonment(Guid request)
        => ReadResetAbandonmentPacket(request)?.Value;

    // The explicit offline owner first verifies complete bounded accounting and
    // retains exclusive ownership through this call. This is not a public cancel
    // route or an autonomous service transition. Never remove F or signed bytes.
    [SupportedOSPlatform("windows")]
    internal MutationResetAbandonmentRead AbandonForReset(Guid request, MutationResetMapping mapping)
    {
        var staged = mapping.RequireStagedBinding();
        var fence = ReadResetFencePacket(request);
        Errors.Require(fence is not null && fence.Value.Confirmed &&
            fence.Value.Reset == staged.Reset && fence.Value.Replacement == staged.Replacement &&
            fence.Value.MappingDigest == staged.PacketDigest,
            "RESET_MAPPING_CONFLICT", 4, "Abandonment requires the exact confirmed reset mapping and request fence.");
        var existing = ReadResetAbandonmentPacket(request);
        var bytes = existing?.Bytes ?? AbandonmentBytes(request, fence!, out _, out _);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        confirmations.Remove(request);
        checkpoints.StageResetAbandonment(request, expected);
        var slot = AbandonmentSlot(request);
        var final = Path.Combine(slot, "abandoned");
        if (existing is null)
        {
            files.Directory(slot);
            files.Publish(final, bytes);
        }
        else if (Path.GetFileName(existing.Source) is "abandoned" or ".confirm-abandoned")
            files.ConfirmNamespace(final, bytes);
        else
        {
            files.Confirm(existing.Source, bytes);
            files.Move(existing.Source, final);
        }
        var readback = ReadResetAbandonmentPacket(request);
        Errors.Require(readback is not null && Path.GetFileName(readback.Source) == "abandoned" &&
            readback.Bytes.AsSpan().SequenceEqual(bytes), "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Abandonment readback is uncertain; preserve the pending witness and originals.");
        checkpoints.Commit(MutationCheckpointKind.ResetAbandonment, request, expected);
        var result = ReadResetAbandonment(request);
        Errors.Require(result?.Confirmed == true, "RESET_ABANDONMENT_UNRESOLVED", 4,
            "Abandonment is not independently confirmed.");
        return result!;
    }

    private IReadOnlySet<Guid> InspectResetAbandonmentRequests(ResourceLimits limits, CancellationToken stop)
    {
        _ = Slot(original.InstanceId);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var ids = new HashSet<Guid>();
        var directory = Path.Combine(Path.GetDirectoryName(root)!, "reset-abandonments");
        Paths.Safe(directory);
        if (Paths.ExistsOrRefuse(directory))
        {
            MutationPrivateStorage.ValidatePrivateRoot(directory);
            foreach (var path in Directory.EnumerateFileSystemEntries(directory))
            {
                CheckBudget();
                var name = Path.GetFileName(path);
                Errors.Require(ids.Count < MaxRequestSlots &&
                    (File.GetAttributes(path) & FileAttributes.Directory) != 0 &&
                    Guid.TryParseExact(name, "N", out var id) && id != Guid.Empty && name == id.ToString("N"),
                    "RESET_ABANDONMENT_UNRESOLVED", 4, "Unknown or excessive abandonment allocation.");
                MutationPrivateStorage.ValidatePrivateRoot(path);
                ids.Add(Guid.ParseExact(name, "N"));
            }
        }
        foreach (var id in checkpoints.ResetAbandonmentIdentities())
        {
            CheckBudget();
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequestSlots, "RESOURCE_LIMIT", 5,
                "Combined abandonment/witness inventory exceeds its bound.");
            ids.Add(id);
        }
        CheckBudget();
        return ids;
        void CheckBudget()
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds, "RESOURCE_LIMIT", 5,
                "Abandonment inventory exceeded its time bound.");
        }
    }
}
