using System.Buffers.Binary;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Private selection only. Original signed bytes and public DDLB v1 are unchanged.
internal sealed record MutationHistorySelection(Guid? Id = null, string? Hash = null, long? From = null, long? To = null)
{
    internal const int Size = 105, MaxResultBytes = 1024 * 1024, MaxBlocks = 512;
    // Leave headroom within the existing 8 MiB ordinary-call reservation;
    // read/export must never consume the reserved authority-ingress capacity.
    internal const long MaxResultWorkingBytes = 7L * MaxResultBytes;
    internal byte[] Encode()
    {
        Errors.Require((Id is null || Id != Guid.Empty) && (Hash is null || Id is not null) &&
            (Id is null || (From is null && To is null)) && (From is null || From >= 0) &&
            (To is null || To >= 0) && (From is null || To is null || From <= To),
            "INVALID_ARGUMENT", 2, "Invalid historical selection.");
        var bytes = new byte[Size];
        "UDDLHE01"u8.CopyTo(bytes);
        bytes[8] = (byte)((Id is not null ? 1 : 0) | (Hash is not null ? 2 : 0) |
            (From is not null ? 4 : 0) | (To is not null ? 8 : 0));
        if (Id is not null) Id.Value.TryWriteBytes(bytes.AsSpan(9, 16), true, out _);
        if (Hash is not null) StrictJson.Hex(Hash, 64).CopyTo(bytes, 25);
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(89), From ?? -1);
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(97), To ?? -1);
        return bytes;
    }
    internal static MutationHistorySelection Decode(byte[] bytes)
    {
        Errors.Require(bytes.Length == Size && bytes.AsSpan(0, 8).SequenceEqual("UDDLHE01"u8) &&
            bytes[8] <= 15, "INVALID_ARGUMENT", 2, "Invalid private historical selection.");
        int flags = bytes[8];
        var value = new MutationHistorySelection((flags & 1) != 0 ? new Guid(bytes.AsSpan(9, 16), true) : null,
            (flags & 2) != 0 ? Binary.Hex(bytes.AsSpan(25, 64)) : null,
            (flags & 4) != 0 ? BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(89)) : null,
            (flags & 8) != 0 ? BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(97)) : null);
        Errors.Require(value.Encode().AsSpan().SequenceEqual(bytes), "INVALID_ARGUMENT", 2,
            "Historical selection has noncanonical unused fields.");
        return value;
    }
    internal bool Matches(SignedBlock block)
        => (Id is null || block.Id == Id) && (Hash is null || block.Hash == Hash) &&
           (From is null || block.Timestamp >= From) && (To is null || block.Timestamp <= To);

    internal List<SignedBlock> ReadResult(byte[] bytes, MutationDatabaseTarget target)
    {
        Errors.Require(bytes.Length is >= 14 and <= MaxResultBytes &&
            bytes.AsSpan(0, 6).SequenceEqual(new byte[] { 68, 68, 76, 66, 0, 1 }),
            "SERVICE_RESPONSE_INVALID", 4, "Invalid bounded original DDLB result.");
        ulong count = BinaryPrimitives.ReadUInt64BigEndian(bytes.AsSpan(6));
        Errors.Require(count <= MaxBlocks && (Id is null || count == 1),
            "SERVICE_RESPONSE_INVALID", 4, "Unexpected historical result count.");
        var blocks = new List<SignedBlock>((int)count);
        var ids = new HashSet<Guid>();
        int offset = 14; long resident = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var limits = new ResourceLimits(MaxRawBlockBytes: MaxResultBytes,
            MaxDecompressedEventBytes: MutationHistoryInput.MaxDecodedBytes,
            MaxInflightImportBytes: MaxResultWorkingBytes, PerBlockTimeoutSeconds: 30);
        for (ulong i = 0; i < count; i++)
        {
            Errors.Require(offset <= bytes.Length - 8, "SERVICE_RESPONSE_INVALID", 4, "Missing original length.");
            ulong length = BinaryPrimitives.ReadUInt64BigEndian(bytes.AsSpan(offset)); offset += 8;
            Errors.Require(length > 0 && length <= (ulong)(bytes.Length - offset),
                "SERVICE_RESPONSE_INVALID", 4, "Truncated original.");
            var block = BlockCodec.Parse(bytes.AsSpan(offset, (int)length).ToArray(), limits);
            offset += (int)length;
            resident = checked(resident + block.Raw.LongLength * 8 + block.EventBytes.LongLength * 4 + 1024);
            Errors.Require(watch.Elapsed.TotalSeconds <= 30 && resident <= MaxResultWorkingBytes && ids.Add(block.Id) &&
                block.LedgerId == target.LedgerId && (!block.IsGenesis || block.Hash == target.GenesisHash) &&
                Matches(block), "SERVICE_RESPONSE_INVALID", 4, "Historical original exceeds or differs from the exact selection.");
            blocks.Add(block);
        }
        Errors.Require(offset == bytes.Length &&
            blocks.Select(b => b.Hash).SequenceEqual(SignedBlock.Ordered(blocks).Select(b => b.Hash)),
            "SERVICE_RESPONSE_INVALID", 4, "Historical result has trailing bytes or noncanonical order.");
        return blocks;
    }
}

internal sealed record MutationRoutedHistory(MutationDatabaseTarget Target, Guid Correlation, byte[] Bytes);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedHistory ReadHistory(MutationAuthenticatedCall call, Guid correlation, MutationHistoryInput input)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ReadHistory, correlation, historyInput: input);
            _ = DatabaseBinding();
            RequireHistoryFacts();
            ledger.RequireSettledMutationArtifacts();
            var captured = ledger.CaptureManagedExport(input.Selection!);
            history.Verify(captured.Local);
            history.VerifySharedCandidates(captured.Local, ledger.Limits);
            // Historical export only. No reclassification, completion, signature,
            // P/A transition, request receipt or projection-readiness assertion.
            return new(databaseTarget, correlation, captured.Bytes);
        }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    internal (AuthorizationSnapshot Local, byte[] Bytes) CaptureManagedExport(MutationHistorySelection selection)
    {
        _ = selection.Encode();
        var binding = Bound();
        var inventory = Inventory();
        var local = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), binding);
        var shared = AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding);
        var sharedActive = shared.Blocks.Where(x => x.Status == "retained" && x.Authorization == "authorized")
            .Select(x => x.Block.Hash).ToHashSet(StringComparer.Ordinal);
        var paths = inventory.ToDictionary(x => x.Block.Hash, x => x.Path, StringComparer.Ordinal);
        bool Active(BlockDisposition entry) => entry.Status == "retained" && entry.Authorization == "authorized" &&
            sharedActive.Contains(entry.Block.Hash) &&
            paths[entry.Block.Hash].Equals(BlockPath(entry.Block, false), StringComparison.OrdinalIgnoreCase);
        if (selection.Id is not null && selection.Hash is not null)
        {
            var exact = local.Blocks.SingleOrDefault(b => b.Block.Id == selection.Id && b.Block.Hash == selection.Hash);
            if (exact is not null && !Active(exact))
            {
                bool archived = exact.Status != "retained" ||
                    paths[exact.Block.Hash].Equals(BlockPath(exact.Block, true), StringComparison.OrdinalIgnoreCase);
                throw new LedgerException(archived ? "HISTORY_ARCHIVED" : "HISTORY_RECONCILIATION_REQUIRED", 4,
                    "Exact original is not eligible for active-byte export.");
            }
        }
        var chosen = SignedBlock.Ordered(local.Blocks.Where(Active).Select(b => b.Block).Where(selection.Matches)).ToList();
        Errors.Require(selection.Id is null || chosen.Count == 1, "BLOCK_NOT_FOUND", 4, "Active original not found.");
        long bytes = 14, resident = 0;
        Errors.Require(chosen.Count <= MutationHistorySelection.MaxBlocks, "RESOURCE_LIMIT", 5,
            "Historical selection exceeds its bounded local transport.");
        foreach (var block in chosen)
        {
            bytes = checked(bytes + 8 + block.Raw.LongLength);
            resident = checked(resident + block.Raw.LongLength * 8 + block.EventBytes.LongLength * 4 + 1024);
            Errors.Require(bytes <= MutationHistorySelection.MaxResultBytes &&
                block.EventBytes.Length <= MutationHistoryInput.MaxDecodedBytes &&
                resident <= MutationHistorySelection.MaxResultWorkingBytes, "RESOURCE_LIMIT", 5,
                "Historical selection exceeds its bounded original-byte transport; narrow the selection.");
        }
        return (local, Ddlb.Encode(chosen));
    }

    private List<SignedBlock> ReadRegisteredHistory(string? requestedLedger, MutationHistorySelection selection)
    {
        EnsureConfig();
        if (!MutationClientPlatform.Supported)
            throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered history requires its installed service.");
        Errors.Require(serviceTarget is not null && (requestedLedger is null || requestedLedger == serviceTarget.LedgerId),
            "LEDGER_IDENTITY_MISMATCH", 4, "Historical selection differs from the registered ledger.");
        return MutationLegacyRouting.ReadHistory(serviceTarget!, selection);
    }
}
