using System.Buffers.Binary;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal sealed record MutationBlockKey(Guid Block, string Hash);
internal sealed record MutationBlockStatus(Guid Block, string Hash, string Status, string Authorization, string Reason);
internal sealed record MutationRoutedImport(MutationDatabaseTarget Target, Guid Request,
    MutationBlockStatus Block, bool Duplicate, bool Durable);
internal sealed record MutationRoutedClassifications(MutationDatabaseTarget Target, Guid Correlation,
    IReadOnlyList<MutationBlockStatus> Blocks);

// Bounded private local transport only; signed Protocol 1.03 is unchanged.
// Larger registered imports fail RESOURCE_LIMIT before an effect-capable call.
// Ordinary standalone Step 1 limits remain unchanged.
internal sealed class MutationHistoryInput
{
    internal const int MaxBytes = 1024 * 1024, MaxDecodedBytes = 1024 * 1024, MaxKeys = 512;
    private readonly byte[] bytes;
    internal bool IsImport { get; }
    internal MutationHistorySelection? Selection { get; }
    internal bool IsExport => Selection is not null;
    internal Guid BlockId { get; }
    internal string? Hash { get; }
    internal string? LedgerId { get; }
    internal bool IsRevocation { get; }
    internal int Length => bytes.Length;
    internal int ResidentBound { get; }
    internal string Digest { get; }
    internal IReadOnlyList<MutationBlockKey> Keys { get; }
    internal byte[] Copy() => bytes.ToArray();

    private MutationHistoryInput(MutationHistorySelection selection)
    {
        Selection = selection;
        bytes = selection.Encode();
        Digest = Binary.Hex(SHA256.HashData(bytes));
        Keys = Array.Empty<MutationBlockKey>();
        ResidentBound = checked((int)MutationHistorySelection.MaxResultWorkingBytes + 1024);
    }
    internal static MutationHistoryInput Export(MutationHistorySelection selection) => new(selection);

    private MutationHistoryInput(byte[] owned, bool import)
    {
        bytes = owned; IsImport = import;
        Digest = Binary.Hex(SHA256.HashData(bytes));
        if (import)
        {
            var block = BlockCodec.Parse(bytes.ToArray(), new ResourceLimits(
                MaxRawBlockBytes: MaxBytes, MaxDecompressedEventBytes: MaxDecodedBytes,
                MaxInflightImportBytes: 16L * MaxBytes, PerBlockTimeoutSeconds: 30));
            BlockId = block.Id; Hash = block.Hash; LedgerId = block.LedgerId;
            IsRevocation = block.Event?.Kind == 0x21;
            ResidentBound = checked((bytes.Length + block.EventBytes.Length) * 8 + 1024);
            Keys = Array.Empty<MutationBlockKey>();
        }
        else
        {
            Errors.Require(bytes.Length >= 12 && bytes.AsSpan(0, 8).SequenceEqual("UDDLHQ01"u8),
                "INVALID_ARGUMENT", 2, "Invalid private history selection.");
            int count = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8));
            Errors.Require(count is > 0 and <= MaxKeys && bytes.Length == 12 + count * 80,
                "RESOURCE_LIMIT", 5, "History selection exceeds its exact bound.");
            var keys = new List<MutationBlockKey>(count);
            for (int i = 0; i < count; i++)
            {
                int offset = 12 + i * 80;
                var id = new Guid(bytes.AsSpan(offset, 16), true);
                var hash = Binary.Hex(bytes.AsSpan(offset + 16, 64));
                Errors.Require(id != Guid.Empty && (i == 0 || Binary.CompareGuid(keys[^1].Block, id) < 0),
                    "INVALID_ARGUMENT", 2, "History selection must contain ordered unique block GUIDs.");
                keys.Add(new(id, hash));
            }
            Keys = keys.AsReadOnly();
            ResidentBound = checked(bytes.Length * 8 + 1024);
        }
    }

    internal static MutationHistoryInput Import(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        Errors.Require(raw.Length is > 0 and <= MaxBytes, "RESOURCE_LIMIT", 5,
            "Registered import exceeds the bounded local transport; no bytes were submitted.");
        return new(raw.ToArray(), true);
    }

    internal static MutationHistoryInput Select(IEnumerable<MutationBlockKey> source)
    {
        var selected = new Dictionary<Guid, string>();
        foreach (var key in source)
        {
            _ = StrictJson.Hex(key.Hash, 64);
            Errors.Require(key.Block != Guid.Empty && (!selected.TryGetValue(key.Block, out var prior) || prior == key.Hash),
                "BLOCK_GUID_CONFLICT", 4, "History selection contains conflicting block references.");
            Errors.Require(selected.ContainsKey(key.Block) || selected.Count < MaxKeys,
                "RESOURCE_LIMIT", 5, "Registered history selection exceeds its bounded cohort.");
            selected[key.Block] = key.Hash;
        }
        Errors.Require(selected.Count > 0, "INVALID_ARGUMENT", 2, "History selection is empty.");
        var bytes = new byte[12 + selected.Count * 80];
        "UDDLHQ01"u8.CopyTo(bytes);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(8), selected.Count);
        int offset = 12;
        foreach (var pair in selected.OrderBy(x => x.Key, Comparer<Guid>.Create(Binary.CompareGuid)))
        {
            pair.Key.TryWriteBytes(bytes.AsSpan(offset, 16), true, out _);
            StrictJson.Hex(pair.Value, 64).CopyTo(bytes, offset + 16);
            offset += 80;
        }
        return new(bytes, false);
    }

    internal static MutationHistoryInput Decode(MutationCallOperation operation, byte[] raw)
    {
        if (operation == MutationCallOperation.ReadHistory) return Export(MutationHistorySelection.Decode(raw));
        if (operation == MutationCallOperation.ImportHistory) return Import(raw);
        Errors.Require(operation == MutationCallOperation.ClassifyHistory && raw.Length <= 12 + 80 * MaxKeys,
            "INVALID_ARGUMENT", 2, "Unexpected history payload.");
        return new(raw.ToArray(), false);
    }

    internal static MutationBlockStatus Describe(BlockDisposition value)
        => new(value.Block.Id, value.Block.Hash, value.Status, value.Authorization, value.Reason);
}
