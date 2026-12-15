using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// The caller supplies one independently captured local history inventory and
// an age cutoff. This plan conveys neither write authority nor a readiness receipt.
internal sealed class ProjectionReplayPlan
{
    internal const int MaxOrdinaryAppendEvents = 128;
    private readonly IReadOnlyList<SignedBlock> eligible;

    internal MutationDatabaseTarget Target { get; }
    internal long CutoffUtcMs { get; }
    internal string HistoryDigest { get; }
    internal IReadOnlyList<Guid> EventIds { get; }
    internal IReadOnlyList<string> SignedHashes { get; }
    internal int PendingByAge { get; }

    private ProjectionReplayPlan(MutationDatabaseTarget target, long cutoffUtcMs,
        string historyDigest, List<SignedBlock> eligible, int pendingByAge)
    {
        Target = target;
        CutoffUtcMs = cutoffUtcMs;
        HistoryDigest = historyDigest;
        this.eligible = eligible.AsReadOnly();
        EventIds = Array.AsReadOnly(eligible.Select(block => block.Id).ToArray());
        SignedHashes = Array.AsReadOnly(eligible.Select(block => block.Hash).ToArray());
        PendingByAge = pendingByAge;
    }

    internal (Guid Id, string SignedHash, LedgerEvent Event) ReadEvent(int index)
    {
        var block = eligible[index];
        return (block.Id, block.Hash, EventCodec.Decode(block.EventBytes));
    }

    internal IEnumerable<(Guid Id, string Hash)> OrderedOriginals() => EventIds.Zip(SignedHashes);

    internal static string HistoryFingerprint(IEnumerable<SignedBlock> blocks)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData("UDDL-PROJECTION-HISTORY-v1"u8);
        foreach (var block in blocks) digest.AppendData(Convert.FromHexString(block.Hash));
        return Binary.Hex(digest.GetHashAndReset());
    }

    internal static ProjectionReplayPlan Create(MutationDatabaseTarget target, IEnumerable<byte[]> inventory,
        long cutoffUtcMs, ResourceLimits limits, CancellationToken stop = default,
        IReadOnlySet<string>? previouslyProjectedSignedHashes = null,
        IReadOnlyDictionary<Guid, string>? appendFrom = null)
    {
        target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        var binding = new LedgerBinding(target.LedgerId, target.GenesisHash);
        var blocks = new List<SignedBlock>();
        long remaining = limits.MaxInflightImportBytes;
        foreach (byte[] raw in inventory)
        {
            stop.ThrowIfCancellationRequested();
            long reserved = raw.LongLength * 8 + 1024;
            Errors.Require(reserved <= remaining, "RESOURCE_LIMIT", 5, "Replay history exceeds its working limit.");
            var block = BlockCodec.Parse((byte[])raw.Clone(), limits with {
                MaxDecompressedEventBytes = Math.Min(limits.MaxDecompressedEventBytes, (remaining - reserved) / 8)
            });
            Errors.Require(block.LedgerId == binding.LedgerId, "LEDGER_IDENTITY_MISMATCH", 4,
                "Replay history contains another ledger.");
            remaining -= reserved + block.EventBytes.LongLength * 8;
            blocks.Add(block);
        }
        stop.ThrowIfCancellationRequested();
        RequirePinnedGenesis(blocks, binding);
        var snapshot = AuthorizationReplay.Evaluate(blocks, binding);
        var retained = new List<SignedBlock>();
        foreach (var disposition in snapshot.Blocks)
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(disposition.Reason != "GENESIS_CONFLICT", "GENESIS_CONFLICT", 4,
                "Replay history has competing genesis evidence.");
            Errors.Require(disposition.Status != "pending", "RECOVERY_REQUIRED", 4,
                "Replay history contains unresolved authority evidence.");
            if (disposition.Status == "retained") retained.Add(disposition.Block);
        }
        return Select(target, retained, HistoryFingerprint(snapshot.Blocks.Select(entry => entry.Block)),
            cutoffUtcMs, stop, previouslyProjectedSignedHashes, appendFrom);
    }

    // Only the service's owned, independently authenticated retained cohort
    // may bypass raw ingestion. Reuse those exact buffered originals instead
    // of cloning the entire inventory and verifying all signatures again.
    internal static ProjectionReplayPlan FromOwnedHistory(MutationDatabaseTarget target,
        OwnedProjectionHistory history, long cutoffUtcMs, CancellationToken stop,
        IReadOnlySet<string>? previouslyProjectedSignedHashes, IReadOnlyDictionary<Guid, string>? appendFrom)
    {
        stop.ThrowIfCancellationRequested();
        Errors.Require(MutationCallBinding.SameTarget(target, history.Target),
            "SERVICE_BINDING_MISMATCH", 4, "The authenticated cohort belongs to another registered projection.");
        RequirePinnedGenesis(history.Blocks, new(target.LedgerId, target.GenesisHash));
        return Select(target, history.Blocks, HistoryFingerprint(history.Blocks),
            cutoffUtcMs, stop, previouslyProjectedSignedHashes, appendFrom);
    }

    internal static void RequirePinnedGenesis(IEnumerable<SignedBlock> blocks, LedgerBinding binding)
    {
        Errors.Require(blocks.Any(block => block.IsGenesis && block.LedgerId == binding.LedgerId &&
            block.Hash == binding.GenesisHash), "RECOVERY_REQUIRED", 4,
            "Replay history is missing the pinned signed genesis.");
    }

    private static ProjectionReplayPlan Select(MutationDatabaseTarget target, IReadOnlyList<SignedBlock> retained,
        string historyDigest, long cutoffUtcMs, CancellationToken stop, IReadOnlySet<string>? previouslyProjectedSignedHashes,
        IReadOnlyDictionary<Guid, string>? appendFrom)
    {
        var eligible = new List<SignedBlock>();
        int pendingByAge = 0;
        foreach (var block in retained)
        {
            stop.ThrowIfCancellationRequested();
            if (block.Event is not { Kind: < 0x20 }) continue;
            // Prior projection evidence affects age only. It cannot override
            // the current authenticated canonical disposition of the block.
            if (block.Timestamp <= cutoffUtcMs || previouslyProjectedSignedHashes?.Contains(block.Hash) == true)
                eligible.Add(block);
            else
                pendingByAge++;
        }
        if (appendFrom is not null)
        {
            Errors.Require(eligible.Count > appendFrom.Count && eligible.Take(appendFrom.Count)
                .Select(block => KeyValuePair.Create(block.Id, block.Hash)).SequenceEqual(appendFrom),
                "PROJECTION_CUT_CHANGED", 4, "The finite cut no longer extends the original ordered checkpoint.");
            int batchEnd = checked(appendFrom.Count + MaxOrdinaryAppendEvents);
            if (eligible.Count > batchEnd) eligible.RemoveRange(batchEnd, eligible.Count - batchEnd);
        }
        return new(target, cutoffUtcMs, historyDigest, eligible, pendingByAge);
    }
}
