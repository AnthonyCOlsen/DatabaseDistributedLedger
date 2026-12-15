namespace UserDimensions.Ledger;

// The signed receipt chain and unsigned dispositions are independent witnesses.
// A terminal unsigned position never contributes to the published subset.
internal sealed class MutationTerminalProgress
{
    private readonly FrozenIntent intent;
    private readonly Dictionary<int, MutationRecordedPublication> published;
    private readonly HashSet<int> obsolete;

    internal MutationTerminalProgress(FrozenIntent intent, IEnumerable<MutationRecordedPublication> confirmed,
        IEnumerable<(int Position, Guid Block)> unsigned)
    {
        this.intent = intent;
        published = new();
        obsolete = new();
        foreach (var receipt in confirmed)
        {
            RequireOriginal(receipt.Position, receipt.Block);
            Errors.Require(published.TryAdd(receipt.Position, receipt), "REQUEST_EVIDENCE_INVALID", 4,
                "Publication evidence repeats a frozen position.");
        }
        foreach (var item in unsigned)
        {
            RequireOriginal(item.Position, item.Block);
            Errors.Require(!published.ContainsKey(item.Position) && obsolete.Add(item.Position),
                "REQUEST_EVIDENCE_INVALID", 4, "Unsigned disposition conflicts with another terminal outcome.");
        }
    }

    internal bool AllPublished => published.Count == intent.Count;
    internal bool AllTerminal => published.Count + obsolete.Count == intent.Count;

    internal int NextPosition()
        => Enumerable.Range(0, intent.Count).FirstOrDefault(i => !published.ContainsKey(i) && !obsolete.Contains(i), -1);

    internal MutationRecordedPublication? PriorPublished(int position)
    {
        for (int prior = position - 1; prior >= 0; prior--)
        {
            if (published.TryGetValue(prior, out var receipt)) return receipt;
            Errors.Require(obsolete.Contains(prior), "DEPENDENCY_UNRESOLVED", 4,
                "An earlier frozen event lacks a confirmed terminal outcome.");
        }
        return null;
    }

    private void RequireOriginal(int position, Guid block)
        => Errors.Require(position >= 0 && position < intent.Count && intent.BlockAt(position) == block,
            "REQUEST_EVIDENCE_INVALID", 4, "The terminal outcome differs from its original frozen event.");
}
