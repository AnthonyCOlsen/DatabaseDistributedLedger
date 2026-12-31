using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedHistory ProjectionHistory(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ProjectionHistory, correlation);
            _ = DatabaseBinding();
            var active = CaptureOwnedProjectionHistory();
            return new(databaseTarget, correlation, LedgerInstance.EncodeProjectionHistoryFrame(active));
        }
        finally { entered = false; }
    }

    private IReadOnlyList<SignedBlock> CaptureOwnedProjectionHistory(LedgerInstance.RetainedObservation retained = default)
    {
        return CaptureOwnedProjectionCohort(retained).Blocks;
    }

    private OwnedProjectionHistory CaptureOwnedProjectionCohort(LedgerInstance.RetainedObservation retained = default)
    {
        RequireHistoryBinding();
        return new(databaseTarget, history.CaptureVerifiedProjection(ledger, retainedGenerations, retained));
    }
}

internal sealed record OwnedProjectionHistory(MutationDatabaseTarget Target, IReadOnlyList<SignedBlock> Blocks);

public sealed partial class LedgerInstance
{
    private bool ownerHistorySource;
    internal bool HasOwnerOnlyHistory => mutationKnownHistory is null || ownerHistorySource;

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal void BindMutationSharedHistory(MutationSharedHistory shared, MutationService owner)
    {
        BindMutationSharedHistory(local => shared.Known(owner, local));
        ownerHistorySource = true;
    }

    // Inventory parses private originals on the owner thread. Known validates all
    // peers and only copies/deduplicates references. A general callback could
    // mutate a block's arrays in place, so it must never take this shortcut.
    internal static bool SameProjectionInputs(List<(SignedBlock Block, string Path)> inventory,
        IReadOnlyList<SignedBlock> known)
    {
        if (inventory.Count != known.Count) return false;
        for (int i = 0; i < inventory.Count; i++)
            if (!ReferenceEquals(inventory[i].Block, known[i])) return false;
        return true;
    }

    // Local to one owned cohort capture. The strict inventory still walks the namespace,
    // applies current size limits and reads every file. Only identical owned bytes at
    // the same ordered path can reuse a parse. Drop both references on first difference.
    private sealed class ProjectionInventoryView
    {
        private List<(SignedBlock Block, string Path)>? entries;
        private AuthorizationSnapshot? local;
        internal ResourceLimits Limits { get; }
        internal LedgerBinding? Binding { get; }

        internal ProjectionInventoryView(List<(SignedBlock Block, string Path)> entries, AuthorizationSnapshot? local,
            ResourceLimits limits, LedgerBinding? binding)
            => (this.entries, this.local, Limits, Binding) = (entries, local, limits, binding);

        internal SignedBlock? Match(int index, string path, byte[] raw)
        {
            if (entries is { } prior && index < prior.Count && prior[index].Path == path &&
                raw.AsSpan().SequenceEqual(prior[index].Block.Raw))
                return prior[index].Block;
            entries = null;
            local = null;
            return null;
        }

        internal AuthorizationSnapshot? Complete(int count) => entries?.Count == count ? local : null;
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private ProjectionInventoryView? VerifyProjectionInputs(MutationHistory history, RetainedObservation retained)
    {
        var inventory = retained.ReadProjectionInventory(this);
        var local = AuthorizationReplay.Evaluate(inventory.Select(entry => entry.Block), Manifest.Binding);
        history.Verify(local);
        // Confirmation callbacks can see mutable block arrays. A strict observation
        // must never inherit a callback's evidence or an exception to the filename rule.
        if (inventory.Any(entry => Path.GetFileName(entry.Path).StartsWith(".confirm-", StringComparison.OrdinalIgnoreCase)))
            return null;
        return new(inventory, local, Limits, Manifest.Binding);
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    internal (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) CaptureSettledProjectionHistory(
        MutationHistory history, RetainedObservation retained = default)
    {
        var previous = VerifyProjectionInputs(history, retained);
        RequireSettledMutationArtifacts();
        return CaptureProjectionHistory(previous);
    }

    // Keep archived originals private. Prove the active originals reproduce
    // their dispositions before offering a cut to the authenticated client.
    internal (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) CaptureProjectionHistory()
        => CaptureProjectionHistory(null);

    private (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) CaptureProjectionHistory(ProjectionInventoryView? previous)
    {
        var binding = Bound();
        if (previous?.Limits != Limits || previous.Binding != binding) previous = null;
        var inventory = Inventory(previous: previous);
        var local = previous?.Complete(inventory.Count) ??
            AuthorizationReplay.Evaluate(inventory.Select(entry => entry.Block), binding);
        Errors.Require(local.Blocks.All(entry => entry.Reason != "GENESIS_CONFLICT"),
            "RECOVERY_REQUIRED", 4, "The projection cut has competing genesis evidence.");
        var knownBlocks = KnownMutationHistory(inventory);
        var shared = (mutationKnownHistory is null || ownerHistorySource) && SameProjectionInputs(inventory, knownBlocks)
            ? local : AuthorizationReplay.Evaluate(knownBlocks, binding);
        var sharedByHash = shared.Blocks.ToDictionary(entry => entry.Block.Hash, StringComparer.Ordinal);
        Errors.Require(local.Blocks.All(entry => sharedByHash.TryGetValue(entry.Block.Hash, out var known) &&
            entry.Status == known.Status && entry.Authorization == known.Authorization && entry.Reason == known.Reason),
            "HISTORY_RECONCILIATION_REQUIRED", 4, "Local retained history has not reconciled with current shared authority.");
        Errors.Require(local.Blocks.All(entry => entry.Status != "pending"),
            "HISTORY_RECONCILIATION_REQUIRED", 4, "The projection cut has unresolved authority.");
        var paths = inventory.ToDictionary(entry => entry.Block.Hash, entry => entry.Path, StringComparer.Ordinal);
        var blocks = SignedBlock.Ordered(local.Blocks.Where(entry => entry.Status == "retained")
            .Select(entry => entry.Block)).ToList();
        Errors.Require(blocks.All(block => paths[block.Hash].Equals(BlockPath(block, false), Paths.Comparison)),
            "HISTORY_RECONCILIATION_REQUIRED", 4, "A retained block has not been restored to its active destination.");
        ProjectionReplayPlan.RequirePinnedGenesis(blocks, binding);
        var independentlyReplayable = AuthorizationReplay.Evaluate(blocks, binding);
        Errors.Require(independentlyReplayable.Blocks.Count == blocks.Count &&
            independentlyReplayable.Blocks.All(entry => entry.Status == "retained"),
            "RECOVERY_REQUIRED", 4, "Active originals do not independently establish a canonical projection cut.");
        return (local, blocks.AsReadOnly());
    }

    internal static byte[] EncodeProjectionHistoryFrame(IReadOnlyList<SignedBlock> blocks)
    {
        long bytes = 14, working = 0;
        Errors.Require(blocks.Count <= MutationHistorySelection.MaxBlocks, "RESOURCE_LIMIT", 5,
            "The complete projection cut exceeds the current one-frame cohort bound.");
        foreach (var block in blocks)
        {
            bytes = checked(bytes + 8 + block.Raw.LongLength);
            working = checked(working + block.Raw.LongLength * 8 + block.EventBytes.LongLength * 4 + 1024);
            Errors.Require(bytes <= MutationHistorySelection.MaxResultBytes &&
                working <= MutationHistorySelection.MaxResultWorkingBytes &&
                block.EventBytes.Length <= MutationHistoryInput.MaxDecodedBytes,
                "RESOURCE_LIMIT", 5, "The complete projection cut exceeds the current bounded local frame.");
        }
        return Ddlb.Encode(blocks);
    }
}
