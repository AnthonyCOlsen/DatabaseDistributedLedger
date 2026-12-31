using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    private ProjectionObsoleteJournal ObsoleteJournal() => new(serviceRoot, databaseTarget, checkpoints, serviceFiles);

    private IReadOnlyList<(int Position, Guid Block)> ObsoletePositions(FrozenIntent intent, bool reconcile = false)
        => ReadObsoleteEvidence(intent, reconcile).Select(item => (item.Position, item.Block)).ToArray();

    private IReadOnlyList<ProjectionObsoleteEvidence> ReadObsoleteEvidence(FrozenIntent intent, bool reconcile = false)
    {
        var store = ObsoleteJournal();
        var result = new List<ProjectionObsoleteEvidence>();
        for (int i = 0; i < intent.Count; i++)
        {
            if (store.Read(intent, i, reconcile ? Revalidate : null) is { } entered)
                result.Add(entered);
        }
        return result;

        ProjectionObsoleteJournal.Recovery Revalidate(ProjectionObsoleteEvidence receipt, bool independentlyReserved)
        {
            RequireWritableFacts();
            var stored = journal.Read(intent.Request);
            SamePermission(stored.Registration, DatabaseBinding());
            var frozen = intent.EventAt(receipt.Position);
            Errors.Require(stored.AcceptanceConfirmed && stored.Ahead?.Position != receipt.Position &&
                !stored.RecordedPublications.Any(record => record.Position == receipt.Position) &&
                !currentPublicationReceipts.ContainsKey((intent.Request, receipt.Position)) &&
                ledger.ObserveMutationOriginal(frozen.BlockId, frozen.Body) is null &&
                history.ReadCandidate(frozen.BlockId, ledger.Limits) is null,
                "PUBLICATION_UNCERTAIN", 6, "Original unsigned custody cannot be re-established.");
            if (independentlyReserved) return ProjectionObsoleteJournal.Recovery.Confirm;
            var current = EvaluateObsolete(intent, receipt.Position,
                result.Any(item => item.Position < receipt.Position), out var conclusive);
            return ProjectionObsoleteJournal.AssessCandidate(receipt.Bytes, current?.Bytes, conclusive);
        }
    }

    private ProjectionStagingWriter.VerifiedProgress? ObserveRequestProjection(out bool refreshOriginals, LedgerInstance.RetainedObservation retained)
    {
        refreshOriginals = false;
        var (progress, ready) = reconstruction.Observe();
        if (!ready || progress is null) return null;
        try
        {
            _ = RequireAdmittedProjection(progress, retained);
            return progress;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            // The failed check may have seen new storage damage. Re-read originals.
            refreshOriginals = true;
            return null;
        }
    }

    // Call only after acceptance confirmation and checking retained and private
    // signed originals for the exact frozen event. This does not settle F.
    private ProjectionObsoleteEvidence? EvaluateObsolete(FrozenIntent intent, int position, bool hasObsoletePredecessor,
        out bool conclusive)
    {
        conclusive = false;
        var (checkpoint, ready) = reconstruction.Observe();
        if (!ready || checkpoint is null)
        {
            Errors.Require(!hasObsoletePredecessor, "DEPENDENCY_UNRESOLVED", 4,
                "A surviving event after an unsigned disposition requires a coherent checkpoint.");
            return null;
        }
        IReadOnlyList<SignedBlock> history;
        try { history = RequireAdmittedProjection(checkpoint); }
        catch (LedgerException e) when (!hasObsoletePredecessor && e.Code == "REPLAY_REOPEN_REQUIRED")
        {
            return null;
        }
        var signed = intent.EventAt(position);
        Errors.Require(!history.Any(block => block.Id == signed.BlockId), "PUBLICATION_UNCERTAIN", 6,
            "Authenticated history already contains the original block identifier.");
        var evaluated = history.Where(block => block.Event is not { Kind: < 0x20 } ||
            checkpoint.Applied.GetValueOrDefault(block.Id) == block.Hash).ToArray();
        ProjectionObsoleteEvidence? proof;
        try
        {
            var exact = ProjectionReplayPlan.FromOwnedHistory(databaseTarget, new(databaseTarget, evaluated), checkpoint.CutoffUtcMs,
                CancellationToken.None, checkpoint.Applied.Values.ToHashSet(StringComparer.Ordinal), null);
            proof = ProjectionObsoleteEvidence.Evaluate(databaseTarget, intent, position, exact, checkpoint, out var disposition);
            conclusive = disposition != ProjectionReplayImage.UnsignedDisposition.Unresolved;
        }
        catch (LedgerException e) when (!hasObsoletePredecessor &&
            e.Code is "RESOURCE_LIMIT" or "PROJECTION_DEPENDENCY_UNRESOLVED" or "PROJECTION_CUT_CHANGED")
        {
            return null;
        }
        Errors.Require(conclusive || !hasObsoletePredecessor, "DEPENDENCY_UNRESOLVED", 4,
            "The surviving event's original dependency is not established.");
        return proof;
    }
}
