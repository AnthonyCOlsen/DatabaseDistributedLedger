using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedHistoricalPublication(MutationDatabaseTarget Target, Guid Request, byte[]? Bytes);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    // Compatibility for exact originals predating managed request custody.
    // This can confirm existing history, never create a signature or fabricate P/A.
    internal byte[]? ReconcileHistoricalPublication(MutationAuthenticatedCall call, FrozenIntent expected)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.HistoricalPublication, expected.Request, expected);
            Errors.Require(expected.Count == 1 && expected.EventAt(0).BlockId == expected.Request &&
                expected.Business == expected.Request, "REQUEST_CONFLICT", 4,
                "Historical publication requires the original singleton management correlation.");
            var e = expected.EventAt(0);
            _ = MutationPublicationValidation.Validate(ledger.Manifest, e.BlockId, e.Body, allowAuthority: true);
            var permission = DatabaseBinding();
            var canceled = new Dictionary<Guid, MutationCancellationRead>();
            var requests = InventoryRequests(canceled);
            sharedOwnership?.RequireOriginalDestination(this, expected);
            if (requests.TryGetValue(expected.Request, out var owned))
            {
                SamePermission(owned.Registration, permission);
                Errors.Require(owned.FrozenContentHash == MutationCallBinding.ContentDigest(expected),
                    "REQUEST_CONFLICT", 4, "The original managed request owns different frozen content.");
                return null; // Its P/A/receipt route remains mandatory.
            }
            Errors.Require(!canceled.Values.Any(c => c.Request == expected.Request || c.Blocks.Contains(e.BlockId)),
                "REQUEST_CANCELED", 4, "Historical lookup cannot bypass an existing request disposition.");
            foreach (var prior in requests.Values)
                for (int i = 0; i < prior.Count; i++)
                    Errors.Require(prior.BlockAt(i) != e.BlockId, "REQUEST_CONFLICT", 4,
                        "Another managed request owns this original block GUID.");

            var candidate = history.ReadCandidate(e.BlockId, ledger.Limits);
            if (candidate is not null)
            {
                Errors.Require(candidate.Request == Guid.Empty && candidate.Position == -1,
                    "REQUEST_RECOVERY_REQUIRED", 4, "Request-owned signed evidence requires its original custody recovery.");
                RequireHistoricalMatch(candidate.Block, expected);
                copyingAlreadyKnownHistory = sharedHistory?.IsKnownElsewhere(this, candidate.Block) == true;
                _ = TryRecoverImportedHistory(candidate.Block);
            }
            RequireHistoryFacts();
            var original = ledger.RecognizePublication(e.BlockId, e.Body);
            if (original is null) return null; // Complete owned inventory found no original; no write/signature.
            RequireHistoricalMatch(original.Block, expected);
            // A failure confirming an exact original already held elsewhere is
            // local destination uncertainty, not a novel shared safety fact.
            copyingAlreadyKnownHistory = sharedHistory?.IsKnownElsewhere(this, original.Block) == true;
            var prospective = ledger.ValidateMutationImport(original.Block.Raw);
            history.ReserveCapacity(1, prospective);
            bool changed = false;
            try
            {
                _ = ledger.CompleteMutationImport(original.Block.Raw, (next, block) => {
                    ChangingSharedHistory();
                    changed = true;
                    // Even unchanged history needs retained exact candidate bytes
                    // before a recoverable namespace confirmation can begin.
                    history.StagePublication(next, block, Guid.Empty, -1, ledger.Limits,
                        retainUnchangedCandidate: true);
                });
                history.Complete(ledger.EvaluateRetained());
                historyUncertain = false;
            }
            catch { if (changed) historyUncertain = true; throw; }
            return ledger.ReadActiveMutationOriginal(e.BlockId, e.Body, original.Block.Hash);
        }
        finally { copyingAlreadyKnownHistory = false; entered = false; }
    }

    private void RequireHistoricalMatch(SignedBlock block, FrozenIntent expected)
    {
        var e = expected.EventAt(0);
        Errors.Require(!block.IsGenesis && block.Id == e.BlockId && block.LedgerId == databaseTarget.LedgerId &&
            Binary.Hex(block.Signer) == databaseTarget.Signer && block.Compression == (e.Compress ? 1 : 0) &&
            block.EventBytes.AsSpan().SequenceEqual(e.Body),
            "BLOCK_GUID_CONFLICT", 4, "Historical original differs from the exact requested identity, body or representation.");
    }
}
