using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedImport ImportHistory(MutationAuthenticatedCall call, MutationHistoryInput incoming)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ImportHistory, incoming.BlockId, historyInput: incoming);
            // Signed incoming history uses its own verification gate. Producer
            // registration uncertainty cannot delay an independent valid revocation.
        }
        finally { entered = false; }
        // Synchronous on the same acquired owner: no await, callback or queue
        // handoff separates proof validation from the existing import procedure.
        var result = ImportKnownHistory(incoming.Copy(), out bool duplicate);
        return new(databaseTarget, incoming.BlockId, MutationHistoryInput.Describe(result), duplicate, true);
    }


    // An ordinary import cannot take over a request-owned signed candidate.
    // A confirmed exact publication may be reported as a duplicate without any
    // new namespace effect; unfinished custody stays on its original recovery path.
    private BlockDisposition? ObserveRequestOwnedImport(SignedBlock incoming, AuthorizationSnapshot retained)
    {
        var candidate = history.ReadCandidate(incoming.Id, ledger.Limits);
        if (candidate is null || candidate.Request == Guid.Empty) return null;
        Errors.Require(candidate.Block.Raw.AsSpan().SequenceEqual(incoming.Raw),
            "BLOCK_GUID_CONFLICT", 4, "Incoming original differs from request-owned signed evidence.");
        RequireHistoryFacts();
        ledger.RequireSettledMutationArtifacts();
        history.Verify(retained);
        var stored = journal.Read(candidate.Request);
        Errors.Require(stored.Registration.Principal == "UDDL-DATABASE-KEY-v1" &&
            stored.Registration.Application == databaseTarget.InstanceId &&
            stored.Registration.ImageHash == MutationCallBinding.TargetDigest(databaseTarget) &&
            candidate.Position >= 0 && candidate.Position < stored.Intent.Count,
            "REQUEST_CONFLICT", 4, "Signed evidence differs from original request/destination custody.");
        var frozen = stored.Intent.EventAt(candidate.Position);
        Errors.Require(frozen.BlockId == incoming.Id &&
            Binary.Hex(incoming.Signer) == databaseTarget.Signer &&
            incoming.LedgerId == databaseTarget.LedgerId &&
            incoming.Compression == (frozen.Compress ? 1 : 0) &&
            incoming.EventBytes.AsSpan().SequenceEqual(frozen.Body),
            "REQUEST_CONFLICT", 4, "Signed evidence differs from its exact frozen event.");
        var result = retained.Blocks.SingleOrDefault(b => b.Block.Hash == incoming.Hash &&
            b.Block.Raw.AsSpan().SequenceEqual(incoming.Raw));
        Errors.Require(stored.PreparationConfirmed && stored.AcceptanceConfirmed &&
            stored.Ahead is null && result is not null &&
            stored.RecordedPublications.Take(stored.ConfirmedPublicationCount).Any(p =>
                p.Position == candidate.Position && p.Hash == incoming.Hash),
            "REQUEST_RECOVERY_REQUIRED", 4,
            "Original request recovery must establish publication before import can return a duplicate.");
        // A request-specific reset fence cannot revoke a past publication or
        // authorize completion of a remaining event. Validate, never clear it.
        _ = ReadOriginalResetFence(candidate.Request);
        return result;
    }
    internal MutationRoutedClassifications ClassifyHistory(MutationAuthenticatedCall call,
        Guid correlation, MutationHistoryInput selection)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ClassifyHistory, correlation, historyInput: selection);
            _ = DatabaseBinding();
            RequireHistoryFacts();
            ledger.RequireSettledMutationArtifacts();
            var observed = ledger.CaptureManagedStatus();
            history.Verify(observed.Local);
            history.VerifySharedCandidates(observed.Local, ledger.Limits);
            var byId = observed.Local.Blocks.ToDictionary(x => x.Block.Id);
            var selected = new List<MutationBlockStatus>(selection.Keys.Count);
            foreach (var key in selection.Keys)
            {
                Errors.Require(byId.TryGetValue(key.Block, out var found) && found.Block.Hash == key.Hash,
                    "REQUEST_HISTORY_INCOMPLETE", 4, "A selected exact original is absent or conflicting.");
                selected.Add(MutationHistoryInput.Describe(found!));
            }
            // One coherent owner observation, metadata only. It cannot change
            // a prior receipt or serve as SQL/publication/absence evidence.
            return new(databaseTarget, correlation, selected.AsReadOnly());
        }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    internal void RequireImportCohortCapacity(int count)
    {
        if (serviceTarget is not null)
            Errors.Require(count <= MutationHistoryInput.MaxKeys, "RESOURCE_LIMIT", 5,
                "Split the registered import batch before submission; its final status cohort is bounded.");
    }

    internal IReadOnlyDictionary<string, MutationBlockStatus> ClassifyImported(IEnumerable<MutationBlockKey> keys)
    {
        EnsureConfig();
        if (serviceTarget is not null)
        {
            if (!MutationClientPlatform.Supported)
                throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered classification requires its installed service.");
            return MutationLegacyRouting.Classify(serviceTarget, MutationHistoryInput.Select(keys))
                .ToDictionary(x => x.Hash, StringComparer.Ordinal);
        }
        return Snapshot().Blocks.Select(MutationHistoryInput.Describe)
            .ToDictionary(x => x.Hash, StringComparer.Ordinal);
    }
}
