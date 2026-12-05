using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Offline evidence correspondence only. Authenticated candidate custody and
// matching retained bytes do not establish qualified destination publication.
[SupportedOSPlatform("windows")]
internal static class MutationRecoveryArtifactInspection
{
    private const int MaxDetails = 4096;
    internal sealed record CandidateRow(Guid Request, int Position, Guid Block, string SignedHash,
        int SignedBytes, bool UnfinishedNamespace, string? MatchingRetainedHash);
    internal sealed record CandidateSummary(string Code, bool Read, int Total = 0,
        int RequestBound = 0, int Imports = 0, int UnfinishedNames = 0,
        int MatchingRetainedOriginals = 0, int WithoutObservedOriginal = 0,
        bool RetainedInventoryAvailable = false, IReadOnlyList<CandidateRow>? Artifacts = null);

    internal static CandidateSummary Observe(MutationHistory history, MutationJournal journal,
        MutationDatabaseTarget target, IReadOnlySet<Guid> requests,
        IReadOnlyDictionary<Guid, SignedBlock>? retained, ResourceLimits limits, CancellationToken stop,
        IReadOnlyDictionary<Guid, Guid> blockOwners, Action<Guid>? requestCandidateObserved = null)
    {
        int total = 0, requestBound = 0, imports = 0, unfinished = 0, matching = 0, absent = 0;
        var details = new List<CandidateRow>();
        history.ObserveCandidates(limits, stop, (candidate, incompleteName) => {
            Errors.Require(details.Count < MaxDetails, "RESOURCE_LIMIT", 5,
                "Signed-candidate accounting detail exceeds its bound; no truncated success is returned.");
            if (blockOwners.TryGetValue(candidate.Block.Id, out var owner))
                Errors.Require(owner == candidate.Request, "REQUEST_CONFLICT", 4,
                    "Signed candidate conflicts with the original request owning its block GUID.");
            else Errors.Require(candidate.Request == Guid.Empty, "REQUEST_HISTORY_INCOMPLETE", 4,
                "Request-bound candidate lacks complete original block ownership.");
            if (candidate.Request == Guid.Empty)
            {
                // Existing authenticated import envelopes use the separate
                // empty-request/-1 domain; never reinterpret it as SQL custody.
                Errors.Require(candidate.Position == -1, "REQUEST_BINDING_UNESTABLISHED", 4,
                    "Incoming artifact has an invalid correlation domain.");
                imports++;
            }
            else
            {
                RequireRequestCandidate(candidate, journal, target, requests);
                requestBound++;
                requestCandidateObserved?.Invoke(candidate.Request);
            }
            string? matchedHash = null;
            if (retained is not null)
            {
                if (retained.TryGetValue(candidate.Block.Id, out var original))
                {
                    Errors.Require(original.Hash == candidate.Block.Hash &&
                        original.Raw.AsSpan().SequenceEqual(candidate.Block.Raw),
                        "BLOCK_GUID_CONFLICT", 4, "Retained original differs from signed candidate bytes.");
                    matching++;
                    matchedHash = original.Hash;
                }
                else absent++;
            }
            if (incompleteName) unfinished++;
            details.Add(new(candidate.Request, candidate.Position, candidate.Block.Id, candidate.Block.Hash,
                candidate.Block.Raw.Length, incompleteName, matchedHash));
            total++;
        });
        return new("SIGNED_CANDIDATE_CORRESPONDENCE_OBSERVED", true, total, requestBound,
            imports, unfinished, matching, absent, retained is not null, details.AsReadOnly());
    }

    // Shared by private-envelope and root-temporary inspection. This observes
    // original custody; it is not authority to complete or newly sign a block.
    private static void RequireRequestCandidate(MutationHistory.Candidate candidate,
        MutationJournal journal, MutationDatabaseTarget target, IReadOnlySet<Guid> requests)
    {
        Errors.Require(requests.Contains(candidate.Request), "REQUEST_HISTORY_INCOMPLETE", 4,
            "Signed candidate has no inventoried original request.");
        Errors.Require(journal.ReadCancellation(candidate.Request) is null,
            "REQUEST_RECOVERY_REQUIRED", 4,
            "Signed candidate conflicts with a cancellation record; preserve both.");
        var stored = journal.Read(candidate.Request);
        Errors.Require(stored.Intent.Request == candidate.Request &&
            stored.Registration.Application == target.InstanceId &&
            stored.Registration.Principal == "UDDL-DATABASE-KEY-v1" &&
            stored.Registration.ImageHash == MutationCallBinding.TargetDigest(target) &&
            stored.Registration.Epoch > 0, "REQUEST_BINDING_UNESTABLISHED", 4,
            "Signed candidate does not bind the exact original destination.");
        Errors.Require(stored.PreparationConfirmed && stored.AcceptanceConfirmed,
            "ACCEPTANCE_UNCONFIRMED", 4,
            "Signed candidate lacks independently confirmed original acceptance.");
        Errors.Require(candidate.Position >= 0 && candidate.Position < stored.Intent.Count,
            "REQUEST_CONFLICT", 4, "Candidate position is outside its frozen request.");
        var frozen = stored.Intent.EventAt(candidate.Position);
        Errors.Require(frozen.BlockId == candidate.Block.Id &&
            candidate.Block.Compression == (frozen.Compress ? 1 : 0) &&
            candidate.Block.LedgerId == target.LedgerId &&
            Binary.Hex(candidate.Block.Signer) == target.Signer &&
            frozen.Body.AsSpan().SequenceEqual(candidate.Block.EventBytes),
            "REQUEST_CONFLICT", 4, "Candidate differs from the original identity, frozen GUID, representation or body.");
        foreach (var receipt in stored.RecordedPublications)
            if (receipt.Position == candidate.Position) MatchReceipt(receipt, candidate);
        if (stored.Ahead is { } ahead && ahead.Position == candidate.Position)
            MatchReceipt(ahead, candidate);
    }

    internal static void RequireTemporaryCorrespondence(SignedBlock temporary,
        MutationHistory history, MutationJournal journal, MutationDatabaseTarget target,
        IReadOnlySet<Guid> requests, ResourceLimits limits)
    {
        var candidate = history.ReadCandidate(temporary.Id, limits);
        Errors.Require(candidate is not null && candidate.Block.Hash == temporary.Hash &&
            candidate.Block.Raw.AsSpan().SequenceEqual(temporary.Raw),
            "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
            "Original temporary lacks an exact authenticated custody envelope; preserve it.");
        if (candidate!.Request == Guid.Empty)
            Errors.Require(candidate.Position == -1, "REQUEST_BINDING_UNESTABLISHED", 4,
                "Temporary import has an invalid custody domain.");
        else RequireRequestCandidate(candidate, journal, target, requests);
    }

    private static void MatchReceipt(MutationRecordedPublication receipt, MutationHistory.Candidate candidate)
        => Errors.Require(receipt.Block == candidate.Block.Id && receipt.Hash == candidate.Block.Hash,
            "REQUEST_CONFLICT", 4, "Publication journal differs from its exact signed candidate.");
}
