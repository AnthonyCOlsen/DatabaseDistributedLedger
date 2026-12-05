using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Finite offline diagnostics under the installed service identity. The ordinary
// database-proof protocol cannot use this route. No original signing key is read;
// no confirmation, checkpoint promotion, setup, cleanup or recovery effect occurs.
[SupportedOSPlatform("windows")]
internal static class MutationRecoveryInspection
{
    // Finite operator evidence, never an absence, disposition or activation grant.
    // Hashes identify exact preserved bytes without exposing payloads or key material.
    private const int MaxEventDetails = 4096;
    private sealed record EventRow(int Position, Guid Block, string? FrozenBodyDigest,
        string? RecordedHash, bool ReceiptCheckpointConfirmed, string? RetainedHash);
    private sealed record RequestRow(Guid Request, string Code, bool JournalRead,
        bool PreparationConfirmed = false, bool AcceptanceConfirmed = false,
        bool CancellationCheckpointConfirmed = false, int RequiredEvents = 0,
        int ConfirmedJournalPublications = 0, bool PendingPublicationCheckpoint = false,
        int MatchingRetainedReceipts = 0, bool ResetExecutionFenced = false,
        bool ResetFenceConfirmed = false, int MatchingRetainedEvents = 0,
        int RetainedEventsWithoutReceipt = 0, int SignedCandidatesObserved = 0,
        Guid? Business = null, string? FrozenContentHash = null, IReadOnlyList<EventRow>? Events = null,
        bool ResetAbandonmentObserved = false, bool ResetAbandonmentConfirmed = false,
        int AbandonedExecutions = 0);

    private sealed record HistoryRow(string Code, bool Verified, int CanonicalFiles = 0,
        int MatchedTemporaryOriginals = 0);

    private sealed record ResetRow(string Code, bool Read, MutationResetMapping.Observation? Mapping = null,
        MutationResetOriginal.Observation? OriginalRecovery = null,
        MutationResetFiles.Observation? ReplacementFiles = null);

    internal static int Run(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop)
    {
        Errors.Require(args.Length == 6 && args[0] == "service" && args[1] == "recovery-inspect" &&
            args[2] == "--registry" && args[4] == "--database", "INVALID_ARGUMENT", 2,
            "Use service recovery-inspect --registry ABS --database ABS.");
        // Capture disposes all credentials/leases before any receipt is emitted.
        var result = Capture(args[3], args[5], stop);
        bool complete = result.History.Verified && result.Candidates.Read && result.Reset.Read && result.Consents.Read &&
            result.Rows.All(row => row.JournalRead);
        stdout.WriteLine(JsonSerializer.Serialize(new {
            ok = complete, operation = "service.recovery-inspect", scope = "request_journals_and_retained_history",
            target_digest = result.TargetDigest, requests = result.Rows,
            original_signing_key = "not_read_or_required",
            identity_files = result.ManifestObservation, replacement_activation = "not_established",
            retained_history = result.History, signed_candidates = result.Candidates, reset_mapping = result.Reset,
            consent_artifacts = result.Consents, consent_external_use = "not_established",
            signed_artifact_accounting = "not_complete",
            publication_complete = "not_established", reset_eligibility = "not_established",
            mutation_authorization = "not_granted", recovery_effects = "none",
            event_details_limit = MaxEventDetails,
            missing_retained_hash = "not_observed_in_verified_retained_set_not_proof_of_absence"
        }));
        if (!complete) stderr.WriteLine("RECOVERY_REQUIRED: Original request or retained-history evidence remains unresolved and unchanged.");
        return complete ? 0 : 4;
    }

    private static void RequireOriginalRegistration(MutationRegistration registration, MutationDatabaseTarget target)
        => Errors.Require(registration.Application == target.InstanceId &&
            registration.Principal == "UDDL-DATABASE-KEY-v1" &&
            registration.ImageHash == MutationCallBinding.TargetDigest(target) && registration.Epoch > 0,
            "REQUEST_BINDING_UNESTABLISHED", 4,
            "Journal registration does not establish this exact original database destination.");

    private static int MatchRecordedOriginals(MutationJournalRead observed, InstanceManifest original,
        IReadOnlyDictionary<Guid, SignedBlock>? retained)
    {
        Errors.Require(retained is not null, "HISTORY_EVIDENCE_UNAVAILABLE", 4,
            "Request receipt correspondence requires the complete retained-history observation.");
        int matched = 0;
        foreach (var receipt in observed.RecordedPublications) Match(receipt);
        if (observed.Ahead is { } ahead) Match(ahead);
        return matched;

        void Match(MutationRecordedPublication receipt)
        {
            Errors.Require(receipt.Position >= 0 && receipt.Position < observed.Intent.Count,
                "REQUEST_CONFLICT", 4, "Recorded publication is outside its frozen request.");
            var frozen = observed.Intent.EventAt(receipt.Position);
            Errors.Require(retained!.TryGetValue(receipt.Block, out var block) &&
                receipt.Block == frozen.BlockId && block.Hash == receipt.Hash &&
                Binary.Hex(block.Signer) == original.PublicKey &&
                block.Compression == (frozen.Compress ? 1 : 0) &&
                block.EventBytes.AsSpan().SequenceEqual(frozen.Body),
                "REQUEST_HISTORY_INCOMPLETE", 4,
                "Publication receipt does not match its exact retained original and frozen body.");
            matched++;
        }
    }

    // Account signed retained originals even when a reply/journal receipt was
    // lost. These counts are NOT qualified publication, absence of signatures,
    // abandonment or permission to dispose of any artifact.
    private static (int Retained, int WithoutReceipt) MatchFrozenOriginals(MutationJournalRead observed,
        MutationDatabaseTarget target, IReadOnlyDictionary<Guid, SignedBlock>? retained)
    {
        Errors.Require(retained is not null, "HISTORY_EVIDENCE_UNAVAILABLE", 4,
            "Frozen-event accounting requires the complete retained-history observation.");
        var receiptPositions = observed.RecordedPublications.Select(r => r.Position).ToHashSet();
        if (observed.Ahead is { } ahead) receiptPositions.Add(ahead.Position);
        int matches = 0, withoutReceipt = 0;
        for (int position = 0; position < observed.Intent.Count; position++)
        {
            var frozen = observed.Intent.EventAt(position);
            if (!retained!.TryGetValue(frozen.BlockId, out var block)) continue;
            Errors.Require(observed.PreparationConfirmed && observed.AcceptanceConfirmed &&
                block.LedgerId == target.LedgerId && Binary.Hex(block.Signer) == target.Signer &&
                block.Compression == (frozen.Compress ? 1 : 0) &&
                block.EventBytes.AsSpan().SequenceEqual(frozen.Body),
                "REQUEST_HISTORY_CONFLICT", 4,
                "Retained original conflicts with its exact frozen event or confirmed custody.");
            matches++;
            if (!receiptPositions.Contains(position)) withoutReceipt++;
        }
        return (matches, withoutReceipt);
    }
    private sealed record CaptureResult(string TargetDigest, IReadOnlyList<RequestRow> Rows, HistoryRow History,
        MutationRecoveryArtifactInspection.CandidateSummary Candidates, ResetRow Reset,
        MutationConsentStore.Inspection Consents, IReadOnlyDictionary<Guid, SignedBlock>? Retained,
        string ManifestObservation);

    private static CaptureResult Capture(
        string registryPath, string databasePath, CancellationToken stop)
    {
        using var owner = MutationRecoveryOwnership.Open(registryPath, databasePath, stop);
        return CaptureOwned(owner, stop);
    }

    // Prerequisites for explicit request phases. The caller keeps this same
    // exclusive owner through staging, fences and any permitted abandonment.
    // This is never global signed-absence proof or disposal/activation authority.
    internal sealed record ResetInventory(IReadOnlyList<Guid> Requests, IReadOnlyList<Guid> Consents,
        IReadOnlyList<string> AccountedTargets, AuthorizationSnapshot History);

    internal static ResetInventory RequireResetPreparation(MutationRecoveryOwnership owner,
        CancellationToken stop, bool forAbandonment = false)
    {
        var captured = CaptureOwned(owner, stop);
        RequireAccountedCapture(captured);
        var accounted = forAbandonment && owner.HasRelatedLocations
            ? RequireSharedResetAccounting(owner, captured, stop)
            : Array.AsReadOnly(new[] { captured.TargetDigest });
        // External delivery/use of signed consent is deliberately not inferred.
        // Retire only further execution of these exact local requests and keep
        // all issued bytes. Unsettled original custody/result still blocks.
        if (forAbandonment)
            Errors.Require(captured.Consents.Requests.All(row => row.IntentCheckpointConfirmed &&
                !row.UnfinishedNamespace && (!row.SignedArtifactObserved || row.ResultCheckpointConfirmed)),
                "RESET_CONSENT_ACCOUNTING_REQUIRED", 4,
                "Original consent preparation/result must be settled before local execution retirement.");
        var unfinished = new List<Guid>();
        foreach (var row in captured.Rows)
        {
            stop.ThrowIfCancellationRequested();
            if (row.Code == "CANCELLATION_JOURNAL_OBSERVED")
            {
                Errors.Require(row.CancellationCheckpointConfirmed, "RESET_ACCOUNTING_REQUIRED", 4,
                    "An unconfirmed cancellation must retain its original recovery path.");
                continue;
            }
            Errors.Require(row.Code == "REQUEST_JOURNAL_OBSERVED" && row.PreparationConfirmed &&
                !row.PendingPublicationCheckpoint &&
                row.MatchingRetainedEvents == row.ConfirmedJournalPublications &&
                row.RetainedEventsWithoutReceipt == 0,
                "RESET_ACCOUNTING_REQUIRED", 4,
                "Original preparation and every observed publication must be reconciled before execution retirement.");
            if (row.ConfirmedJournalPublications == row.RequiredEvents) continue;
            if (forAbandonment)
                Errors.Require(owner.Checkpoints.Read(MutationCheckpointKind.Request, row.Request).Pending is null,
                    "RESET_ACCOUNTING_REQUIRED", 4,
                    "An unsettled preparation/acceptance/publication checkpoint cannot become terminal disposition.");
            unfinished.Add(row.Request);
        }
        return new(unfinished.AsReadOnly(), forAbandonment
            ? Array.AsReadOnly(captured.Consents.Requests.Select(row => row.Request).ToArray())
            : Array.Empty<Guid>(), accounted,
            AuthorizationReplay.Evaluate(captured.Retained!.Values,
                new LedgerBinding(owner.Target.LedgerId, owner.Target.GenesisHash)));
    }

    private static void RequireAccountedCapture(CaptureResult captured)
    {
        Errors.Require(captured.History.Verified && captured.Candidates.Read &&
            captured.Reset.Read && captured.Consents.Read && captured.Retained is not null &&
            captured.Rows.All(row => row.JournalRead), "RESET_ACCOUNTING_REQUIRED", 4,
            "Reset preparation requires complete original request and signed-artifact evidence.");
        Errors.Require(captured.History.MatchedTemporaryOriginals == 0 &&
            captured.Candidates.UnfinishedNames == 0 && captured.Candidates.WithoutObservedOriginal == 0,
            "RESET_ACCOUNTING_REQUIRED", 4,
            "Resolve preserved signed temporaries/candidates before execution retirement.");
    }

    // All participating owners remain held until the explicit reset phase ends.
    // This union is known authenticated history, NOT remote completeness or a
    // destination publication receipt. Other locations receive no reset effects.
    private static IReadOnlyList<string> RequireSharedResetAccounting(
        MutationRecoveryOwnership owner, CaptureResult origin, CancellationToken stop)
    {
        const long maxBytes = 128L * 1024 * 1024;
        long bytes = 0;
        var locations = new List<(MutationRecoveryOwnership Owner, CaptureResult Capture)> { (owner, origin) };
        ChargeCapture(origin);
        foreach (var related in owner.OpenRelatedOwners(stop))
        {
            stop.ThrowIfCancellationRequested();
            var captured = CaptureOwned(related, stop);
            RequireAccountedCapture(captured);
            ChargeCapture(captured); // refuse before retaining another location in the union
            locations.Add((related, captured));
        }
        var originals = new Dictionary<Guid, SignedBlock>();
        var requests = new HashSet<Guid>();
        var reservedBlocks = new HashSet<Guid>();
        var business = new HashSet<(Guid Instance, Guid Business)>();
        foreach (var location in locations)
        {
            stop.ThrowIfCancellationRequested();
            foreach (var block in location.Capture.Retained!.Values)
            {
                stop.ThrowIfCancellationRequested();
                if (originals.TryGetValue(block.Id, out var prior))
                    Errors.Require(prior.Raw.AsSpan().SequenceEqual(block.Raw),
                        "BLOCK_GUID_CONFLICT", 4, "Related locations retain different originals for one GUID.");
                else originals.Add(block.Id, block);
            }
            foreach (var row in location.Capture.Rows)
            {
                stop.ThrowIfCancellationRequested();
                Errors.Require(row.Business is not null && row.Events is not null &&
                    requests.Add(row.Request), "REQUEST_DESTINATION_CONFLICT", 4,
                    "Original request identity is missing or claimed by multiple destinations.");
                if (!row.CancellationCheckpointConfirmed)
                    Errors.Require(business.Add((location.Owner.Target.InstanceId, row.Business!.Value)),
                        "REQUEST_CONFLICT", 4, "An original business operation is claimed more than once.");
                foreach (var item in row.Events!)
                    Errors.Require(reservedBlocks.Add(item.Block), "REQUEST_CONFLICT", 4,
                        "Related request/disposition records claim the same event GUID.");
            }
            foreach (var consent in location.Capture.Consents.Requests)
            {
                stop.ThrowIfCancellationRequested();
                Errors.Require(consent.IntentCheckpointConfirmed && !consent.UnfinishedNamespace &&
                    (!consent.SignedArtifactObserved || consent.ResultCheckpointConfirmed),
                    "RESET_SHARED_ACCOUNTING_REQUIRED", 4,
                    "Related consent artifacts are not settled; no external-use conclusion is inferred.");
            }
        }
        foreach (var location in locations)
        {
            foreach (var row in location.Capture.Rows)
            {
                stop.ThrowIfCancellationRequested();
                if (row.Code == "CANCELLATION_JOURNAL_OBSERVED")
                {
                    Errors.Require(!row.Events!.Any(e => originals.ContainsKey(e.Block)),
                        "REQUEST_HISTORY_CONFLICT", 4,
                        "A canceled request conflicts with a signed original at a related location.");
                    continue;
                }
                var frozen = location.Owner.Journal.Read(row.Request);
                for (int position = 0; position < frozen.Intent.Count; position++)
                {
                    stop.ThrowIfCancellationRequested();
                    var item = frozen.Intent.EventAt(position);
                    if (!originals.TryGetValue(item.BlockId, out var block)) continue;
                    Errors.Require(frozen.PreparationConfirmed && frozen.AcceptanceConfirmed &&
                        block.LedgerId == location.Owner.Target.LedgerId &&
                        Binary.Hex(block.Signer) == location.Owner.Target.Signer &&
                        block.Compression == (item.Compress ? 1 : 0) &&
                        block.EventBytes.AsSpan().SequenceEqual(item.Body),
                        "REQUEST_HISTORY_CONFLICT", 4,
                        "Related signed original differs from its frozen owner, body or confirmed custody.");
                }
            }
        }
        return Array.AsReadOnly(locations.Select(l => l.Capture.TargetDigest).ToArray());

        void ChargeCapture(CaptureResult captured)
        {
            foreach (var block in captured.Retained!.Values)
            {
                stop.ThrowIfCancellationRequested();
                Charge(checked(block.Raw.LongLength * 8 + block.EventBytes.LongLength * 4 + 256));
            }
            foreach (var row in captured.Rows)
                Charge(checked(256L + (row.Events?.Count ?? 0) * 128L));
            Charge(checked(512L * captured.Consents.Requests.Count));
        }

        void Charge(long amount)
        {
            Errors.Require(amount >= 0 && amount <= maxBytes - bytes, "RESOURCE_LIMIT", 5,
                "Shared reset accounting exceeds its bounded working set; no partial success.");
            bytes += amount;
        }
    }

    private static CaptureResult CaptureOwned(
        MutationRecoveryOwnership owner, CancellationToken stop)
    {
        var target = owner.Target;
        var original = owner.Original;
        var checkpoints = owner.Checkpoints;
        var journal = owner.Journal;
        var allocations = journal.InspectRecoveryAllocations(
            owner.Limits, stop);
        var ids = new HashSet<Guid>(allocations.Keys);
        // Missing local slots cannot disappear from the report just because
        // directory enumeration omitted them. Independent witnesses also own IDs.
        foreach (var id in checkpoints.Identities(MutationCheckpointKind.Request))
        {
            Errors.Require(ids.Contains(id) || ids.Count < MutationJournal.MaxRequestSlots,
                "RESOURCE_LIMIT", 5, "Combined request/witness inventory exceeds its bound.");
            ids.Add(id);
        }
        foreach (var id in journal.InspectResetFenceRequests(
            owner.Limits, stop))
        {
            Errors.Require(ids.Contains(id) || ids.Count < MutationJournal.MaxRequestSlots, "RESOURCE_LIMIT", 5,
                "Combined request/reset witness inventory exceeds its bound.");
            ids.Add(id);
        }
        HistoryRow historyRow;
        IReadOnlyDictionary<Guid, SignedBlock>? retained = null;
        try
        {
            var history = owner.OpenHistory();
            var limits = owner.Limits;
            var observation = MutationRetainedHistoryInspection.ReadOwnedOriginal(target.InstanceRoot, original, limits, stop,
                block => MutationRecoveryArtifactInspection.RequireTemporaryCorrespondence(
                    block, history, journal, target, ids, limits));
            var snapshot = observation.Snapshot;
            history.Verify(snapshot); // Read only: no learning, promotion or reclassification.
            // Do not let a failed freshness/checkpoint verification leave an
            // apparently usable retained set for request or candidate accounting.
            retained = snapshot.Blocks.ToDictionary(b => b.Block.Id, b => b.Block);
            historyRow = new("RETAINED_HISTORY_AND_CHECKPOINT_OBSERVED", true, snapshot.Blocks.Count,
                observation.TemporaryOriginals);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            historyRow = new(e is LedgerException le ? le.Code : "HISTORY_EVIDENCE_UNAVAILABLE", false);
        }
        var rows = new List<RequestRow>(ids.Count);
        int eventDetails = 0;
        var blockOwners = new Dictionary<Guid, Guid>();
        var resetFences = new List<MutationResetFenceRead>();
        foreach (var id in ids.Order())
        {
            stop.ThrowIfCancellationRequested();
            try
            {
                var resetFence = journal.ReadResetFence(id);
                var abandonment = journal.ReadResetAbandonment(id);
                if (allocations.TryGetValue(id, out bool staging) && staging)
                {
                    rows.Add(new(id, "REQUEST_ALLOCATION_RESERVED_UNMATERIALIZED", false));
                    continue; // Exact F is absent; do not guess whether P or C owns the reservation.
                }
                var canceled = journal.ReadCancellation(id);
                if (canceled is not null)
                {
                    RequireOriginalRegistration(canceled.Registration, target);
                    foreach (var block in canceled.Blocks) ClaimBlock(block, id);
                    Errors.Require(retained is not null, "HISTORY_EVIDENCE_UNAVAILABLE", 4,
                        "Cancellation inspection requires retained-history evidence.");
                    Errors.Require(!canceled.Blocks.Any(id => retained!.ContainsKey(id)),
                        "REQUEST_RECOVERY_REQUIRED", 4,
                        "Cancellation conflicts with retained signed originals; preserve all evidence.");
                    ReserveEventDetails(canceled.Blocks.Count);
                    var canceledEvents = canceled.Blocks.Select((block, position) =>
                        new EventRow(position, block, null, null, false, null)).ToArray();
                    rows.Add(new(id, "CANCELLATION_JOURNAL_OBSERVED", true,
                        CancellationCheckpointConfirmed: canceled.Confirmed, RequiredEvents: canceled.Blocks.Count,
                        Business: canceled.Business, FrozenContentHash: canceled.FrozenContentHash,
                        Events: Array.AsReadOnly(canceledEvents)));
                    continue;
                }
                var observed = journal.Read(id);
                RequireOriginalRegistration(observed.Registration, target);
                for (int position = 0; position < observed.Intent.Count; position++)
                    ClaimBlock(observed.Intent.BlockAt(position), id);
                int matchedReceipts = MatchRecordedOriginals(observed, original, retained);
                var frozenOriginals = MatchFrozenOriginals(observed, target, retained);
                if (resetFence is not null) resetFences.Add(resetFence);
                ReserveEventDetails(observed.Intent.Count);
                var details = new List<EventRow>(observed.Intent.Count);
                var recorded = observed.RecordedPublications.ToDictionary(r => r.Position);
                var confirmed = observed.RecordedPublications.Take(observed.ConfirmedPublicationCount)
                    .Select(r => r.Position).ToHashSet();
                if (observed.Ahead is { } ahead) recorded.Add(ahead.Position, ahead);
                for (int position = 0; position < observed.Intent.Count; position++)
                {
                    stop.ThrowIfCancellationRequested();
                    var frozen = observed.Intent.EventAt(position);
                    recorded.TryGetValue(position, out var receipt);
                    retained!.TryGetValue(frozen.BlockId, out var originalBlock);
                    details.Add(new(position, frozen.BlockId, Binary.Hex(SHA256.HashData(frozen.Body)),
                        receipt?.Hash, confirmed.Contains(position), originalBlock?.Hash));
                }
                rows.Add(new(id, "REQUEST_JOURNAL_OBSERVED", true,
                    observed.PreparationConfirmed, observed.AcceptanceConfirmed,
                    RequiredEvents: observed.Intent.Count,
                    ConfirmedJournalPublications: observed.ConfirmedPublicationCount,
                    PendingPublicationCheckpoint: observed.Ahead is not null,
                    MatchingRetainedReceipts: matchedReceipts,
                    ResetExecutionFenced: resetFence is not null, ResetFenceConfirmed: resetFence?.Confirmed == true,
                    MatchingRetainedEvents: frozenOriginals.Retained,
                    RetainedEventsWithoutReceipt: frozenOriginals.WithoutReceipt,
                    Business: observed.Intent.Business, FrozenContentHash: MutationCallBinding.ContentDigest(observed.Intent),
                    Events: details.AsReadOnly(),
                    ResetAbandonmentObserved: abandonment is not null,
                    ResetAbandonmentConfirmed: abandonment?.Confirmed == true,
                    AbandonedExecutions: abandonment?.AbandonedExecutions ?? 0));
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                rows.Add(new(id, e is LedgerException le ? le.Code : "REQUEST_EVIDENCE_UNAVAILABLE", false));
            }
        }
        var candidateCounts = new Dictionary<Guid, int>();
        MutationRecoveryArtifactInspection.CandidateSummary candidates;
        try
        {
            var history = owner.OpenHistory();
            candidates = MutationRecoveryArtifactInspection.Observe(history, journal, target, ids, retained,
                owner.Limits, stop, blockOwners,
                request => candidateCounts[request] = candidateCounts.GetValueOrDefault(request) + 1);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            candidates = new(e is LedgerException le ? le.Code : "CANDIDATE_EVIDENCE_UNAVAILABLE", false);
        }
        // Only attach counts after the COMPLETE bounded candidate pass succeeds.
        // A partial failed pass cannot become signed-artifact absence/accounting.
        if (candidates.Read)
            for (int index = 0; index < rows.Count; index++)
                rows[index] = rows[index] with {
                    SignedCandidatesObserved = candidateCounts.GetValueOrDefault(rows[index].Request)
                };
        MutationConsentStore.Inspection consents;
        try
        {
            var store = owner.OpenConsents();
            consents = store.Inspect(owner.Limits, stop);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            consents = new(e is LedgerException le ? le.Code : "CONSENT_EVIDENCE_UNAVAILABLE",
                false, Array.Empty<MutationConsentStore.InspectionRow>());
        }
        ResetRow reset;
        try
        {
            var mapping = owner.OpenResetMapping();
            var mappingObservation = mapping.Read();
            if (resetFences.Count != 0)
            {
                var binding = mapping.RequireStagedBinding();
                foreach (var fence in resetFences)
                    Errors.Require(fence.Reset == binding.Reset && fence.Replacement == binding.Replacement &&
                        fence.MappingDigest == binding.PacketDigest, "RESET_MAPPING_CONFLICT", 4,
                        "Request retirement differs from its original confirmed replacement mapping.");
            }
            var originalRecovery = mappingObservation.State == "REPLACEMENT_STAGED"
                ? owner.ReadResetOriginal(mapping) : null;
            var replacementFiles = originalRecovery?.State == "ORIGINAL_RECOVERY_RETAINED"
                ? owner.InspectReplacementFiles(mapping) : null;
            reset = new("RESET_MAPPING_OBSERVED", true, mappingObservation, originalRecovery, replacementFiles);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            reset = new(e is LedgerException le ? le.Code : "RESET_MAPPING_UNAVAILABLE", false);
        }
        // Even complete bounded correspondence is only an observation; it
        // cannot prove terminal zero, signed-artifact absence or reset readiness.
        return new(MutationCallBinding.TargetDigest(target), rows.AsReadOnly(), historyRow, candidates, reset, consents,
            retained, owner.ManifestObservation);

        void ReserveEventDetails(int count)
        {
            Errors.Require(count >= 0 && count <= MaxEventDetails - eventDetails,
                "RESOURCE_LIMIT", 5, "Recovery event detail inventory exceeds its bound; no truncated success is returned.");
            eventDetails += count;
        }

        void ClaimBlock(Guid block, Guid request)
        {
            Errors.Require(blockOwners.TryAdd(block, request), "REQUEST_CONFLICT", 4,
                "One block GUID is claimed by multiple original or canceled requests.");
        }
    }
}
