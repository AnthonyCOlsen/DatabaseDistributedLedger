using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    private MutationSharedHistory? sharedHistory;
    private long sharedHistoryVersion, sharedHistoryObservationVersion;
    private bool copyingAlreadyKnownHistory;
    internal long SharedHistoryVersion => sharedHistoryVersion;
    internal long SharedHistoryObservationVersion => sharedHistoryObservationVersion;

    internal void BindSharedHistory(MutationSharedHistory shared)
    {
        if (Environment.CurrentManagedThreadId != ownerThread || entered || sharedHistory is not null)
            throw new InvalidOperationException("Bind shared history once on the idle acquiring thread.");
        sharedHistory = shared;
        ledger.BindMutationSharedHistory(shared, this);
        shared.Attach(this);
    }

    internal void RevalidateReaders() => reconstruction.RevalidateReaders();
    private void WithdrawReaders() => reconstruction.Withdraw();

    private void ChangingSharedHistory(SignedBlock? fresh = null)
    {
        // Shared authority can invalidate another registered cut before a swap.
        bool shared = sharedHistory?.HasOtherLocations == true;
        bool later = !shared && fresh is not null && reconstruction.IsLaterEvent(fresh);
        if (shared) sharedHistory!.RevalidateReaders();
        else if (!later) RevalidateReaders();
        long observation = checked(sharedHistoryObservationVersion + 1);
        long safety = copyingAlreadyKnownHistory ? sharedHistoryVersion : checked(sharedHistoryVersion + 1);
        sharedHistoryObservationVersion = observation;
        sharedHistoryVersion = safety;
#if UDDL_WIN_REGISTERED_WAL
        // A pre-persistence wake would start the worker's RPC deadline while
        // this same serialized owner is still publishing an ineligible event.
        if (later && reconstruction.Observe().Ready)
        {
            projectionAdvisory.SignalLaterEvent(fresh!.Timestamp, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            return;
        }
#endif
        projectionAdvisory.Signal();
    }

    internal SignedBlock[] CaptureSharedHistory()
    {
        Enter();
        try
        {
            ValidateOriginalTarget(ledger, databaseTarget);
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            var snapshot = ledger.EvaluateRetained();
            history.Verify(snapshot);
            retainedGenerations.VerifyKnownHistory(snapshot);
            ledger.RequireSettledMutationArtifacts();
            history.VerifySharedCandidates(snapshot, ledger.Limits);
            return snapshot.Blocks.Select(b => b.Block).ToArray();
        }
        finally { entered = false; }
    }



    internal MutationRecoveryObservation? AdvanceRetainedImport()
    {
        Enter();
        try
        {
            ValidateOriginalTarget(ledger, databaseTarget);
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            if (historyUncertain)
            {
                try
                {
                    // This changes only knowledge/checkpoint metadata; any novel
                    // signed-byte effect already invalidated shared safety before
                    // its original write. A known maintenance copy remains local.
                    return RecoveryWork.Run("HISTORY_RECONCILIATION",null,()=>{
                        sharedHistoryObservationVersion = checked(sharedHistoryObservationVersion + 1);
                        history.Reconcile(ledger.EvaluateRetained());
                        historyUncertain = false;
                        return new(null, "HISTORY_KNOWLEDGE_RECONCILED", true);
                    });
                }
                catch (EventLogFailure) { throw; }
                catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException) { }
            }
            var candidate = history.FindPendingImport(ledger.Limits);
            if (candidate is null) return null;
            // The local owner may retry this exact retained incoming artifact.
            // It still passes historical authority, shared facts, freshness and
            // namespace confirmation inside TryRecoverImportedHistory.
            return RecoveryWork.Run("RETAINED_IMPORT",null,()=>{
                bool knownCopy = sharedHistory?.IsKnownElsewhere(this, candidate.Block) == true;
                copyingAlreadyKnownHistory = knownCopy;
                try
                {
                    bool recovered = TryRecoverImportedHistory(candidate.Block);
                    return new(null, recovered ? "RETAINED_IMPORT_COMPLETED" : "RETAINED_IMPORT_UNRESOLVED", recovered);
                }
                finally { copyingAlreadyKnownHistory = false; }
            });
        }
        catch (LedgerException e) { return new(null, e.Code, false); }
        catch (IOException) { return new(null, "IMPORT_RECOVERY_IO_ERROR", false); }
        catch (UnauthorizedAccessException) { return new(null, "IMPORT_RECOVERY_ACCESS_DENIED", false); }
        finally { entered = false; }
    }

    private bool TryRecoverImportedHistory(SignedBlock incoming)
    {
        var retained = history.ReadCandidate(incoming.Id, ledger.Limits);
        if (retained is null || retained.Request != Guid.Empty) return false;
        Errors.Require(retained.Position == -1 && retained.Block.Raw.AsSpan().SequenceEqual(incoming.Raw),
            "BLOCK_GUID_CONFLICT", 4, "Import retry differs from the exact retained incoming artifact.");
        if (!historyUncertain)
        {
            try
            {
                var observed = ledger.EvaluateRetained();
                history.Verify(observed);
                if (observed.Blocks.Any(b => b.Block.Hash == incoming.Hash)) return false;
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException) { }
        }
        bool changed = false;
        try
        {
            _ = ledger.CompleteMutationImport(incoming.Raw, (prospective, original) => {
                ChangingSharedHistory();
                changed = true;
                history.StagePublication(prospective, original, Guid.Empty, -1, ledger.Limits);
            });
            history.Complete(ledger.EvaluateRetained());
            historyUncertain = false;
            return true;
        }
        catch { if (changed) historyUncertain = true; throw; }
    }

    internal MutationRecoveryObservation MaintainKnownLocation()
    {
        try
        {
            var raw = sharedHistory?.NextMaintenance(this);
            if (raw is null) return new(null, "MAINTENANCE_CURRENT", false);
            // Only this private selection path may classify a write as a copy of
            // exact bytes already authenticated in the shared known-history set.
            // No caller-supplied input can enable this scope.
            copyingAlreadyKnownHistory = true;
            try { ImportKnownHistory(raw); }
            finally { copyingAlreadyKnownHistory = false; }
            return new(null, "MAINTENANCE_COPY_COMPLETED", true);
        }
        catch (LedgerException e) { return new(null, e.Code, false); }
        catch (IOException) { return new(null, "MAINTENANCE_IO_ERROR", false); }
        catch (UnauthorizedAccessException) { return new(null, "MAINTENANCE_ACCESS_DENIED", false); }
    }
}
