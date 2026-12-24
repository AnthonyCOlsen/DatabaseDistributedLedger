#if UDDL_WAL_TARGET_READER
namespace UserDimensions.Ledger;

internal sealed partial class MutationService
{
    private readonly ISqlProjectionEngine sqlEngine;

    private static LedgerException WalUnavailable() => new("PROJECTION_RECOVERY_REQUIRED", 4,
        "The exact registered WAL owner and installation evidence are required.");

    internal static void RequireWalRecovery(ProjectionInstallReceipt.Recovery recovery, bool connected)
    {
        var evidence = recovery.Evidence;
        if (!connected || (recovery.CandidatePresent && !recovery.PendingWitness) ||
            (recovery.PendingWitness && !evidence.WalCommit) ||
            (evidence.WalCommit && (evidence.StageLeaf is not null || evidence.PredecessorAbsent)))
            throw WalUnavailable();
    }

    // A prior reservation is not permission to manufacture a new event.
    // Check the original ticket before completing any pending installation.
    private EventLogCustody.Ticket? CheckWalDebt(ProjectionInstallEvidence evidence,
        ProjectionApplicationContext owner, bool pending)
    {
        var context = EventDiagnostics.Current ?? throw WalUnavailable();
        context.RequireHealthy();
        var debt = context.Writer.Outstanding(databaseTarget);
        if (!owner.Connected) throw WalUnavailable();
        if (debt.Length == 0 && !pending) return null;
        if (debt.Length != 1 || debt[0].Event != "PROJECTION_CHECKPOINT_COMMITTED" ||
            debt[0].Recovery is not CheckpointLogRecovery proof || !proof.Matches(evidence))
            throw WalUnavailable();
        return debt[0];
    }

    private void ConfirmWalCheckpoint(ProjectionInstallReceipt receipts,
        ProjectionStagingWriter.VerifiedProgress verified, ProjectionApplicationContext owner)
    {
        var confirmed = receipts.ReadConfirmedEvidence() ?? throw WalUnavailable();
        if (verified.WalSnapshot?.Confirms(databaseTarget, verified, confirmed) != true)
            throw WalUnavailable();
        var context = EventDiagnostics.Current ?? throw WalUnavailable();
        if (CheckWalDebt(confirmed, owner, pending: false) is { } ticket)
        {
            if (ticket.Recovery is not CheckpointLogRecovery proof ||
                proof.VerifiedDetail(confirmed, verified) is not { } details) throw WalUnavailable();
            if (context.Pilot is { Owner.Ordinary:true } permit)
            {
                PilotCheckpoint.Require(ticket == permit.Owner.Ticket);
                permit.Owner.BeginSettlement(permit, confirmed);
            }
            context.Writer.Establish(ticket, details, context.Root);
            context.RequireHealthy();
            if (!owner.Connected || context.Writer.Outstanding(databaseTarget).Length != 0)
                throw WalUnavailable();
        }
        context.ObserveCheckpoint(verified.Checkpoint, verified.Generation);
    }

    // In-place recovery never publishes a stage or resubmits work. Only the
    // matching committed SQLite view under an independent prior reservation
    // may settle an interrupted append. Keep ambiguity and any debt closed.
    private ProjectionStagingWriter.VerifiedProgress RecoverWal(ProjectionInstallReceipt.Recovery recovery,
        ProjectionInstallReceipt receipts, ProjectionNativeImage engine, ProjectionApplicationContext owner,
        Func<ProjectionStagingWriter.VerifiedProgress, bool> canonical)
    {
        var expected = recovery.Evidence;
        RequireWalRecovery(recovery, owner.Connected);
        var context = EventDiagnostics.Current ?? throw WalUnavailable();
        var permit = context.Pilot;
        ProjectionInstallEvidence? prior = null;
        if (recovery.PendingWitness)
        {
            if (permit is not { Owner.Ordinary:true, Operation:MutationCallOperation.ExecuteProjection } ||
                permit.Owner.Evidence != expected || !recovery.CandidatePresent ||
                CheckWalDebt(expected, owner, pending:true) != permit.Owner.Ticket)
                throw WalUnavailable();
            prior = receipts.WalPredecessor(expected);
        }
        var current = sqlEngine.OpenVerified(expected, engine, prior);
        if (!canonical(current) || !owner.Connected) throw WalUnavailable();
        if (recovery.PendingWitness)
        {
            if (CheckWalDebt(expected, owner, pending:true) != permit!.Owner.Ticket ||
                receipts.WalPredecessor(expected) != prior) throw WalUnavailable();
            if (current.WalSnapshot?.Confirms(databaseTarget, current, prior!) == true)
            {
                permit.Owner.Abandon(permit, receipts, current);
                context.Writer.ResolveAbandonedWal(permit.Owner, context.Root);
                context.RequireHealthy();
                if (!owner.Connected || context.Writer.Outstanding(databaseTarget).Length != 0)
                    throw WalUnavailable();
                return current;
            }
            return receipts.ConfirmReserved(expected.ReplayId, current);
        }
        if (receipts.ReadConfirmedEvidence() != expected) throw WalUnavailable();
        return current;
    }
}
#endif
