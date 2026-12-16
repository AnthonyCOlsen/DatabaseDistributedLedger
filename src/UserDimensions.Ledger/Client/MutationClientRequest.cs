using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// This is the native adapter's owned frozen request, not a new transaction or
// authority source. The evaluator hands over its already-retained final effects.
// No SQL, projection access, signing or event rewriting occurs in this owner.
internal enum MutationClientNext { None, Submit, Lookup, Resume }
// Zero late-error fields mean no retained error was observed, not proof that an
// earlier process never lost an unpersisted diagnostic. StorageConfirmed refers
// only to this diagnostic observation/write, never to publication or freshness.
internal readonly record struct MutationClientNativeDiagnostics(
    int Original, int FinalError, int CleanupError, bool StorageConfirmed)
{
    internal int Effective => Original is not (0 or 101) ? Original :
        FinalError != 0 ? FinalError : CleanupError != 0 ? CleanupError : Original;
}
internal sealed record MutationClientCompletion(Guid Request, int NativeResult,
    bool PossibleSubmission, bool PublicationComplete, bool Retrieved, string Code,
    MutationClientNext Next, MutationRequestObservation? Observation)
{
    internal bool NativeResultKnown { get; init; } = true;
    internal bool ExactFrozenContent { get; init; } = true;
    internal bool PreparationConfirmed { get; init; }
    internal bool AcceptanceConfirmed { get; init; }
    internal bool CancellationObserved { get; init; }
    internal bool CancellationConfirmed { get; init; }
    internal bool ExecutionAbandoned { get; init; }
    internal bool AbandonmentConfirmed { get; init; }
}

// These checks consume the transport's already validated, exact-request
// observations. They preserve historical facts; they do not authenticate a
// reply, establish durability, or turn a successful lookup into publication.
internal static class MutationClientEvidence
{
    internal static bool IsObsoleteTerminal(MutationRequestObservation? observation)
        => observation?.Code == "OBSOLETE_NOT_PUBLISHED";

    internal static void RequireContinuation(MutationRequestObservation? previous,
        MutationRequestObservation current)
    {
        if (previous is null) return;
        Errors.Require(previous.Request == current.Request &&
            previous.FrozenContentHash == current.FrozenContentHash &&
            previous.Events.Count == current.Events.Count &&
            (!previous.PreparedObserved || current.PreparedObserved) &&
            (!previous.PreparationConfirmed || current.PreparationConfirmed) &&
            (!previous.AcceptanceConfirmed || current.AcceptanceConfirmed) &&
            (!previous.PublicationComplete || current.PublicationComplete) &&
            (!previous.CancellationObserved || current.CancellationObserved) &&
            (!previous.CancellationConfirmed || current.CancellationConfirmed) &&
            (!previous.ExecutionFenced || current.ExecutionFenced) &&
            (!previous.ExecutionFenceConfirmed || current.ExecutionFenceConfirmed) &&
            (!previous.ExecutionAbandoned || current.ExecutionAbandoned) &&
            (!previous.AbandonmentConfirmed || current.AbandonmentConfirmed),
            "SERVICE_RESPONSE_INVALID", 4,
            "Original request binding or previously established custody evidence changed.");
        for (int i = 0; i < previous.Events.Count; i++)
        {
            var before = previous.Events[i];
            var after = current.Events[i];
            Errors.Require(before.Position == after.Position && before.Block == after.Block &&
                (before.Hash is null || before.Hash == after.Hash) &&
                (!before.RecordedDurable || after.RecordedDurable) &&
                (before.RetainedStatus != "obsolete_not_published" || after.RetainedStatus == "obsolete_not_published"),
                "SERVICE_RESPONSE_INVALID", 4,
                "Original event identity, signed hash or recorded durable publication changed.");
        }
        // Retained classification may change with authenticated canonical history.
        // It is deliberately not compared as a monotonic publication fact.
    }

    internal static bool Advanced(MutationRequestObservation? previous,
        MutationRequestObservation? current)
    {
        if (current is null) return false;
        if (previous is null) return true;
        // RequireContinuation has already checked identity and monotonic facts.
        // A changed diagnostic or classification alone cannot drive more calls.
        if ((!previous.PreparedObserved && current.PreparedObserved) ||
            (!previous.PreparationConfirmed && current.PreparationConfirmed) ||
            (!previous.AcceptanceConfirmed && current.AcceptanceConfirmed) ||
            (!previous.PublicationComplete && current.PublicationComplete) ||
            (!previous.CancellationObserved && current.CancellationObserved) ||
            (!previous.CancellationConfirmed && current.CancellationConfirmed) ||
            (!previous.ExecutionAbandoned && current.ExecutionAbandoned) ||
            (!previous.AbandonmentConfirmed && current.AbandonmentConfirmed) ||
            (!previous.HeadObserved && current.HeadObserved)) return true;
        for (int i = 0; i < previous.Events.Count; i++)
        {
            var before = previous.Events[i];
            var after = current.Events[i];
            if ((before.Hash is null && after.Hash is not null) ||
                (!before.RecordedDurable && after.RecordedDurable) ||
                (before.RetainedStatus != "obsolete_not_published" && after.RetainedStatus == "obsolete_not_published")) return true;
        }
        return false;
    }
}

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed class MutationClientRequest : MutationNativeRequest
{
    private readonly MutationClientConnection connection;
    private readonly MutationClientSpool.Lease frozen;
    private readonly object gate = new();
    private bool active, disposed, leaseDisposed;
    private MutationClientCompletion latest;
    private int nativeResult;
    private MutationClientNativeDiagnostics diagnostics;
    internal override MutationClientNativeDiagnostics Diagnostics { get { lock (gate) return diagnostics; } }

    internal override Guid Request => frozen.Intent.Request;
    internal override MutationClientCompletion Snapshot { get { lock (gate) return latest; } }

    internal MutationClientRequest(MutationClientConnection connection, MutationClientSpool.Lease frozen,
        MutationClientNativeDiagnostics retainedDiagnostics)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(frozen);
        // SQLite ROW is provisional and cannot hand off transaction completion.
        // DONE denotes the successful completion boundary; its success result is
        // returned by the native caller only after PublicationComplete is true.
        if ((retainedDiagnostics.Original & 255) == 100 || retainedDiagnostics.Original < 0)
            throw new ArgumentException("A terminal native result is required.");
        this.connection = connection;
        this.frozen = frozen;
        diagnostics = retainedDiagnostics;
        nativeResult = diagnostics.Effective;
        latest = new(Request, nativeResult, frozen.MayHaveSubmitted, false, false,
            frozen.MayHaveSubmitted ? "RECONCILIATION_REQUIRED" : "FROZEN_NOT_SUBMITTED",
            frozen.MayHaveSubmitted || !diagnostics.StorageConfirmed
                ? MutationClientNext.Lookup : MutationClientNext.Submit, null);
    }

    private void Begin()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5, "Another operation owns the frozen request.");
            active = true;
        }
    }
    private void End()
    {
        lock (gate)
        {
            active = false;
            if (disposed) ReleaseLease();
        }
    }
    private void ReleaseLease()
    {
        if (!leaseDisposed) { leaseDisposed = true; frozen.Dispose(); }
    }

    // Native evaluation errors remain primary even if surviving effects are
    // published. Cleanup may add an error but cannot erase an earlier one.
    internal override MutationClientCompletion PreserveNativeError(int error, bool cleanup)
    {
        if (error <= 0 || (error & 255) is 0 or 100 or 101)
            throw new ArgumentException("A native failure code is required.");
        Begin();
        try
        {
            // Retain the error in memory before I/O. Failure to persist cannot
            // turn this live handle back into a successful native completion.
            lock (gate)
            {
                diagnostics = cleanup
                    ? diagnostics with { CleanupError = diagnostics.CleanupError == 0 ? error : diagnostics.CleanupError, StorageConfirmed = false }
                    : diagnostics with { FinalError = diagnostics.FinalError == 0 ? error : diagnostics.FinalError, StorageConfirmed = false };
                nativeResult = diagnostics.Effective;
                latest = latest with { NativeResult = nativeResult };
            }
            _ = frozen.RecordNativeFailure(error, cleanup);
            var retained = frozen.ReadNativeDiagnostics();
            lock (gate)
            {
                int final = retained.FinalError != 0 ? retained.FinalError : diagnostics.FinalError;
                int clean = retained.CleanupError != 0 ? retained.CleanupError : diagnostics.CleanupError;
                diagnostics = retained with { FinalError = final, CleanupError = clean,
                    StorageConfirmed = retained.StorageConfirmed &&
                        final == retained.FinalError && clean == retained.CleanupError };
                nativeResult = diagnostics.Effective;
                latest = latest with { NativeResult = nativeResult };
                return latest;
            }
        }
        catch (Exception e) when (Recoverable(e))
        {
            // Reconciliation remains callable; this does not cancel, submit or
            // change any already established service/publication facts.
            return Unavailable(ErrorCode(e));
        }
        finally { End(); }
    }

    private MutationClientCompletion Record(MutationPipeReply reply)
    {
        lock (gate)
        {
            Errors.Require(reply.Request == Request, "REQUEST_CONFLICT", 4,
                "A reply cannot replace the original frozen request.");
            // Only the full-F correspondence-checked observation can discharge
            // this native completion. Retained-only lookup is not sufficient.
            var observed = reply.Observation;
            if (observed is not null)
                MutationClientEvidence.RequireContinuation(latest.Observation, observed);
            bool prepared = latest.PreparationConfirmed || (reply.Retrieved && observed?.PreparationConfirmed == true);
            bool accepted = latest.AcceptanceConfirmed || (reply.Retrieved && observed?.AcceptanceConfirmed == true);
            bool complete = latest.PublicationComplete || (reply.Retrieved && observed?.PublicationComplete == true);
            bool canceled = latest.CancellationObserved || (reply.Retrieved && observed?.CancellationObserved == true);
            bool cancellationConfirmed = latest.CancellationConfirmed || (reply.Retrieved && observed?.CancellationConfirmed == true);
            Errors.Require(!canceled || (!prepared && !accepted && !complete), "SERVICE_RESPONSE_INVALID", 4,
                "Cancellation and irreversible custody cannot both win.");
            bool abandoned = latest.ExecutionAbandoned || (reply.Retrieved && observed?.ExecutionAbandoned == true);
            bool abandonmentConfirmed = latest.AbandonmentConfirmed || (reply.Retrieved && observed?.AbandonmentConfirmed == true);
            Errors.Require(!abandoned || (prepared && !canceled && !complete), "SERVICE_RESPONSE_INVALID", 4,
                "Abandonment preserves original preparation and is neither cancellation nor successful publication.");
            bool possible = prepared || latest.PossibleSubmission || frozen.MayHaveSubmitted || reply.PossibleSubmission;
            var next = complete || cancellationConfirmed || abandonmentConfirmed ||
                MutationClientEvidence.IsObsoleteTerminal(observed ?? latest.Observation) ? MutationClientNext.None :
                canceled ? (reply.Retrieved && observed?.CancellationObserved == true
                    ? MutationClientNext.Resume : MutationClientNext.Lookup) :
                reply.Retrieved && observed is not null
                    ? (observed.ExecutionFenced ? MutationClientNext.Lookup : MutationClientNext.Resume) :
                !possible && diagnostics.StorageConfirmed && frozen.CanMakeFirstSubmission
                    ? MutationClientNext.Submit : MutationClientNext.Lookup;
            latest = new(Request, nativeResult, possible, complete, reply.Retrieved && observed is not null,
                observed?.Code ?? reply.Code, next, observed ?? latest.Observation) {
                    PreparationConfirmed = prepared, AcceptanceConfirmed = accepted,
                    CancellationObserved = canceled, CancellationConfirmed = cancellationConfirmed,
                    ExecutionAbandoned = abandoned, AbandonmentConfirmed = abandonmentConfirmed
                };
            if(reply.Retrieved && observed is not null)
                NativeCommitEventLog.Observed(EventCallCorrelation.Current,connection.DiagnosticTarget,observed,reply.Receipt);
            return latest;
        }
    }

    private MutationClientCompletion Unavailable(string code)
    {
        lock (gate)
        {
            latest = latest with {
                NativeResult = nativeResult, Retrieved = false,
                PossibleSubmission = latest.PossibleSubmission || frozen.MayHaveSubmitted,
                Code = code, Next = latest.PublicationComplete || latest.CancellationConfirmed || latest.AbandonmentConfirmed ||
                    MutationClientEvidence.IsObsoleteTerminal(latest.Observation) ? MutationClientNext.None :
                    !latest.CancellationObserved && !latest.PossibleSubmission && !frozen.MayHaveSubmitted &&
                        diagnostics.StorageConfirmed && frozen.CanMakeFirstSubmission
                        ? MutationClientNext.Submit : MutationClientNext.Lookup
            };
            return latest;
        }
    }

    // Exactly one first submission. The lease durably records send intent before
    // acceptance-capable bytes. Never repeat Prepare after an interrupted call,
    // including a locally uncertain send-intent write.
    internal override async Task<MutationClientCompletion> Submit(CancellationToken stop)
    {
        Begin();
        try
        {
            NativeEventLog.BindActiveRequest(connection.DiagnosticTarget,Request,frozen.Intent.Count);
            lock (gate)
            {
                Errors.Require(latest.Next == MutationClientNext.Submit &&
                    frozen.CanMakeFirstSubmission && !frozen.MayHaveSubmitted, "CLIENT_RECONCILIATION_REQUIRED", 4,
                    "This frozen request requires lookup, not another first submission.");
                Errors.Require(diagnostics.StorageConfirmed, "CLIENT_DIAGNOSTIC_UNCERTAIN", 6,
                    "Known native errors must be preserved before first submission.");
            }
            var result = Record(await connection.Prepare(frozen, stop).ConfigureAwait(false));
            if (result.PublicationComplete || result.Next != MutationClientNext.Resume) return result;
            return await Continue(stop).ConfigureAwait(false);
        }
        catch (Exception e) when (Recoverable(e))
        {
            return InterruptedOrUnavailable(e,stop);
        }
        finally { End(); }
    }

    // Read-only evidence lookup; neither a successful lookup nor close/reset is
    // an instruction to rerun SQL, create another request or clear its spool.
    // Explicit correlated pre-P cancellation only. A P/A response is retained,
    // never converted into cancellation or silently resumed by this operation.
    internal override async Task<MutationClientCompletion> Cancel(CancellationToken stop)
    {
        Begin();
        try
        {
            frozen.ForbidFirstSubmission();
            return Record(await connection.Cancel(frozen, stop).ConfigureAwait(false));
        }
        catch (Exception e) when (Recoverable(e)) { return Unavailable(ErrorCode(e)); }
        finally { End(); }
    }

    internal override async Task<MutationClientCompletion> Lookup(CancellationToken stop)
    {
        Begin();
        try { return Record(await connection.Lookup(frozen, stop).ConfigureAwait(false)); }
        catch (Exception e) when (Recoverable(e)) { return Unavailable(ErrorCode(e)); }
        finally { End(); }
    }

    internal override async Task<MutationClientCompletion> Resume(CancellationToken stop)
    {
        Begin();
        try
        {
            NativeEventLog.BindActiveRequest(connection.DiagnosticTarget,Request,frozen.Intent.Count);
            // First re-establish exact original custody. An absent/unreadable
            // observation is not permission to turn Resume into Prepare.
            var result = Record(await connection.Lookup(frozen, stop).ConfigureAwait(false));
            if (result.PublicationComplete || result.Next != MutationClientNext.Resume) return result;
            return await Continue(stop).ConfigureAwait(false);
        }
        catch (Exception e) when (Recoverable(e)) { return InterruptedOrUnavailable(e,stop); }
        finally { End(); }
    }

    private async Task<MutationClientCompletion> Continue(CancellationToken stop)
    {
        // Each service call publishes at most one event and releases its context
        // between events. The bounded loop leaves revocation/ingestion runnable.
        // It never repeats a call after missing delivery evidence.
        for (int i = 0; i <= frozen.Intent.Count; i++)
        {
            // Lookup remains available. Do not use this full-F native owner to
            // advance work while its known native errors are not preserved.
            // Independently accepted service recovery remains autonomous.
            if (!Diagnostics.StorageConfirmed) return Unavailable("CLIENT_DIAGNOSTIC_UNCERTAIN");
            stop.ThrowIfCancellationRequested();
            var previous = Snapshot.Observation;
            var result = Record(await connection.Resume(frozen, stop).ConfigureAwait(false));
            if (result.PublicationComplete || result.Next != MutationClientNext.Resume ||
                !result.Retrieved || !MutationClientEvidence.Advanced(previous, result.Observation))
                return result; // Preserve the exact blocked/no-progress diagnostic.
        }
        int consumed=frozen.Intent.Count+1;
        var count=EventLogSchema.Number(consumed);
        NativeCommitEventLog.Terminated(EventCallCorrelation.Current,connection.DiagnosticTarget,Request,
            "COMPLETION_PENDING",new("RESOURCE",null,null,count,count,"COUNT"));
        return Unavailable("COMPLETION_PENDING");
    }

    private MutationClientCompletion InterruptedOrUnavailable(Exception error,CancellationToken stop)
    {
        if(error is OperationCanceledException interrupted)
            NativeCommitEventLog.Terminated(EventCallCorrelation.Current,connection.DiagnosticTarget,Request,
                "CALL_INTERRUPTED",OperationDeadline.Interrupted(interrupted,stop,null));
        else if(error is LedgerException { DiagnosticLimit:{} limit } known)
            NativeCommitEventLog.Terminated(EventCallCorrelation.Current,connection.DiagnosticTarget,Request,known.Code,limit);
        else NativeCommitEventLog.Returned(EventCallCorrelation.Current,connection.DiagnosticTarget,Request,ErrorCode(error));
        return Unavailable(ErrorCode(error));
    }

    private static bool Recoverable(Exception e) => e is LedgerException or IOException or
        UnauthorizedAccessException or OperationCanceledException or InvalidOperationException or ArgumentException;
    private static string ErrorCode(Exception e) => e is LedgerException le ? le.Code :
        e is OperationCanceledException ? "CALL_INTERRUPTED" : "CLIENT_COMPLETION_UNAVAILABLE";

    public override void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            if (!active) ReleaseLease();
            // The active operation retains its lease through its finally.
            // Destruction does not cancel service custody or erase correlation.
        }
    }
}
