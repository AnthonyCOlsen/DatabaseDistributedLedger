using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Internal adapter ownership only; no native/public API or producer permission.
// A retained-only owner cannot satisfy the original native completion contract.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal abstract class MutationNativeRequest : IDisposable
{
    internal abstract Guid Request { get; }
    internal abstract MutationClientCompletion Snapshot { get; }
    internal virtual bool HasNativeDiagnostics => true;
    internal abstract MutationClientNativeDiagnostics Diagnostics { get; }
    internal abstract MutationClientCompletion PreserveNativeError(int error, bool cleanup);
    internal abstract Task<MutationClientCompletion> Submit(CancellationToken stop);
    internal abstract Task<MutationClientCompletion> Cancel(CancellationToken stop);
    internal abstract Task<MutationClientCompletion> Lookup(CancellationToken stop);
    internal abstract Task<MutationClientCompletion> Resume(CancellationToken stop);
    public abstract void Dispose();
}

// Native recovery uses this only after demonstrably missing client F, never as
// fallback for corrupt bytes, permission failure or failed diagnostic repair.
// An explicit service-observation caller may also select this separate route;
// it makes no claim about local F/native evidence. The pre-existing target-bound
// spool retains the original GUID under cross-process ownership before traffic.
// Only the authenticated service establishes its own retained-intent facts.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed class MutationRetainedNativeRequest : MutationNativeRequest
{
    private readonly MutationClientConnection connection;
    private readonly IDisposable reference;
    private readonly object gate = new();
    private bool active, disposed, released;
    private MutationClientCompletion latest;

    internal override Guid Request { get; }
    internal override MutationClientCompletion Snapshot { get { lock (gate) return latest; } }
    internal override bool HasNativeDiagnostics => false;
    internal override MutationClientNativeDiagnostics Diagnostics
        => throw new LedgerException("NATIVE_DIAGNOSTICS_UNAVAILABLE", 4,
            "The original client payload/native diagnostics are unavailable.");

    internal MutationRetainedNativeRequest(MutationClientConnection connection, Guid request, IDisposable reference,
        string initialCode = "CLIENT_PAYLOAD_MISSING_LOOKUP_RETAINED")
    {
        this.connection = connection;
        this.reference = reference;
        Request = request;
        latest = new(request, 0, true, false, false, initialCode,
            MutationClientNext.Lookup, null) { NativeResultKnown = false, ExactFrozenContent = false };
    }

    private void Begin()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5, "A retained-request operation is active.");
            active = true;
        }
    }
    private void End()
    {
        lock (gate)
        {
            active = false;
            if (disposed) Release();
        }
    }
    private void Release()
    {
        if (!released) { released = true; reference.Dispose(); }
    }

    private MutationClientCompletion Unavailable(string code)
    {
        lock (gate)
        {
            latest = latest with {
                Retrieved = false, Code = code,
                Next = latest.PublicationComplete || latest.CancellationConfirmed || latest.AbandonmentConfirmed ||
                    MutationClientEvidence.IsObsoleteTerminal(latest.Observation)
                    ? MutationClientNext.None : MutationClientNext.Lookup
            };
            return latest;
        }
    }

    private MutationClientCompletion Record(MutationPipeReply reply)
    {
        Errors.Require(reply.Request == Request, "REQUEST_CONFLICT", 4,
            "Retained recovery cannot change its original request.");
        if (!reply.Retrieved) return Unavailable(reply.Code);
        var observed = reply.RetainedObservation;
        Errors.Require(observed is not null, "SERVICE_RESPONSE_INVALID", 4,
            "Retained recovery requires a complete correlated service observation.");
        lock (gate)
        {
            var previous = latest.Observation;
            MutationClientEvidence.RequireContinuation(previous, observed!);
            bool terminal = observed!.PublicationComplete || observed.CancellationConfirmed || observed.AbandonmentConfirmed ||
                MutationClientEvidence.IsObsoleteTerminal(observed);
            latest = new(Request, 0, true, observed.PublicationComplete, true,
                observed.PublicationComplete ? "RETAINED_PUBLICATION_NATIVE_UNKNOWN" : observed.Code,
                terminal ? MutationClientNext.None :
                    observed.ExecutionFenced ? MutationClientNext.Lookup :
                    observed.PreparedObserved || observed.CancellationObserved
                        ? MutationClientNext.Resume : MutationClientNext.Lookup, observed) {
                NativeResultKnown = false, ExactFrozenContent = false,
                PreparationConfirmed = observed.PreparationConfirmed,
                AcceptanceConfirmed = observed.AcceptanceConfirmed,
                CancellationObserved = observed.CancellationObserved,
                CancellationConfirmed = observed.CancellationConfirmed,
                ExecutionAbandoned = observed.ExecutionAbandoned,
                AbandonmentConfirmed = observed.AbandonmentConfirmed
            };
            return latest;
        }
    }

    // No qualified native F means no first Submit, new cancellation, error invention or
    // local settlement. These refusals perform no service or storage operation.
    private MutationClientCompletion Reject()
    {
        Begin();
        try { return Unavailable("CLIENT_FROZEN_PAYLOAD_REQUIRED"); }
        finally { End(); }
    }
    internal override MutationClientCompletion PreserveNativeError(int error, bool cleanup) => Reject();
    internal override Task<MutationClientCompletion> Submit(CancellationToken stop) => Task.FromResult(Reject());
    internal override Task<MutationClientCompletion> Cancel(CancellationToken stop) => Task.FromResult(Reject());

    internal override async Task<MutationClientCompletion> Lookup(CancellationToken stop)
    {
        Begin();
        try { return Record(await connection.LookupRetained(Request, stop).ConfigureAwait(false)); }
        catch (Exception e) when (Recoverable(e)) { return Unavailable(Code(e)); }
        finally { End(); }
    }

    internal override async Task<MutationClientCompletion> Resume(CancellationToken stop)
    {
        Begin();
        try
        {
            // Read the same authenticated original first. Bare absence, a bound
            // reservation without service F, or uncertain evidence cannot submit.
            var read = Record(await connection.LookupRetained(Request, stop).ConfigureAwait(false));
            if (!read.Retrieved || read.Next != MutationClientNext.Resume) return read;
            // One existing service continuation only. P must still establish A
            // before signing; lost replies return to Lookup, never automatic retry.
            return Record(await connection.ResumeRetained(Request, stop).ConfigureAwait(false));
        }
        catch (Exception e) when (Recoverable(e)) { return Unavailable(Code(e)); }
        finally { End(); }
    }

    private static bool Recoverable(Exception e) => e is LedgerException or IOException or
        UnauthorizedAccessException or OperationCanceledException or InvalidOperationException or ArgumentException;
    private static string Code(Exception e) => e is LedgerException le ? le.Code :
        e is OperationCanceledException ? "CALL_INTERRUPTED" : "RETAINED_RECOVERY_UNAVAILABLE";

    public override void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            if (!active) Release();
        }
        // No payload, correlation or service custody is removed on handle close.
    }
}
