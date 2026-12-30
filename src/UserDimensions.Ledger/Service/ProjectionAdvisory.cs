using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Subscribers share the next pulse; there is no per-event output queue. A
// missed or coalesced pulse is recovered by reconciliation on the next tick.
internal sealed class ProjectionAdvisory
{
    private TaskCompletionSource pulse = NewPulse();
    private static TaskCompletionSource NewPulse() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task ObserveNext() => Volatile.Read(ref pulse).Task;
#if UDDL_WAL_TARGET_READER
    internal Action? Notify { get; init; }
    // Owned by the Ledger scheduler. A deadline can only wake a fresh
    // authenticated evaluation, never make an event eligible by itself.
    private long due = long.MaxValue;
    internal void Schedule(long utcMs) => due = Math.Min(due, utcMs);
    internal void Tick(long utcMs)
    {
        if (due == long.MaxValue || utcMs < due) return;
        due = long.MaxValue;
        Notify?.Invoke();
    }
#endif
#if UDDL_WIN_REGISTERED_WAL
    // Only a hint from the most recent authenticated scan. The scheduler
    // wakes discovery, which still recomputes eligibility from actual UTC.
    internal long ObservedDelayMs { private get; set; }

    internal void SignalLaterEvent(long timestamp, long now)
    {
        long delay = ObservedDelayMs;
        if (delay > 0 && timestamp < long.MaxValue - delay && timestamp + delay > now)
        {
            Schedule(timestamp + delay);
            Interlocked.Exchange(ref pulse, NewPulse()).TrySetResult();
            return;
        }
        Signal();
    }
#endif

    internal void Signal()
    {
#if UDDL_WIN_REGISTERED_WAL
        ObservedDelayMs = 0; // Includes configuration changes: rescan immediately.
#endif
        Interlocked.Exchange(ref pulse, NewPulse()).TrySetResult();
#if UDDL_WAL_TARGET_READER
        Notify?.Invoke();
#endif
    }

    internal static async Task<bool> WaitForPulse(Task pulse, TimeSpan maximum, CancellationToken stop)
    {
        try { await pulse.WaitAsync(maximum, stop).ConfigureAwait(false); return true; }
        catch (TimeoutException) { return false; }
    }

    // A discovery snapshot is taken on the same owning service before examining
    // the backlog. Detect a pulse consumed in the discovery-to-wait interval
    // without retaining a backlog of hints or recapturing history on this path.
    internal static Task<bool> WaitAfterDiscovery(Task? baseline, Task current, TimeSpan maximum, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        return baseline is not null && !ReferenceEquals(baseline, current)
            ? Task.FromResult(true) : WaitForPulse(current, maximum, stop);
    }
}

internal sealed record MutationRoutedProjectionHint(MutationDatabaseTarget Target, Guid Correlation, bool Changed);

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    private readonly ProjectionAdvisory projectionAdvisory = new();
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    internal MutationRoutedProjectionHint StartPilotFeed(MutationAuthenticatedCall call, Guid correlation, PilotSender sender)
    {
        _ = ObserveProjectionPulse(call, correlation); // same per-call proof and database binding
#if UDDL_WAL_PILOT
        Errors.Require(databaseTarget.DatabasePath == ProjectionStagingWriter.PilotWriter.Target,
            "SERVICE_BINDING_MISMATCH", 4, "Unexpected pilot target.");
#endif
        sender.Attach(reconstruction.Push);
        return new(databaseTarget, correlation, true);
    }
#endif

    internal Task ObserveProjectionPulse(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.WaitProjectionHint, correlation);
            _ = DatabaseBinding();
            return projectionAdvisory.ObserveNext();
        }
        finally { entered = false; }
    }
}
