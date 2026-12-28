namespace UserDimensions.Ledger;

// A sample describes a past owner observation, never permission to read.
// Worker and revision are local to this registration feed. Unknown until
// an existing authenticated operation yields a sample.
internal sealed record ProjectionSample(RegistrationSelection Selection, long Worker, long Revision,
    long ObservedUtcMs, string State, string? ReadGateReason, string Availability,
    ProjectionStatusCheckpoint? Checkpoint, Guid? LastCompletedGeneration,
    int? PendingByAge, int? PendingAuthorization, int? PendingDependencies,
    Guid? ActiveReplayId, string? ActivePhase);

// Neither state is live. Even without an observed transition a historical
// sample is never admission evidence. Re-read the source for invalidation.
internal enum ProjectionFreshness { Unknown, ObservedOnly, Invalidated }
internal sealed record ProjectionReading(ProjectionSample Historical, ProjectionFreshness Freshness);

// Shared only as a one-way signal. No retained application, callbacks or leases.
internal sealed class ProjectionChange
{
    private int changed;
    internal bool Changed => Volatile.Read(ref changed) != 0;
    internal void Invalidate() => Volatile.Write(ref changed, 1);
}

// One projection slot per attached worker, alongside the bounded block feed.
// No projection history, work queue or owner reference.
// The single synchronous owner publishes in execution order. Retirement
// competes only with publication, never waits for a reader and is terminal.
internal sealed class ProjectionSamples(RegistrationSelection selection, long worker)
{
    private sealed record Entry(ProjectionSample? Value, ProjectionChange? Signal = null);
    private Entry? current = new(null);

    internal BlockActivity Blocks { get; } = new(selection, worker, TimeProvider.System);
    internal RegistrationSelection Selection => selection;
    internal ProjectionReading? Last
    {
        get
        {
            var entry = Volatile.Read(ref current);
            if (entry?.Value is not { } sample) return null;
            return new(sample, entry.Signal is null ? ProjectionFreshness.Unknown :
                entry.Signal.Changed ? ProjectionFreshness.Invalidated : ProjectionFreshness.ObservedOnly);
        }
    }
    internal void Retire()
    {
        Blocks.Retire();
        Interlocked.Exchange(ref current, null);
    }

    internal void Observe(MutationRoutedStatus status, ProjectionChange? signal = null) =>
        BeginPublication().Complete(status, signal);

    // Capture prior state before the operation. Retirement or another
    // publication in the interval must win over this completion.
    internal Publication BeginPublication() => new(this);

    internal readonly struct Publication(ProjectionSamples owner)
    {
        private readonly Entry? prior = Volatile.Read(ref owner.current);
        internal ProjectionSamples Owner => owner;
        internal void Complete(MutationRoutedStatus status, ProjectionChange? signal) =>
            owner.Complete(prior, status, signal);
    }

    private void Complete(Entry? prior, MutationRoutedStatus status, ProjectionChange? signal)
    {
        if (prior is null) return;

        var p = status.Projection;
        var checkpoint = p.State == "ready" && p.ReadGateReason is null ? p.Checkpoint : null;
        var sample = new ProjectionSample(selection, worker, (prior.Value?.Revision ?? 0) + 1,
            status.ObservedUtcMs, p.State, p.ReadGateReason, p.Availability,
            checkpoint, status.LastCompletedGeneration, p.PendingByAge, p.PendingAuthorization,
            p.PendingDependencies, p.ActiveReplayId, p.ActivePhase);
        Interlocked.CompareExchange(ref current, new Entry(sample, signal), prior);
    }
}
