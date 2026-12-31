using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// A single status observation, scoped to the same worker and admitted cut.
// Keep only exact recent identities, never the progress map or a writer reference.
internal sealed record ProjectionEffects(RegistrationSelection Selection, long Worker, Guid Generation,
    Guid Checkpoint, ImmutableDictionary<(Guid, string), string> Values)
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal static ProjectionEffects Capture(BlockWindow window, ProjectionStagingWriter.VerifiedProgress progress,
        IReadOnlyDictionary<(Guid, string), bool> ages)
    {
        var values = ImmutableDictionary.CreateBuilder<(Guid, string), string>();
        foreach (var block in window.Recent)
        {
            var id = block.Id;
            var key = (id, block.Digest);
            if (block.Kind >= 0x20) continue;
            if (!progress.Applied.TryGetValue(id, out var digest))
            {
                if (ages.GetValueOrDefault(key)) values[key] = "pending";
                continue;
            }
            // Evaluated does not mean applied. Require complete v5 disposition evidence.
            if (digest != block.Digest || progress.FullyOmitted is null || progress.Deferred is null ||
                progress.SchemaConflicts is null || progress.ValueConflicts is null || progress.OmissionCounts is null ||
                progress.SchemaConflicts.Contains(id) || progress.ValueConflicts.Contains(id)) continue;
            bool omitted = progress.FullyOmitted.Contains(id);
            if (progress.OmissionCounts.ContainsKey(id) != omitted) continue; // partial or ambiguous
            if (progress.Deferred.Contains(id))
            {
                if (!omitted) values[key] = "pending";
            }
            else values[key] = omitted ? "omitted" : "applied";
        }
        return new(window.Selection, window.Worker, progress.Generation, progress.Checkpoint, values.ToImmutable());
    }
}

// A sample describes a past owner observation, never permission to read.
// Worker and revision are local to this registration feed. Unknown until
// an existing authenticated operation yields a sample.
internal sealed record ProjectionSample(RegistrationSelection Selection, long Worker, long Revision,
    long ObservedUtcMs, string State, string? ReadGateReason, string Availability,
    ProjectionStatusCheckpoint? Checkpoint, Guid? LastCompletedGeneration,
    int? PendingByAge, int? PendingAuthorization, int? PendingDependencies,
    Guid? ActiveReplayId, string? ActivePhase)
{
    internal ProjectionEffects? Effects { get; init; }
}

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
            p.PendingDependencies, p.ActiveReplayId, p.ActivePhase) { Effects = status.Effects };
        Interlocked.CompareExchange(ref current, new Entry(sample, signal), prior);
    }
}
