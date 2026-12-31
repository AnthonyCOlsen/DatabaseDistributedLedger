using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// Opaque display selection only. The label can change while this selection remains stable.
internal readonly record struct RegistrationSelection(Guid HostRun, Guid Feed, long Ordinal);

// Membership as observed at publication. No inference about an active worker,
// projection generation, read admission, signed history or database authority.
internal sealed record RegistrationSnapshot(Guid HostRun, Guid Feed, long Revision,
    DateTimeOffset ObservedAt, ImmutableArray<RegistrationSelection> Registrations,
    ImmutableDictionary<RegistrationSelection, string> Labels);

// A reader retains only the latest immutable publication, never the host,
// registration records or a callback into service operations. Keep paths off the shared MCP catalog.
internal sealed class RegistrationView
{
    private sealed record Publication(RegistrationSnapshot Snapshot,
        Dictionary<RegistrationSelection, ProjectionSamples> Sources,
        Dictionary<RegistrationSelection, string> DashboardPaths);
    private Publication? current;
    internal RegistrationSnapshot? Current => Volatile.Read(ref current)?.Snapshot;

    // Require the same inventory at selection and read. A retained sample
    // can be displayed only as historical after its worker or feed ends.
    internal ProjectionReading? LastProjection(RegistrationSnapshot snapshot, RegistrationSelection selection)
    {
        var publication = Volatile.Read(ref current);
        if (publication is null || !ReferenceEquals(snapshot, publication.Snapshot) ||
            !publication.Sources.TryGetValue(selection, out var source)) return null;
        var sample = source.Last;
        return IsCurrent(snapshot) ? sample : null;
    }

    internal string? DashboardPath(RegistrationSnapshot snapshot, RegistrationSelection selection)
    {
        var publication = Volatile.Read(ref current);
        return publication is not null && ReferenceEquals(publication.Snapshot, snapshot)
            ? publication.DashboardPaths.GetValueOrDefault(selection) : null;
    }

    internal BlockWindow? Recent(RegistrationSnapshot snapshot, RegistrationSelection selection)
    {
        var publication = Volatile.Read(ref current);
        if (publication is null || !ReferenceEquals(snapshot, publication.Snapshot) ||
            !publication.Sources.TryGetValue(selection, out var source)) return null;
        var window = source.Blocks.Capture();
        return IsCurrent(snapshot) ? window : null;
    }

    // Compare against this source, not a revision from another run/feed.
    internal bool IsCurrent(RegistrationSnapshot? snapshot) =>
        snapshot is not null && ReferenceEquals(Current, snapshot);

    // The owner keeps the write capability. Readers get only the view.
    internal sealed class Publisher(Guid hostRun, Guid feed)
    {
        internal RegistrationView View { get; } = new();
        private Dictionary<MutationDatabaseRegistration, RegistrationSelection> bindings =
            new(ReferenceEqualityComparer.Instance);
        private long revision, ordinal, worker;
        private bool closed;

        // Owner side only, serialized with publication. A late observation
        // must not be attributed to a value-equal replacement registration.
        internal RegistrationSelection? SelectionFor(MutationDatabaseRegistration registration) =>
            bindings.TryGetValue(registration, out var selection) ? selection : null;

        // Single writer under MutationHost.gate. Only the already validated
        // catalog (at most MaxContexts entries) is supplied. A worker reopen
        // reuses its registration object. A replacement gets a fresh identity
        // even if the path and the entire value compare equal.
        internal void Publish(IEnumerable<MutationDatabaseRegistration> registrations, DateTimeOffset observedAt,
            Func<MutationDatabaseRegistration, RegistrationSelection, long, ProjectionSamples?>? attach = null)
        {
            if (closed) return;
            var next = new Dictionary<MutationDatabaseRegistration, RegistrationSelection>(
                ReferenceEqualityComparer.Instance);
            var sources = new Dictionary<RegistrationSelection, ProjectionSamples>();
            var rows = ImmutableArray.CreateBuilder<RegistrationSelection>();
            foreach (var registration in registrations)
            {
                if (!bindings.TryGetValue(registration, out var selection))
                    selection = new(hostRun, feed, ++ordinal);
                if (next.Count == MutationHost.MaxContexts || !next.TryAdd(registration, selection))
                {
                    // Inconsistent observation input cannot veto a registration.
                    Close();
                    return;
                }
                if (attach?.Invoke(registration, selection, ++worker) is { } source && source.Selection == selection)
                {
                    if (bindings.ContainsKey(registration) &&
                        (View.current is not { } previous || !previous.Sources.TryGetValue(selection, out var old) ||
                         !ReferenceEquals(source, old)))
                        source.Blocks.MarkRestart();
                    sources.Add(selection, source);
                }
                rows.Add(selection);
            }
            bindings = next;
            var snapshot = new RegistrationSnapshot(hostRun, feed, ++revision, observedAt,
                rows.ToImmutable(), DashboardLabels.Build(next));
            Volatile.Write(ref View.current, new Publication(snapshot, sources,
                next.ToDictionary(pair => pair.Value, pair => pair.Key.Target.DatabasePath)));
        }

        internal void Close()
        {
            closed = true;
            Volatile.Write(ref View.current, null);
            bindings.Clear();
        }
    }
}
