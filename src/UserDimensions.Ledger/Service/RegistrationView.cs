using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// Opaque display selection only. An ordinal is unique within a feed and can
// label otherwise indistinguishable copies without disclosing either path.
internal readonly record struct RegistrationSelection(Guid HostRun, Guid Feed, long Ordinal);

// Membership as observed at publication. No inference about an active worker,
// projection generation, read admission, signed history or database authority.
internal sealed record RegistrationSnapshot(Guid HostRun, Guid Feed, long Revision,
    DateTimeOffset ObservedAt, ImmutableArray<RegistrationSelection> Registrations);

// A reader retains only the latest immutable publication, never the host,
// registration records, file paths or a callback into service operations.
internal sealed class RegistrationView
{
    private RegistrationSnapshot? current;
    internal RegistrationSnapshot? Current => Volatile.Read(ref current);

    // Compare against this source, not a revision from another run/feed.
    internal bool IsCurrent(RegistrationSnapshot? snapshot) =>
        snapshot is not null && ReferenceEquals(Current, snapshot);

    // The owner keeps the write capability. Readers get only the view.
    internal sealed class Publisher(Guid hostRun, Guid feed)
    {
        internal RegistrationView View { get; } = new();
        private Dictionary<MutationDatabaseRegistration, RegistrationSelection> bindings =
            new(ReferenceEqualityComparer.Instance);
        private long revision, ordinal;
        private bool closed;

        // Owner side only, serialized with publication. A late observation
        // must not be attributed to a value-equal replacement registration.
        internal RegistrationSelection? SelectionFor(MutationDatabaseRegistration registration) =>
            bindings.TryGetValue(registration, out var selection) ? selection : null;

        // Single writer under MutationHost.gate. Only the already validated
        // catalog (at most MaxContexts entries) is supplied. A worker reopen
        // reuses its registration object. A replacement gets a fresh identity
        // even if the path and the entire value compare equal.
        internal void Publish(IEnumerable<MutationDatabaseRegistration> registrations, DateTimeOffset observedAt)
        {
            if (closed) return;
            var next = new Dictionary<MutationDatabaseRegistration, RegistrationSelection>(
                ReferenceEqualityComparer.Instance);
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
                rows.Add(selection);
            }
            bindings = next;
            Volatile.Write(ref View.current, new(hostRun, feed, ++revision, observedAt, rows.ToImmutable()));
        }

        internal void Close()
        {
            closed = true;
            Volatile.Write(ref View.current, null);
            bindings.Clear();
        }
    }
}
