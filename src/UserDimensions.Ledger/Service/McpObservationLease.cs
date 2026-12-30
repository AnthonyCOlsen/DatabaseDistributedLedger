namespace UserDimensions.Ledger;

// Membership only. Neither a public database_id nor authority to open a database.
// RegistrationSelection carries the host run, feed and non-reused registration ordinal.
internal readonly record struct McpObservationKey(Guid Activation, RegistrationSelection Registration);

internal sealed class McpObservationLease(RegistrationView view, Action<McpObservationLease> release) : IDisposable
{
    private RegistrationView? current = view;
    private Action<McpObservationLease>? detach = release;
    internal Guid Activation { get; } = Guid.NewGuid();

    internal RegistrationSnapshot? Capture()
    {
        var snapshot = Volatile.Read(ref current)?.Current;
        return Volatile.Read(ref current) is null ? null : snapshot;
    }

    internal bool IsMember(McpObservationKey key)
    {
        if (key.Activation != Activation || Volatile.Read(ref current) is not { } source ||
            source.Current is not { } snapshot) return false;
        return snapshot.Registrations.Contains(key.Registration) &&
            source.IsCurrent(snapshot) && Volatile.Read(ref current) != null;
    }

    internal void Revoke()
    {
        Interlocked.Exchange(ref current, null);
        Interlocked.Exchange(ref detach, null);
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref current, null);
        Interlocked.Exchange(ref detach, null)?.Invoke(this);
    }
}
