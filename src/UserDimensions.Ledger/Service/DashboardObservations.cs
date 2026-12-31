using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// One capture covers one membership revision. Source times and freshness
// remain independent. Neither the catalog nor a sample is an admission grant.
internal sealed record DashboardRow(RegistrationSelection Selection, ProjectionReading? LastObservation, BlockWindow? Activity = null)
{
    internal string? Label { get; init; }
    internal string? RegisteredPath { get; init; }
}

internal sealed record DashboardSnapshot(Guid HostRun, Guid Feed, long MembershipRevision,
    DateTimeOffset MembershipObservedAt, ImmutableArray<DashboardRow> Rows);

internal interface IDashboardObservations
{
    // Null means detached or membership changed during capture, never zero registrations.
    DashboardSnapshot? Capture();
}

// Readers retain only the passive view. No callbacks into the service owner.
internal sealed class DashboardObservations(RegistrationView view) : IDashboardObservations
{
    private RegistrationView? current = view;
    internal void Revoke() => Interlocked.Exchange(ref current, null);

    public DashboardSnapshot? Capture()
    {
        var source = Volatile.Read(ref current);
        if (source is null) return null;
        var catalog = source.Current;
        if (catalog is null) return null;
        var rows = ImmutableArray.CreateBuilder<DashboardRow>(catalog.Registrations.Length);
        foreach (var selection in catalog.Registrations)
            rows.Add(new(selection, source.LastProjection(catalog, selection), source.Recent(catalog, selection))
                { Label = catalog.Labels[selection], RegisteredPath = source.DashboardPath(catalog, selection) });
        return source.IsCurrent(catalog) && Volatile.Read(ref current) != null
            ? new(catalog.HostRun, catalog.Feed, catalog.Revision, catalog.ObservedAt, rows.MoveToImmutable())
            : null;
    }
}

// Only the module coordinator retains the attachment. Viewers share Reader.
internal sealed class DashboardAttachment(RegistrationView view, Action<DashboardAttachment> release) : IDisposable
{
    private Action<DashboardAttachment>? detach = release;
    private readonly DashboardObservations reader = new(view);
    internal IDashboardObservations Reader => reader;

    internal void Revoke()
    {
        reader.Revoke();
        Interlocked.Exchange(ref detach, null);
    }

    public void Dispose()
    {
        reader.Revoke();
        Interlocked.Exchange(ref detach, null)?.Invoke(this);
    }
}
