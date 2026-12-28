using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// One capture covers one membership revision. Source times and freshness
// remain independent. Neither the catalog nor a sample is an admission grant.
internal sealed record DashboardRow(RegistrationSelection Selection, ProjectionReading? LastObservation, BlockWindow? Activity = null)
{
    internal string? Label { get; init; }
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
    public DashboardSnapshot? Capture()
    {
        var catalog = view.Current;
        if (catalog is null) return null;
        var rows = ImmutableArray.CreateBuilder<DashboardRow>(catalog.Registrations.Length);
        foreach (var selection in catalog.Registrations)
            rows.Add(new(selection, view.LastProjection(catalog, selection), view.Recent(catalog, selection))
                { Label = catalog.Labels[selection] });
        return view.IsCurrent(catalog)
            ? new(catalog.HostRun, catalog.Feed, catalog.Revision, catalog.ObservedAt, rows.MoveToImmutable())
            : null;
    }
}

// Only the module coordinator retains the attachment. Viewers share Reader.
internal sealed class DashboardAttachment(RegistrationView view, Action release) : IDisposable
{
    private Action? detach = release;
    internal IDashboardObservations Reader { get; } = new DashboardObservations(view);

    public void Dispose() => Interlocked.Exchange(ref detach, null)?.Invoke();
}
