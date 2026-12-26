using System.Collections.Immutable;
using System.Globalization;

namespace UserDimensions.Ledger;

// Per activation. Ledger owns the attachment and lends only a display reader.
// Stop must also tolerate a partial start and drain readers before returning.
public interface IDashboardModule : IAsyncDisposable
{
    Task StartAsync(IDashboardReader reader, CancellationToken cancellation);
    Task StopAsync(CancellationToken cancellation);
}

public interface IDashboardReader
{
    // Null requires refresh. An observed empty catalog has zero rows.
    DashboardDisplay? Capture();
}

// Membership and sample revisions are not delivery cursors.
public sealed record DashboardDisplay(Guid HostRun, Guid Feed, string MembershipRevision,
    DateTimeOffset MembershipObservedAt, ImmutableArray<DashboardDisplayRow> Rows);
public sealed record DashboardDisplayRow(string Key, string Label, DashboardHistory? History);
public sealed record DashboardHistory(string Worker, string Revision, string ObservedUtcMs,
    DashboardFreshness Freshness, string? AppliedEventCount);
public enum DashboardFreshness { Unknown, Historical, Invalidated }

// One reader per attachment. Never retarget a previously borrowed reader.
internal sealed class DashboardReader(IDashboardObservations source) : IDashboardReader
{
    private IDashboardObservations? current = source;

    internal void Revoke() => Interlocked.Exchange(ref current, null);

    public DashboardDisplay? Capture()
    {
        var provider = Volatile.Read(ref current);
        if (provider?.Capture() is not { } snapshot) return null;
        var rows = ImmutableArray.CreateBuilder<DashboardDisplayRow>(snapshot.Rows.Length);
        foreach (var row in snapshot.Rows)
        {
            var id = row.Selection;
            if (id.HostRun != snapshot.HostRun || id.Feed != snapshot.Feed) return null;
            DashboardHistory? history = null;
            if (row.LastObservation is { } reading)
            {
                var sample = reading.Historical;
                if (sample.Selection != id) return null;
                var freshness = reading.Freshness switch
                {
                    ProjectionFreshness.ObservedOnly => DashboardFreshness.Historical,
                    ProjectionFreshness.Invalidated => DashboardFreshness.Invalidated,
                    _ => DashboardFreshness.Unknown
                };
                var count = freshness != DashboardFreshness.Unknown &&
                    sample is { State: "ready", ReadGateReason: null, Checkpoint.AppliedEventCount: >= 0 }
                    ? Number(sample.Checkpoint.AppliedEventCount) : null;
                history = new(Number(sample.Worker), Number(sample.Revision),
                    Number(sample.ObservedUtcMs), freshness, count);
            }
            var ordinal = Number(id.Ordinal);
            rows.Add(new($"{id.HostRun:N}/{id.Feed:N}/{ordinal}", $"Registration {ordinal}", history));
        }
        var result = new DashboardDisplay(snapshot.HostRun, snapshot.Feed,
            Number(snapshot.MembershipRevision), snapshot.MembershipObservedAt, rows.MoveToImmutable());
        return ReferenceEquals(provider, Volatile.Read(ref current)) ? result : null;
    }

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
