using System.Collections.Immutable;
using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// Private, one-shot activation. Only the coordinator can release the attachment.
// No transport or retained viewer state. One producer captures a whole display at a time.
internal sealed class DashboardAdapter : IDashboardModule
{
    private readonly object gate = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private IDashboardReader? reader;
    private bool stopped, capturing;
    private (Guid Host, Guid Feed)? origin;
    private Panel? current;

    internal sealed record Row(string Key, string Label, DashboardFreshness Freshness,
        string? HistoricalApplied, string? ObservedUtcMs);
    internal sealed record Panel(string MembershipRevision, DateTimeOffset MembershipObservedAt,
        ImmutableArray<Row> Rows, string? Selection);

    public Task StartAsync(IDashboardReader source, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(source);
        lock (gate)
        {
            cancellation.ThrowIfCancellationRequested();
            if (stopped || reader is not null) throw new InvalidOperationException();
            reader = source;
        }
        return Task.CompletedTask;
    }

    internal Panel? Refresh(string? selection)
    {
        IDashboardReader source;
        lock (gate)
        {
            if (reader is null || capturing) return null;
            source = reader;
            capturing = true;
            current = null;
        }

        try
        {
            if (source.Capture() is not { } display) return null;
            var keys = new HashSet<string>(StringComparer.Ordinal);
            var rows = ImmutableArray.CreateBuilder<Row>(display.Rows.Length);
            foreach (var row in display.Rows)
            {
                if (string.IsNullOrEmpty(row.Key) || !keys.Add(row.Key)) return null;
                var history = row.History;
                var known = history?.Freshness is DashboardFreshness.Historical or DashboardFreshness.Invalidated;
                rows.Add(new(row.Key, row.Label, known ? history!.Freshness : DashboardFreshness.Unknown,
                    known ? history!.AppliedEventCount : null, history?.ObservedUtcMs));
            }
            var panel = new Panel(display.MembershipRevision, display.MembershipObservedAt,
                rows.MoveToImmutable(), selection is not null && keys.Contains(selection) ? selection : null);
            lock (gate)
            {
                if (stopped) return null;
                origin ??= (display.HostRun, display.Feed);
                if (origin != (display.HostRun, display.Feed)) return null;
                return current = panel;
            }
        }
        finally
        {
            lock (gate)
            {
                capturing = false;
                if (stopped) drained.TrySetResult();
            }
        }
    }

    // Local snapshot fence only. A future delivery queue must also fence each viewer.
    internal bool IsCurrent(Panel panel)
    {
        lock (gate) return current is not null && ReferenceEquals(current, panel);
    }

    public Task StopAsync(CancellationToken cancellation)
    {
        lock (gate)
        {
            stopped = true;
            reader = null;
            current = null;
            if (!capturing) drained.TrySetResult();
        }
        return drained.Task.WaitAsync(cancellation);
    }

    public ValueTask DisposeAsync() => new(StopAsync(CancellationToken.None));
}
