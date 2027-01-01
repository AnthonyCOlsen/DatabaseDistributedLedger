using System.Diagnostics;

namespace UserDimensions.Ledger.Telemetry;

// One cache per optional host. Scope lifetime follows a viewer's actual selection.
// The Dashboard projection copies the immutable summary only, never a store handle.
internal sealed class DashboardReports(ITelemetryReader reader)
{
    private readonly object gate = new();
    private readonly Dictionary<TelemetryFilter, Scope> scopes = [];

    internal sealed class Scope
    {
        internal int Viewers;
        internal TelemetrySummary? Latest;
    }

    internal sealed class View : IDisposable
    {
        private readonly DashboardReports owner;
        private Scope? scope;
        internal View(DashboardReports owner, Scope scope) => (this.owner, this.scope) = (owner, scope);

        internal TelemetrySummary? Capture() =>
            Volatile.Read(ref scope) is { } active ? Volatile.Read(ref active.Latest) : null;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref scope, null) is { } old)
                lock (owner.gate) old.Viewers--;
        }
    }

    internal View Watch(TelemetryFilter filter)
    {
        lock (gate)
        {
            if (!scopes.TryGetValue(filter, out var scope))
            {
                scope = new();
                scopes.Add(filter, scope);
                _ = Task.Run(() => RefreshAsync(filter, scope));
            }
            scope.Viewers++;
            return new(this, scope);
        }
    }

    private async Task RefreshAsync(TelemetryFilter filter, Scope scope)
    {
        while (true)
        {
            lock (gate)
                if (scope.Viewers == 0) { scopes.Remove(filter); return; }

            var started = Stopwatch.GetTimestamp();
            TelemetrySummary report;
            try { report = await reader.ReadAsync(filter, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception)
            {
                var missing = new SourceCoverage(Availability.Unavailable, Partial: true);
                report = TelemetryReader.Summarize(new(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    missing, missing, []), filter);
            }
            Volatile.Write(ref scope.Latest, report);
            // Keep the slot through the cool-down so rapid re-selection also shares it.
            while (TimeSpan.FromSeconds(1) - Stopwatch.GetElapsedTime(started) is var left && left > TimeSpan.Zero)
                await Task.Delay((int)Math.Ceiling(left.TotalMilliseconds)).ConfigureAwait(false);
        }
    }
}
