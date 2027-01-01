using System.Collections.Immutable;

namespace UserDimensions.Ledger.Telemetry;

internal sealed class TelemetryReader(ITelemetryStore store, TelemetryWriter writer, TraceIngest? ingest = null) : ITelemetryReader
{
    public async ValueTask<TelemetrySummary> ReadAsync(TelemetryFilter filter, CancellationToken cancellation)
    {
        if (filter.WindowMinutes is < 1 or > 60) throw new ArgumentOutOfRangeException(nameof(filter));
        // Bracket the snapshot. A concurrent commit may postdate its rows, so
        // checking only the queue depth or the latest commit count is unsafe.
        var committed = writer.Committed;
        TelemetrySlice Loss(TelemetrySlice slice) => IncludeCoverage(slice, committed);
        try
        {
            if (store is SqliteTelemetryStore sqlite)
                return await sqlite.ReadWindowAsync(filter.WindowMinutes, (header, rows, links) =>
                    Aggregate(Loss(header), filter, rows, links), cancellation).ConfigureAwait(false);
            return Summarize(Loss(await store.SnapshotAsync(cancellation).ConfigureAwait(false)), filter);
        }
        catch (Exception) when (!cancellation.IsCancellationRequested)
        {
            var unavailable = new SourceCoverage(Availability.Unavailable, Partial: true);
            return Summarize(Loss(new(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), unavailable, unavailable, [])), filter);
        }
    }

    private TelemetrySlice IncludeCoverage(TelemetrySlice slice, (long Query, long Agent) committed)
    {
        var offered = writer.Offered;
        SourceCoverage IncludeLoss(SourceCoverage c, long dropped, bool partial) => c with {
            KnownDrops = dropped == 0 ? c.KnownDrops : (c.KnownDrops ?? 0) + dropped,
            Partial = c.Partial || dropped > 0 || partial || writer.FailedBatches > 0 || writer.IncompleteDrain
        };
        return slice with {
            Query = IncludeLoss(slice.Query, writer.QueryDrops, offered.Query > committed.Query),
            Agent = IncludeLoss(slice.Agent, writer.AgentDrops + (ingest?.ExcessRecords ?? 0),
                offered.Agent > committed.Agent || ingest?.RejectedBatches > 0 || ingest?.Unidentified > 0)
        };
    }

    // In-memory providers need the same uniqueness that SQLite enforces on commit.
    internal static TelemetrySummary Summarize(TelemetrySlice slice, TelemetryFilter filter)
    {
        var rows = slice.Rows.OfType<QueryObservation>().DistinctBy(q => q.CallId).Cast<Observation>()
            .Concat(slice.Rows.OfType<AgentObservation>().DistinctBy(a => (a.SourceId, a.ObservationId))
                .DistinctBy(a => a.Identity)).ToArray();
        return Aggregate(slice, filter, rows, rows);
    }

    private static TelemetrySummary Aggregate(TelemetrySlice slice, TelemetryFilter filter,
        IEnumerable<Observation> rows, IEnumerable<Observation> links)
    {
        long to = slice.AsOfUtcMs, from = to - filter.WindowMinutes * 60_000L;
        SourceCoverage Coverage(SourceCoverage c) => c with {
            Partial = c.Partial || c.State != Availability.Available || c.KnownDrops is not 0 ||
                c.CoveredFromUtcMs is null || c.CoveredFromUtcMs > from ||
                c.CoveredToUtcMs is null || c.CoveredToUtcMs < to
        };
        var queries = Coverage(slice.Query);
        var agents = Coverage(slice.Agent);

        // Only filtered reports need the retained links. Keep IDs, never entire rows.
        var calls = new Dictionary<Guid, (bool Unique, RegistrationSelection? Registration)>();
        var clients = new Dictionary<Guid, Guid?>();
        if (filter.Agent != null || filter.Registration != null)
            foreach (var link in links)
            {
                if (link is QueryObservation { CorrelationId: Guid key } q && !calls.TryAdd(key, (true, q.Registration)))
                    calls[key] = default;
                if (filter.Agent != null && link is AgentObservation { Kind: AgentKind.Response,
                        CorrelationId: Guid id } a && !clients.TryAdd(id, a.AgentId) && clients[id] != a.AgentId)
                    clients[id] = null;
            }

        var counts = new Dictionary<Outcome, int>();
        double duration = 0;
        var model = new Totals();
        var turns = new Totals();
        foreach (var row in rows)
        {
            if (row.CompletedUtcMs < from || row.CompletedUtcMs >= to) continue;
            if (row is QueryObservation q)
            {
                if (filter.Registration != null && q.Registration != filter.Registration) continue;
                if (filter.Agent is Guid agent)
                {
                    if (q.CorrelationId is not Guid key || !calls.GetValueOrDefault(key).Unique ||
                        clients.GetValueOrDefault(key) is not Guid client)
                    { queries = queries with { Partial = true }; continue; }
                    if (client != agent) continue;
                }
                counts[q.Outcome] = counts.GetValueOrDefault(q.Outcome) + 1;
                duration += q.DurationMs;
                continue;
            }
            var a = (AgentObservation)row;
            if (filter.Agent != null && a.AgentId != filter.Agent)
            {
                if (a.AgentId == null) agents = agents with { Partial = true };
                continue;
            }
            if (filter.Registration is { } target)
            {
                if (a.Kind != AgentKind.Response || a.CorrelationId is not Guid id ||
                    calls.GetValueOrDefault(id).Registration is not { } registered)
                { agents = agents with { Partial = true }; continue; }
                if (registered != target) continue;
            }
            if (a.Usage is { Input: null } or { CachedInput: null } or { Output: null } or { Total: null })
                agents = agents with { Partial = true };
            (a.Kind == AgentKind.Response ? model : turns).Add(a.Usage);
        }

        static bool Visible(SourceCoverage c) => c.State is Availability.Available or Availability.Stale;
        bool measured = Visible(queries) && (counts.Count != 0 || !queries.Partial);
        if (!queries.Partial) foreach (var outcome in Enum.GetValues<Outcome>()) counts.TryAdd(outcome, 0);
        int? Count(int n) => Visible(agents) && (n > 0 || !agents.Partial) ? n : null;
        return new(from, to, to, queries, agents, measured ? counts.ToImmutableDictionary() : null,
            measured ? duration : null, Count(model.Count), Visible(agents) ? model.Sum : new(),
            filter.Registration == null ? Count(turns.Count) : null, Visible(agents) ? turns.Sum : new());
    }

    private sealed class Totals
    {
        internal int Count;
        internal Usage Sum => Count == 0 ? new() : total;
        private Usage total = new(0, 0, 0, 0, 0);
        internal void Add(Usage u)
        {
            static long? Plus(long? x, long? y) =>
                x >= 0 && y >= 0 && x <= long.MaxValue - y ? x + y : null;
            Count++;
            total = new(Plus(total.Input, u.Input), Plus(total.CachedInput, u.CachedInput),
                Plus(total.Output, u.Output), Plus(total.Total, u.Total), Plus(total.Retries, u.Retries));
        }
    }
}
