using UserDimensions.Ledger.Telemetry;

// Use the real parser, queue and reader. The fixture stores only compact records.
public sealed class TraceHttpFixture
{
    private const long Now = 1_800_000_000_000;
    private readonly TelemetryWriter writer;
    private readonly TelemetryReader reader;
    private readonly TraceIngest ingest;
    public TraceReceiver Receiver { get; }
    public volatile bool Available = true;

    public TraceHttpFixture()
    {
        var store = new MemoryStore();
        writer = new(store);
        ingest = new(writer, Guid.NewGuid());
        Receiver = new(ingest, () => Available);
        store.Receiver = Receiver;
        reader = new(store, writer, ingest);
    }

    public bool OfferIndependentQuery() =>
        writer.TryOffer(new QueryObservation(Guid.NewGuid(), Now - 1, 5, null, Outcome.Success));

    public async Task VerifyAsync(int dropped, CancellationToken stop)
    {
        if (!await writer.DrainAsync() || writer.FailedBatches != 0) throw new Exception("drain");
        var report = await reader.ReadAsync(new(), stop);
        if (Receiver.RejectedBatches != 7 || ingest.RejectedBatches != 4 ||
            !Receiver.Coverage(MemoryStore.Full).Partial || !report.Agent.Partial ||
            report.Agent.KnownDrops != dropped || report.QueryOutcomes?[Outcome.Success] != 1 ||
            report.QueryDurationMs != 5 || report.Query.Partial ||
            report.ResponseCount != 3 || report.ResponseUsage != new Usage(24479, 22861, 84, 24563) ||
            report.TurnUsage.Total != null)
            throw new Exception("trace accounting");
    }

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(Now);
    }

    public static async Task VerifyDurableAsync(string package, Func<TraceReceiver, Task<int>> send,
        CancellationToken stop)
    {
        var data = Directory.CreateTempSubdirectory("uddl-trace-").FullName;
        var clock = new Clock();
        var query = new QueryObservation(Guid.NewGuid(), Now - 1, 5, null, Outcome.Success);
        int dropped;
        static void CheckSummary(TelemetrySummary summary, int dropped)
        {
            int n = 1026 - dropped; // First response twice, then 1,025 distinct additional spans.
            if (summary.QueryOutcomes?[Outcome.Success] != 1 || summary.QueryDurationMs != 5 ||
                summary.ResponseCount != n || !summary.Agent.Partial ||
                summary.ResponseUsage != new Usage(10 * n, 4 * n, 2 * n, 12 * n))
                throw new Exception("durable summary");
        }

        TraceReceiver? receiver = null;
        using (var db = new SqliteTelemetryStore(package, data,
            () => (MemoryStore.Full, receiver!.Coverage(MemoryStore.Full)), clock))
        {
            var writer = new TelemetryWriter(db, clock);
            ITelemetrySink sink = writer;
            var ingest = new TraceIngest(sink, Guid.NewGuid());
            receiver = new TraceReceiver(ingest, () => true);
            try
            {
                if (!sink.TryOffer(query)) throw new Exception("query admission");
                dropped = await send(receiver);
            }
            finally
            {
                if (!await writer.DrainAsync() || writer.FailedBatches != 0) throw new Exception("drain");
            }

            ITelemetryReader reader = new TelemetryReader(db, writer, ingest);
            var summary = await reader.ReadAsync(new(), stop);
            // One transport rejection marks coverage partial but has no known span count.
            if (receiver.RejectedBatches != 1 || !receiver.Coverage(MemoryStore.Full).Partial ||
                ingest.ExcessRecords != 1 || dropped != ingest.ExcessRecords + writer.AgentDrops ||
                summary.Agent.KnownDrops != dropped || summary.Query.Partial || summary.Query.KnownDrops != 0)
                throw new Exception("receiver loss accounting");
            CheckSummary(summary, dropped);
            Console.WriteLine($"PASS rejected batches=1 excess={ingest.ExcessRecords} queue drops={writer.AgentDrops} known drops={dropped} drain");
        }

        // Prior process counters are not stored. Reopen without inventing a loss-free interval.
        var prior = new SourceCoverage(Availability.Stale, Partial: true);
        using (var reopened = new SqliteTelemetryStore(package, data, () => (prior, prior), clock))
        {
            var rows = (await reopened.SnapshotAsync(stop)).Rows;
            if (rows.Count != 1 + 1026 - dropped || !rows.Contains(query))
                throw new Exception("durable deduplication");
            var writer = new TelemetryWriter(reopened, clock);
            if (!await writer.DrainAsync()) throw new Exception("reopened drain");
            ITelemetryReader reader = new TelemetryReader(reopened, writer);
            var summary = await reader.ReadAsync(new(), stop);
            CheckSummary(summary, dropped);
            if (summary.Agent.KnownDrops != null || summary.Agent.State != Availability.Stale)
                throw new Exception("unknown prior losses");
            Console.WriteLine($"PASS reopened rows={rows.Count} query=1 durationMs=5 responses={summary.ResponseCount} tokens={summary.ResponseUsage.Total} retries=unknown prior drops=unknown");
        }
        File.Delete(Path.Combine(data, "telemetry.sqlite3"));
        Directory.Delete(data);
    }

    private sealed class MemoryStore : ITelemetryStore
    {
        private readonly List<Observation> rows = [];
        internal static readonly SourceCoverage Full = new(Availability.Available, Now - 3_600_000, Now, 0);
        internal TraceReceiver Receiver = null!;

        public ValueTask CommitAsync(IReadOnlyList<Observation> batch, long cutoffUtcMs, int maxRows,
            CancellationToken cancellation)
        {
            rows.AddRange(batch);
            return ValueTask.CompletedTask;
        }

        public ValueTask<TelemetrySlice> SnapshotAsync(CancellationToken cancellation) =>
            ValueTask.FromResult(new TelemetrySlice(Now, Full, Receiver.Coverage(Full), rows.ToArray()));
    }
}
