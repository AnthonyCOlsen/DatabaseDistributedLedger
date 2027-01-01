using System.Text;
using UDDL.DashboardHost;
using System.Text.Json;
using UserDimensions.Ledger;
using UserDimensions.Ledger.Telemetry;

internal static class TelemetryChecks
{
    private const long Now = 1_800_000_000_000;
    private static readonly Guid Source = Guid.NewGuid(), Agent = Guid.NewGuid(), Trace = Guid.NewGuid();
    private static readonly RegistrationSelection North = new(Guid.NewGuid(), Guid.NewGuid(), 1);
    private static readonly RegistrationSelection South = North with { Ordinal = 2 };
    private static readonly SourceCoverage Full = new(Availability.Available, Now - 3_600_000, Now, 0);

    private static void Check(bool ok, string scenario)
    {
        if (!ok) throw new InvalidOperationException(scenario);
    }

    private static QueryObservation Query(int i) =>
        new(new Guid(i, 0, 0, new byte[8]), Now - 10, 5, North, Outcome.Success);

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(Now);
    }

    // Synthetic provider only. No file, HTTP listener, managed database or external exporter.
    private sealed class Store : ITelemetryStore
    {
        internal readonly List<Observation> Rows = [];
        internal readonly List<int> Batches = [];
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task? Hold;
        internal bool Fail;
        internal int Removed;

        public async ValueTask CommitAsync(IReadOnlyList<Observation> batch, long cutoffUtcMs, int maxRows,
            CancellationToken cancellation)
        {
            Check(cutoffUtcMs == Now - 86_400_000 && maxRows == 100_000, "retention parameters");
            Batches.Add(batch.Count);
            Started.TrySetResult();
            if (Hold != null) await Hold.WaitAsync(cancellation);
            if (Fail) throw new IOException();
            Rows.AddRange(batch);
            Removed += Rows.RemoveAll(row => row.CompletedUtcMs < cutoffUtcMs);
            int excess = Math.Max(0, Rows.Count - maxRows);
            Rows.RemoveRange(0, excess);
            Removed += excess;
        }

        public ValueTask<TelemetrySlice> SnapshotAsync(CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            if (Fail) throw new IOException();
            return ValueTask.FromResult(new TelemetrySlice(Now, Full with { Partial = Removed > 0 }, Full, Rows.ToArray()));
        }
    }

    private sealed class Fragments(byte[] bytes, int size) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, size)], token);
    }

    private static object Number(string key, long n) => new { key, value = new { intValue = n.ToString() } };
    private static object Span(int i, long input, long cached, long output, bool turn = false)
    {
        string prefix = turn ? "codex.turn.token_usage." : "gen_ai.usage.";
        return new {
            spanId = i.ToString("x16"), traceId = Trace.ToString("N"), parentSpanId = "0000000000000088",
            name = turn ? "session_task.turn" : "completed",
            startTimeUnixNano = ((Now - 6) * 1_000_000).ToString(),
            endTimeUnixNano = ((Now - 1) * 1_000_000).ToString(), status = new { code = 1 },
            attributes = new object[] {
                Number(prefix + "input_tokens", input), Number(prefix + "output_tokens", output),
                Number(prefix + (turn ? "cached_input_tokens" : "cache_read.input_tokens"), cached),
                Number(turn ? prefix + "total_tokens" : "codex.usage.total_tokens", input + output),
                Number("attempt", 3), new { value = new { stringValue = "discard-me" }, key = "prompt" }
            }
        };
    }
    private static byte[] Batch(params object[] spans) => JsonSerializer.SerializeToUtf8Bytes(new {
        resourceSpans = new[] { new { scopeSpans = new[] { new { spans } } } }
    });

    internal static async Task<int> Pending()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var store = new Store { Hold = release.Task };
        var writer = new TelemetryWriter(store, new Clock());
        ITelemetryReader reader = new TelemetryReader(store, writer);
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            for (int i = 1; i <= TelemetryWriter.BatchSize; i++) Check(writer.TryOffer(Query(i)), "accepted");
            await store.Started.Task.WaitAsync(budget.Token);
            var held = await reader.ReadAsync(new(), budget.Token);
            Check(held.Query is { Partial: true, KnownDrops: 0 } && held.QueryOutcomes == null &&
                held.QueryDurationMs == null && !held.Agent.Partial && held.ResponseCount == 0,
                "uncommitted calls unknown, unaffected source measured zero");

            Check(writer.TryOffer(new AgentObservation(Source, new(Trace, 1), AgentKind.Response,
                Now - 1, new(3, 1, 2, 5))), "queued response");
            var queued = await reader.ReadAsync(new(), budget.Token);
            Check(queued.Agent is { Partial: true, KnownDrops: 0 } && queued.ResponseCount == null &&
                queued.ResponseUsage.Total == null && queued.Query.Partial, "queued response unknown");
            Console.WriteLine("PASS held commit and queued response partial, unknown counts, no invented losses");
        }
        finally { release.TrySetResult(); }
        Check(await writer.DrainAsync() && writer.FailedBatches == 0, "commit");
        var settled = await reader.ReadAsync(new(), budget.Token);
        Check(!settled.Query.Partial && !settled.Agent.Partial &&
            settled.QueryOutcomes?[Outcome.Success] == TelemetryWriter.BatchSize &&
            settled.QueryDurationMs == 5 * TelemetryWriter.BatchSize && settled.ResponseCount == 1 &&
            settled.ResponseUsage.Total == 5, "coverage restored");
        Console.WriteLine("PASS committed counts restored, one response, full source coverage");
        return 0;
    }

    private static async Task Export()
    {
        var store = new Store();
        var writer = new TelemetryWriter(store, new Clock());
        var ingest = new TraceIngest(writer, Source, Agent);
        var reader = new TelemetryReader(store, writer, ingest);
        var batch = Batch(Span(1, 7998, 6656, 47), Span(2, 8213, 7995, 32), Span(3, 8268, 8210, 5),
            new { name = "codex.tool_result", prompt = "discard-me" });
        foreach (int size in new[] { 7, 1024 })
            Check(await ingest.AcceptTracesAsync(new Fragments(batch, size), default) ==
                new TraceReceipt(TraceStatus.Accepted, 3), "fragmented duplicate batch");
        Check(writer.TryOffer(Query(1)) && writer.TryOffer(Query(1)), "server completion");
        Check(await writer.DrainAsync() && writer.FailedBatches == 0, "drain");
        var summary = await reader.ReadAsync(new(), default);
        Check(summary.QueryOutcomes![Outcome.Success] == 1 && summary.QueryDurationMs == 5 &&
            summary.QueryOutcomes[Outcome.Busy] == 0 && summary.ResponseCount == 3 &&
            summary.ResponseUsage == new Usage(24479, 22861, 84, 24563) &&
            summary.TurnUsage.Total == null, "response-only totals and no retry inference");
        Check(store.Rows.OfType<AgentObservation>().All(a => a.DurationMs == 5 &&
            a.Outcome == Outcome.Success && a.ParentSpan == 136) &&
            !JsonSerializer.Serialize(store.Rows.Cast<object>()).Contains("discard-me"), "compact data only");
        var byAgent = await reader.ReadAsync(new(Agent: Agent), default);
        var byRegistration = await reader.ReadAsync(new(Registration: North), default);
        Check(byAgent.QueryOutcomes == null && byAgent.Query.Partial && byAgent.ResponseCount == 3 &&
            byRegistration.ResponseUsage.Total == null && byRegistration.Agent.Partial &&
            byRegistration.QueryDurationMs == 5, "no invented attribution");
        Check(store.Rows.Count == 8, "reporting adds no calls");

        // Separate synthetic turn summary; Export38's independent total came from the CLI.
        var turnStore = new Store();
        var turnWriter = new TelemetryWriter(turnStore, new Clock());
        var turns = new TraceIngest(turnWriter, Source, Agent);
        await turns.AcceptTracesAsync(new MemoryStream(Batch(Span(4, 24479, 22861, 84, true))), default);
        Check(await turnWriter.DrainAsync(), "turn drain");
        var turn = TelemetryReader.Summarize(new(Now, Full, Full, [..store.Rows, ..turnStore.Rows]), new());
        Check(turn.TurnCount == 1 && turn.TurnUsage == summary.ResponseUsage &&
            turn.ResponseCount == 3 && turn.ResponseUsage == summary.ResponseUsage, "independent turn");
    }

    private static async Task Limits()
    {
        var store = new Store();
        var writer = new TelemetryWriter(store, new Clock());
        var ingest = new TraceIngest(writer, Source);
        var bytes = Batch(Span(8, 7, 1, 1));
        var exact = new byte[4 * 1024 * 1024];
        bytes.CopyTo(exact, 0);
        exact.AsSpan(bytes.Length).Fill(32);
        Check((await ingest.AcceptTracesAsync(new MemoryStream(exact), default)).Offered == 1, "4 MiB");
        Check((await ingest.AcceptTracesAsync(new MemoryStream([..exact, 32]), default)).Status ==
            TraceStatus.TooLarge, "oversized");
        Check((await ingest.AcceptTracesAsync(new MemoryStream(bytes[..^1]), default)).Status ==
            TraceStatus.Invalid, "malformed tail");
        Check(await writer.DrainAsync() && store.Rows.Count == 1 && ingest.RejectedBatches == 2,
            "no prefix publication");
        var summary = await new TelemetryReader(store, writer, ingest).ReadAsync(new(), default);
        Check(summary.Agent.Partial && summary.QueryDurationMs == 0, "known rejection and measured zero");

        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var held = new Store { Hold = release.Task };
        var slow = new TelemetryWriter(held, new Clock());
        for (int i = 1; i <= 100; i++) Check(slow.TryOffer(Query(i)), "batch admission");
        await held.Started.Task.WaitAsync(TimeSpan.FromSeconds(4));
        for (int i = 101; i <= 1124; i++) Check(slow.TryOffer(Query(i)), "queue admission");
        Check(!slow.TryOffer(Query(1125)) && slow.QueryDrops == 1, "bounded nonblocking drop");
        release.SetResult();
        Check(await slow.DrainAsync() && held.Rows.Count == 1124 && held.Batches.Max() == 100 &&
            held.Batches.Count == 12, "batching and tail");
        Check((await new TelemetryReader(held, slow).ReadAsync(new(), default)).Query
            is { KnownDrops: 1, Partial: true }, "visible drop");

        var aged = new Store();
        aged.Rows.Add(Query(1) with { CompletedUtcMs = Now - 86_400_001 });
        for (int i = 2; i <= 100001; i++) aged.Rows.Add(Query(i));
        var timed = new TelemetryWriter(aged, new Clock());
        timed.TryOffer(Query(100002));
        await aged.Started.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Check(await timed.DrainAsync() && aged.Removed == 2 && aged.Rows.Count == 100000, "idle flush and retention");

        var failure = new Store { Fail = true };
        var failed = new TelemetryWriter(failure, new Clock());
        failed.TryOffer(Query(1));
        Check(await failed.DrainAsync() && failed.FailedBatches == 1 &&
            (await new TelemetryReader(failure, failed).ReadAsync(new(), default)).Query.State ==
            Availability.Unavailable, "store failure");
    }

    private static async Task MissingEvidence()
    {
        var store = new Store();
        var writer = new TelemetryWriter(store, new Clock());
        var ingest = new TraceIngest(writer, Source);
        var reader = new TelemetryReader(store, writer, ingest);
        object Completed(string id) => new { name = "completed", traceId = Trace.ToString("N"),
            spanId = id, endTimeUnixNano = ((Now - 1) * 1_000_000).ToString() };
        var noUsage = Completed("0000000000000002");
        await ingest.AcceptTracesAsync(new MemoryStream(Batch(Span(1, 9, 3, 1), noUsage, noUsage)), default);
        Check(await writer.DrainAsync(), "missing usage drain");
        var totals = await reader.ReadAsync(new(), default);
        Check(ingest.Unidentified == 0 && totals.ResponseCount == 2 && totals.ResponseUsage == new Usage()
            && totals.Agent.Partial, "distinct completed response without usage prevents partial sums");
        await ingest.AcceptTracesAsync(new MemoryStream(Batch(Completed(""))), default);
        Check(ingest.Unidentified == 1 && (await reader.ReadAsync(new(), default)).Agent.Partial,
            "unidentified completion");
        Check(!writer.TryOffer(Query(7)), "closed queue rejects new call");
        store.Fail = true;
        var missing = await reader.ReadAsync(new(), default);
        Check(missing.Query is { State: Availability.Unavailable, KnownDrops: 1, Partial: true }
            && missing.Agent.KnownDrops == null, "independent known drop survives unknown provider loss");
    }

    private static void Attribution()
    {
        var link = Guid.NewGuid();
        var response = new AgentObservation(Source, new(Trace, 1), AgentKind.Response, Now - 1,
            new Usage(9, 0, 1, 10, 0), AgentId: Agent, ResponseId: Guid.NewGuid(), CorrelationId: link);
        TelemetrySlice slice = new(Now, Full, Full, [
            Query(1) with { CorrelationId = link }, Query(2) with { Registration = South },
            Query(3) with { CompletedUtcMs = Now - 60_001 }, response,
            response with { ObservationId = new(Trace, 2) }
        ]);
        var result = TelemetryReader.Summarize(slice, new(1, North, Agent));
        Check(result.ResponseCount == 1 && result.ResponseUsage == response.Usage &&
            result.QueryDurationMs == 5 && result.TurnCount == null, "genuine explicit link and distinct response");
        foreach (var state in new[] { Availability.Disabled, Availability.Unsupported, Availability.Unavailable, Availability.Stale })
        {
            var empty = TelemetryReader.Summarize(new(Now, Full, new(state), []), new());
            Check(empty.Agent.State == state && empty.Agent.Partial && empty.ResponseCount == null &&
                empty.ResponseUsage.Total == null, "source availability");
        }
    }

    private sealed class Catalog : IDashboardObservations
    {
        public DashboardSnapshot Capture() => new(North.HostRun, North.Feed, 1, DateTimeOffset.UtcNow,
            [new(North, null) { RegisteredPath = "North.DLDB" }, new(South, null) { RegisteredPath = "South.DLDB" }]);
    }

    internal static async Task DashboardReportsAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        var store = new Store();
        store.Rows.Add(Query(1));
        store.Rows.Add(new AgentObservation(Source, new(Trace, 1), AgentKind.Response, Now - 1, new(9, 4, 1, 10)));
        var writer = new TelemetryWriter(store, new Clock());
        var reader = new DashboardReader(new Catalog(), new DashboardReports(new TelemetryReader(store, writer)));
        var queue = new DashboardQueue(new(2, 8, 520192, 5 * 520192, 5000));
        var routes = new DashboardRoutes(new(), queue, 520192, () => true);
        routes.Admit(token);
        async Task<JsonElement> Read(DashboardRoutes.Subscription sub)
        {
            Check(queue.Produce(reader, token), "viewer capture");
            JsonElement result = default;
            Check(await sub.WriteAsync(token, (message, _) =>
            {
                var wire = Encoding.UTF8.GetString(message.Prefix.Span) +
                    Encoding.UTF8.GetString(message.Snapshot.Span) + Encoding.UTF8.GetString(message.Suffix.Span);
                Check(Encoding.UTF8.GetByteCount(wire) <= 524288, "bounded report");
                using var doc = JsonDocument.Parse(wire[6..]); // SSE data prefix
                result = doc.RootElement.Clone();
                return Task.CompletedTask;
            }), "frame delivered");
            return result;
        }
        try
        {
            foreach (var row in reader.Capture()!.Rows)
            {
                var key = Convert.ToHexString(Encoding.UTF8.GetBytes(row.Key));
                var sub = routes.Requests.OpenSubscription("GET", "/events?key=" + key, false)!;
                try
                {
                    JsonElement reports;
                    while (!(await Read(sub)).TryGetProperty("telemetry", out reports) ||
                        reports.GetProperty("selected").ValueKind != JsonValueKind.Object ||
                        reports.GetProperty("machine").ValueKind != JsonValueKind.Object)
                        await Task.Delay(20, token);
                    var machine = reports.GetProperty("machine");
                    var selected = reports.GetProperty("selected");
                    Check(machine.GetProperty("query_outcomes").GetProperty("success").GetInt32() == 1 &&
                        machine.GetProperty("response_usage").GetProperty("total").GetInt32() == 10, "machine");
                    Check(selected.GetProperty("query_outcomes").GetProperty("success").GetInt32() ==
                        (row.RegisteredPath == "North.DLDB" ? 1 : 0) &&
                        selected.GetProperty("response_count").ValueKind == JsonValueKind.Null &&
                        selected.GetProperty("agent").GetProperty("partial").GetBoolean(), "unlinked usage");
                    Check((await Read(sub)).GetProperty("snapshot").GetProperty("registeredPath").GetString() ==
                        row.RegisteredPath, "selected path preserved");
                }
                finally { sub.Close(); }
                Check(!sub.Active, "selection closed");
            }
            Check(writer.Offered == (0, 0) && store.Rows.Count == 2, "reporting excluded");
        }
        finally
        {
            await queue.Stop().WaitAsync(token);
            reader.Revoke();
            Check(await writer.DrainAsync(), "report drain");
        }
        Console.WriteLine("PASS viewer switch, measured zero, unlinked tokens, copy path and reporting exclusion");
    }

    internal static async Task<int> Run()
    {
        await DashboardReportsAsync();
        await Export();
        Console.WriteLine("PASS fragmented OTLP, sanitized usage, deduplication, independent turn and reporting exclusion");
        await MissingEvidence();
        Console.WriteLine("PASS independent known loss, missing usage and uncertain identity");
        Attribution();
        Console.WriteLine("PASS explicit links, time windows, unknown versus zero and source states");
        await Limits();
        Console.WriteLine("PASS batch and queue limits, losses, timed flush, retention parameters and storage failure");
        return 0;
    }
}
