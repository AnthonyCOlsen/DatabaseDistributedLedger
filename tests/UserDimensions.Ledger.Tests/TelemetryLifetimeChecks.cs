using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using UserDimensions.Ledger;
using UserDimensions.Ledger.Telemetry;

public static class TelemetryLifetimeChecks
{
    private static void Check(bool ok, string step)
    {
        if (!ok) throw new InvalidOperationException(step);
    }

    private sealed class HeldListener : ITraceListener
    {
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task BindAsync(int port, TraceReceiver receiver, Action lost, CancellationToken token) =>
            Task.CompletedTask;
        public ValueTask DisposeAsync() => new(Release.Task);
    }

    public static async Task RunAsync(string hostRoot, Func<ITraceListener> create)
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var stop = budget.Token;
        var state = Directory.CreateTempSubdirectory("uddl-lifetime-").FullName;
        var registry = Path.Combine(state, "registry.json");
        var settings = registry + ".telemetry.json";
        var runtime = new TelemetryRuntime(hostRoot, state, Guid.NewGuid());
        ITelemetryReader reader = runtime;
        ITelemetrySink sink = runtime;
        var trace = new TraceController(registry, runtime, create);
        var reports = new DashboardReports(reader);
        Check(await trace.StartAsync(startup: true, stop) && trace.Observe().State == "disabled" &&
            (await reader.ReadAsync(new(), stop)).Agent.State == Availability.Disabled &&
            !Directory.Exists(Path.Combine(state, "telemetry")), "default off");

        File.WriteAllText(settings, """{"port":0}""");
        Check(!await trace.StartAsync(token: stop) && trace.Observe().Failure == "invalid_settings", "settings");
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        int port = ((IPEndPoint)occupied.LocalEndpoint).Port;
        File.WriteAllText(settings, JsonSerializer.Serialize(new { port, autostart = true }));
        Check(!await trace.StartAsync(token: stop) && trace.Observe().Failure == "bind_failed", "no fallback");
        Check((await reader.ReadAsync(new(), stop)).Agent.State == Availability.Unavailable, "failed coverage");
        occupied.Stop();

        // Fresh host boot reads its own autostart snapshot. Only the receiver is active.
        trace = new TraceController(registry, runtime, create);
        Check(await trace.StartAsync(startup: true, stop), "autostart");
        var url = trace.Observe().EffectiveUrl;
        Check((await reader.ReadAsync(new(), stop)).Agent.State == Availability.Available, "bound coverage");
        Check(url == $"http://127.0.0.1:{port}/v1/traces" &&
            (await reader.ReadAsync(new(), stop)).Query.State == Availability.Disabled, "trace only");
        Console.WriteLine($"PASS default off, invalid settings, occupied port unavailable, bound trace only port={port}");
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false });
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var span = new {
            name = "completed", traceId = Guid.NewGuid().ToString("N"), spanId = "0000000000000001",
            endTimeUnixNano = ((now - 1) * 1_000_000).ToString(),
            attributes = new[] { new { key = "codex.usage.total_tokens", value = new { intValue = "14" } } }
        };
        var batch = new { resourceSpans = new[] { new { scopeSpans = new[] { new { spans = new[] { span } } } } } };
        using (var content = new StringContent(JsonSerializer.Serialize(batch), Encoding.UTF8, "application/json"))
        using (var ack = await client.PostAsync(url, content, stop))
            Check(ack.StatusCode == HttpStatusCode.OK, "trace delivery");

        runtime.StartQueries();
        var target = new RegistrationSelection(Guid.NewGuid(), Guid.NewGuid(), 1);
        var agent = Guid.NewGuid();
        var link = Guid.NewGuid();
        var call = new QueryObservation(Guid.NewGuid(), now, 3.5, target, Outcome.Success, link);
        var response = new AgentObservation(Guid.NewGuid(), new(Guid.NewGuid(), 1), AgentKind.Response,
            now, new(3, 1, 2, 5), AgentId: agent, CorrelationId: link);
        Check(sink.TryOffer(call) && sink.TryOffer(response), "admission");
        using (var first = reports.Watch(new()))
        using (var second = reports.Watch(new()))
        {
            TelemetrySummary? cached;
            do
            {
                await Task.Delay(20, stop);
                cached = first.Capture();
            } while (cached?.ResponseCount != 2 || cached.QueryDurationMs != 3.5);
            var captured = second.Capture();
            Check(ReferenceEquals(captured, first.Capture()) && cached.ResponseUsage.Total == 19 &&
                cached.ResponseUsage.Input == null && cached.ResponseUsage.Retries == null, "shared view");
            var filtered = await reader.ReadAsync(new(1, target, agent), stop);
            Check(filtered.ResponseCount == 1 && filtered.ResponseUsage == response.Usage &&
                filtered.QueryOutcomes?[Outcome.Success] == 1 && filtered.QueryDurationMs == 3.5,
                "indexed linked filter");
            var all = await reader.ReadAsync(new(), stop);
            Check(all.QueryOutcomes?[Outcome.Success] == 1 && all.ResponseCount == 2 &&
                all.ResponseUsage == cached.ResponseUsage, "reports excluded");
        }
        Console.WriteLine("PASS shared Dashboard views, indexed one-minute filter, 1 query, 2 responses, 19 tokens, unknown input and retries");
        Check(await trace.StopAsync(stop) && trace.Observe().State == "stopped", "stop receiver");
        Check((await reader.ReadAsync(new(), stop)).Agent.State == Availability.Disabled &&
            sink.TryOffer(call with { CallId = Guid.NewGuid(), Outcome = Outcome.Busy }), "query only");
        await runtime.StopQueriesAsync().WaitAsync(TimeSpan.FromSeconds(5), stop);
        File.WriteAllText(settings, JsonSerializer.Serialize(new { port, autostart = false }));
        Check(await trace.StartAsync(token: stop), "manual restart");
        runtime.StartQueries();
        var reopened = await reader.ReadAsync(new(), stop);
        Check(reopened.QueryOutcomes?[Outcome.Busy] == 1 && reopened.ResponseCount == 2, "reopened");
        await runtime.StopQueriesAsync().WaitAsync(stop);
        Check(trace.Observe().State == "running" && await trace.StopAsync(stop), "stop last producer");
        Console.WriteLine("PASS independent producer stops, writer drain, manual restart and reopened observations");

        // A held disposal must not authorize a second listener after the stop deadline.
        var held = new HeldListener();
        var slow = new TraceController(registry, runtime, () => held);
        Check(await slow.StartAsync(token: stop), "held start");
        try
        {
            Check(!await slow.StopAsync(stop) && slow.Observe().Failure == "cleanup_incomplete" &&
                !await slow.StartAsync(token: stop), "ownership retained");
        }
        finally { held.Release.TrySetResult(); }
        while (slow.Observe().State != "stopped") await Task.Delay(10, stop);
        File.Delete(settings);
        File.Delete(Path.Combine(state, "telemetry", "telemetry.sqlite3"));
        Directory.Delete(Path.Combine(state, "telemetry"));
        Directory.Delete(state);
        Console.WriteLine("PASS 5s incomplete cleanup, replacement refused, late settlement and owned cleanup");
    }
}
