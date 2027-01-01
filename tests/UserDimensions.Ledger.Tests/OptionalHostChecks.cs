using System.Text.Json;
using UserDimensions.Ledger;
using UserDimensions.Ledger.Telemetry;

internal static partial class Tests
{
    private sealed class HeldShutdown(bool interrupt) : OptionalController(
        new DashboardSettings(Path.GetFullPath("registry.json"), _ => null), "/mcp")
    {
        internal readonly TaskCompletionSource<Action> Binding = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Expired = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override Task BindAsync(int port, Action lost, CancellationToken lifetime)
        {
            Binding.SetResult(lost);
            return interrupt ? Task.Delay(Timeout.Infinite, lifetime) : Task.CompletedTask;
        }

        protected override void CloseAdmission() { }

        protected override Task RetireAsync(CancellationToken deadline)
        {
            deadline.Register(() => Expired.TrySetResult());
            return Release.Task;
        }
    }

    internal static async Task<int> OptionalDeadline()
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = budget.Token;
        var lost = new HeldShutdown(false);
        var interrupted = new HeldShutdown(true);
        static void Check(bool ok, string step) { if (!ok) throw new InvalidOperationException(step); }
        try
        {
            Check(await lost.StartAsync(token: token), "bind");
            using var caller = new CancellationTokenSource();
            var opening = interrupted.StartAsync(token: caller.Token);
            await interrupted.Binding.Task.WaitAsync(token);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            (await lost.Binding.Task.WaitAsync(token))();
            caller.Cancel();
            try { await opening; throw new InvalidOperationException("expected interrupted start"); }
            catch (OperationCanceledException) when (caller.IsCancellationRequested) { }

            // One activation has no stop caller. Join the other partway through
            // retirement. Its deadline is also the original signal's deadline.
            await Task.Delay(3000, token);
            var late = interrupted.StopAsync(token);
            await Task.WhenAll(lost.Expired.Task, interrupted.Expired.Task).WaitAsync(token);
            while (lost.Observe().Failure != "cleanup_incomplete")
                await Task.Delay(10, token);
            Check(!await late.WaitAsync(TimeSpan.FromSeconds(1), token), "late caller extended deadline");
            foreach (var component in new[] { lost, interrupted })
            {
                Check(component.Observe() is { State: "failed", Failure: "cleanup_incomplete" } &&
                    !await component.StartAsync(token: token), "unsettled ownership");
                Check(!await component.StopAsync(token).WaitAsync(TimeSpan.FromSeconds(1), token),
                    "expired stop acquired a new budget");
            }
            Console.WriteLine($"PASS listener loss without stop and interrupted startup with late stop, elapsedMs={clock.ElapsedMilliseconds}");
        }
        finally
        {
            lost.Release.TrySetResult();
            interrupted.Release.TrySetResult();
        }
        while (lost.Observe().Failure != "listener_lost" || interrupted.Observe().Failure != "startup_interrupted")
            await Task.Delay(10, token);
        Check(await lost.StopAsync(token) && await interrupted.StopAsync(token), "settled stop");
        Console.WriteLine("PASS replacement refused until settlement, original failure retained, fresh stop confirmed");
        return 0;
    }

    private sealed class TestMcp : IMcpListener
    {
        internal readonly TaskCompletionSource Closing = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Func<string, IDictionary<string, JsonElement>?, CancellationToken,
            ValueTask<(string Text, bool Error)>> Call = null!;
        internal CancellationToken Lifetime;
        public Task BindAsync(int port, JsonElement schema,
            Func<string, IDictionary<string, JsonElement>?, CancellationToken, ValueTask<(string Text, bool Error)>> call,
            Action lost, CancellationToken lifetime)
        {
            Call = call;
            Lifetime = lifetime;
            return Task.CompletedTask;
        }
        public Task CloseAdmission() { Closing.TrySetResult(); return Release.Task; }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class TestTraces : ITraceListener
    {
        internal TraceReceiver Receiver = null!;
        public Task BindAsync(int port, TraceReceiver receiver, Action lost, CancellationToken lifetime)
        {
            Receiver = receiver;
            return Task.CompletedTask;
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    internal static async Task<int> OptionalHost(string package)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return 2;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        var state = Directory.CreateTempSubdirectory("uddl-optional-").FullName;
        var registry = Path.Combine(state, "registry.json");
        var settings = registry + ".mcp.json";
        using var host = new MutationHost([]);
        var runtime = new TelemetryRuntime(package, state, Guid.NewGuid());
        var mcp = new TestMcp();
        var traces = new TestTraces();
        var owner = new OptionalComponents(host, new(() => mcp, () => traces), registry, runtime);
        var id = Guid.NewGuid();
        var route = DashboardLaunch.WindowsFixture(id, id, id);
        static void Check(bool ok, string step) { if (!ok) throw new InvalidOperationException(step); }
        async Task Command(string component, string verb, string expected, string? url = null, int exit = 0)
        {
            Task<Stream> Connect(DashboardEndpoint endpoint, CancellationToken stop) =>
                Task.FromResult<Stream>(new ManagementWire(r => owner.DispatchAsync(r.Target, r.Command, token)));
            using var output = new StringWriter();
            int result = await DashboardCommand.RunAsync(["service", component, verb], output, token,
                () => route, Connect);
            using var doc = JsonDocument.Parse(output.ToString());
            var row = exit == 0 ? doc.RootElement.GetProperty("data") :
                doc.RootElement.GetProperty("error").GetProperty("details");
            Check(result == exit && row.GetProperty("state").GetString() == expected &&
                (exit != 0 || row.GetProperty("effective_url").GetString() == url), component + " " + verb);
        }

        await owner.InitializeAsync(token);
        await Command("mcp", "status", "disabled");
        await Command("telemetry", "status", "disabled");
        Check(!Directory.Exists(Path.Combine(state, "telemetry")), "disabled store");
        File.WriteAllText(settings, """{"port":0}""");
        await Command("mcp", "start", "failed", exit: 4);
        const string traceUrl = "http://127.0.0.1:4318/v1/traces";
        await Command("telemetry", "start", "running", traceUrl);
        await Command("mcp", "status", "failed");
        File.WriteAllText(settings, """{"port":45678}""");
        await Command("mcp", "restart", "running", "http://127.0.0.1:45678/mcp");
        Console.WriteLine("PASS default off, independent configuration failure, management routing and restart");

        using var attached = host.TryAttachDashboard() ?? throw new InvalidOperationException();
        var reader = new DashboardReader(attached.Reader, owner.Reports);
        using var view = reader.WatchTelemetry() ?? throw new InvalidOperationException();
        var span = new {
            name = "completed", traceId = Guid.NewGuid().ToString("N"), spanId = "0000000000000001",
            endTimeUnixNano = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1_000_000).ToString(),
            attributes = new[] { new { key = "codex.usage.total_tokens", value = new { intValue = "14" } } }
        };
        var batch = new { resourceSpans = new[] { new { scopeSpans = new[] { new { spans = new[] { span } } } } } };
        using var bytes = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(batch));
        Check((await traces.Receiver.ReceiveAsync(bytes, bytes.Length, true, token)).StatusCode == 200, "trace");
        Check(!(await mcp.Call("uddl_databases", null, token)).Error, "discovery");
        Check(await mcp.Call("uddl_query", null, token) == ("INVALID_REQUEST", true), "refused query");
        static bool Ready(JsonElement data) =>
            data.GetProperty("response_count").ValueKind == JsonValueKind.Number &&
            data.GetProperty("query_outcomes").ValueKind == JsonValueKind.Object;
        while (view.Capture() is not { } sample || !Ready(sample)) await Task.Delay(40, token);
        var result = await mcp.Call("uddl_telemetry", null, token);
        Check(!result.Error, "summary");
        using var doc = JsonDocument.Parse(result.Text);
        foreach (var report in new[] { view.Capture()!.Value, doc.RootElement })
            Check(report.GetProperty("query_outcomes").GetProperty("invalid_request").GetInt32() == 1 &&
                report.GetProperty("response_count").GetInt32() == 1 &&
                report.GetProperty("response_usage").GetProperty("total").GetInt32() == 14 &&
                report.GetProperty("query").GetProperty("known_drops").GetInt64() == 0,
                "shared report");
        reader.Revoke();
        Check(view.Capture() == null, "revoked view");
        Console.WriteLine("PASS shared SQLite summary, one refused query, one response, 14 tokens, viewer revoked");

        var stopping = Command("mcp", "stop", "stopped");
        try
        {
            await mcp.Closing.Task.WaitAsync(token);
            await Command("mcp", "status", "stopping");
            Check(mcp.Lifetime.IsCancellationRequested && !stopping.IsCompleted, "stop fence");
            await Command("telemetry", "status", "running", traceUrl);
        }
        finally { mcp.Release.TrySetResult(); }
        await stopping;
        await Command("telemetry", "stop", "stopped");
        Check(await owner.ShutdownAsync().WaitAsync(token), "shutdown");
        Check(File.ReadAllText(settings) == """{"port":45678}""", "persistent settings");
        File.Delete(settings);
        File.Delete(Path.Combine(state, "telemetry", "telemetry.sqlite3"));
        Directory.Delete(Path.Combine(state, "telemetry"));
        Directory.Delete(state);
        Console.WriteLine("PASS status during drain, independent stop, last-writer retirement and fixture release");
        return 0;
    }
}
