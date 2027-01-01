using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger.Telemetry;
using static UserDimensions.Ledger.DashboardControlCodec;

namespace UserDimensions.Ledger;

public interface IMcpListener : IAsyncDisposable
{
    Task BindAsync(int port, JsonElement schema,
        Func<string, IDictionary<string, JsonElement>?, CancellationToken, ValueTask<(string Text, bool Error)>> call,
        Action lost, CancellationToken lifetime);
    Task CloseAdmission();
}

public sealed record OptionalListeners(Func<IMcpListener> Mcp, Func<ITraceListener> Traces);

internal sealed class McpController(string registry, MutationHost host, TelemetryRuntime runtime,
    Func<IMcpListener> create)
    : OptionalController(new(registry, suffix: ".mcp.json", defaultPort: 8788), "/mcp")
{
    private McpCalls? calls;
    private volatile IMcpListener? listener;

    protected override async Task BindAsync(int port, Action lost, CancellationToken lifetime)
    {
        Failure = "start_failed";
        runtime.StartQueries();
        calls = McpCalls.Attach(host, runtime, runtime) ?? throw new InvalidOperationException();
        Failure = "bind_failed";
        listener = create();
        lifetime.ThrowIfCancellationRequested();
        await listener.BindAsync(port, McpCalls.QuerySchema, calls.CallAsync, lost, lifetime).ConfigureAwait(false);
    }

    protected override void CloseAdmission() => _ = listener?.CloseAdmission();

    protected override async Task RetireAsync(CancellationToken deadline)
    {
        // Join both layers. Already admitted HTTP requests can still offer a refusal.
        var http = listener?.CloseAdmission() ?? Task.CompletedTask;
        var stopped = calls?.StopAsync(deadline) ?? Task.FromResult(true);
        var released = listener?.DisposeAsync().AsTask() ?? Task.CompletedTask;
        await Task.WhenAll(http, stopped, released).ConfigureAwait(false);
        if (!await stopped.ConfigureAwait(false)) throw new InvalidOperationException();
        await runtime.StopQueriesAsync().ConfigureAwait(false);
        calls = null;
        listener = null;
    }
}

internal sealed class ComponentCommands(OptionalController owner)
{
    private int changing;
    private DashboardStatus Observe()
    {
        var current = owner.Observe();
        var state = Enum.Parse<DashboardState>(current.State, ignoreCase: true);
        return new(state, current.EffectiveUrl, state != DashboardState.Failed ? null : current.Failure switch
        {
            "invalid_settings" => DashboardFailure.ConfigurationInvalid,
            "bind_failed" => DashboardFailure.BindFailed,
            "listener_lost" => DashboardFailure.ListenerLost,
            "cleanup_incomplete" => DashboardFailure.CleanupIncomplete,
            "storage_unavailable" => DashboardFailure.StorageUnavailable,
            _ => DashboardFailure.StartFailed
        });
    }

    internal async Task InitializeAsync(CancellationToken stop)
    {
        if (Interlocked.Exchange(ref changing, 1) != 0) return;
        try { await owner.StartAsync(true, stop).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Volatile.Write(ref changing, 0); }
    }

    internal Task<bool> ShutdownAsync() => owner.ShutdownAsync();

    internal async Task<Reply> DispatchAsync(Verb verb, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (verb == Verb.Status) return new Success(Observe());
        if (Interlocked.Exchange(ref changing, 1) != 0)
            return new Refusal(Error.Busy, Observe().State);
        try
        {
            if (verb is Verb.Stop or Verb.Restart)
            {
                bool clean = await owner.StopAsync(token).ConfigureAwait(false);
                var observed = Observe();
                if (!clean) return new Refusal(Error.CleanupIncomplete, observed.State);
                if (verb == Verb.Stop)
                    return observed.State is DashboardState.Disabled or DashboardState.Stopped
                        ? new Success(observed) : new Refusal(Error.Failed, observed.State);
            }
            bool started = await owner.StartAsync(token: token).ConfigureAwait(false);
            var current = Observe();
            return started && current.State == DashboardState.Running ? new Success(current) :
                new Refusal(current.Failure == DashboardFailure.CleanupIncomplete
                    ? Error.CleanupIncomplete : Error.Failed, current.State);
        }
        finally { Volatile.Write(ref changing, 0); }
    }
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class OptionalComponents
{
    private readonly ComponentCommands mcp, traces;
    internal DashboardReports Reports { get; }

    internal OptionalComponents(MutationHost host, OptionalListeners listeners, string registry,
        TelemetryRuntime runtime)
    {
        mcp = new(new McpController(registry, host, runtime, listeners.Mcp));
        traces = new(new TraceController(registry, runtime, listeners.Traces));
        Reports = new(runtime);
    }

    internal Task InitializeAsync(CancellationToken stop) =>
        Task.WhenAll(mcp.InitializeAsync(stop), traces.InitializeAsync(stop));

    internal Task<Reply> DispatchAsync(Component target, Verb verb, CancellationToken token) =>
        (target switch
        {
            Component.Mcp => mcp,
            Component.Telemetry => traces,
            _ => throw new ArgumentOutOfRangeException(nameof(target))
        }).DispatchAsync(verb, token);

    internal async Task<bool> ShutdownAsync() =>
        (await Task.WhenAll(mcp.ShutdownAsync(), traces.ShutdownAsync()).ConfigureAwait(false)).All(x => x);
}
