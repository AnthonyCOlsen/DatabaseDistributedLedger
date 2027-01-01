namespace UserDimensions.Ledger.Telemetry;

// Implemented by the optional host. A listener instance belongs to exactly one activation.
public interface ITraceListener : IAsyncDisposable
{
    Task BindAsync(int port, TraceReceiver receiver, Action lost, CancellationToken lifetime);
}

internal sealed record ComponentView(string State, string? EffectiveUrl = null, string? Failure = null);

internal sealed class TraceController(string registry, TelemetryRuntime runtime, Func<ITraceListener> create)
    : OptionalController(new(registry, suffix: ".telemetry.json", defaultPort: 4318), "/v1/traces")
{
    private ITraceListener? listener;
    protected override void Unavailable(bool value) => runtime.IngressUnavailable(value);
    protected override void CloseAdmission() => runtime.CloseAdmission();
    protected override void Confirm() => runtime.ConfirmIngress();

    protected override async Task BindAsync(int port, Action lost, CancellationToken lifetime)
    {
        Failure = "storage_unavailable";
        var receiver = await runtime.StartIngressAsync(lifetime).ConfigureAwait(false);
        Failure = "bind_failed";
        listener = create();
        await listener.BindAsync(port, receiver, lost, lifetime).ConfigureAwait(false);
    }

    protected override async Task RetireAsync(CancellationToken deadline)
    {
        if (listener != null) await listener.DisposeAsync().ConfigureAwait(false);
        listener = null;
        await runtime.StopIngressAsync().ConfigureAwait(false);
    }
}

// Each controller has one activation at a time. Only its owner can release it.
internal abstract class OptionalController(DashboardSettings settings, string route)
{
    private bool closed;
    protected string Failure { get; set; } = "invalid_settings";
    protected virtual void Unavailable(bool value) { }
    protected virtual void Confirm() { }
    protected abstract void CloseAdmission();
    protected abstract Task BindAsync(int port, Action lost, CancellationToken lifetime);
    protected abstract Task RetireAsync(CancellationToken deadline);

    internal Task<bool> ShutdownAsync()
    {
        lock (gate) closed = true;
        return StopAsync();
    }
    private readonly object gate = new();
    private ComponentView status = new("disabled");
    private Activation? active;

    private sealed class Activation
    {
        internal readonly CancellationTokenSource Lifetime = new();
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Stop = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly CancellationTokenSource Deadline = new();
        internal readonly TaskCompletionSource<bool> StopResult = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Cancellation = Task.CompletedTask;
        internal Task Cleanup = Task.CompletedTask;
        internal string? Failure;
    }

    internal ComponentView Observe() { lock (gate) return status; }

    internal async Task<bool> StartAsync(bool startup = false, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Activation a;
        lock (gate)
        {
            if (closed) return false;
            if (active != null) return status.State == "running";
            Unavailable(true);
            status = new("starting");
            active = a = new();
            a.Cleanup = Task.Run(() => OwnAsync(a, startup));
        }
        try { return await a.Started.Task.WaitAsync(TimeSpan.FromSeconds(4), token).ConfigureAwait(false); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException)
        {
            lock (gate) Signal(a, "startup_interrupted");
            token.ThrowIfCancellationRequested();
            return false;
        }
    }

    // Only signal under the lock. Every join, including the actual writer drain,
    // is covered by one stop deadline. Timed-out ownership remains visible.
    private void Signal(Activation a, string? failure)
    {
        if (active != a || a.Stop.Task.IsCompleted) return;
        a.Failure = failure;
        // The first signal owns expiry, including loss without a management caller.
        // Only OwnAsync can release the activation, even after this result is final.
        a.Deadline.Token.Register(() =>
        {
            lock (gate)
            {
                if (active != a) return;
                status = new("failed", Failure: "cleanup_incomplete");
                a.StopResult.TrySetResult(false);
            }
        });
        a.Deadline.CancelAfter(TimeSpan.FromSeconds(5));
        CloseAdmission();
        status = new("stopping", Failure: failure);
        a.Cancellation = a.Lifetime.CancelAsync();
        a.Stop.TrySetResult();
    }

    internal async Task<bool> StopAsync(CancellationToken token = default)
    {
        Activation a;
        lock (gate)
        {
            if (active == null)
            {
                Unavailable(false);
                if (status.State != "disabled") status = new("stopped");
                return true;
            }
            a = active;
            Signal(a, null);
        }
        // Caller cancellation ends only this wait. Late callers share the same outcome.
        return await a.StopResult.Task.WaitAsync(token).ConfigureAwait(false);
    }

    private async Task OwnAsync(Activation a, bool startup)
    {
        bool attached = false, disabled = false;
        Failure = "invalid_settings";
        try
        {
            var config = startup ? settings.Startup : null;
            int? port = startup ? config?.Port : settings.ReadActivationPort();
            if (port == null) throw new InvalidDataException();
            if (config is { Autostart: false }) { disabled = true; return; }

            a.Lifetime.Token.ThrowIfCancellationRequested();
            attached = true;
            await BindAsync(port.Value, () => {
                lock (gate) Signal(a, "listener_lost");
            }, a.Lifetime.Token).ConfigureAwait(false);
            lock (gate)
            {
                if (a.Stop.Task.IsCompleted) return;
                Confirm();
                status = new("running", FormattableString.Invariant($"http://127.0.0.1:{port}{route}"));
                a.Started.TrySetResult(true);
            }
            await a.Stop.Task.ConfigureAwait(false);
        }
        catch (Exception) { lock (gate) Signal(a, Failure); }
        finally
        {
            lock (gate) Signal(a, null);
            try
            {
                var retire = attached ? RetireAsync(a.Deadline.Token) : Task.CompletedTask;
                await Task.WhenAll(a.Cancellation, retire).ConfigureAwait(false);
                lock (gate)
                {
                    Unavailable(a.Failure != null);
                    bool withinBudget = !a.Deadline.IsCancellationRequested;
                    a.Deadline.Dispose();
                    a.Lifetime.Dispose();
                    active = null;
                    status = a.Failure != null ? new("failed", Failure: a.Failure) :
                        new(disabled ? "disabled" : "stopped");
                    a.StopResult.TrySetResult(withinBudget);
                }
            }
            catch (Exception)
            {
                lock (gate)
                {
                    Unavailable(true);
                    status = new("failed", Failure: "cleanup_incomplete");
                    a.StopResult.TrySetResult(false);
                }
            }
            a.Started.TrySetResult(disabled);
        }
    }
}
