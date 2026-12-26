using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// Activation-owned binding. No command or default activation.
internal interface IDashboardBinding : IAsyncDisposable
{
    Task<IReadOnlyList<string>> BindAsync(int port, DashboardRoutes.Access requests,
        Func<Action?> reserveLoss, CancellationToken cancellation);
    // Stop admission, cancel and join all binding-owned work, even after partial startup.
    Task DrainAsync();
}

internal sealed class DashboardModule : IDashboardModule
{
    private readonly object gate = new();
    private readonly int port;
    private readonly IDashboardBinding binding;
    private readonly IDashboardActivation activation;
    private readonly DashboardQueue queue;
    private readonly DashboardRoutes routes;
    private readonly TaskCompletionSource startup = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private IDashboardReader? reader;
    private readonly TimeSpan? interval;
    private PeriodicTimer? timer;
    private Task producer = Task.CompletedTask;
    private bool started, closing;
    private Task? drain, disposal;
    private Task notification = Task.CompletedTask;

    internal DashboardModule(int port, DashboardQueue.Limits limits, IDashboardBinding binding,
        IDashboardActivation activation, Func<bool> ready, TimeSpan? interval = null)
    {
        // Reserve space for bounded frame metadata within the receiver limit.
        if (port is < 1 or > 65535 || limits.Rows > 512 || limits.PayloadBytes > 524288 - 4096)
            throw new ArgumentOutOfRangeException();
        if (interval is { } period && period.TotalMilliseconds is < 100 or > 60000)
            throw new ArgumentOutOfRangeException(nameof(interval));
        this.interval = interval;
        queue = new(limits);
        this.port = port;
        this.binding = binding;
        this.activation = activation ?? throw new ArgumentNullException(nameof(activation));
        routes = new(gate, queue, limits.PayloadBytes, ready);
    }

    public async Task StartAsync(IDashboardReader source, CancellationToken cancellation)
    {
        lock (gate)
        {
            if (started || closing) throw new InvalidOperationException();
            started = true;
        }
        bool bindingStarted = false, confirmed = false;
        try
        {
            ArgumentNullException.ThrowIfNull(source);
            cancellation.ThrowIfCancellationRequested();
            bindingStarted = true;
            var addresses = await binding.BindAsync(port, routes.Requests, ReserveLoss, cancellation).ConfigureAwait(false);
            if (addresses.Count != 1 || addresses[0] != FormattableString.Invariant($"http://127.0.0.1:{port}"))
                throw new InvalidOperationException("Unexpected dashboard binding.");
            confirmed = true;
            cancellation.ThrowIfCancellationRequested();
            lock (gate) if (closing) throw new OperationCanceledException();
            activation.ReportServing(port);
            lock (gate)
            {
                cancellation.ThrowIfCancellationRequested();
                if (closing) throw new OperationCanceledException();
                reader = source;
                routes.Admit(cancellation);
                if (interval is { } period)
                {
                    var clock = timer = new PeriodicTimer(period);
                    producer = Task.Run(() => PumpAsync(clock, cancellation));
                }
            }
        }
        catch
        {
            if (BeginClose() && !cancellation.IsCancellationRequested)
            {
                activation.ReportFailure(bindingStarted && !confirmed
                    ? DashboardHostFailure.BindFailed : DashboardHostFailure.StartFailed);
            }
            // A transport loss may have won closure before its report ran.
            // Preserve the startup error. Drain retains any reporting fault.
            Task report;
            lock (gate) report = notification;
            try { await report.ConfigureAwait(false); }
            catch (Exception) { }
            throw;
        }
        finally { startup.TrySetResult(); }
    }

    // Called under the transport gate. Reserve only. The transport invokes
    // the returned notification exactly once outside both locks.
    private Action? ReserveLoss()
    {
        var report = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!BeginClose(report.Task)) return null;
        return () =>
        {
            try
            {
                activation.ReportFailure(DashboardHostFailure.ListenerLost);
                report.TrySetResult();
            }
            catch (Exception error) { report.TrySetException(error); }
        };
    }

    private async Task PumpAsync(PeriodicTimer clock, CancellationToken stop)
    {
        while (await clock.WaitForNextTickAsync().ConfigureAwait(false))
        {
            if (stop.IsCancellationRequested) return;
            // Queue.Produce closes the affected subscriptions on capture failure.
            // Their next fresh baseline reports the gap.
            try { Produce(stop); }
            catch (Exception) { if (stop.IsCancellationRequested) return; }
        }
    }

    private bool BeginClose(Task? report = null)
    {
        lock (gate)
        {
            if (closing) return false;
            notification = report ?? Task.CompletedTask;
            closing = true;
            routes.Revoke();
            timer?.Dispose();
            reader = null;
            if (!started) startup.TrySetResult();
            var pending = queue.Stop();
            drain = Task.Run(async () =>
            {
                await startup.Task.ConfigureAwait(false);
                await Task.WhenAll(notification, pending, producer, DrainBinding()).ConfigureAwait(false);
            });
            return true;
        }
    }

    private async Task DrainBinding() => await binding.DrainAsync().ConfigureAwait(false);

    public Task StopAsync(CancellationToken cancellation)
    {
        BeginClose();
        lock (gate) return drain!.WaitAsync(cancellation);
    }

    public ValueTask DisposeAsync()
    {
        BeginClose();
        lock (gate)
        {
            disposal ??= Task.Run(async () =>
            {
                try { await drain!.ConfigureAwait(false); }
                finally { await binding.DisposeAsync().ConfigureAwait(false); }
            });
            return new(disposal);
        }
    }

    internal bool Produce(CancellationToken stop)
    {
        IDashboardReader? source;
        lock (gate) source = reader;
        return source is not null && queue.Produce(source, stop);
    }
}
