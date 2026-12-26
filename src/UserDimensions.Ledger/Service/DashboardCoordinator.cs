using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// One coordinator per service owner. No service entry point calls it yet.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class DashboardCoordinator
{
    internal enum Result { Started, Busy, Closed, Unavailable, Failed, Superseded, Stopped, Incomplete, IncompleteStartupCallbackFault }
    internal readonly record struct StartResult(Result Status, Guid Activation, Exception? Failure = null,
        bool CleanupIncomplete = false, Exception? WaitFailure = null, bool StartupCallbackFault = false);

    private sealed class Session
    {
        internal readonly Guid Id = Guid.NewGuid();
        internal readonly CancellationTokenSource Startup = new();
        internal readonly TaskCompletionSource<StartResult> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Stop = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal DashboardReader? Reader;
        internal Exception? StartFailure;
        internal Task Cancellation = Task.CompletedTask;
        internal Task<Result> Completion = null!;
    }

    private readonly object gate = new();
    private readonly MutationHost host;
    private readonly Func<IDashboardModule> factory;
    private readonly TimeSpan budget;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;
    private Session? current;
    private bool closed;

    internal DashboardCoordinator(MutationHost host, Func<IDashboardModule> factory, TimeSpan budget,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        if (budget <= TimeSpan.Zero || budget.TotalMilliseconds > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(budget));
        this.host = host;
        this.factory = factory;
        this.budget = budget;
        this.delay = delay ?? Task.Delay;
    }

    // This lifetime check cannot replace the adapter's final send fence.
    internal bool IsActive(Guid activation)
    {
        lock (gate)
            return current is { } s && s.Id == activation && !s.Stop.Task.IsCompleted &&
                s.Started.Task.IsCompletedSuccessfully && s.Started.Task.Result.Status == Result.Started;
    }

    internal async Task<StartResult> StartAsync(CancellationToken cancellation = default)
    {
        Session s;
        lock (gate)
        {
            if (closed) return new(Result.Closed, default);
            if (current != null) return new(Result.Busy, default);
            cancellation.ThrowIfCancellationRequested();
            current = s = new();
            // Supervise even synchronous factory/start work off the caller and host gate.
            s.Completion = Task.Run(() => RunAsync(s));
        }
        try { return await s.Started.Task.WaitAsync(budget, cancellation).ConfigureAwait(false); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException)
        {
            lock (gate)
            {
                RequestStop(s);
                return new(Result.Incomplete, s.Id, s.StartFailure, CleanupIncomplete: true, WaitFailure: e);
            }
        }
    }

    internal Task<Result> StopAsync(Guid? expected = null, CancellationToken cancellation = default) =>
        DrainAsync(expected, false, cancellation);

    internal Task<Result> ShutdownAsync(CancellationToken cancellation = default) =>
        DrainAsync(null, true, cancellation);

    private async Task<Result> DrainAsync(Guid? expected, bool shutdown, CancellationToken cancellation)
    {
        Session s;
        lock (gate)
        {
            if (shutdown) closed = true;
            if (expected.HasValue && current?.Id != expected) return Result.Superseded;
            if (current is null) return Result.Stopped;
            s = current;
            RequestStop(s);
        }
        try { return await s.Completion.WaitAsync(budget, cancellation).ConfigureAwait(false); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException) { return Result.Incomplete; }
    }

    // Under gate. Cancellation callbacks never run inline here.
    private static void RequestStop(Session s)
    {
        if (s.Stop.Task.IsCompleted) return;
        s.Reader?.Revoke();
        s.Stop.SetResult();
        s.Cancellation = s.Startup.CancelAsync();
    }

    // Only the delay uses the timer. This task is the sole requester of
    // module cancellation, so its completion includes all registered callbacks.
    private async Task CancelAtDeadlineAsync(CancellationToken finished, CancellationTokenSource stop)
    {
        try { await delay(budget, finished).ConfigureAwait(false); }
        catch (OperationCanceledException) when (finished.IsCancellationRequested) { return; }
        await stop.CancelAsync().ConfigureAwait(false);
    }

    private async Task<Result> RunAsync(Session s)
    {
        DashboardAttachment? attachment = null;
        IDashboardModule? module = null;
        StartResult outcome = new(Result.Superseded, s.Id);
        bool clean = true;
        try
        {
            s.Startup.Token.ThrowIfCancellationRequested();
            attachment = host.TryAttachDashboard();
            if (attachment is null) outcome = new(Result.Unavailable, s.Id);
            else
            {
                var reader = new DashboardReader(attachment.Reader);
                lock (gate)
                {
                    s.Startup.Token.ThrowIfCancellationRequested();
                    s.Reader = reader;
                }
                module = factory();
                s.Startup.Token.ThrowIfCancellationRequested();
                await module.StartAsync(reader, s.Startup.Token).ConfigureAwait(false);
                lock (gate)
                {
                    if (!s.Stop.Task.IsCompleted)
                        s.Started.SetResult(new(Result.Started, s.Id));
                }
                await s.Stop.Task.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (s.Startup.IsCancellationRequested) { }
        catch (Exception e) { outcome = new(Result.Failed, s.Id, e); }
        finally
        {
            lock (gate)
            {
                s.StartFailure = outcome.Failure;
                RequestStop(s);
            }
            // Stop partial starts too. An uncooperative module keeps the slot
            // occupied after the caller's deadline until its cleanup resolves.
            try
            {
                if (module != null)
                {
                    using var finished = new CancellationTokenSource();
                    using var stop = new CancellationTokenSource();
                    var cancellation = CancelAtDeadlineAsync(finished.Token, stop);
                    try { await module.StopAsync(stop.Token).ConfigureAwait(false); }
                    catch (Exception) { clean = false; }
                    finally
                    {
                        try { await finished.CancelAsync().ConfigureAwait(false); }
                        catch (Exception) { clean = false; }
                        // Stop may finish before its cancellation callbacks. Join
                        // them before disposal, release or admitting a replacement.
                        try { await cancellation.ConfigureAwait(false); }
                        catch (Exception) { clean = false; }
                    }
                }
                // Startup callbacks may also own module state after StopAsync returns.
                try { await s.Cancellation.ConfigureAwait(false); }
                catch (Exception)
                {
                    clean = false;
                    outcome = outcome with { StartupCallbackFault = true };
                }
                if (module != null)
                {
                    try { await module.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception) { clean = false; }
                }
            }
            finally
            {
                attachment?.Dispose();
                s.Startup.Dispose();
                lock (gate)
                {
                    if (clean) current = null;
                    s.Started.TrySetResult(outcome with { CleanupIncomplete = !clean });
                }
            }
        }
        if (outcome.StartupCallbackFault) return Result.IncompleteStartupCallbackFault;
        return clean ? Result.Stopped : Result.Incomplete;
    }
}
