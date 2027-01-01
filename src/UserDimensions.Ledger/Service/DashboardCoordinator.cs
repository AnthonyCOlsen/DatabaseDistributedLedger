using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// One coordinator per capable service owner.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class DashboardCoordinator
{
    internal enum Result { Started, Busy, Closed, Unavailable, Failed, Superseded, Stopped, Incomplete, IncompleteStartupCallbackFault }
    internal readonly record struct StartResult(Result Status, Guid Activation, Exception? Failure = null,
        bool CleanupIncomplete = false, Exception? WaitFailure = null, bool StartupCallbackFault = false);

    // The host borrows only the Read method. Its target holds no reference
    // to the session, reader, reporter or coordinator. Never reuse this bit.
    private sealed class Admission
    {
        internal volatile bool Open;
        internal bool Read() => Open;
    }

    private sealed class Session
    {
        internal readonly Admission Routes = new();
        internal readonly Guid Id = Guid.NewGuid();
        internal readonly CancellationTokenSource Startup = new();
        internal readonly TaskCompletionSource<StartResult> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Stop = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal DashboardReader? Reader;
        internal bool AcceptingBinding;
        internal int Port;
        internal DashboardFailure? Failure;
        internal Exception? StartFailure;
        internal Task Cancellation = Task.CompletedTask;
        internal Task<Result> Completion = null!;
    }

    private sealed class Reporter(DashboardCoordinator owner, Session session) : IDashboardActivation
    {
        public void ReportServing(int actualPort)
        {
            lock (owner.gate)
            {
                if (owner.current != session || session.Stop.Task.IsCompleted) return;
                if (!session.AcceptingBinding || session.Port != 0 || actualPort is < 1 or > 65535)
                    owner.Fail(session, DashboardFailure.BindFailed);
                else session.Port = actualPort;
            }
        }

        public void ReportFailure(DashboardHostFailure failure)
        {
            lock (owner.gate)
            {
                if (owner.current != session || session.Stop.Task.IsCompleted) return;
                owner.Fail(session, failure switch
                {
                    DashboardHostFailure.BindFailed => DashboardFailure.BindFailed,
                    DashboardHostFailure.ListenerLost => DashboardFailure.ListenerLost,
                    _ => DashboardFailure.StartFailed
                });
            }
        }
    }

    private DashboardStatus status = new(DashboardState.Disabled);
    internal DashboardStatus Observe()
    {
        lock (gate) return status;
    }

    // Only an explicit, completed operator stop clears a previous web failure.
    internal DashboardStatus ConfirmStopped()
    {
        lock (gate)
        {
            if (current == null && status.State == DashboardState.Failed)
                status = new(DashboardState.Stopped);
            return status;
        }
    }

    // Under gate. Keep the original failure even if cleanup later times out.
    private void Fail(Session s, DashboardFailure failure)
    {
        s.Failure ??= failure;
        RequestStop(s);
        status = new(DashboardState.Failed, Failure: s.Failure);
    }

    private readonly object gate = new();
    private readonly MutationHost host;
    private readonly DashboardBootstrap bootstrap;
    private readonly TimeSpan budget;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;
    private Session? current;
    private bool closed;

    internal DashboardCoordinator(MutationHost host, Func<IDashboardActivation, Func<bool>, IDashboardModule> factory, TimeSpan budget,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
        : this(host, new DashboardBootstrap(factory, budget), delay) { }

    internal DashboardCoordinator(MutationHost host, DashboardBootstrap bootstrap,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        var budget = bootstrap.Budget;
        if (budget <= TimeSpan.Zero || budget.TotalMilliseconds > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(budget));
        this.host = host;
        this.bootstrap = bootstrap;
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

    internal bool HasSettings => bootstrap.Settings != null;

    internal async Task<StartResult> StartAsync(CancellationToken cancellation = default, bool startup = false)
    {
        Session s;
        lock (gate)
        {
            if (closed) return new(Result.Closed, default);
            if (current != null) return new(Result.Busy, default);
            cancellation.ThrowIfCancellationRequested();
            current = s = new();
            status = new(DashboardState.Starting);
            // Supervise even synchronous factory/start work off the caller and host gate.
            s.Completion = Task.Run(() => RunAsync(s, startup));
        }
        try { return await s.Started.Task.WaitAsync(budget, cancellation).ConfigureAwait(false); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException)
        {
            lock (gate)
            {
                if (current == s && !s.Stop.Task.IsCompleted) Fail(s, DashboardFailure.StartFailed);
                return new(Result.Incomplete, s.Id, s.StartFailure, CleanupIncomplete: true, WaitFailure: e);
            }
        }
    }

    internal Task<Result> StopAsync(Guid? expected = null, CancellationToken cancellation = default) =>
        DrainAsync(expected, false, cancellation);

    internal Task<Result> ShutdownAsync(CancellationToken cancellation = default) =>
        DrainAsync(null, true, cancellation);

    internal Task<Result> StopCommandAsync(CancellationToken cancellation) =>
        DrainAsync(null, false, cancellation, command: true);

    private async Task<Result> DrainAsync(Guid? expected, bool shutdown, CancellationToken cancellation,
        bool command = false)
    {
        Session s;
        lock (gate)
        {
            if (shutdown) closed = true;
            else if (command) cancellation.ThrowIfCancellationRequested();
            if (expected.HasValue && current?.Id != expected) return Result.Superseded;
            if (current is null) return Result.Stopped;
            s = current;
            RequestStop(s);
        }
        try { return await s.Completion.WaitAsync(bootstrap.StopBudget, cancellation).ConfigureAwait(false); }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException)
        {
            lock (gate)
                if (current == s) status = new(DashboardState.Failed, Failure: DashboardFailure.CleanupIncomplete);
            return Result.Incomplete;
        }
    }

    // Under gate. Cancellation callbacks never run inline here.
    private void RequestStop(Session s)
    {
        if (s.Stop.Task.IsCompleted) return;
        s.Routes.Open = false;
        status = new(DashboardState.Stopping);
        s.Reader?.Revoke();
        s.Stop.SetResult();
        s.Cancellation = s.Startup.CancelAsync();
    }

    // Only the delay uses the timer. This task is the sole requester of
    // module cancellation, so its completion includes all registered callbacks.
    private async Task CancelAtDeadlineAsync(CancellationToken finished, CancellationTokenSource stop)
    {
        try { await delay(bootstrap.StopBudget, finished).ConfigureAwait(false); }
        catch (OperationCanceledException) when (finished.IsCancellationRequested) { return; }
        await stop.CancelAsync().ConfigureAwait(false);
    }

    private async Task<Result> RunAsync(Session s, bool startup)
    {
        DashboardAttachment? attachment = null;
        IDashboardModule? module = null;
        StartResult outcome = new(Result.Superseded, s.Id);
        bool clean = true, disabled = false;
        try
        {
            s.Startup.Token.ThrowIfCancellationRequested();
            int port = DashboardSettings.DefaultPort;
            if (bootstrap.Settings is { } settings)
            {
                var initial = startup ? settings.Startup : null;
                int? selected = startup ? initial?.Port : settings.ReadActivationPort();
                s.Startup.Token.ThrowIfCancellationRequested();
                lock (gate)
                {
                    if (s.Stop.Task.IsCompleted) return Result.Stopped;
                    if (selected == null)
                    {
                        Fail(s, DashboardFailure.ConfigurationInvalid);
                        return Result.Stopped;
                    }
                    if (initial is { Autostart: false })
                    {
                        disabled = true;
                        return Result.Stopped;
                    }
                }
                port = selected.Value;
            }
            attachment = host.TryAttachDashboard();
            if (attachment is null) outcome = new(Result.Unavailable, s.Id);
            else
            {
                var reader = new DashboardReader(attachment.Reader, bootstrap.Reports);
                lock (gate)
                {
                    s.Startup.Token.ThrowIfCancellationRequested();
                    s.Reader = reader;
                }
                module = bootstrap.Factory(new Reporter(this, s), s.Routes.Read, port);
                lock (gate)
                {
                    s.Startup.Token.ThrowIfCancellationRequested();
                    s.AcceptingBinding = true;
                }
                await module.StartAsync(reader, s.Startup.Token).ConfigureAwait(false);
                lock (gate)
                {
                    s.AcceptingBinding = false;
                    if (!s.Stop.Task.IsCompleted)
                    {
                        if (s.Port == 0 || (HasSettings && s.Port != port)) Fail(s, DashboardFailure.BindFailed);
                        else
                        {
                            status = new(DashboardState.Running,
                                FormattableString.Invariant($"http://127.0.0.1:{s.Port}/"));
                            s.Routes.Open = true;
                            s.Started.SetResult(new(Result.Started, s.Id));
                        }
                    }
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
                if (s.Failure.HasValue && outcome.Status == Result.Superseded)
                    outcome = new(Result.Failed, s.Id);
                if (outcome.Status is Result.Failed or Result.Unavailable)
                    Fail(s, DashboardFailure.StartFailed);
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
                    status = !clean ? new(DashboardState.Failed, Failure: DashboardFailure.CleanupIncomplete)
                        : s.Failure.HasValue ? new(DashboardState.Failed, Failure: s.Failure)
                        : new(disabled ? DashboardState.Disabled : DashboardState.Stopped);
                    if (clean) current = null;
                    s.Started.TrySetResult(outcome with { CleanupIncomplete = !clean });
                }
            }
        }
        if (outcome.StartupCallbackFault) return Result.IncompleteStartupCallbackFault;
        return clean ? Result.Stopped : Result.Incomplete;
    }
}
