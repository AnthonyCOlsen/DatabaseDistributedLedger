using UserDimensions.Ledger;
using System.Runtime.Versioning;

internal static partial class Tests
{
    private sealed class SyntheticDashboard : IDashboardModule
    {
        internal IDashboardActivation Reporter = null!;
        internal Action<IDashboardActivation> Binding = report => report.ReportServing(8787);
        internal Func<bool> Ready = null!;
        internal SyntheticDashboard Bind(IDashboardActivation reporter, Func<bool> ready)
        {
            if (ready()) throw new InvalidOperationException("premature factory admission");
            Ready = ready;
            Reporter = reporter;
            return this;
        }
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Draining = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Action? OnStartupCancellation, OnDispose;
        internal Func<CancellationToken, Task>? OnStop;
        internal Task StartGate = Task.CompletedTask;
        internal Task DisposeGate = Task.CompletedTask;
        internal IDashboardReader Reader = null!;
        internal DashboardDisplay? Queued;
        internal int Stops, Disposals;
        internal bool Revoked;

        public Task StartAsync(IDashboardReader reader, CancellationToken cancellation)
        {
            if (OnStartupCancellation != null) cancellation.Register(OnStartupCancellation);
            Reader = reader;
            Queued = reader.Capture();
            Binding(Reporter);
            Entered.SetResult();
            return StartGate;
        }

        public Task StopAsync(CancellationToken cancellation)
        {
            Stops++;
            Revoked = Reader is null || Reader.Capture() is null;
            Queued = null;
            var work = OnStop?.Invoke(cancellation) ?? Task.CompletedTask;
            Draining.SetResult();
            return work;
        }

        public ValueTask DisposeAsync()
        {
            OnDispose?.Invoke();
            Disposals++;
            return new(DisposeGate);
        }
    }

    internal static int DashboardLifecycle()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        CheckActivation().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        CheckLifecycle().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        Console.WriteLine("PASS synthetic Dashboard start, revoke, cleanup, replacement and shutdown");
        return 0;
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static async Task CheckLifecycle()
    {
        static void Check(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }
        using var host = new MutationHost([]);
        var failure = new InvalidOperationException("synthetic start failure");
        var module = new SyntheticDashboard { StartGate = Task.FromException(failure) };
        var owner = new DashboardCoordinator(host, (report, ready) => module.Bind(report, ready), TimeSpan.FromSeconds(10));
        var failed = await owner.StartAsync();
        Check(failed.Status == DashboardCoordinator.Result.Failed && failed.Failure == failure &&
            module is { Stops: 1, Disposals: 1, Revoked: true, Queued: null }, "partial start cleanup");

        // A startup-token callback can still be executing after StopAsync returns.
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var unblock = new ManualResetEventSlim();
        var callbackFinished = 0;
        var disposedTooEarly = false;
        module = new()
        {
            OnStartupCancellation = () =>
            {
                running.SetResult();
                if (!unblock.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
                Volatile.Write(ref callbackFinished, 1);
            },
            OnDispose = () => disposedTooEarly = Volatile.Read(ref callbackFinished) == 0
        };
        var started = await owner.StartAsync();
        Check(started.Status == DashboardCoordinator.Result.Started, "startup callback fixture");
        var closing = owner.StopAsync(started.Activation);
        try
        {
            await running.Task;
            await module.Draining.Task;
            Check(!closing.IsCompleted && module.Disposals == 0 && module.Revoked &&
                !owner.IsActive(started.Activation) &&
                (await owner.StartAsync()).Status == DashboardCoordinator.Result.Busy,
                "startup callback lost ownership");
        }
        finally { unblock.Set(); }
        Check(await closing == DashboardCoordinator.Result.Stopped && !disposedTooEarly &&
            module.Disposals == 1 && module.Stops == 1, "disposal raced startup callback");

        module = new()
        {
            StartGate = Task.FromException(failure),
            OnStartupCancellation = () => throw new InvalidOperationException("startup callback fault")
        };
        var startupFault = new DashboardCoordinator(host, (report, ready) => module.Bind(report, ready), TimeSpan.FromSeconds(10));
        var fault = await startupFault.StartAsync();
        Check(fault.Status == DashboardCoordinator.Result.Failed && fault.Failure == failure &&
            fault.CleanupIncomplete && fault.StartupCallbackFault && module.Disposals == 1 &&
            await startupFault.StopAsync() == DashboardCoordinator.Result.IncompleteStartupCallbackFault &&
            (await startupFault.StartAsync()).Status == DashboardCoordinator.Result.Busy,
            "startup callback fault masked startup failure or admitted replacement");

        using var caller = new CancellationTokenSource();
        var ignored = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        module = new() { StartGate = ignored.Task };
        var abandoned = owner.StartAsync(caller.Token);
        await module.Entered.Task;
        caller.Cancel();
        var interrupted = await abandoned;
        Check(interrupted.Status == DashboardCoordinator.Result.Incomplete &&
            !owner.IsActive(interrupted.Activation) && module.Reader.Capture() is null &&
            (await owner.StartAsync()).Status == DashboardCoordinator.Result.Busy, "caller cancellation lost");
        var supervising = owner.StopAsync(interrupted.Activation);
        ignored.SetResult();
        Check(await supervising == DashboardCoordinator.Result.Stopped &&
            module is { Stops: 1, Disposals: 1, Queued: null }, "abandoned start escaped supervision");

        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var dispose = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        module = new() { StartGate = start.Task, DisposeGate = dispose.Task };
        var opening = owner.StartAsync();
        await module.Entered.Task;
        var old = module.Queued!;
        Check(old.Rows.Length == 0 && (await owner.StartAsync()).Status == DashboardCoordinator.Result.Busy,
            "duplicate enable");
        var stopping = owner.StopAsync();
        Check(!module.Ready() && module.Reader.Capture() is null && !stopping.IsCompleted, "stop raced startup");
        start.SetResult();
        await module.Draining.Task;
        Check(module.Queued is null && (await owner.StopAsync(cancellation: new(true))) ==
            DashboardCoordinator.Result.Incomplete && (await owner.StartAsync()).Status ==
            DashboardCoordinator.Result.Busy, "late disposal permitted replacement");
        dispose.SetResult();
        Check(await stopping == DashboardCoordinator.Result.Stopped &&
            (await opening).Status == DashboardCoordinator.Result.Superseded &&
            module is { Stops: 1, Disposals: 1, Revoked: true }, "late start accepted");

        module = new();
        var live = await owner.StartAsync();
        Check(owner.IsActive(live.Activation) && module.Queued!.Feed != old.Feed &&
            await owner.StopAsync((await opening).Activation) == DashboardCoordinator.Result.Superseded &&
            owner.IsActive(live.Activation), "old stop crossed feeds");
        var drain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        module.DisposeGate = drain.Task;
        var shutdown = owner.ShutdownAsync();
        await module.Draining.Task;
        Check(!module.Ready() && !owner.IsActive(live.Activation) && module.Reader.Capture() is null &&
            (await owner.StartAsync()).Status == DashboardCoordinator.Result.Closed, "shutdown reopened");
        drain.SetResult();
        Check(await shutdown == DashboardCoordinator.Result.Stopped && module.Disposals == 1, "shutdown drain");

        // Drive only the stop deadline manually. Real token registrations and
        // CancelAsync execute in both cases, with no elapsed-time assumption.
        var trigger = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var callback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var throwing = new SyntheticDashboard
        {
            StartGate = Task.FromException(failure),
            OnStop = token =>
            {
                token.Register(() =>
                {
                    callback.SetResult();
                    throw new InvalidOperationException("synthetic cancellation fault");
                });
                return callback.Task;
            }
        };
        var faulted = new DashboardCoordinator(host, (report, ready) => throwing.Bind(report, ready), TimeSpan.FromSeconds(10),
            (_, token) => trigger.Task.WaitAsync(token));
        var partial = faulted.StartAsync();
        await throwing.Draining.Task;
        trigger.SetResult();
        var result = await partial;
        Check(result.Status == DashboardCoordinator.Result.Failed && result.Failure == failure &&
            result.CleanupIncomplete && result.WaitFailure is null && throwing.Disposals == 1 &&
            await faulted.StopAsync() == DashboardCoordinator.Result.Incomplete &&
            (await faulted.StartAsync()).Status == DashboardCoordinator.Result.Busy,
            "callback fault escaped supervision or replaced startup failure");

        var deadline = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stopReturned = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var late = new SyntheticDashboard
        {
            StartGate = Task.FromException(failure),
            OnStop = token =>
            {
                token.Register(() =>
                {
                    stopReturned.SetResult();
                    if (!release.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
                });
                return stopReturned.Task;
            }
        };
        var waiting = new DashboardCoordinator(host, (report, ready) => late.Bind(report, ready), TimeSpan.FromSeconds(10),
            (_, token) => deadline.Task.WaitAsync(token));
        using var abandon = new CancellationTokenSource();
        var pending = waiting.StartAsync(abandon.Token);
        await late.Draining.Task;
        deadline.SetResult();
        await stopReturned.Task;
        var joined = waiting.StopAsync();
        try
        {
            abandon.Cancel();
            var interruptedCleanup = await pending;
            Check(interruptedCleanup.Status == DashboardCoordinator.Result.Incomplete &&
                interruptedCleanup.Failure == failure && interruptedCleanup.CleanupIncomplete &&
                interruptedCleanup.WaitFailure is OperationCanceledException &&
                !joined.IsCompleted && late.Disposals == 0 && late.Reader.Capture() is null &&
                (await waiting.StartAsync()).Status == DashboardCoordinator.Result.Busy,
                "blocked callback lost ownership or original failure");
        }
        finally { release.Set(); }
        Check(await joined == DashboardCoordinator.Result.Stopped && late.Disposals == 1 &&
            late.Stops == 1, "callback completion did not release ownership");

        module = new() { DisposeGate = Task.FromException(failure) };
        var broken = new DashboardCoordinator(host, (report, ready) => module.Bind(report, ready), TimeSpan.FromSeconds(10));
        Check((await broken.StartAsync()).Status == DashboardCoordinator.Result.Started &&
            await broken.StopAsync() == DashboardCoordinator.Result.Incomplete &&
            (await broken.StartAsync()).Status == DashboardCoordinator.Result.Busy, "false cleanup success");
        using var probe = host.TryAttachDashboard();
        Check(probe != null, "failed cleanup retained attachment");
    }
}
