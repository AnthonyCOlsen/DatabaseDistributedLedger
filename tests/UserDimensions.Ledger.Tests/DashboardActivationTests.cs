using UserDimensions.Ledger;
using System.Runtime.Versioning;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static async Task CheckActivation()
    {
        using var host = new MutationHost([]);
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var dispose = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var module = new SyntheticDashboard { StartGate = start.Task, DisposeGate = dispose.Task };
        var owner = new DashboardCoordinator(host, (report, ready) => module.Bind(report, ready), TimeSpan.FromSeconds(10));

        static void Require(bool condition, string label)
        {
            if (!condition) throw new InvalidOperationException(label);
        }
        void Expect(DashboardState state, string? url = null, DashboardFailure? failure = null) =>
            Require(owner.Observe() == new DashboardStatus(state, url, failure), $"unexpected status for {state}");

        Expect(DashboardState.Disabled);
        var starting = owner.StartAsync();
        await module.Entered.Task;
        Expect(DashboardState.Starting);
        var first = module.Ready;
        Require(!first(), "port report admitted before startup completion");
        start.SetResult();
        var live = await starting;
        Require(first() && owner.IsActive(live.Activation), "missing activation");
        Expect(DashboardState.Running, "http://127.0.0.1:8787/");
        var old = module.Reporter;
        var closing = owner.StopAsync();
        Expect(DashboardState.Stopping);
        Require(!first(), "route remained open during drain");
        old.ReportFailure(DashboardHostFailure.ListenerLost);
        old.ReportServing(1234);
        Expect(DashboardState.Stopping);
        dispose.SetResult();
        Require(await closing == DashboardCoordinator.Result.Stopped, "failed drain");
        Expect(DashboardState.Stopped);

        // Reuse the same port while retaining the old route capability.
        module = new();
        live = await owner.StartAsync();
        old.ReportFailure(DashboardHostFailure.ListenerLost);
        Require(!first() && module.Ready() && owner.IsActive(live.Activation), "route crossed activation");
        Require(await owner.StopAsync() == DashboardCoordinator.Result.Stopped && !module.Ready(),
            "replacement route survived stop");

        foreach (var port in new int?[] { null, 0, -1, 65536 })
        {
            module = new() { Binding = report => { if (port.HasValue) report.ReportServing(port.Value); } };
            Require((await owner.StartAsync()).Status == DashboardCoordinator.Result.Failed &&
                !module.Ready() && module.Disposals == 1 && module.Revoked, "invalid binding accepted");
            Expect(DashboardState.Failed, failure: DashboardFailure.BindFailed);
        }
        module = new() { Binding = r => { r.ReportServing(1); r.ReportServing(2); } };
        Require((await owner.StartAsync()).Status == DashboardCoordinator.Result.Failed, "second port accepted");
        Expect(DashboardState.Failed, failure: DashboardFailure.BindFailed);

        module = new() { StartGate = Task.FromException(new IOException("private")) };
        Require((await owner.StartAsync()).Status == DashboardCoordinator.Result.Failed, "failed start accepted");
        Expect(DashboardState.Failed, failure: DashboardFailure.StartFailed);
        Require(!module.Ready(), "throwing start admitted");

        start = new(TaskCreationOptions.RunContinuationsAsynchronously);
        module = new() { StartGate = start.Task };
        starting = owner.StartAsync();
        await module.Entered.Task;
        module.Reporter.ReportFailure(DashboardHostFailure.ListenerLost);
        Expect(DashboardState.Failed, failure: DashboardFailure.ListenerLost);
        Require(!module.Ready(), "loss before return admitted");
        start.SetResult();
        Require((await starting).Status == DashboardCoordinator.Result.Failed && !module.Ready(), "late success revived failed binding");

        dispose = new(TaskCreationOptions.RunContinuationsAsynchronously);
        module = new() { Binding = r => r.ReportServing(65535), DisposeGate = dispose.Task };
        live = await owner.StartAsync();
        old.ReportServing(0);
        old.ReportFailure(DashboardHostFailure.BindFailed);
        Expect(DashboardState.Running, "http://127.0.0.1:65535/");
        module.Reporter.ReportFailure(DashboardHostFailure.ListenerLost);
        Require(!module.Ready() && !owner.IsActive(live.Activation) && module.Reader.Capture() is null, "loss left reader active");
        Expect(DashboardState.Failed, failure: DashboardFailure.ListenerLost);
        closing = owner.StopAsync();
        Require((await owner.StartAsync()).Status == DashboardCoordinator.Result.Busy, "cleanup bypass");
        dispose.SetResult();
        Require(await closing == DashboardCoordinator.Result.Stopped, "listener loss cleanup");
        Expect(DashboardState.Failed, failure: DashboardFailure.ListenerLost);

        module = new() { DisposeGate = Task.FromException(new IOException("private")) };
        Require((await owner.StartAsync()).Status == DashboardCoordinator.Result.Started, "replacement");
        Require(await owner.ShutdownAsync() == DashboardCoordinator.Result.Incomplete, "cleanup fault hidden");
        Expect(DashboardState.Failed, failure: DashboardFailure.CleanupIncomplete);
        Require(!module.Ready(), "cleanup failure admitted");
        Console.WriteLine("PASS synthetic activation reporting, route readiness, startup, stale reports, loss and cleanup");
    }
}
