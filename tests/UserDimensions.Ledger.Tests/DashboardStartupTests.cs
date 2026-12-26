using System.Runtime.Versioning;
using System.Text;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    internal static int DashboardStartupChecks()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        CheckStartup().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        Console.WriteLine("PASS synthetic settings startup, port selection, lifecycle and bind gating");
        return 0;
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static async Task CheckStartup()
    {
        static void Need(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
        }
        using var host = new MutationHost([]);
        var registry = Path.GetFullPath("fixture/registry.json");
        var route = DashboardLaunch.LinuxFixture("/fixture/db", "/fixture/lock", "/fixture", "/fixture");
        var ports = new List<int>();
        var modules = new List<SyntheticDashboard>();
        string? document = null;
        int reads = 0;
        bool mismatch = false;
        Func<Stream?> read = () => document == null ? null : new MemoryStream(Encoding.UTF8.GetBytes(document));
        DashboardBootstrap Capability() => new((report, ready, port) =>
        {
            ports.Add(port);
            var module = new SyntheticDashboard { Binding = r => r.ReportServing(mismatch ? port + 1 : port) };
            modules.Add(module);
            return module.Bind(report, ready);
        }, TimeSpan.FromSeconds(4), route, new DashboardSettings(registry, path =>
        {
            Need(path == registry + ".dashboard.json", "wrong registry");
            Interlocked.Increment(ref reads);
            return read();
        }));

        var owner = new DashboardCoordinator(host, Capability());
        var controller = new DashboardManagement(owner);
        Task<Reply> Send(Verb verb) => controller.DispatchAsync(verb, default);
        await controller.InitializeAsync(default);
        Need(owner.Observe() == new DashboardStatus(DashboardState.Disabled) && reads == 1 &&
            ports.Count == 0, "missing file enabled web");
        document = """{"port":9010,"autostart":false}""";
        Need(await Send(Verb.Start) is Success && ports.SequenceEqual([9010]), "manual activation");
        document = """{"port":9011,"autostart":true}""";
        Need(await Send(Verb.Start) is Success && await Send(Verb.Status) is Success && reads == 2 &&
            owner.Observe().EffectiveUrl == "http://127.0.0.1:9010/", "implicit rebind");
        Need(await Send(Verb.Restart) is Success && modules[0].Disposals == 1 && !modules[0].Ready() &&
            ports.SequenceEqual([9010, 9011]) && reads == 3, "restart port or retirement");
        document = """{"port":0}""";
        Need(await Send(Verb.Restart) is Refusal && modules[1].Disposals == 1 && ports.Count == 2 &&
            owner.Observe() == new DashboardStatus(DashboardState.Failed, Failure: DashboardFailure.ConfigurationInvalid),
            "invalid port fallback");
        Need(await Send(Verb.Stop) is Success && reads == 4, "stop read settings");
        await owner.ShutdownAsync();

        document = """{"port":9012,"autostart":true}""";
        owner = new DashboardCoordinator(host, Capability());
        controller = new DashboardManagement(owner);
        await controller.InitializeAsync(default);
        Need(reads == 5 && ports.SequenceEqual([9010, 9011, 9012]) && modules[2].Ready() &&
            owner.Observe().EffectiveUrl == "http://127.0.0.1:9012/", "startup snapshot reused incorrectly");
        await owner.ShutdownAsync();

        read = () => throw new UnauthorizedAccessException();
        owner = new DashboardCoordinator(host, Capability());
        controller = new DashboardManagement(owner);
        await controller.InitializeAsync(default);
        Need(await Send(Verb.Status) is Success { Observation.Failure: DashboardFailure.ConfigurationInvalid } &&
            owner.Observe().EffectiveUrl == null && ports.Count == 3, "unreadable startup");
        read = () => null;
        mismatch = true;
        Need(await Send(Verb.Start) is Refusal && owner.Observe().Failure == DashboardFailure.BindFailed &&
            !modules[^1].Ready() && owner.Observe().EffectiveUrl == null, "wrong confirmed port");
        mismatch = false;
        Need(await Send(Verb.Start) is Success && ports[^1] == 8787, "manual recovery");
        await owner.ShutdownAsync();

        // A blocked startup read cannot serialize status or escape owner shutdown.
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        read = () =>
        {
            entered.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return new MemoryStream("""{"autostart":true}"""u8.ToArray());
        };
        int before = ports.Count;
        owner = new DashboardCoordinator(host, Capability());
        controller = new DashboardManagement(owner);
        var selection = controller.InitializeAsync(default);
        await entered.Task;
        Task<DashboardCoordinator.Result> drain;
        try
        {
            Need(await Send(Verb.Status) is Success { Observation.State: DashboardState.Starting } &&
                await Send(Verb.Restart) is Refusal { Code: Error.Busy }, "startup change gate");
            drain = owner.ShutdownAsync();
            Need(!drain.IsCompleted, "released before settings read finished");
        }
        finally { release.Set(); }
        await selection;
        Need(await drain == DashboardCoordinator.Result.Stopped && ports.Count == before, "late autostart");

        int priorReads = reads;
        using var diagnostics = new StringWriter();
        bool continued = false;
        DashboardServiceOwner.Serve(host, Capability(), default, diagnostics, _ => continued = true,
            route.ForLinux("/fixture/db", "/fixture/lock"),
            _ => throw new DashboardTransport.BindNotPublished(new IOException()));
        Need(continued && reads == priorReads && ports.Count == before, "failed bind allowed startup");

        var listener = new SyntheticListener(new AcceptedWire([]));
        var created = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        read = () => new MemoryStream("""{"autostart":true,"port":9090}"""u8.ToArray());
        var bootstrap = Capability();
        var observed = bootstrap with { Factory = (report, ready, port) =>
        {
            var module = bootstrap.Factory(report, ready, port);
            created.SetResult();
            return module;
        } };
        DashboardServiceOwner.Serve(host, observed, default, diagnostics,
            _ => created.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult(),
            route.ForLinux("/fixture/db", "/fixture/lock"), _ => listener);
        Need(reads == priorReads + 1 && ports[^1] == 9090 && listener.Closed == 1 &&
            modules[^1].Disposals == 1 && !modules[^1].Ready(), "owner startup/drain");

        // Both operations stay outstanding until the failed listener has retired.
        // Do not return from the simulated Ledger endpoint or cancel the service
        // to trigger shutdown: the transport must independently revoke startup.
        using var resume = new ManualResetEventSlim();
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var retire = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new AcceptedWire([]) { Release = retire.Task };
        var broken = new FailedControlAccept(client, reading.Task);
        read = () =>
        {
            reading.SetResult();
            if (!resume.Wait(TimeSpan.FromSeconds(15))) throw new TimeoutException();
            return new MemoryStream("""{"autostart":true}"""u8.ToArray());
        };
        int attempts = 0, prior = ports.Count;
        bool progressed = false, incomplete = false;
        var address = route.ForLinux("/fixture/db", "/fixture/lock");
        void RejectReplacement()
        {
            DashboardServiceOwner.Serve(host, Capability(), default, diagnostics, _ => { }, address,
                _ => { attempts++; throw new DashboardTransport.BindNotPublished(new IOException()); });
            Need(attempts == 0, "replacement during failed retirement");
        }
        try
        {
            DashboardServiceOwner.Serve(host, Capability(), default, diagnostics, scope =>
            {
                try
                {
                    broken.Closed.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
                    Need(!retire.Task.IsCompleted && client.Retirements == 1, "client disposal not held");
                    Need(scope.Coordinator.StartAsync().GetAwaiter().GetResult().Status ==
                        DashboardCoordinator.Result.Closed, "control loss left startup open");
                    resume.Set();
                    // The prior Closed witness proves this join cannot initiate shutdown.
                    Need(scope.Coordinator.ShutdownAsync().GetAwaiter().GetResult() ==
                        DashboardCoordinator.Result.Stopped, "startup not retired");
                    Need(ports.Count == prior && scope.Coordinator.Observe().EffectiveUrl == null,
                        "autostart escaped failed control");
                    RejectReplacement();
                    progressed = true;
                }
                finally { resume.Set(); retire.TrySetResult(); }
            }, address, _ => broken);
        }
        catch (InvalidOperationException e) when (e.Message == "Dashboard cleanup incomplete.")
        {
            incomplete = true;
        }
        finally { resume.Set(); retire.TrySetResult(); }
        Need(progressed && incomplete && client.Retirements == 1 && ports.Count == prior,
            "control failure did not preserve Ledger progress and incomplete cleanup");
        RejectReplacement();
    }

    private sealed class FailedControlAccept(AcceptedWire client, Task reading) : DashboardTransport.IListener
    {
        private int calls;
        internal readonly TaskCompletionSource Closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async ValueTask<Stream> AcceptAsync(CancellationToken token)
        {
            if (++calls == 1) return client;
            await Task.WhenAll(reading, client.Retiring.Task).WaitAsync(token);
            throw new IOException("synthetic terminal accept failure");
        }

        public void Dispose() => Closed.SetResult();
    }
}
