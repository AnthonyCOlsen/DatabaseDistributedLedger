using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    private sealed class ManagementWire(Func<Request, Task<Reply>> handle) : MemoryStream
    {
        internal int Writes;
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken token = default)
        {
            var request = DecodeRequest(bytes.Span) ?? throw new InvalidDataException();
            Writes++;
            var response = EncodeReply(request, await handle(request));
            Write(response);
            Position = 0;
        }
    }

    internal static int DashboardManagementChecks()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        CheckManagement().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        Console.WriteLine("PASS paired management, admission, lifecycle, receipt, loss and retirement");
        return 0;
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static async Task CheckManagement()
    {
        static void Need(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }
        var id = Guid.Parse("929db6d3-efbc-4418-b25d-87fa17822c67");
        var paired = DashboardLaunch.WindowsFixture(id, id, id);
        var invalid = DashboardLaunch.WindowsFixture(id, Guid.Empty, id);
        Need(paired.ForWindows(id, id) != null && paired.ForWindows(id, null) == null &&
            paired.ForWindows(Guid.Empty, id) == null && invalid.Endpoint == null, "wrong scope");
        var linux = DashboardLaunch.LinuxFixture("/fixture/db", "/fixture/lock", "/fixture", "/fixture");
        Need(linux.ForLinux("/fixture/db", "/fixture/lock")?.Address == "/fixture/dashboard-test-v1.sock" &&
            linux.ForLinux("/fixture/db", "/another") == null && linux.ForWindows(id, null) == null &&
            DashboardLaunch.LinuxFixture("/fixture/db", "/fixture/lock", "/other", "/fixture").Endpoint == null,
            "linux namespace");
        using var host = new MutationHost([]);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = new SyntheticDashboard { StartGate = release.Task };
        var second = new SyntheticDashboard();
        var third = new SyntheticDashboard { Binding = r => r.ReportFailure(DashboardHostFailure.BindFailed) };
        var modules = new Queue<SyntheticDashboard>([first, second, third]);
        var owner = new DashboardCoordinator(host, (report, ready) => modules.Dequeue().Bind(report, ready),
            TimeSpan.FromSeconds(4));
        var management = new DashboardManagement(owner);
        int opens = 0;
        async Task Probe(string verb, int expected, string state, DashboardLaunch? route = null, bool lost = false)
        {
            using var output = new StringWriter();
            var count = 0;
            Task<Stream> Connect(DashboardEndpoint address, CancellationToken token)
            {
                Need(address == paired.Endpoint, "retargeted");
                Interlocked.Increment(ref opens);
                return Task.FromResult<Stream>(new ManagementWire(async request =>
                {
                    count++;
                    var reply = await management.DispatchAsync(request.Command, token: default);
                    if (lost) throw new IOException();
                    return reply;
                }));
            }
            var result = await DashboardCommand.RunAsync(["service", "dashboard", verb], output,
                default, () => route ?? paired, Connect);
            using var doc = JsonDocument.Parse(output.ToString());
            var root = doc.RootElement;
            Need(result == expected && root.GetProperty("ok").GetBoolean() == (expected == 0), verb + " exit");
            var data = expected == 0 ? root.GetProperty("data") : root.GetProperty("error").GetProperty("details");
            Need(data.GetProperty("state").GetString() == state && count <= 1, verb + " state");
            if (expected == 0)
                Need((data.GetProperty("effective_url").ValueKind == JsonValueKind.String) == (state == "running"),
                    "stale URL");
        }
        await Probe("bad", 2, "unknown");
        await Probe("status", 6, "unknown", invalid);
        using var extra = new StringWriter();
        var selections = 0;
        Need(await DashboardCommand.RunAsync(["service", "dashboard", "start", "extra"], extra, default,
            () => { selections++; return paired; }) == 2 && selections == 0 && opens == 0, "unexpected effect");
        await Probe("status", 0, "disabled");
        await Probe("stop", 0, "disabled");
        var starting = Probe("start", 0, "running");
        await first.Entered.Task;
        await Probe("status", 0, "starting");
        await Probe("restart", 5, "starting");
        release.SetResult();
        await starting;
        await Probe("start", 0, "running");
        Need(modules.Count == 2, "duplicate start");
        try
        {
            await owner.StopCommandAsync(new CancellationToken(true));
            throw new InvalidOperationException("cancelled command accepted");
        }
        catch (OperationCanceledException) { }
        Need(first.Ready() && first.Stops == 0, "cancelled command had an effect");
        await Probe("restart", 0, "running");
        Need(first.Disposals == 1 && !first.Ready() && second.Ready(), "restart order");
        await Probe("stop", 6, "unknown", lost: true);
        Need(second.Disposals == 1, "lost response side effect");
        await Probe("status", 0, "stopped");
        await Probe("start", 4, "failed");
        await Probe("status", 0, "failed");
        await Probe("stop", 0, "stopped");
        await owner.ShutdownAsync();

        using var diagnostic = new StringWriter();
        var bootstrap = new DashboardBootstrap((_, _) => throw new InvalidOperationException(),
            TimeSpan.FromSeconds(4), paired);
        var wire = new AcceptedWire(EncodeRequest(new Request(id, Verb.Status)));
        var fake = new SyntheticListener(wire);
        DashboardServiceOwner.Serve(host, bootstrap, default, diagnostic, _ =>
            wire.Retiring.Task.WaitAsync(TimeSpan.FromSeconds(4)).GetAwaiter().GetResult(),
            paired.ForWindows(id, id), _ => fake);
        Need(fake.Closed == 1 && wire.Retirements == 1 && wire.Response != null, "owner release");
        bool served = false;
        DashboardServiceOwner.Serve(host, bootstrap, default, diagnostic, _ => served = true,
            paired.ForWindows(id, id), _ => throw new DashboardTransport.BindNotPublished(new UnauthorizedAccessException()));
        Need(served && diagnostic.ToString().Contains("control unavailable"), "bind failure blocked Ledger");

        // Exercise the real bind/rollback decision without a socket or filesystem.
        // Each ambiguous path must remain reserved even after owner shutdown.
        foreach (var fault in new[] { "refused", "bind", "inspect", "listen", "retire", "close", "opaque", "afterHelper" })
        {
            var root = "/fixture-" + fault;
            var route = DashboardLaunch.LinuxFixture(root + "/db", root + "/lock", root, root);
            var address = route.ForLinux(root + "/db", root + "/lock");
            var configured = bootstrap with { Control = route };
            var uncertain = fault is not ("refused" or "listen");
            using var log = new StringWriter();
            int closes = 0, retirements = 0, attempts = 0;
            bool progressed = false, incomplete = false, published = false;
            DashboardTransport.IListener FailBind(DashboardEndpoint value)
            {
                attempts++;
                if (fault == "opaque") throw new IOException();
                DashboardTransport.BindPath(
                    () =>
                    {
                        if (fault == "refused") throw new DashboardTransport.BindNotPublished(new IOException());
                        published = true;
                        if (fault == "bind") throw new IOException();
                    },
                    () => { if (fault is "inspect" or "close") throw new IOException(); },
                    () => { if (fault != "afterHelper") throw new IOException(); },
                    () => { closes++; if (fault == "close") throw new IOException(); },
                    () => { retirements++; if (fault == "retire") throw new IOException(); });
                throw new IOException("unclassified failure after helper");
            }
            try
            {
                DashboardServiceOwner.Serve(host, configured, default, log,
                    _ => progressed = true, address, FailBind);
            }
            catch (InvalidOperationException e) when (e.Message == "Dashboard cleanup incomplete.")
            {
                incomplete = true;
            }
            Need(progressed && attempts == 1 && incomplete == uncertain &&
                log.ToString().Contains("Dashboard cleanup incomplete.") == uncertain, fault + " cleanup");
            Need(published == (fault is not ("refused" or "opaque")), fault + " publication phase");
            Need(closes + retirements == (fault is "opaque" or "afterHelper" ? 0 : 1) && retirements == (fault is "listen" or "retire" ? 1 : 0),
                fault + " unverified retirement");
            DashboardServiceOwner.Serve(host, configured, default, log, _ => { }, address,
                _ => { attempts++; throw new DashboardTransport.BindNotPublished(new IOException()); });
            Need(attempts == (uncertain ? 1 : 2), fault + " address fence");
        }

        // A pending retirement outlives the caller's budget. A replacement
        // owner cannot bind the same name while that retirement is unresolved.
        var drain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var heldWire = new AcceptedWire(EncodeRequest(new Request(id, Verb.Status))) { Release = drain.Task };
        var held = new SyntheticListener(heldWire);
        try
        {
            DashboardServiceOwner.Serve(host, bootstrap with { Budget = TimeSpan.FromMilliseconds(100) },
                default, diagnostic, _ => heldWire.Retiring.Task.WaitAsync(TimeSpan.FromSeconds(4)).GetAwaiter().GetResult(),
                paired.ForWindows(id, id), _ => held);
            throw new InvalidOperationException("early clean shutdown");
        }
        catch (InvalidOperationException e) when (e.Message == "Dashboard cleanup incomplete.") { }
        int rebinds = 0;
        try
        {
            DashboardServiceOwner.Serve(host, bootstrap, default, diagnostic, _ => { },
                paired.ForWindows(id, id), _ => { rebinds++; throw new IOException(); });
            Need(rebinds == 0, "rebound unresolved control");
        }
        finally { drain.TrySetResult(); }
    }
}
