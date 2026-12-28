using UserDimensions.Ledger;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Expected = UserDimensions.Ledger.MutationHost.McpReadExpectation;
using Op = UserDimensions.Ledger.MutationCallOperation;
using System.Reflection;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static async Task LifetimeChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, McpModulePins pins)
    {
        static void Check(bool ok, string name)
        {
            if (!ok) throw new InvalidOperationException(name);
            Console.WriteLine("PASS lifetime " + name);
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        const BindingFlags hidden = BindingFlags.NonPublic | BindingFlags.Instance;
        string[] modes = ["identity", "projection", "unexpected", "local", "positive", "fault"];
#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
        if (OperatingSystem.IsWindows())
            modes = [.. modes, "good", "missing", "duplicate", "conflict", "wrong-owner", "foreign", "stale",
                "mutation", "missing-release", "fence", "release", "probe", "dispose", "late-log", "late-copy", "late-oom", "late-double-oom"];
#endif
        foreach (var mode in modes)
        {
            using var life = new MutationHost.HelperLifetime(token);
            var (a,b) = Fragmented.Pair();
            var (c,d) = Fragmented.Pair();
            life.Watch(a, false);
            life.Watch(c, true);
            using var gate = Gate.Create(host, lease, key, pins, life.Token)!;
            var frame = gate.Bootstrap(pins)!;
            using var signer = McpHelperProofs.Create(frame, pins, identity, target, life.Token)!;
            void Sign(Op op)
            {
                var first = gate.Challenge(frame, pins, target, op)!;
                var next = gate.Canonical(signer.Sign(first, pins)!, pins)!;
                if (!gate.Accept(signer.Sign(next, pins), pins)) throw new InvalidOperationException();
            }
            Sign(Op.Identity);
            if (!gate.IdentityResult(DecodedIdentity(target), pins)) throw new InvalidOperationException();
            Sign(Op.AcquireProjectionRead);
            // Test-only retained state. No production hook, service or database.
            var pending = (MutationAuthenticatedCall)typeof(Gate).GetField("pending", hidden)!.GetValue(gate)!;
            var open = typeof(Gate).GetField("open", hidden)!.GetValue(gate)!;
            var expected = (Expected)open.GetType().GetField("owner", hidden)!.GetValue(open)!;
            var grant = new MutationRoutedProjectionRead(target, pending.Binding.Request, Guid.NewGuid(), false,
                new string('a',128)) { ValidBeforeUtcMs = long.MaxValue };
#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
            grant = grant with { WalObjects = new string('b', 120) };
#endif
            if (!expected.MatchProjection(pending, grant, 1)) throw new InvalidOperationException();
            var sub = new ProjectionReadiness.Subscription(c);
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int removals = 0;
            sub.Bind(() =>
            {
                Interlocked.Increment(ref removals);
                entered.TrySetResult();
                release.Task.WaitAsync(token).GetAwaiter().GetResult();
                if (mode == "fault") throw new IOException("synthetic unregister");
            }, default);
            var retained = new Gate.PinnedRead(gate, grant, sub, new ProjectionApplicationContext(), c);
            typeof(Gate).GetField("retained", hidden)!.SetValue(gate, retained);
            var phase = typeof(Gate).GetField("phase", hidden)!;
            phase.SetValue(gate, Enum.Parse(phase.FieldType, "Retained"));
            Check(life.Live && retained.Published(pins) && retained.DuringExecution(pins), "published " + mode);
#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
            if (OperatingSystem.IsWindows() && Array.IndexOf(modes, mode) >= 6)
            {
                try { await IntegratedClose(mode, life, retained, pins, lease, key); }
                finally
                {
                    release.TrySetResult();
                    await retained.DrainAsync().WaitAsync(token);
                    await life.StopAsync().WaitAsync(token);
                    a.Dispose(); b.Dispose(); c.Dispose(); d.Dispose();
                }
                continue;
            }
#endif
            if (mode == "identity") b.Dispose();
            if (mode == "projection") d.Dispose();
            if (mode == "unexpected") await b.WriteAsync(new byte[1], token);
            if (mode == "local") c.Dispose();
            bool ok = mode is "positive" or "fault";
            if (!ok && mode != "local")
            {
                var lost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var reg = life.Token.Register(() => lost.TrySetResult());
                await lost.Task.WaitAsync(token);
            }
            Check(life.Live == ok && retained.TryCommitDelivery(pins) == ok &&
                !retained.TryCommitDelivery(pins), "commit " + mode);
            var drain = retained.DrainAsync();
            await entered.Task.WaitAsync(token);
            try { Check(ReferenceEquals(drain, retained.DrainAsync()) && !drain.IsCompleted, "one pending cleanup " + mode); }
            finally { release.TrySetResult(); }
            try { await drain.WaitAsync(token); Check(mode != "fault", "clean " + mode); }
            catch (McpCleanupFailure) when (mode == "fault") { Check(drain.IsFaulted, "fault retained"); }
            try { retained.Dispose(); Check(mode != "fault", "same completion " + mode); }
            catch (McpCleanupFailure) when (mode == "fault") { Check(removals == 1, "no false second success"); }
            await life.StopAsync().WaitAsync(token);
            a.Dispose(); b.Dispose(); c.Dispose(); d.Dispose();
        }

        var blocked = new TaskCompletionSource<Expected.Retirement>(TaskCreationOptions.RunContinuationsAsynchronously);
        var retiring = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var other = new McpObservationKey(lease.Activation, lease.Capture()!.Registrations.Single(x => x != key.Registration));
        Task<bool> NoLaunch(McpObservationKey selected) => Expected.RunHelperAsync(host, lease, selected, pins.Helper,
            token, (_,_) => Task.FromResult<Expected.Child?>(null), (_,_) => throw new InvalidOperationException());
        using var originalChannel = new MemoryStream();
        var pendingExit = Expected.RunHelperAsync(host, lease, key, pins.Helper, token, (_,_) =>
            Task.FromResult<Expected.Child?>(new(originalChannel, new MemoryStream(),
                pins with { Reader = pins.Bridge }, () => { originalChannel.Dispose(); retiring.TrySetResult(); return blocked.Task; })),
            (_,_) => throw new InvalidOperationException());
        await retiring.Task.WaitAsync(token);
        try
        {
            try { await NoLaunch(key); throw new InvalidOperationException(); }
            catch (LedgerException e) when (e.Code == "BUSY") { Check(!pendingExit.IsCompleted, "held until exit"); }
            Check(!await NoLaunch(other), "unrelated capacity");
        }
        finally { blocked.TrySetResult(Expected.Retirement.Aborted); }
        Check(!await pendingExit && !await NoLaunch(key), "capacity restored on proven exit");
        foreach (var mode in new[] { "exit", "channel", "launcher" })
        {
            var row = new MutationDatabaseRegistration(target, Path.Combine(Path.GetDirectoryName(target.InstanceRoot)!, "service"),
                Path.Combine(Path.GetDirectoryName(target.InstanceRoot)!, "checkpoints"));
            using var isolated = new MutationHost([row]);
            using var local = isolated.TryAttachMcp()!;
            var selected = new McpObservationKey(local.Activation, local.Capture()!.Registrations.Single());
            int launches = 0;
            Task<bool> Attempt() => Expected.RunHelperAsync(isolated, local, selected, pins.Helper, token, (_,_) =>
            {
                launches++;
                if (mode == "launcher") throw new IOException("ambiguous launch");
                var endpoint = new MemoryStream();
                return Task.FromResult<Expected.Child?>(new(endpoint, mode == "channel" ?
                    new FaultedClose() : new MemoryStream(), pins with { Reader = pins.Bridge },
                    () => { endpoint.Dispose(); return Task.FromResult(mode == "exit" ? Expected.Retirement.Unknown : Expected.Retirement.Aborted); }));
            }, (_,_) => throw new InvalidOperationException());
            try { await Attempt(); throw new InvalidDataException("missed cleanup failure"); }
            catch (InvalidOperationException ex) when (mode == "exit" && ex.Message == "Helper cleanup unconfirmed.") { }
            catch (IOException ex) when (mode == "launcher" && ex.Message == "ambiguous launch") { }
            catch (McpCleanupFailure) when (mode == "channel") { }
            try { await Attempt(); throw new InvalidDataException("lost capacity fence"); }
            catch (LedgerException e) when (e.Code == "BUSY") { Check(launches == 1, "fenced " + mode); }
        }
    }

    private sealed class FaultedClose : MemoryStream
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            throw new IOException("synthetic endpoint cleanup failure");
        }
    }
}
