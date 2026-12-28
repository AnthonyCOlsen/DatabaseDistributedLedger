#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using UserDimensions.Ledger;
using Retirement = UserDimensions.Ledger.MutationHost.McpReadExpectation.Retirement;
using Launcher = UserDimensions.Ledger.McpWindowsLauncher;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task LauncherChecks(McpObservationLease lease, McpObservationKey key, MutationDatabaseTarget target,
        MutationDatabaseTarget foreign, McpModulePins pins)
    {
        static void Check(bool value, string name)
        {
            if (!value) throw new InvalidOperationException(name);
            Console.WriteLine("PASS launcher " + name);
        }

        await FenceCloseChecks(target, pins);
        long now = System.Diagnostics.Stopwatch.GetTimestamp();
        Check(Launcher.CanReturn(true, lease, key, now, default), "current after cleanup");
        Check(!Launcher.CanReturn(true, lease, key, now, new CancellationToken(true)), "late cancellation");
        Check(!Launcher.CanReturn(true, lease, key, now - 15 * System.Diagnostics.Stopwatch.Frequency, default),
            "deadline expired in cleanup");
        Check(!Launcher.CanReturn(true, lease, key with { Activation = Guid.NewGuid() }, now, default),
            "stale activation after cleanup");
        Check(!Launcher.CanReturn(false, lease, key, now, default), "uncommitted");
        using (var life = new MutationHost.HelperLifetime(default))
        {
            var (first, remote) = Fragmented.Pair();
            using var local = new McpDuplex(first, new MemoryStream());
            life.Watch(local, false);
            local.Dispose();
            Check(life.Token.IsCancellationRequested, "local disposal cancels pending read");
            await life.StopAsync().WaitAsync(TimeSpan.FromSeconds(3));
            remote.Dispose();
        }
        var packet = McpLaunchFrame.Encode(key, target, pins, [4, 8, 12, 16]);
        var body = packet[16..];
        var decoded = McpLaunchFrame.Decode(body, target, pins);
        Check(packet.Length == 240 && packet.AsSpan(0, 8).SequenceEqual("UDDLHLP1"u8) &&
            BitConverter.ToInt64(packet, 8) == 4 && decoded.Key == key &&
            decoded.Ends.SequenceEqual(new long[] { 4, 8, 12, 16 }), "bootstrap");
        foreach (var mode in new[] { "foreign", "short", "long", "duplicate", "invalid", "header", "run",
            "activation", "ordinal", "feed", "helper", "reader", "bridge" })
        {
            var bytes = body.ToArray();
            switch (mode)
            {
                case "short": Array.Resize(ref bytes, 223); break;
                case "long": Array.Resize(ref bytes, 225); break;
                case "duplicate": bytes[16] = 4; break;
                case "invalid": bytes[8] = 0; break;
                case "header": bytes[1] ^= 1; break;
                case "run": Array.Clear(bytes, 40, 16); break;
                case "activation": Array.Clear(bytes, 80, 16); break;
                case "ordinal": Array.Clear(bytes, 72, 8); break;
                case "feed": Array.Clear(bytes, 56, 16); break;
                case "helper": bytes[128] ^= 1; break;
                case "reader": bytes[160] ^= 1; break;
                case "bridge": bytes[192] ^= 1; break;
            }
            try
            {
                McpLaunchFrame.Decode(bytes, mode == "foreign" ? foreign : target, pins);
                throw new InvalidOperationException(mode);
            }
            catch (InvalidDataException) { Check(true, "refused " + mode); }
        }
        foreach (var mode in new[] { "clean", "abort", "nonzero", "unknown", "timeout", "broken", "pending", "code", "wait", "unjoined" })
        {
            int signals = 0, kills = 0, waits = 0;
            var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var exit = Launcher.ConfirmExit(mode != "abort", _ =>
            {
                signals++;
                return mode == "broken" ? Task.FromException(new IOException("synthetic")) : Task.CompletedTask;
            }, () => kills++, token =>
            {
                waits++;
                if (mode == "wait" && token.CanBeCanceled) return Task.FromException(new IOException());
                if (mode is "timeout" or "unjoined" && token.CanBeCanceled)
                    return Task.FromCanceled(new CancellationToken(true));
                return mode == "pending" ? barrier.Task : Task.CompletedTask;
            }, () => mode is not ("unknown" or "unjoined"), () => mode == "code" ? throw new IOException() : mode == "nonzero" ? 4 : 0, TimeSpan.FromSeconds(2));
            if (mode == "pending")
            {
                Check(!exit.IsCompleted, "no early release");
                barrier.SetResult();
            }
            var outcome = await exit;
            var expected = mode switch
            {
                "abort" => Retirement.Aborted,
                "nonzero" => Retirement.Nonzero,
                "unknown" or "unjoined" => Retirement.Unknown,
                "timeout" => Retirement.Timeout,
                "broken" => Retirement.ReleaseFailed,
                "wait" => Retirement.WaitFailed,
                "code" => Retirement.CodeUnavailable,
                _ => Retirement.Clean
            };
            Check(outcome == expected && signals == (mode == "abort" ? 0 : 1) &&
                kills == (mode is "abort" or "timeout" or "unjoined" or "broken" or "wait" ? 1 : 0) &&
                waits == (mode is "timeout" or "unjoined" or "wait" ? 2 : 1), "exit " + mode);
            Check(MutationHost.McpReadExpectation.Eligible(true, outcome) == (expected == Retirement.Clean) &&
                !MutationHost.McpReadExpectation.Eligible(false, outcome), "result fenced " + mode);

            var root = Path.GetDirectoryName(target.InstanceRoot)!;
            using var isolated = new MutationHost([new MutationDatabaseRegistration(target,
                Path.Combine(root, "service"), Path.Combine(root, "checkpoints"))]);
            using var observer = isolated.TryAttachMcp()!;
            var selected = new McpObservationKey(observer.Activation, observer.Capture()!.Registrations.Single());
            int attempts = 0;
            Task<bool> Attempt() => MutationHost.McpReadExpectation.RunHelperAsync(isolated, observer, selected,
                pins.Helper, default, (_, _) =>
                {
                    if (++attempts > 1) return Task.FromResult<MutationHost.McpReadExpectation.Child?>(null);
                    var channel = new MemoryStream();
                    return Task.FromResult<MutationHost.McpReadExpectation.Child?>(new(channel, new MemoryStream(),
                        pins with { Reader = pins.Bridge }, () => { channel.Dispose(); return exit; }));
                }, (_, _) => throw new InvalidOperationException());
            if (outcome == Retirement.Unknown)
            {
                try { await Attempt(); throw new InvalidDataException(); }
                catch (InvalidOperationException e) when (e.Message == "Helper cleanup unconfirmed.") { }
                try { await Attempt(); throw new InvalidDataException(); }
                catch (LedgerException e) when (e.Code == "BUSY") { Check(attempts == 1, "uncertain fenced " + mode); }
            }
            else Check(!await Attempt() && !await Attempt() && attempts == 2, "confirmed capacity restored " + mode);
        }
        foreach (string mode in new[] { "false", "throw", "local", "both", "rollback", "unknown" })
        for (int position = 0; position < 4; position++)
        {
            var root = Path.GetDirectoryName(target.InstanceRoot)!;
            using var isolated = new MutationHost([new MutationDatabaseRegistration(target,
                Path.Combine(root, "service"), Path.Combine(root, "checkpoints"))]);
            using var observer = isolated.TryAttachMcp()!;
            var selected = new McpObservationKey(observer.Activation, observer.Capture()!.Registrations.Single());
            var redirects = new Launcher.Redirects();
            int attempts = 0, exposed = 0, terminations = 0;
            int[] closes = new int[4], servers = new int[4];
            var label = mode + " transfer " + (position + 1);
            bool faulty = mode is "local" or "both" or "rollback";
            Task<bool> Attempt() => MutationHost.McpReadExpectation.RunHelperAsync(isolated, observer, selected,
                pins.Helper, default, async (_, _) =>
                {
                    if (++attempts > 1) return null;
                    RetireProbe Server(int index) => new(() =>
                    {
                        servers[index]++;
                        if (mode == "rollback") throw new IOException("pending server");
                    });
                    try
                    {
                        for (int i = 0; i < 4; ++i)
                        {
                            long remote = redirects.Transfer(() =>
                            {
                                exposed++;
                                if (i != position || mode == "local") return 11 + i;
                                if (mode == "throw") throw new IOException("destination unavailable");
                                return null;
                            }, () =>
                            {
                                closes[i]++;
                                if (i == position && mode is "local" or "both") throw new IOException("client end");
                            });
                            if (remote != 11 + i) throw new InvalidDataException();
                        }
                        throw new InvalidDataException("transfer unexpectedly succeeded");
                    }
                    catch (IOException)
                    {
                        int first = position & ~1;
                        redirects.Rollback([Server(first), Server(first + 1)]);
                        var exit = await Launcher.ConfirmExit(false, _ => throw new InvalidOperationException(),
                            () => terminations++, _ => Task.CompletedTask, () => mode != "unknown",
                            () => throw new InvalidOperationException(), TimeSpan.FromSeconds(2));
                        redirects.Finish(null, null, first == 0 ? [] : [Server(0), Server(1)]);
                        if (exit == Retirement.Unknown) throw new IOException("unconfirmed");
                        return null;
                    }
                }, (_, _) => throw new InvalidOperationException("unexpected execution"));
            try { Check(!await Attempt() && !faulty && mode != "unknown", "refused " + label); }
            catch (McpCleanupFailure e) when (faulty && e.InnerException is AggregateException errors)
            { Check(errors.InnerExceptions.Count == (mode == "rollback" ? (position < 2 ? 2 : 4) : 1), "faults retained " + label); }
            catch (IOException e) when (mode == "unknown" && e.Message == "unconfirmed")
            { Check(true, "unconfirmed " + label); }
            Check(terminations == 1 && exposed == position + 1 &&
                Enumerable.Range(0, 4).All(i => closes[i] == (i <= position ? 1 : 0) &&
                    servers[i] == (i < 2 || position >= 2 ? 1 : 0)), "all ends attempted " + label);
            if (faulty || mode == "unknown")
            {
                try { await Attempt(); throw new InvalidDataException("uncertain reuse"); }
                catch (LedgerException e) when (e.Code == "BUSY") { Check(attempts == 1, "slot retained " + label); }
            }
            else Check(!await Attempt() && attempts == 2, "clean reuse " + label);
        }

        foreach (string mode in new[] { "success", "early", "eof failure", "multiple", "blocked", "uncertain" })
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var closes = new int[7];
            RetireProbe Resource(int i) => new(() =>
            {
                closes[i]++;
                if (i == 1 && mode is "blocked" or "uncertain")
                {
                    entered.TrySetResult();
                    release.Task.Wait(timeout.Token);
                }
                if (mode == "multiple" || (mode == "eof failure" && i == 0) || (mode == "uncertain" && i == 1))
                    throw new IOException("synthetic redirect failure");
            });
            var streams = new Launcher.Redirects
            {
                Input = new StreamWriter(Resource(0)), Output = new StreamReader(Resource(1)),
                Error = new StreamReader(Resource(2))
            };
            var stdin = streams.Input.BaseStream;
            var stdout = streams.Output.BaseStream;
            if (mode == "early") Check(stdin.CanWrite && stdout.CanRead, "admission refusal before request EOF");
            if (mode is "success" or "eof failure")
            {
                try { streams.EndRequest(); Check(mode == "success" && closes[0] == 1, "EOF before retirement"); }
                catch (IOException) when (mode == "eof failure") { Check(closes[0] == 1, "EOF failure retained"); }
            }
            if (mode == "success")
            {
                stdout.WriteByte(17);
                stdout.Position = 0;
                Check(!stdin.CanWrite && stdout.ReadByte() == 17 && stdout.ReadByte() == -1 && stdout.CanRead,
                    "stdin closed before successful stdout EOF");
            }
            var parent = Path.GetDirectoryName(target.InstanceRoot)!;
            using var isolated = new MutationHost([new MutationDatabaseRegistration(target,
                Path.Combine(parent, "service"), Path.Combine(parent, "checkpoints"))]);
            using var observer = isolated.TryAttachMcp()!;
            var selected = new McpObservationKey(observer.Activation, observer.Capture()!.Registrations.Single());
            int launches = 0;
            Task<bool> Attempt() => MutationHost.McpReadExpectation.RunHelperAsync(isolated, observer,
                selected, pins.Helper, timeout.Token, (_, _) =>
                {
                    launches++;
                    if (launches > 1) return Task.FromResult<MutationHost.McpReadExpectation.Child?>(null);
                    var endpoint = new MemoryStream();
                    return Task.FromResult<MutationHost.McpReadExpectation.Child?>(new(endpoint, new MemoryStream(),
                        pins with { Reader = pins.Bridge }, () =>
                        {
                            endpoint.Dispose();
                            streams.Finish(Resource(3), Resource(4), [Resource(5), Resource(6)]);
                            return Task.FromResult(Retirement.Clean);
                        }));
                }, (_, _) => throw new InvalidOperationException("unexpected SQL"));
            async Task Busy()
            {
                try { await Attempt(); throw new InvalidDataException("early release"); }
                catch (LedgerException e) when (e.Code == "BUSY") { Check(launches == 1, "slot retained " + mode); }
            }
            var attempt = Attempt();
            if (mode is "blocked" or "uncertain")
            {
                try
                {
                    await entered.Task.WaitAsync(timeout.Token);
                    Check(!attempt.IsCompleted, "no result before closure " + mode);
                    await Busy();
                }
                finally { release.TrySetResult(); }
            }
            try
            {
                Check(!await attempt.WaitAsync(timeout.Token) && (mode is "early" or "success" or "blocked"),
                    "retirement joined " + mode);
                Check(!await Attempt() && launches == 2, "slot returned " + mode);
            }
            catch (McpCleanupFailure failure) when (failure.InnerException is AggregateException faults)
            {
                Check(faults.InnerExceptions.Count == (mode == "multiple" ? 7 : 1) &&
                    (mode is "multiple" or "eof failure" or "uncertain"), "closure faults retained " + mode);
                await Busy();
            }
            Check(!stdin.CanWrite && !stdout.CanRead, "redirect bases closed " + mode);
            Check(closes.All(n => n == 1), "all streams, channel, process and pins attempted once " + mode);
        }
    }

    private sealed class RetireProbe(Action close) : MemoryStream
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) close();
        }
    }
}
#endif
