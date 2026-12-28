using System.Diagnostics;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal static class DashboardDemo
{
    private const string Address = "http://127.0.0.1:8787/";
    private static readonly string Control = DashboardEndpoint.WindowsNormal().Address;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    private static void Check(bool ok, string reason)
    {
        if (!ok) throw new InvalidOperationException(reason);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool WaitNamedPipeW(string name, uint timeout);

    private static void Free()
    {
        Check(MutationInstalledClient.ServicePrincipalIfInstalled() is null &&
            MutationDisposableHost.Read() is null, "Installed Ledger or reserved disposable host.");
        foreach (string pipe in new[] { Control, MutationPipeEndpoint.Default })
            Check(!WaitNamedPipeW(@"\\.\pipe\" + pipe, 1) && Marshal.GetLastPInvokeError() == 2,
                "Ledger or Dashboard pipe in use or inaccessible.");
        Check(!IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x => x.Port == 8787),
            "Port 8787 busy.");
    }

    // Use the same restricted rights as the regular clients. A probe never sends a command.
    private static async Task<Stream> OwnedPipe(Process child, string name, CancellationToken stop)
    {
        var rights = name == Control ? PipeAccessRights.ReadData | PipeAccessRights.WriteData |
            PipeAccessRights.Synchronize : MutationPipeServer.ClientAccess;
        var pipe = new NamedPipeClientStream(".", name, rights, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification, HandleInheritability.None);
        try
        {
            await pipe.ConnectAsync(4000, stop);
            Check(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var owner) &&
                owner == child.Id && !child.HasExited, "Unexpected endpoint owner.");
            return pipe;
        }
        catch { pipe.Dispose(); throw; }
    }

    private static async Task ControlCommand(Process child, string verb, bool active)
    {
        using var output = new StringWriter();
        var result = await DashboardCommand.RunAsync(["service", "dashboard", verb], output,
            CancellationToken.None, DashboardLaunch.Normal, (endpoint, token) =>
            {
                Check(endpoint.Address == Control, "Unexpected Dashboard endpoint.");
                return OwnedPipe(child, Control, token);
            });
        Check(result == 0 && !child.HasExited, "Dashboard " + verb + " failed.");
        using var receipt = JsonDocument.Parse(output.ToString());
        var data = receipt.RootElement.GetProperty("data");
        string? state = data.GetProperty("state").GetString();
        string? url = data.GetProperty("effective_url").GetString();
        Check(receipt.RootElement.GetProperty("ok").GetBoolean() && (active
            ? state == "running" && url == Address
            : (state is "disabled" or "stopped") && url is null), "Unexpected Dashboard state.");
        if (active && verb == "status")
        {
            var bound = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                .Where(x => x.Port == 8787).ToArray();
            Check(bound.Length == 1 && bound[0].Address.Equals(System.Net.IPAddress.Loopback),
                "Unexpected listener.");
            Console.WriteLine($"Dashboard {url} (verify listener PID before opening).");
        }
    }

    private static async Task Status(Process host, MutationDatabaseTarget target)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var owner = await OwnedPipe(host, MutationPipeEndpoint.Default, limit.Token);
        using var key = MutationOriginalIdentity.ReadOriginal(target);
        using var client = new MutationPipeClient(target, new MutationDatabaseProofSigner(key, target));
        Guid tag = Guid.NewGuid();
        var reply = await client.Status(tag, limit.Token);
        var sample = reply.Status ?? throw new IOException("No status.");
        Check(reply.Retrieved && !reply.LoggingFailure && sample.Authorized && sample.Correlation == tag && sample.Target == target &&
            !host.HasExited, "Unconfirmed status.");
        Console.WriteLine($"Ledger advisory: retained {sample.RetainedCount}, pending {sample.PendingCount}, " +
            $"quarantined {sample.QuarantinedCount}. Projection not installed by this demo.");
    }

    private static async Task<ConsoleKey> Choice(Process host)
    {
        while (!Console.KeyAvailable && !host.HasExited) await Task.Delay(150);
        Check(!host.HasExited, "Host ended during inspection.");
        return Console.ReadKey(true).Key;
    }

    // The existing pipe API caps each exchange at 30 seconds. Four exchanges
    // per event plus identity and pacing can consume 1,126 seconds.
    private static readonly TimeSpan WorkBudget = TimeSpan.FromMinutes(19);
    private static readonly TimeSpan TotalBudget = TimeSpan.FromMinutes(20);

    private sealed class MissingReply(string code) : IOException
    {
        internal string Code => code;
    }

    private sealed class Burst(TextWriter output, CancellationToken work, CancellationToken total)
    {
        private bool attempted;
        internal int Number;
        internal string Stage = "connect";

        internal async Task<MutationPipeReply> Call(string stage, Func<CancellationToken, Task<MutationPipeReply>> call)
        {
            Stage = stage;
            work.ThrowIfCancellationRequested();
            if (stage == "prepare") attempted = true;
            var reply = await call(work);
            Check(!reply.LoggingFailure, "Logging failed.");
            if (!reply.Retrieved)
                throw new MissingReply(reply.Code);
            return reply;
        }

        internal async Task Attempt(Guid request, Func<Task> publishAndVerify,
            Func<CancellationToken, Task<MutationPipeReply>> lookup)
        {
            try
            {
                attempted = false;
                await publishAndVerify();
            }
            catch (Exception error)
            {
                Report(error);
                if (attempted && Stage is ("prepare" or "resume" or "readback" or "completion"))
                {
                    string result = "unknown";
                    try
                    {
                        total.ThrowIfCancellationRequested();
                        var reply = await lookup(total);
                        if (reply.Retrieved && !reply.LoggingFailure && reply.Request == request &&
                            reply.Operation == MutationCallOperation.Lookup &&
                            reply.Observation is { } observation && observation.Request == request)
                        {
                            result = observation is { PublicationComplete: true, AcceptanceConfirmed: true,
                                Events: [{ Position: 0, RecordedDurable: true, Block: var block }] } && block == request
                                ? "durable; signed readback unverified" : "publication unconfirmed";
                        }
                    }
                    catch (Exception) { /* Preserve the primary failure. */ }
                    output.WriteLine($"Original request lookup: {result}. No further writes.");
                }
                throw;
            }
        }

        private bool reported;
        internal void Report(Exception error)
        {
            if (reported) return;
            reported = true;
            string cause = work.IsCancellationRequested ? "work deadline elapsed" : error switch
            {
                OperationCanceledException => "interrupted",
                TimeoutException => "timeout",
                MissingReply { Code: "CALL_INTERRUPTED" } => "call interrupted",
                MissingReply { Code: "SERVICE_RESPONSE_UNAVAILABLE" } => "reply unavailable",
                IOException => "I/O or unconfirmed reply",
                LedgerException => "Ledger refusal",
                _ => "check failed"
            };
            string where = Number == 0 ? "setup" : $"event {Number}/9";
            output.WriteLine($"Burst stopped at {where}, {Stage} ({cause}). Preserve session; do not retry.");
        }
    }

    // No host, keys, spool, timers or network. Exercise the same failure boundary.
    private static async Task<int> CheckBurst()
    {
        Check(WorkBudget.TotalSeconds > 1126 && TotalBudget > WorkBudget, "Budget regression.");
        foreach (string mode in new[] { "expired", "lost", "pending", "wrong", "fault", "total", "success" })
        {
            using var work = new CancellationTokenSource();
            using var total = new CancellationTokenSource();
            using var log = new StringWriter();
            var burst = new Burst(log, work.Token, total.Token) { Number = 5 };
            int writes = 0, reads = 0;
            var id = Guid.NewGuid();
            if (mode == "expired") work.Cancel();
            bool failed = false;
            try
            {
                await burst.Attempt(id, async () =>
                {
                    await burst.Call("prepare", token =>
                    {
                        writes++;
                        if (mode == "total") { work.Cancel(); total.Cancel(); }
                        if (mode == "lost") work.Cancel();
                        token.ThrowIfCancellationRequested();
                        return Task.FromResult(new MutationPipeReply(mode == "success", id,
                            MutationCallOperation.PreparePublication, true, "SERVICE_RESPONSE_UNAVAILABLE", null));
                    });
                }, token =>
                {
                    reads++;
                    Check(!token.IsCancellationRequested, "Lookup expired.");
                    if (mode == "fault") throw new IOException();
                    bool done = mode != "pending";
                    var obs = new MutationRequestObservation(id, true, true, done, "fixture",
                        [new(0, id, null, done, "fixture")], "fixture") { AcceptanceConfirmed = done };
                    return Task.FromResult(new MutationPipeReply(true, mode == "wrong" ? Guid.Empty : id,
                        MutationCallOperation.Lookup, false, "fixture", null, obs));
                });
            }
            catch (OperationCanceledException) when (mode is "expired" or "lost" or "total") { failed = true; }
            catch (MissingReply) when (mode is "pending" or "wrong" or "fault") { failed = true; }
            string text = log.ToString();
            Check(failed == (mode != "success") && writes == (mode == "expired" ? 0 : 1) &&
                reads == (mode is "success" or "total" or "expired" ? 0 : 1) &&
                text.Contains("event 5/9, prepare") == failed &&
                text.Contains("work deadline elapsed") == (mode is "expired" or "lost" or "total") &&
                text.Contains("durable; signed readback unverified") == (mode == "lost") &&
                text.Contains("publication unconfirmed") == (mode == "pending") &&
                text.Contains("lookup: unknown") == (mode is "fault" or "wrong" or "total"),
                "Unexpected burst behavior: " + mode);
        }
        Console.WriteLine("Seven offline burst controls passed.");
        return 0;
    }

    // Same single-event management path as MutationLegacyRouting.Publish, with an
    // explicit private spool. No simulated SQL result, installed route or retry.
    private static async Task Traffic(Process host, MutationDatabaseTarget target, string spool)
    {
        using var total = new CancellationTokenSource(TotalBudget);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(total.Token);
        limit.CancelAfter(WorkBudget);
        var token = limit.Token;
        var burst = new Burst(Console.Error, token, total.Token);
        try
        {
            using var owner = await OwnedPipe(host, MutationPipeEndpoint.Default, token);
            using var client = MutationClientConnection.Open(target, spool, new());
            var identity = await burst.Call("identity", t => client.Identity(Guid.NewGuid(), t));
            Check(identity.Registration?.Target == target && !host.HasExited, "Wrong registration.");
            var table = Guid.NewGuid();
            var column = Guid.NewGuid();
            for (int i = 0; i <= 8; i++)
            {
                burst.Number = i + 1;
                burst.Stage = "capture";
                token.ThrowIfCancellationRequested();
                Check(!host.HasExited && MutationOriginalIdentity.Target(target.DatabasePath) == target,
                    "Demo identity changed.");
                var id = Guid.NewGuid();
                LedgerEvent effect = i == 0
                    ? new(0x10, table, Name: "samples", Columns: [new(column, "reading", "INTEGER", false, null)])
                    : new(1, table, Guid.NewGuid(), Fields: [new(column, LedgerValue.Integer(i))]);
                byte[] body = EventCodec.Encode(effect);
                using var frozen = client.Capture(id, id, [new IntentEvent(id, body)]);
                Check(frozen.CanMakeFirstSubmission &&
                    (await burst.Call("history", t => client.HistoricalPublication(frozen, t))).HistoricalOriginal is null,
                    "Expected a fresh publication.");
                await burst.Attempt(id, async () =>
                {
                    var reply = await burst.Call("prepare", t => client.PreparePublication(frozen, t));
                    if (reply.Observation is { PublicationComplete: false, ExecutionFenced: false, CancellationObserved: false })
                        reply = await burst.Call("resume", t => client.ResumePublication(frozen, t));
                    burst.Stage = "completion";
                    Check(reply.Observation is { PublicationComplete: true, AcceptanceConfirmed: true },
                        "Publication incomplete. Preserve this session.");
                    var read = (await burst.Call("readback", t => client.ReadEvent(frozen, 0, t))).PublishedEvent
                        ?? throw new IOException("Missing signed readback.");
                    burst.Stage = "verify";
                    var block = BlockCodec.Parse(read.Bytes, new ResourceLimits());
                    Check(!host.HasExited && read.Request == id && read.Block == id && block.Id == id &&
                        read.Hash == block.Hash && block.LedgerId == target.LedgerId &&
                        Convert.ToHexStringLower(block.Signer) == target.Signer && block.EventBytes.SequenceEqual(body),
                        "Signed readback mismatch.");
                    Console.WriteLine($"Verified signed event {i + 1}/9 ({block.Hash[..12]})");
                }, async t =>
                {
                    using (await OwnedPipe(host, MutationPipeEndpoint.Default, t)) { }
                    Check(!host.HasExited && frozen.Intent.Request == id, "Lost request binding.");
                    client.Reconnect();
                    var observed = await client.Lookup(frozen, t);
                    Check(!host.HasExited, "Lost host.");
                    return observed;
                });
                burst.Stage = "pacing";
                if (i < 8) await Task.Delay(2000, token);
            }
        }
        catch (Exception error)
        {
            burst.Report(error);
            throw;
        }
    }

    private static JsonElement Receipt(string? line, string op, Guid id)
    {
        using var doc = JsonDocument.Parse(line ?? throw new IOException("Missing host receipt."));
        var r = doc.RootElement;
        Check(r.GetProperty("ok").GetBoolean() && r.GetProperty("operation").GetString() == op &&
            r.GetProperty("registry_id").GetGuid() == id, "Wrong lifecycle receipt.");
        return r.Clone();
    }

    internal static async Task<int> Run(string stage)
    {
        try
        {
            if (stage == "--check-budget") return await CheckBurst();
            Check(Environment.Is64BitProcess && !Console.IsInputRedirected && !Console.IsOutputRedirected &&
                !Console.TreatControlCAsInput, "Use a dedicated interactive Windows console.");
            Check(Environment.Is64BitOperatingSystem && RuntimeInformation.ProcessArchitecture == Architecture.X64 &&
                new DriveInfo(Path.GetPathRoot(Paths.Absolute(stage))!).DriveType == DriveType.Fixed,
                "Use a local x64 stage.");
            var exe = Path.Combine(Paths.Absolute(stage), "out", "UDDL.DashboardHost.exe");
            Paths.Safe(exe);
            Check(File.Exists(exe), "Use the validated Dashboard stage.");
            using var receipt = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(stage, "host-manifest.json")));
            var inventory = receipt.RootElement.GetProperty("files");
            var payload = Directory.GetFileSystemEntries(Path.GetDirectoryName(exe)!);
            Check(payload.Length == inventory.EnumerateObject().Count(), "Payload count mismatch.");
            foreach (var file in payload)
            {
                Paths.Safe(file);
                using var inputFile = File.OpenRead(file);
                Check(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(inputFile)) ==
                    inventory.GetProperty(Path.GetFileName(file)).GetString(), "Payload mismatch.");
            }
            Free();
            string parent = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Check(Path.IsPathFullyQualified(parent) && new DriveInfo(Path.GetPathRoot(parent)!) is
                { DriveType: DriveType.Fixed, DriveFormat: "NTFS" },
                "Local NTFS required.");
            var id = Guid.NewGuid();
            string root = Path.Combine(parent, $"UDDL-Dashboard-Demo-{id:N}");
            Paths.Safe(root);
            Check(!Paths.ExistsOrRefuse(root), "Demo root occupied.");
            FileSystemAclExtensions.Create(new DirectoryInfo(root), MutationServiceStorage.PrivateRootSecurity());
            MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
            Console.WriteLine($"Private synthetic session (retained): {root}");
            var files = new DurableFiles();
            string db = Path.Combine(root, "sample");
            LedgerInstance.Initialize(db);
            using (var ledger = LedgerInstance.Open(db)) ledger.InitializeLedger();
            var target = MutationOriginalIdentity.Target(db + ".DLDB");
            var location = new MutationDatabaseRegistration(target, Path.Combine(root, "service"),
                Path.Combine(root, "checkpoints"));
            using (var ledger = LedgerInstance.Open(db))
                MutationServiceStorage.Provision(ledger, location.ServiceRoot, location.CheckpointRoot, files, target: target);
            string spool = Path.Combine(root, "client");
            MutationServiceStorage.CreatePrivateRoot(spool, files);
            MutationClientSpool.ProvisionEmpty(spool, target, files, new());
            string state = Path.Combine(root, "state");
            MutationServiceStorage.CreatePrivateRoot(state, files);
            var registry = new MutationRegistry(id, MutationServiceStorage.ServicePrincipal(), [location]);
            string input = Path.Combine(root, "input.json"), path = Path.Combine(state, "registry.json");
            files.Publish(input, registry.Encode());
            using var output = new StringWriter();
            Check(LedgerServiceManagement.Run(["service", "registry-publish", "--input", input, "--output", path],
                output, Console.Error, CancellationToken.None) == 0, "Registry publication failed.");
            Check(Receipt(output.ToString(), "service.registry-publish", id).GetProperty("contexts").GetInt32() == 1 &&
                File.ReadAllBytes(path).SequenceEqual(registry.Encode()), "Registry mismatch.");
            files.Publish(path + ".dashboard.json", """{"port":8787,"autostart":false}"""u8.ToArray());
            Free();
            var start = new ProcessStartInfo(exe)
            {
                UseShellExecute = false, RedirectStandardOutput = true, WorkingDirectory = root,
                ArgumentList = { "service", "run", "--registry", path }
            };
            using var child = Process.Start(start) ?? throw new IOException("Host did not start.");
            // The child shares this dedicated console. Ctrl+C reaches its real service handler.
            ConsoleCancelEventHandler handler = (_, e) => e.Cancel = true;
            Console.CancelKeyPress += handler;
            Exception? primary = null;
            try
            {
                try
                {
                    var created = Receipt(await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(45)),
                        "service.host_created", id);
                    Check(created.GetProperty("contexts").GetInt32() == 1 && !created.GetProperty("degraded").GetBoolean(),
                        "Registration unavailable.");
                    await ControlCommand(child, "status", false);
                    await ControlCommand(child, "start", true);
                    await ControlCommand(child, "status", true);
                    Console.WriteLine($"Host PID {child.Id}. R reads status, W writes once, Q stops after closing the tab.");
                    bool sent = false;
                    int reads = 0;
                    while (true)
                    {
                        var key = await Choice(child);
                        if (key == ConsoleKey.Q) break;
                        if (key == ConsoleKey.R && reads < 10)
                        {
                            reads++;
                            await Status(child, target);
                        }
                        else if (key == ConsoleKey.W && !sent)
                        {
                            sent = true;
                            await Traffic(child, target, spool);
                            Console.WriteLine("Burst complete. R reads status. Close the tab and press Q to stop.");
                        }
                        else Console.WriteLine("Use R (up to 10), W (one burst) or Q.");
                    }
                    await ControlCommand(child, "stop", false);
                    await ControlCommand(child, "status", false);
                }
                catch (Exception failure)
                {
                    primary = failure;
                    Console.Error.WriteLine("Demo interrupted. Close the viewer and preserve this session.");
                }
                finally
                {
                    if (!child.HasExited)
                    {
                        Console.WriteLine($"Press Ctrl+C here to drain console host PID {child.Id}. Wait for confirmation.");
                        await child.WaitForExitAsync();
                    }
                }
                Receipt(await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)), "service.stopped", id);
                Check(child.ExitCode == 0, "Host exit failed.");
                Free();
                if (primary is not null)
                {
                    Console.WriteLine("Host drained. Endpoints released. Workload incomplete.");
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(primary);
                }
                Console.WriteLine("Demo stopped. Endpoints released. Private session retained.");
                return 0;
            }
            finally { Console.CancelKeyPress -= handler; }
        }
        catch (Exception error)
        {
            string detail = error switch
            {
                LedgerException ledger => ledger.Code,
                InvalidOperationException problem => problem.Message,
                _ => error.GetType().Name
            };
            Console.Error.WriteLine($"Demo incomplete ({detail}). Preserve any session. Do not retry writes.");
            return 1;
        }
    }
}
