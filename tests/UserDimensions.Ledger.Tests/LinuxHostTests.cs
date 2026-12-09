using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    private static async Task RunLinuxHostCheck(string root, bool futureGenesis = false)
    {
        var files = new DurableFiles();
        var database = Path.Combine(root, "db.DLDB");
        var support = Path.Combine(root, "db");
        var service = Path.Combine(root, "private");
        var witness = Path.Combine(root, "checkpoints");
        var ownerFile = Path.Combine(root, "owner.lock");
        var registryPath = Path.Combine(root, "registry.json");
        var address = FreshSocketPath();
        LedgerInstance.Initialize(support);
        InstanceManifest original;
        using (var ledger = LedgerInstance.Open(support))
        {
            // Control only the disposable original. The service still samples real UTC
            // at signing and must establish authority at that exact canonical position.
            using var key = SigningIdentity.Decode(Paths.ReadBounded(Path.Combine(support, "signing-key.v1.json"), 4096));
            long genesisTime = futureGenesis ? DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeMilliseconds() : 1;
            var genesis = BlockCodec.Parse(key.CreateBlock(ledger.PublicKey, Guid.NewGuid(), genesisTime, null));
            ledger.Join(genesis.LedgerId, genesis.Hash, genesis.Raw);
            original = ledger.Manifest;
        }
        var target = MutationOriginalIdentity.Target(database);
        var registry = new MutationRegistry(Guid.NewGuid(), MutationServiceStorage.ServicePrincipal(),
            [new(target, service, witness)]);
        files.Publish(registryPath, registry.Encode());
        files.Publish(ownerFile, []);
        var endpoint = new LinuxMutationEndpoint(address, LinuxServicePaths.EffectiveUid(), ownerFile);
        using var adminOut = new StringWriter();
        using var adminError = new StringWriter();
        var provision = new[] { "service", "provision", "--registry", registryPath };
        var provisioned = MutationServiceAdministration.Run(provision, adminOut, adminError, CancellationToken.None,
            linuxEndpoint: endpoint);
        if (provisioned != 0) throw new IOException("Offline Linux service provisioning failed: " + adminError);
        var publishedRegistry = Path.Combine(root, "published.json");
        var publish = new[] { "service", "registry-publish", "--input", registryPath, "--output", publishedRegistry };
        Assert(MutationServiceAdministration.Run(publish, adminOut, adminError, CancellationToken.None,
            linuxEndpoint: endpoint) == 0);
        Assert(File.ReadAllBytes(publishedRegistry).SequenceEqual(File.ReadAllBytes(registryPath)));
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var stop = deadline.Token;
        FrozenIntent? intent = null;
        byte[]? originalBytes = null;
        bool terminateBySignal = true;
        var clientDirectory = Path.Combine(root, "client-data");
        files.Directory(clientDirectory);
        var previousData = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        try
        {
            Environment.SetEnvironmentVariable("XDG_DATA_HOME", clientDirectory);
            Assert(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) == clientDirectory);
            await CheckHostLifetimes();
        }
        finally { Environment.SetEnvironmentVariable("XDG_DATA_HOME", previousData); }

        async Task CheckHostLifetimes()
        {
            var route = new MutationClientRoute(MutationServiceStorage.ServicePrincipal(), Unix: endpoint);
            var clientRequest = Guid.NewGuid();
            string? clientEventHash = null;
            await WithHost(async () =>
            {
                var blockedOutput = Path.Combine(root, "while-running.json");
                using var blocked = new StringWriter();
                Assert(MutationServiceAdministration.Run(["service", "registry-publish", "--input", registryPath,
                    "--output", blockedOutput], blocked, adminError, stop, linuxEndpoint: endpoint) != 0);
                Assert(blocked.ToString().Contains("not_started", StringComparison.Ordinal) && !File.Exists(blockedOutput));
                MutationClientSetup.Ensure(target, route, requireNew: true);
                using (var client = MutationInstalledClient.Open(target, route))
                {
                    Assert((await client.Identity(Guid.NewGuid(), stop)).Retrieved);
                    using var captured = client.CaptureRequest(clientRequest, Guid.NewGuid(),
                        [new(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))], 101);
                    var published = await captured.Submit(stop);
                    if (futureGenesis)
                    {
                        Assert(!published.PublicationComplete && published.Code == "AUTHORITY_UNRESOLVED");
                        return;
                    }
                    if (!published.PublicationComplete || !published.AcceptanceConfirmed)
                        throw new IOException("Linux client publication failed: " + published.Code);
                    clientEventHash = published.Observation!.Events.Single().Hash;
                }
                var permission = await endpoint.Identity(target, signer, Guid.NewGuid(), stop);
                Assert(permission.Retrieved && permission.Registration is not null);
                var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
                intent = FrozenIntent.Capture(new(Guid.NewGuid(), Guid.NewGuid(), original, permission.Registration!.Registration.Epoch),
                    [new(Guid.NewGuid(), body)]);
                var prepared = await Exchange(MutationCallOperation.Prepare, intent);
                Assert(MutationPipeResults.Observe(prepared, intent).PreparationConfirmed);
                // Drop the reply after writing the authenticated invocation. Poll only
                // the original request; do not infer submission from the disconnect.
                using (var lost = await endpoint.Connect(stop))
                {
                    var resume = MutationCallBinding.Create(target, MutationCallOperation.Resume, intent.Request, intent);
                    await SendInvocation(lost, resume, intent);
                }
                MutationRequestObservation outcome;
                do
                {
                    outcome = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Lookup, intent), intent);
                    if (!outcome.PublicationComplete) await Task.Delay(25, stop);
                } while (!outcome.PublicationComplete);
                Assert(outcome.AcceptanceConfirmed && outcome.Events.Count == 1);
                originalBytes = await ReadEvent(intent);
            });
            Assert(!Paths.ExistsOrRefuse(address));
            if (futureGenesis)
            {
                var retained = Directory.GetFiles(Path.Combine(support, "BLK"), "*.BLK", SearchOption.AllDirectories);
                Assert(retained.Length == 1 && BlockCodec.Parse(File.ReadAllBytes(retained[0])).Hash == target.GenesisHash);
                return;
            }
            terminateBySignal = false;
            await WithHost(async () =>
            {
                var different = new LinuxMutationEndpoint(address + "x", LinuxServicePaths.EffectiveUid(), ownerFile);
                try
                {
                    MutationClientSetup.RequireOriginalRoute(target, route with { Unix = different });
                    throw new IOException("Client storage accepted a different service socket");
                }
                catch (LedgerException e) when (e.Code == "CLIENT_CORRELATION_INVALID") { }
                using (var client = MutationInstalledClient.Open(target, route))
                {
                    Assert(client.DiscoverLocal().SequenceEqual([clientRequest]));
                    using var recovered = client.RecoverRequest(clientRequest);
                    var result = await recovered.Lookup(stop);
                    Assert(result.PublicationComplete && result.Observation!.Events.Single().Hash == clientEventHash);
                }
                var observed = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Lookup, intent!), intent!);
                Assert(observed.PublicationComplete && observed.Events.Count == 1);
                Assert((await ReadEvent(intent!)).SequenceEqual(originalBytes!));
                var again = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Resume, intent!), intent!);
                Assert(again.PublicationComplete && again.Events.Single().Hash == observed.Events.Single().Hash);
            });
            Assert(!Paths.ExistsOrRefuse(address) && !Paths.ExistsOrRefuse(database));
        }

        async Task<byte[]> ReadEvent(FrozenIntent frozen)
        {
            var call = MutationCallBinding.Create(target, MutationCallOperation.ReadEvent, frozen.Request, position: 0);
            var data = await Exchange(MutationCallOperation.ReadEvent, frozen, 0);
            return MutationPipeResults.Event(data, call, frozen).Bytes;
        }
        async Task<JsonElement> Exchange(MutationCallOperation op, FrozenIntent frozen, int position = -1)
        {
            var payload = op == MutationCallOperation.ReadEvent ? null : frozen;
            var call = MutationCallBinding.Create(target, op, frozen.Request, payload, position);
            using var stream = await endpoint.Connect(stop);
            await SendInvocation(stream, call, payload);
            var reply = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, stop), call, false);
            if (!reply.Retrieved) throw new IOException("Service refused " + op + ": " + reply.Code);
            return reply.Data!.Value;
        }
        async Task SendInvocation(Stream stream, MutationCallBinding call, FrozenIntent? payload)
        {
            await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, payload, null), stop);
            var challenge = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, stop), call, true);
            if (!challenge.Retrieved) throw new IOException("Challenge refused for " + call.Operation + ": " + challenge.Code);
            var proof = signer.Sign(MutationPipeProtocol.ReadChallenge(challenge.Data!.Value, call), call);
            await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, payload, proof), stop);
        }
        async Task WithHost(Func<Task> action)
        {
            var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true };
            foreach (var arg in new[] { typeof(Tests).Assembly.Location, "--linux-service-worker", registryPath, address, ownerFile })
                start.ArgumentList.Add(arg);
            using var worker = Process.Start(start) ?? throw new IOException("Unable to start disposable service worker");
            try
            {
                var line = await worker.StandardOutput.ReadLineAsync(stop) ?? throw new IOException("Service exited before readiness");
                using var receipt = JsonDocument.Parse(line);
                Assert(receipt.RootElement.GetProperty("operation").GetString() == "service.host_created" &&
                    !receipt.RootElement.GetProperty("degraded").GetBoolean());
                await action();
                if (terminateBySignal) Assert(SignalHost(worker.Id, 15) == 0);
                else await worker.StandardInput.WriteLineAsync("stop");
                var final = await worker.StandardOutput.ReadLineAsync(stop);
                await worker.WaitForExitAsync(stop);
                Assert(worker.ExitCode == 0 && final?.Contains("service.stopped", StringComparison.Ordinal) == true);
            }
            finally
            {
                if (!worker.HasExited) { worker.Kill(); await worker.WaitForExitAsync(); }
            }
        }
    }
    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "kill", SetLastError = true)]
    private static extern int SignalHost(int pid, int signal);

}
