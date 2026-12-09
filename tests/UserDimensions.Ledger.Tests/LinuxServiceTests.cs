using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static void RunJournalCredential()
    {
        Check("portable journal packet binds an independent random key to the pinned original", () =>
        {
            using var identity = SigningIdentity.Create();
            var original = new InstanceManifest(identity.InstanceId, Binary.Hex(identity.PublicKey),
                new(new string('a', 64), new string('b', 128)));
            var packet = MutationCredential.CreatePacket(original);
            var other = MutationCredential.CreatePacket(original);
            using var first = MutationCredential.OpenPacket(packet, original);
            using var reopened = MutationCredential.OpenPacket(packet, original);
            using var different = MutationCredential.OpenPacket(other, original);
            Assert(first.Key.Length == 32 && CryptographicOperations.FixedTimeEquals(first.Key, reopened.Key));
            Assert(!CryptographicOperations.FixedTimeEquals(first.Key, different.Key));
            Assert(packet.Length == 100 && packet.AsSpan(0, 8).SequenceEqual("UDDLKEY2"u8));
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.OpenPacket(packet,
                original with { InstanceId = Guid.NewGuid() }));
            foreach (int position in new[] { 7, 8, 40, 52, 84 })
            {
                var altered = packet.ToArray();
                altered[position] ^= 4;
                Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.OpenPacket(altered, original));
            }
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.OpenPacket(packet[..^1], original));
        });
    }

    [SupportedOSPlatform("linux")]
    internal static void RunLinuxServiceChecks(string root)
    {
        Check("Linux journal credential refuses duplicate provision, reopens exactly and preserves damaged evidence", () =>
        {
            var dir = Path.Combine(root, "journal");
            var files = new DurableFiles();
            files.Directory(dir);
            using var identity = SigningIdentity.Create();
            var original = new InstanceManifest(identity.InstanceId, Binary.Hex(identity.PublicKey),
                new(new string('a', 64), new string('b', 128)));
            MutationCredential.Provision(dir, original, files);
            var file = Path.Combine(dir, "journal-credential.v1");
            var before = File.ReadAllBytes(file);
            Throws("OUTPUT_EXISTS", () => MutationCredential.Provision(dir, original, files));
            using var first = MutationCredential.Open(dir, original);
            using var second = MutationCredential.Open(dir, original);
            Assert(CryptographicOperations.FixedTimeEquals(first.Key, second.Key));
            Assert(File.ReadAllBytes(file).SequenceEqual(before));
            var legacy = before.ToArray();
            "UDDLKEY1"u8.CopyTo(legacy);
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.OpenPacket(legacy, original));
            var missing = Path.Combine(root, "missing-credential");
            files.Directory(missing);
            try { using var ignored = MutationCredential.Open(missing, original); throw new Exception("Missing credential opened"); }
            catch (LedgerException e) when (e.Code is "SERVICE_CONFIGURATION_UNAVAILABLE" or "JOURNAL_CREDENTIAL_UNAVAILABLE") { }
            Assert(!Directory.EnumerateFileSystemEntries(missing).Any());
            before[^1] ^= 1;
            files.Publish(file, before, replace: true);
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.Open(dir, original));
            Assert(File.ReadAllBytes(file).SequenceEqual(before));
        });

        Check("Linux retained service binding blocks existing and reopened standalone signing", () =>
        {
            var dir = Path.Combine(root, "enrolled");
            LedgerInstance.Initialize(dir);
            using (var ledger = LedgerInstance.Open(dir))
            {
                ledger.InitializeLedger();
                File.WriteAllText(Path.Combine(dir, "mutation-service.binding.v1.json"), "{}");
                Throws("SERVICE_CONFIGURATION_UNAVAILABLE", () => ledger.Publish(EventCodec.Encode(new(0x11, Guid.NewGuid()))));
            }
            Throws("SERVICE_CONFIGURATION_UNAVAILABLE", () => LedgerInstance.Open(dir));
        });

        Check("Linux Unix socket authenticates the kernel peer and per-request database proof",
            () => RunSocketCheck(root).GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("linux")]
    private static async Task RunSocketCheck(string root)
    {
        var uid = LinuxServicePaths.EffectiveUid();
        var socketPath = Path.Combine(Repository(), "local", "qa", "s-" + Guid.NewGuid().ToString("N")[..16]);
        var hostLock = Path.Combine(root, "service-private", "host.lock");
        new DurableFiles().Publish(hostLock, []);
        var endpoint = new LinuxMutationEndpoint(socketPath, uid, hostLock);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var stop = deadline.Token;
        using var identity = SigningIdentity.Create();
        var target = new MutationDatabaseTarget(Path.Combine(root, "db.DLDB"), Path.Combine(root, "db"),
            identity.InstanceId, Binary.Hex(identity.PublicKey), new string('a', 64), new string('b', 128));
        var request = Guid.NewGuid();
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true };
        foreach (var arg in new[] { typeof(Tests).Assembly.Location, "--linux-proof-worker", root, socketPath,
            identity.InstanceId.ToString("D"), target.Signer, request.ToString("D") }) start.ArgumentList.Add(arg);
        using var worker = Process.Start(start) ?? throw new IOException("Unable to start proof verifier");
        try
        {
            Assert(await worker.StandardOutput.ReadLineAsync(stop) == "READY " + worker.Id);
            try
            {
                using var duplicate = new LinuxMutationEndpoint(socketPath + "-alt", uid, hostLock).Bind();
                throw new Exception("A renamed endpoint unexpectedly acquired the same host scope");
            }
            catch (IOException) { }
            Throws("SERVICE_CONFIGURATION_UNAVAILABLE", () =>
                new LinuxMutationEndpoint(socketPath, uid == 1 ? 2u : 1u, hostLock).Connect(stop).GetAwaiter().GetResult());
            var reply = await endpoint.Identity(target, new(identity, target), request, stop);
            await worker.WaitForExitAsync(stop);
            Assert(worker.ExitCode == 0 && reply.Retrieved && reply.Request == request && reply.Registration?.Target == target);
            Throws("SERVICE_BINDING_MISMATCH", () => MutationCallBinding.Create(target with {
                InstanceRoot = Path.Combine(root, "DB") }, MutationCallOperation.Identity, request));
        }
        finally
        {
            if (!worker.HasExited) { worker.Kill(); await worker.WaitForExitAsync(); }
        }
    }

    [SupportedOSPlatform("linux")]
    internal static async Task RunProofWorker(string root, string socketPath, Guid instance, string publicKey, Guid request)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var stop = deadline.Token;
        var target = new MutationDatabaseTarget(Path.Combine(root, "db.DLDB"), Path.Combine(root, "db"),
            instance, publicKey, new string('a', 64), new string('b', 128));
        var binding = MutationCallBinding.Create(target, MutationCallOperation.Identity, request);
        var endpoint = new LinuxMutationEndpoint(socketPath, LinuxServicePaths.EffectiveUid(),
            Path.Combine(root, "service-private", "host.lock"));
        using var listener = endpoint.Bind();
        Console.WriteLine("READY " + Environment.ProcessId);
        using var stream = await listener.Accept(stop);
        using var challenges = new MutationAuthenticatedCall.Challenges();
        var first = MutationPipeProtocol.Decode(await MutationPipeProtocol.Read(stream, stop));
        Assert(first.Challenge && first.Proof is null && first.Target == target &&
            first.Operation == binding.Operation && first.Request == request);
        await Respond(first, challenges.Issue(binding));
        var invocation = MutationPipeProtocol.Decode(await MutationPipeProtocol.Read(stream, stop));
        Assert(!invocation.Challenge && invocation.Target == target && invocation.Request == request);
        var actual = MutationCallBinding.Create(invocation.Target, invocation.Operation, invocation.Request);
        Assert(challenges.Consume(actual, invocation.Proof!).Binding.Matches(binding));
        Throws("DATABASE_PROOF_REQUIRED", () => challenges.Consume(actual, invocation.Proof!));
        var registration = new MutationRegistration(target.InstanceId, "UDDL-DATABASE-KEY-v1", MutationCallBinding.TargetDigest(target), 1);
        await Respond(invocation, new MutationRoutedRegistration(target, registration, true));

        Task Respond(MutationPipeProtocol.Call call, object data) => MutationPipeProtocol.Write(stream,
            JsonSerializer.SerializeToUtf8Bytes(new { version = 1, request_id = call.Request, operation = (int)call.Operation,
                binding = MutationPipeProtocol.ReplyBinding(call), ok = true, data, error = (object?)null }), stop);

    }
}
