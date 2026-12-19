using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Run the two roles in disposable working directories with only the socket
    // directory shared. The client needs no host lock, credentials or registry.
    [SupportedOSPlatform("linux")]
    internal static async Task LinuxEndpointPair(string role)
    {
        var uid = LinuxServicePaths.EffectiveUid();
        var endpoint = new LinuxMutationEndpoint(Path.GetFullPath("socket/test.sock"),
            uid, Path.GetFullPath("private/host.lock"));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        if (role == "client")
        {
            CheckLocalRequests(Path.GetFullPath("sample.DLDB"), Path.GetFullPath("sample"),
                (target, proof) => new MutationPipeClient(target, proof, endpoint), deadline.Token);
            Console.WriteLine($"PASS uid={uid} authenticated routes=2 unregistered refusals=2");
            return;
        }
        Assert(role == "host" && !Directory.Exists("private"));
        new DurableFiles().Publish(Path.GetFullPath("private/host.lock"), []);
        using var host = new MutationHost([]);
        using var listener = endpoint.Bind();
        var serving = LinuxMutationEndpoint.Run(listener, host, deadline.Token);
        try
        {
            Console.WriteLine($"READY uid={uid}");
            Assert(await Console.In.ReadLineAsync(deadline.Token) == "stop");
        }
        finally { deadline.Cancel(); await serving; }
    }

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

        Check("Linux service journal resumes exact reserved preparation and reopens confirmed acceptance",
            () => RunRequestJournalRecovery(Path.Combine(root, "journal-recovery")));

        Check("Linux listener preserves an independently occupied or replaced socket name", () =>
        {
            var path = FreshSocketPath();
            var owner = Path.Combine(root, "socket-retirement", "owner.lock");
            new DurableFiles().Publish(owner, []);
            var endpoint = new LinuxMutationEndpoint(path, LinuxServicePaths.EffectiveUid(), owner);
            var listener = endpoint.Bind();
            var displaced = path + ".original";
            File.Move(path, displaced);
            byte[] marker = [0x72, 0x63];
            File.WriteAllBytes(path, marker);
            Throws("SERVICE_PEER_UNTRUSTED", listener.Dispose);
            Assert(File.ReadAllBytes(path).SequenceEqual(marker) && File.Exists(displaced));
            try { using var rejected = endpoint.Bind(); throw new Exception("Occupied socket name was accepted"); }
            catch (System.Net.Sockets.SocketException) { }
            Assert(File.ReadAllBytes(path).SequenceEqual(marker));
        });

        Check("Linux service publishes a signed event and retrieves its original bytes after host restart",
            () => RunLinuxHostCheck(Path.Combine(root, "host")).GetAwaiter().GetResult());

        Check("Linux service refuses publication ordered before its signed genesis",
            () => RunLinuxHostCheck(Path.Combine(root, "host-future"), futureGenesis: true).GetAwaiter().GetResult());

        Check("Linux local socket requires per-call database proof independently of the provisioned UID",
            () => RunSocketCheck(root).GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("linux")]
    private static void RunRequestJournalRecovery(string root)
    {
        var files = new DurableFiles();
        var support = Path.Combine(root, "db");
        LedgerInstance.Initialize(support);
        using (var ledger = LedgerInstance.Open(support)) ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(support + ".DLDB");
        var original = InstanceManifest.Decode(Paths.ReadBounded(Path.Combine(support, "instance.identity.json"), 4096));
        var service = Path.Combine(root, "service");
        var requests = Path.Combine(service, "requests");
        var registrations = Path.Combine(service, "registrations");
        var checkpoint = Path.Combine(root, "checkpoints");
        using (var ledger = LedgerInstance.Open(support))
        {
            MutationServiceStorage.Provision(ledger, service, checkpoint, files, target: target);
            MutationServiceStorage.ValidateBinding(ledger, service, checkpoint, target);
        }
        MutationServiceStorage.ValidateRecoveryBinding(original, new(target, service, checkpoint));
        Throws("SERVICE_BINDING_MISMATCH", () => MutationServiceStorage.ValidateRecoveryBinding(original,
            new(target, service, Path.Combine(root, "CHECKPOINTS"))));
        files.Directory(Path.Combine(service, "reset-requests"));
        using var key = MutationCredential.Open(service, original);
        MutationRegistration registration;
        using (var witness = new MutationCheckpoints(checkpoint, original, key.Key, files))
        {
            var records = new MutationRegistrations(registrations, original, () => key.Key.ToArray(), files, witness);
            records.RegisterDatabase(target, requests);
            registration = records.AuthenticateDatabase(target);
        }
        var binding = new IntentBinding(Guid.NewGuid(), Guid.NewGuid(), original, registration.Epoch);
        var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
        var intent = FrozenIntent.Capture(binding, [new(Guid.NewGuid(), body)]);
        var changed = FrozenIntent.Capture(binding, [new(Guid.NewGuid(), body)]);
        var interrupted = new DurableFiles(stage => {
            if (stage == "after-reserved-directory-create:" + intent.Request.ToString("N"))
                throw new IOException("Interrupted reserved directory publication");
        });
        using (var witness = new MutationCheckpoints(checkpoint, original, key.Key, interrupted))
        using (var journal = new MutationJournal(requests, original, key.Key, interrupted, witness))
        {
            try { journal.Prepare(intent, registration); throw new Exception("Expected reserved allocation interruption"); }
            catch (IOException e) when (e.Message == "Interrupted reserved directory publication") { }
        }
        using (var witness = new MutationCheckpoints(checkpoint, original, key.Key, files))
        using (var journal = new MutationJournal(requests, original, key.Key, files, witness))
        {
            Assert(!journal.HasRecoverablePreparation(changed, registration));
            Assert(journal.HasRecoverablePreparation(intent, registration));
            journal.RecoverPreparation(intent, registration);
            var prepared = journal.Read(intent.Request);
            Assert(prepared.PreparationConfirmed && !prepared.HeadPresent && !prepared.AcceptanceConfirmed);
            _ = journal.ConfirmAcceptance(intent.Request);
        }
        using (var reopened = MutationCredential.Open(service, original))
        using (var witness = new MutationCheckpoints(checkpoint, original, reopened.Key, files))
        using (var journal = new MutationJournal(requests, original, reopened.Key, files, witness))
        {
            var read = journal.Read(intent.Request);
            Assert(read.PreparationConfirmed && read.HeadPresent && read.AcceptanceConfirmed &&
                read.ConfirmedPublicationCount == 0 && read.Registration == registration &&
                MutationCallBinding.ContentDigest(read.Intent) == MutationCallBinding.ContentDigest(intent));
        }
    }

    [SupportedOSPlatform("linux")]
    private static string FreshSocketPath()
    {
        var parent = Path.Combine(Repository(), "local", "qa");
        var path = Path.Combine(parent, "s-" + Guid.NewGuid().ToString("N")[..16]);
        if (Encoding.UTF8.GetByteCount(path) > 107)
            throw new IOException("The fixture requires a shorter checkout path for its Unix socket.");
        new DurableFiles().Directory(parent);
        LinuxServicePaths.RequireParents(path, LinuxServicePaths.EffectiveUid());
        return path;
    }

    [SupportedOSPlatform("linux")]
    private static async Task RunSocketCheck(string root)
    {
        var uid = LinuxServicePaths.EffectiveUid();
        var socketPath = FreshSocketPath();
        var hostLock = Path.Combine(root, "service-private", "host.lock");
        new DurableFiles().Publish(hostLock, []);
        // Deliberately different provisioning metadata, with the same local address.
        var endpoint = new LinuxMutationEndpoint(socketPath, uid == 1 ? 2u : 1u, hostLock);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var stop = deadline.Token;
        var database = Path.Combine(root, "db.DLDB");
        var databaseRoot = Path.Combine(root, "db");
        LedgerInstance.Initialize(databaseRoot);
        using (var ledger = LedgerInstance.Open(databaseRoot)) ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(database);
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var registered = ReadProofRegistration(root, target, provision: true);
        var request = Guid.NewGuid();
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true };
        foreach (var arg in new[] { typeof(Tests).Assembly.Location, "--linux-proof-worker", root, socketPath,
            request.ToString("D") }) start.ArgumentList.Add(arg);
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
            var reply = await endpoint.Identity(target, new(identity, target), request, stop);
            await worker.WaitForExitAsync(stop);
            Assert(worker.ExitCode == 0 && reply.Retrieved && reply.Request == request && reply.Registration?.Target == target &&
                reply.Registration.Registration == registered);
            var record = Path.Combine(root, "service-private", "registrations", target.InstanceId.ToString("N") + ".registration");
            var damaged = File.ReadAllBytes(record);
            damaged[^1] ^= 1;
            new DurableFiles().Publish(record, damaged, replace: true);
            Throws("REGISTRATION_UNTRUSTED", () => ReadProofRegistration(root, target, provision: false));
            Assert(File.ReadAllBytes(record).SequenceEqual(damaged));
            Throws("SERVICE_BINDING_MISMATCH", () => MutationCallBinding.Create(target with {
                InstanceRoot = Path.Combine(root, "DB") }, MutationCallOperation.Identity, request));
        }
        finally
        {
            if (!worker.HasExited) { worker.Kill(); await worker.WaitForExitAsync(); }
        }
    }

    [SupportedOSPlatform("linux")]
    internal static async Task RunProofWorker(string root, string socketPath, Guid request)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var stop = deadline.Token;
        var target = MutationOriginalIdentity.Target(Path.Combine(root, "db.DLDB"));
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
        var registration = ReadProofRegistration(root, target, provision: false);
        await Respond(invocation, new MutationRoutedRegistration(target, registration, true));

        Task Respond(MutationPipeProtocol.Call call, object data) => MutationPipeProtocol.Write(stream,
            JsonSerializer.SerializeToUtf8Bytes(new { version = 1, request_id = call.Request, operation = (int)call.Operation,
                binding = MutationPipeProtocol.ReplyBinding(call), ok = true, data, error = (object?)null }), stop);
    }

    [SupportedOSPlatform("linux")]
    private static MutationRegistration ReadProofRegistration(string root, MutationDatabaseTarget target, bool provision)
    {
        var service = Path.Combine(root, "service-private");
        var checkpoint = Path.Combine(root, "checkpoint-private");
        var registrations = Path.Combine(service, "registrations");
        var requests = Path.Combine(service, "requests");
        var original = InstanceManifest.Decode(Paths.ReadBounded(Path.Combine(target.InstanceRoot, "instance.identity.json"), 4096));
        var files = new DurableFiles();
        if (provision)
        {
            files.Directory(registrations);
            files.Directory(requests);
            MutationCredential.Provision(service, original, files);
        }
        using var credential = MutationCredential.Open(service, original);
        if (provision) MutationCheckpoints.Provision(checkpoint, original, credential.Key, files);
        using var witness = new MutationCheckpoints(checkpoint, original, credential.Key, files);
        var records = new MutationRegistrations(registrations, original, () => credential.Key.ToArray(), files, witness);
        if (provision) records.RegisterDatabase(target, requests);
        return records.AuthenticateDatabase(target);
    }
}
