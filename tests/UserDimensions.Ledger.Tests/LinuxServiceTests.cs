using System.Net.Sockets;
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
            before[^1] ^= 1;
            files.Publish(file, before, replace: true);
            Throws("JOURNAL_CREDENTIAL_UNAVAILABLE", () => MutationCredential.Open(dir, original));
            Assert(File.ReadAllBytes(file).SequenceEqual(before));
        });

        Check("Linux Unix socket authenticates the kernel peer and per-request database proof",
            () => RunSocketCheck(root).GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("linux")]
    private static async Task RunSocketCheck(string root)
    {
        var uid = LinuxServicePaths.EffectiveUid();
        var socketPath = Path.Combine(Repository(), "local", "qa", "s-" + Guid.NewGuid().ToString("N")[..16]);
        var endpoint = new LinuxMutationEndpoint(socketPath, uid);
        using var listener = endpoint.Bind();
        try { using var duplicate = endpoint.Bind(); throw new Exception("Duplicate listener unexpectedly bound"); }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse) { }
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var stop = deadline.Token;
        Throws("SERVICE_CONFIGURATION_UNAVAILABLE", () =>
            new LinuxMutationEndpoint(socketPath, uid == 1 ? 2u : 1u).Connect(stop).GetAwaiter().GetResult());
        using var identity = SigningIdentity.Create();
        var target = new MutationDatabaseTarget(Path.Combine(root, "db.DLDB"), Path.Combine(root, "db"),
            identity.InstanceId, Binary.Hex(identity.PublicKey), new string('a', 64), new string('b', 128));
        var request = Guid.NewGuid();
        var binding = MutationCallBinding.Create(target, MutationCallOperation.Identity, request);
        var serve = Serve();
        var reply = await endpoint.Identity(target, new(identity, target), request, stop);
        await serve;
        Assert(reply.Retrieved && reply.Request == request && reply.Registration?.Target == target);
        Throws("SERVICE_BINDING_MISMATCH", () => MutationCallBinding.Create(target with {
            InstanceRoot = Path.Combine(root, "DB") }, MutationCallOperation.Identity, request));

        async Task Serve()
        {
            using var stream = await LinuxMutationEndpoint.Accept(listener, stop);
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
}
