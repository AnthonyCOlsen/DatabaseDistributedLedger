using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static void CheckLocalRequests(string database, string support,
        Func<MutationDatabaseTarget, MutationDatabaseProofSigner, MutationPipeClient> connect, CancellationToken stop)
    {
        using var key = SigningIdentity.Create();
        var target = new MutationDatabaseTarget(database, support, key.InstanceId,
            Binary.Hex(key.PublicKey), new string('b', 64), new string('c', 128));
        for (int i = 0; i < 2; ++i)
        {
            using var client = connect(target, new(key, target));
            var route = client.Locate(Guid.NewGuid(), stop).GetAwaiter().GetResult();
            Assert(route.Retrieved && route.Location is { Registered: false }, route.Code);
            var reply = client.LookupRetained(Guid.NewGuid(), stop).GetAwaiter().GetResult();
            Assert(!reply.Retrieved && !reply.PossibleSubmission &&
                reply.Code == "SERVICE_BINDING_MISMATCH", reply.Code);
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void RunLedgerEndpoint(string fixtureRoot, bool livePeer)
    {
        fixtureRoot = Paths.Absolute(fixtureRoot);
        if (Paths.ExistsOrRefuse(fixtureRoot))
            throw new IOException("Use a fresh endpoint fixture directory under an existing parent.");
        Directory.CreateDirectory(fixtureRoot);
        var database = Path.Combine(fixtureRoot, "synthetic.DLDB");
        var support = Directory.CreateDirectory(Path.Combine(fixtureRoot, "synthetic")).FullName;
        var settings = Path.Combine(support, Path.GetFileName(database) + MutationPipeEndpoint.SettingsSuffix);

        Check("absent database settings preserve the compiled default selection", () =>
        {
            Assert(MutationPipeEndpoint.ReadSelection(database) is null);
            Assert(MutationPipeEndpoint.Default == "uddl-ledger-service-v1");
        });

        Check("database settings select exactly the local pipe component", () =>
        {
            File.WriteAllBytes(settings, StrictJson.Write(new { version = 1, pipe_name = "uddl-fixture_01" }));
            Assert(MutationPipeEndpoint.ReadSelection(database) == "uddl-fixture_01");
            Assert(MutationPipeEndpoint.Validate(new string('a', 96)) == new string('a', 96));
        });

        Check("adjacent settings are refused both alone and alongside mapped settings", () =>
        {
            var other = Path.Combine(fixtureRoot, "conflict.DLDB");
            var root = Directory.CreateDirectory(Path.Combine(fixtureRoot, "conflict")).FullName;
            var leaf = Path.GetFileName(other) + MutationPipeEndpoint.SettingsSuffix;
            File.WriteAllBytes(other + MutationPipeEndpoint.SettingsSuffix,
                StrictJson.Write(new { version = 1, pipe_name = "uddl-adjacent" }));
            Throws("SERVICE_ENDPOINT_INVALID", () => MutationPipeEndpoint.ReadSelection(other));
            File.WriteAllBytes(Path.Combine(root, leaf),
                StrictJson.Write(new { version = 1, pipe_name = "uddl-mapped" }));
            Throws("SERVICE_ENDPOINT_INVALID", () => MutationPipeEndpoint.ReadSelection(other));
        });

        Check("remote aliases, separators, ambiguous case and overlong pipe names refuse", () =>
        {
            foreach (var name in new[] { "", "\\\\remote\\pipe\\uddl", "pipe/path", "pipe:name",
                         "PIPE", "pipe.", "-pipe", new string('a', 97), "pipe\0other" })
            {
                File.WriteAllBytes(settings, StrictJson.Write(new { version = 1, pipe_name = name }));
                Throws("SERVICE_ENDPOINT_INVALID", () => MutationPipeEndpoint.ReadSelection(database));
            }
        });

        Check("present unsupported, missing and duplicated fields never mean default", () =>
        {
            foreach (var malformed in new[] {
                "{\"version\":2,\"pipe_name\":\"uddl-fixture\"}",
                "{\"version\":1}",
                "{\"version\":1,\"pipe_name\":null}",
                "{\"version\":1,\"pipe_name\":\"uddl-fixture\",\"pipe_name\":\"other\"}",
                "{\"version\":1,\"pipe_name\":\"uddl-fixture\",\"service_principal\":\"untrusted\"}"
            })
            {
                File.WriteAllBytes(settings, System.Text.Encoding.UTF8.GetBytes(malformed));
                Throws("SERVICE_ENDPOINT_INVALID", () => MutationPipeEndpoint.ReadSelection(database));
            }
        });

        var pipeName = "uddl-fixture-" + Guid.NewGuid().ToString("N");
        const string fixtureSid = "S-1-5-21-12345-23456-34567-45678";
        var original = new InstanceManifest(Guid.NewGuid(), new string('a', 64),
            new(new string('b', 64), new string('c', 128)));
        File.WriteAllBytes(Path.Combine(support, "instance.identity.json"), original.Encode());
        Check("disposable scope confines new storage to its designated physical area", () =>
        {
            var disposableRoot = Directory.CreateDirectory(Path.Combine(fixtureRoot, "disposable")).FullName;
            var sharedRoot = Directory.CreateDirectory(Path.Combine(fixtureRoot, "normal-fixture")).FullName;
            var profile = MutationDisposableHost.Decode(StrictJson.Write(new {
                version = 1, scope_id = Guid.NewGuid(), pipe_name = pipeName,
                service_principal = fixtureSid, root = disposableRoot
            }));
            var intended = Path.Combine(Directory.CreateDirectory(Path.Combine(disposableRoot, "database")).FullName, "new.DLDB");
            using var current = System.Security.Principal.WindowsIdentity.GetCurrent();
            var sameAccount = profile with { Principal = current.User!.Value };
            var target = MutationInstalledClient.Target(database);
            sameAccount.RequireClient(target with { DatabasePath = intended,
                InstanceRoot = Path.ChangeExtension(intended, null) });
            Throws("SERVICE_BINDING_MISMATCH", () => sameAccount.RequireClient(target));
            profile.RequireOutside(sharedRoot);
            Throws("SERVICE_BINDING_MISMATCH", () => profile.RequireBelow(database, "database"));
            Throws("SERVICE_BINDING_MISMATCH", () => profile.RequireOutside(intended));
            Throws("SERVICE_BINDING_MISMATCH", () => profile.RequireOutside(fixtureRoot));
        });

        Check("retained disposable binding depends on the original scope, pipe, identity and destination", () =>
        {
            var target = MutationInstalledClient.Target(database);
            var profile = new MutationDisposableHost(Guid.NewGuid(), pipeName, fixtureSid, fixtureRoot);
            var binding = MutationClientSpool.Binding(target, profile);
            Assert(MutationClientSpool.Binding(target, null).AsSpan().StartsWith("UDDL-CLIENT-SPOOL-v1"u8));
            Assert(binding.AsSpan().StartsWith("UDDL-CLIENT-SPOOL-v2"u8));
            foreach (var otherProfile in new[] { profile with { Id = Guid.NewGuid() },
                         profile with { PipeName = pipeName + "-other" },
                         profile with { Principal = fixtureSid + "1" } })
                Assert(!binding.AsSpan().SequenceEqual(MutationClientSpool.Binding(target, otherProfile)));
            var differentDestination = target with { DatabasePath = Path.Combine(fixtureRoot, "other.DLDB") };
            Assert(!binding.AsSpan().SequenceEqual(MutationClientSpool.Binding(differentDestination, profile)));
        });

        Check("exclusive local pipe ownership refuses a second listener on the selected name", () =>
        {
            using var host = new MutationHost([]);
            using var first = new MutationPipeServer(host, pipeName).Bind();
            try
            {
                using var duplicate = new MutationPipeServer(host, pipeName).Bind();
                throw new InvalidOperationException("A second first-instance listener opened.");
            }
            catch (IOException) { }
            using var independent = new MutationPipeServer(host, pipeName + "-other").Bind();
        });

        if (livePeer)
            Check("local connection and reconnect permit proof but do not grant database access", () =>
            {
                using var host = new MutationHost([]);
                var server = new MutationPipeServer(host, pipeName);
                using var listener = server.Bind();
                using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var serving = server.Run(listener, cancel.Token);
                try
                {
                    CheckLocalRequests(database, support, (target, proof) =>
                        new MutationPipeClient(target, proof, pipeName), cancel.Token);
                }
                finally { cancel.Cancel(); serving.GetAwaiter().GetResult(); }
            });

        // Exercise the managed bridge ABI directly with synthetic inputs.
        void ManagedBridgeRefuses(string selection, string code)
        {
            File.WriteAllBytes(settings, StrictJson.Write(new { version = 1, pipe_name = selection }));
            var path = Encoding.UTF8.GetBytes(database);
            var call = new byte[32 + path.Length];
            "UDDLNA01"u8.CopyTo(call);
            BinaryPrimitives.WriteInt32LittleEndian(call.AsSpan(8), 1);
            BinaryPrimitives.WriteInt32LittleEndian(call.AsSpan(28), path.Length);
            path.CopyTo(call, 32);
            var reply = new byte[136];
            var method = typeof(MutationNativeBridge).GetMethod(nameof(MutationNativeBridge.Invoke))!;
            var invoke = Marshal.GetDelegateForFunctionPointer<NativeBridgeCall>(method.MethodHandle.GetFunctionPointer());
            int status = invoke(call, call.Length, reply, reply.Length);
            var diagnostic = Encoding.ASCII.GetString(reply, 56, 80).TrimEnd('\0');
            Assert(status != 0 && reply.AsSpan().StartsWith("UDDLNR01"u8) && diagnostic == code,
                "Unexpected managed bridge result: " + status + " " + diagnostic);
        }

        Check("managed bridge ABI refuses malformed and unprovisioned endpoint choices", () =>
        {
            ManagedBridgeRefuses("pipe/path", "SERVICE_ENDPOINT_INVALID");
            ManagedBridgeRefuses("uddl-fixture-" + Guid.NewGuid().ToString("N"), "SERVICE_CONFIGURATION_UNAVAILABLE");
        });
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NativeBridgeCall([In] byte[] call, int callLength, [Out] byte[] reply, int replyCapacity);
}
