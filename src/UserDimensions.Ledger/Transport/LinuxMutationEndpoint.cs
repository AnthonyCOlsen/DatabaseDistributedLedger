using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// The endpoint selects an address only. The provisioned UID authenticates the
// kernel peer; every ordinary call still needs its own database challenge.
[SupportedOSPlatform("linux")]
internal sealed class LinuxMutationEndpoint
{
    private readonly string path;
    private readonly uint serviceUid;
    private readonly string hostLockPath;

    internal LinuxMutationEndpoint(string socketPath, uint expectedServiceUid, string hostLockPath)
    {
        Errors.Require(Path.IsPathFullyQualified(socketPath) && socketPath == Path.GetFullPath(socketPath) &&
            Path.GetFileName(socketPath).Length > 0 && !socketPath.Contains('\0') &&
            Encoding.UTF8.GetByteCount(socketPath) <= 107 && expectedServiceUid != 0 && expectedServiceUid != uint.MaxValue,
            "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "A canonical local socket path and dedicated service UID are required.");
        path = socketPath;
        serviceUid = expectedServiceUid;
        this.hostLockPath = hostLockPath;
    }

    internal uint ServiceUid => serviceUid;
    internal string SocketPath => path;
    internal bool SameRoute(LinuxMutationEndpoint other) =>
        serviceUid == other.serviceUid && path == other.path && hostLockPath == other.hostLockPath;

    internal static LinuxMutationEndpoint Installed()
    {
        const string profile = "/etc/uddl/service.json";
        LinuxServicePaths.RequireParents(profile, 0);
        var config = LinuxServicePaths.Inspect(profile);
        Require(config.Owner == 0 && (config.Mode & 0xf000) == 0x8000 && (config.Mode & 0x12) == 0);
        using var document = StrictJson.Parse(Paths.ReadBounded(profile, 4096, "SERVICE_CONFIGURATION_UNAVAILABLE"), 4096);
        var json = document.RootElement;
        StrictJson.Fields(json, "version", "service_uid", "socket_path");
        var uid = StrictJson.Integer(json, "service_uid");
        Require(StrictJson.Integer(json, "version") == 1 && uid is > 0 and < uint.MaxValue);
        return new(StrictJson.Text(json, "socket_path"), (uint)uid, "/run/uddl/private/normal-host.lock");
    }

    // The listener owns publication and retirement of the name. Give Socket an
    // address without UnixDomainSocketEndPoint's independent pathname cleanup.
    private sealed class BoundAddress(string path) : System.Net.EndPoint
    {
        private readonly UnixDomainSocketEndPoint address = new(path);
        public override AddressFamily AddressFamily => AddressFamily.Unix;
        public override System.Net.SocketAddress Serialize() => address.Serialize();
        public override System.Net.EndPoint Create(System.Net.SocketAddress value) => address.Create(value);
    }

    internal sealed class Listener(Socket socket, FileStream? hostLock, string path, LinuxServicePaths.Node bound) : IDisposable
    {
        private int disposed;
        internal Task<NetworkStream> Accept(CancellationToken stop) => AcceptPeer(socket, stop);
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try
            {
                socket.Dispose();
                LinuxServicePaths.RequireParents(path, bound.Owner);
                var current = LinuxServicePaths.Inspect(path);
                Require((current.Mode & 0xf000) == 0xc000 && current.Owner == bound.Owner &&
                    current.MountId == bound.MountId && current.Inode == bound.Inode);
                File.Delete(path);
            }
            finally { hostLock?.Dispose(); }
        }
    }

    internal static async Task Run(Listener listener, MutationHost host, CancellationToken stop)
    {
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var clients = new List<Task>();
        try
        {
            while (!shutdown.IsCancellationRequested)
            {
                for (int i = clients.Count - 1; i >= 0; i--)
                {
                    if (!clients[i].IsCompleted) continue;
                    await clients[i].ConfigureAwait(false);
                    clients.RemoveAt(i);
                }
                if (clients.Count >= 32)
                {
                    await Task.WhenAny(clients).ConfigureAwait(false);
                    continue;
                }
                var stream = await listener.Accept(shutdown.Token).ConfigureAwait(false);
                clients.Add(Serve(stream));
            }
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        finally
        {
            shutdown.Cancel();
            await Task.WhenAll(clients).ConfigureAwait(false);
        }

        async Task Serve(NetworkStream stream)
        {
            using (stream)
            {
                bool Alive()
                {
                    try { return !(stream.Socket.Poll(0, SelectMode.SelectRead) && stream.Socket.Available == 0); }
                    catch (Exception e) when (e is SocketException or ObjectDisposedException) { return false; }
                }
                try { await MutationStreamServer.Serve(host, stream, shutdown.Token,
                    ProjectionPeerLifetime.Capture(stream.Socket), Alive).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or OperationCanceledException or LedgerException) { }
            }
        }
    }

    internal FileStream AcquireOwnership()
    {
        Require(LinuxServicePaths.EffectiveUid() == serviceUid);
        return LinuxServicePaths.AcquireHostLock(hostLockPath);
    }

    // The service owns exclusion independently of its shorter socket lifetime.
    internal sealed class ServiceOwner : IDisposable
    {
        private readonly LinuxMutationEndpoint endpoint;
        private readonly FileStream file;
        private bool bound, disposed;
        internal ServiceLogLifetime Logs { get; }

        internal ServiceOwner(LinuxMutationEndpoint endpoint)
        {
            this.endpoint = endpoint;
            file = endpoint.AcquireOwnership();
            Logs = new(file);
        }

        internal Listener Bind()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (bound) throw new InvalidOperationException();
            bound = true;
            LinuxServicePaths.RequireHostIdentity(endpoint.hostLockPath, file);
            return endpoint.BindCore(null);
        }

        public void Dispose()
        {
            disposed = true;
            Logs.Dispose();
        }
    }

    // Standalone listeners still transfer their lock to the listener.
    internal Listener Bind() => BindCore(AcquireOwnership());

    private Listener BindCore(FileStream? hostLock)
    {
        Socket? listener = null;
        try
        {
            LinuxServicePaths.RequireParents(path, serviceUid);
            listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new BoundAddress(path));
            var bound = RequireSocket();
            // Ordinary local users may connect. Only the service controls the
            // containing directory, and database proof still gates dispatch.
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite);
            listener.Listen(32);
            return new Listener(listener, hostLock, path, bound);
        }
        catch { listener?.Dispose(); hostLock?.Dispose(); throw; }
    }

    internal async Task<NetworkStream> Connect(CancellationToken stop)
    {
        LinuxServicePaths.RequireParents(path, serviceUid);
        RequireSocket();
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), stop).ConfigureAwait(false);
            Require(PeerUid(socket) == serviceUid);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }

    // Read-only installed-client entry. Every exchange validates its kernel
    // peer before sending a target, then consumes a request-bound challenge.
    internal Task<MutationPipeReply> Identity(MutationDatabaseTarget target, MutationDatabaseProofSigner signer,
        Guid request, CancellationToken stop) => Query(target, signer, MutationCallOperation.Identity, request, stop);

    internal static void RequireStandalone(string root, InstanceManifest original, SigningIdentity key)
    {
        if (original.Binding is not null && ProfileDirectoryPresent())
        {
            var endpoint = Installed();
            var target = MutationOriginalIdentity.Target(root + ".DLDB");
            var reply = endpoint.Query(target, new(key, target), MutationCallOperation.Route, Guid.NewGuid(),
                CancellationToken.None).GetAwaiter().GetResult();
            Errors.Require(reply.Retrieved && reply.Location is { Registered: false },
                "SERVICE_ROUTING_REQUIRED", 4, "Standalone signing requires an authenticated unregistered location.");
        }
        // Loss of host provisioning cannot turn a retained enrollment into
        // permission to sign directly, including on an already open handle.
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(++count <= 4096, "RESOURCE_LIMIT", 5, "Standalone routing inventory exceeds its bound.");
            Paths.Safe(path);
            Errors.Require(!Path.GetFileName(path).StartsWith("mutation-service", StringComparison.OrdinalIgnoreCase),
                "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Retained service enrollment requires its original host.");
        }
    }

    internal static bool ProfileDirectoryPresent()
    {
        // Only explicit absence under /etc permits standalone discovery.
        try { _ = File.GetAttributes("/etc/uddl"); return true; }
        catch (FileNotFoundException) { return false; }
    }

    private async Task<MutationPipeReply> Query(MutationDatabaseTarget target, MutationDatabaseProofSigner signer,
        MutationCallOperation operation, Guid request, CancellationToken stop)
    {
        var call = MutationCallBinding.Create(target, operation, request);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        using var stream = await Connect(deadline.Token).ConfigureAwait(false);
        await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, null, null), deadline.Token).ConfigureAwait(false);
        var challengeReply = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, deadline.Token).ConfigureAwait(false),
            call, challenge: true);
        if (!challengeReply.Retrieved) return challengeReply;
        var challenge = MutationPipeProtocol.ReadChallenge(challengeReply.Data!.Value, call);
        var proof = signer.Sign(challenge, call);
        await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, null, proof), deadline.Token).ConfigureAwait(false);
        var reply = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, deadline.Token).ConfigureAwait(false),
            call, challenge: false);
        if (!reply.Retrieved) return reply;
        return operation == MutationCallOperation.Identity
            ? reply with { Registration = MutationPipeResults.Registration(reply.Data!.Value, call.Target) }
            : reply with { Location = MutationPipeResults.Location(reply.Data!.Value, call.Target, request) };
    }

    private static async Task<NetworkStream> AcceptPeer(Socket listener, CancellationToken stop)
    {
        var socket = await listener.AcceptAsync(stop).ConfigureAwait(false);
        try
        {
            _ = PeerUid(socket);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    }

    private LinuxServicePaths.Node RequireSocket()
    {
        var socket = LinuxServicePaths.Inspect(path);
        Require((socket.Mode & 0xf000) == 0xc000 && socket.Owner == serviceUid);
        return socket;
    }

    private static uint PeerUid(Socket socket)
    {
        uint length = 12;
        Require(socket.AddressFamily == AddressFamily.Unix);
        Require(GetPeer(socket.SafeHandle, 1, 17, out var peer, ref length) == 0 &&
            length == 12 && peer.Process > 0 && peer.User != uint.MaxValue);
        // Inspect the connected socket before reading or releasing any call data.
        return peer.User;
    }

    private static void Require(bool valid) => Errors.Require(valid, "SERVICE_PEER_UNTRUSTED", 4,
        "The local service namespace or operating-system peer could not be verified.");

    [StructLayout(LayoutKind.Sequential)]
    private struct Credentials { internal int Process; internal uint User; internal uint Group; }

    [DllImport("libc", EntryPoint = "getsockopt", SetLastError = true)]
    private static extern int GetPeer(SafeSocketHandle socket, int level, int option, out Credentials peer, ref uint length);
}
