using System.Buffers.Binary;
using System.Runtime.Versioning;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Dispatch = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundDispatch;
using Op = UserDimensions.Ledger.MutationCallOperation;

namespace UserDimensions.Ledger;

// Two exclusive launcher-provided duplex byte streams, never ordinary IPC.
// One exchange per process. The launcher retains process, identity channel,
// module files and deadline through teardown. No key or peer path on the wire.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal static class McpOpenWire
{
    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("Embedded projection exchange refused.");
    }

    private static async ValueTask<byte[]> Receive(Stream pipe, int size, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        var bytes = new byte[size];
        await pipe.ReadExactlyAsync(bytes, stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        return bytes;
    }

    private static async ValueTask Send(Stream pipe, ReadOnlyMemory<byte> bytes, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        await pipe.WriteAsync(bytes, stop).ConfigureAwait(false);
        await pipe.FlushAsync(stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
    }

    // Ownership of projection transfers here. Identity belongs to launcher.
    internal static async Task<Gate.PinnedRead?> Serve(MutationHost host, McpObservationLease lease,
        McpObservationKey key, string trustedHelper, McpModulePins measured, MutationDatabaseTarget target,
        Stream identity, Stream projection, MutationHost.HelperLifetime lifetime,
        Action<MutationRoutedProjectionRead>? armClose = null)
    {
        var stop = lifetime.Token;
        if (ReferenceEquals(identity, projection))
        {
            try { projection.Dispose(); }
            catch (Exception error) { throw new McpCleanupFailure(error); }
            return null;
        }
        int step = 0;
        McpBindingPair? pair = null;
        async ValueTask<MutationDatabaseProof?> Exchange(ReadOnlyMemory<byte> bootstrap,
            MutationDatabaseChallenge challenge, CancellationToken token)
        {
            bool first = step < 2;
            Require(step < 4 && challenge.Call.Operation == (first ? Op.Identity : Op.AcquireProjectionRead));
            if (step == 0)
            {
                pair = Dispatch.Decode(bootstrap.Span, measured, target);
                Require(pair != null && pair.Key == key);
                await Send(identity, bootstrap, token).ConfigureAwait(false);
            }
            // Queued identity succeeded. Native OPEN may now take the physical
            // fence. No projection proof is returned until its pinned callback.
            if (step == 2) await Send(identity, Binary.GuidBytes(pair!.Identity), token).ConfigureAwait(false);
            var channel = first ? identity : projection;
            byte[] request = [.. Binary.GuidBytes(challenge.Connection), .. Binary.GuidBytes(challenge.Id),
                .. StrictJson.Hex(challenge.Nonce, 32), .. StrictJson.Hex(challenge.Call.ContentHash, 32)];
            await Send(channel, request, token).ConfigureAwait(false);
            var response = await Receive(channel, 80, token).ConfigureAwait(false);
            step++;
            if (step is 2 or 4) lifetime.Watch(channel, step == 4);
            return new(new Guid(response.AsSpan(0, 16), true), Binary.Hex(response[16..]));
        }

        var pinned = await Gate.AdmitAsync(host, lease, key, trustedHelper, measured, target, projection, stop,
            Exchange).ConfigureAwait(false);
        if (pinned == null) return null;
        bool handedOff = false;
        try
        {
            Require(step == 4 && lifetime is { Live: true } && pinned.Current(measured));
            var grant = pinned.Grant;
            byte[] reply = [.. Binary.GuidBytes(grant.Correlation), .. Binary.GuidBytes(grant.Generation),
                .. StrictJson.Hex(grant.ImageHash!, 64), .. new byte[8]
#if UDDL_WIN_REGISTERED_WAL
                , .. StrictJson.Hex(grant.WalObjects!, 60)
#endif
            ];
            BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(96), grant.ValidBeforeUtcMs!.Value);
            // Even a partial send can expose the grant to the measured helper.
            armClose?.Invoke(grant);
            await Send(projection, reply, stop).ConfigureAwait(false);
            Require(pinned.Published(measured));
            handedOff = true;
            return pinned;
        }
        finally { if (!handedOff) pinned.Dispose(); }
    }

    internal sealed class Helper : IDisposable
    {
        private readonly MutationDatabaseTarget target;
        internal MutationDatabaseTarget Original => target;
        internal Guid Request => pair.Projection;
        private readonly McpBindingPair pair;
        private readonly McpModulePins measured;
        private readonly McpHelperProofs proofs;
        private readonly CancellationToken stop;
        private readonly Stream identityChannel;
        private int state; // 0 identity accepted, 1 pinned attempt, 2 terminal

        private Helper(Stream identity, MutationDatabaseTarget selected, McpBindingPair binding, McpModulePins modules,
            McpHelperProofs signer, CancellationToken token) =>
            (identityChannel, target, pair, measured, proofs, stop) = (identity, selected, binding, modules, signer, token);

        private async Task Respond(Stream channel, Op op)
        {
            var bound = pair.Bind(target, op);
            var canonical = op == Op.Identity ? MutationCallBinding.Create(target, op, pair.Identity) :
                MutationCallBinding.Create(target, op, pair.Projection, position: MutationCallBinding.SubscribePinned);
            foreach (var call in new[] { bound, canonical })
            {
                var bytes = await Receive(channel, 96, stop).ConfigureAwait(false);
                Require(bytes.AsSpan(64).SequenceEqual(StrictJson.Hex(call.ContentHash, 32)));
                var challenge = new MutationDatabaseChallenge(new Guid(bytes.AsSpan(0, 16), true),
                    new Guid(bytes.AsSpan(16, 16), true), Binary.Hex(bytes[32..64]), call);
                var proof = proofs.Sign(challenge, measured);
                Require(proof != null);
                byte[] response = [.. Binary.GuidBytes(proof!.ChallengeId), .. StrictJson.Hex(proof.Signature, 64)];
                await Send(channel, response, stop).ConfigureAwait(false);
            }
        }

        internal static async Task<Helper> Identify(Stream channel, MutationDatabaseTarget target,
            McpObservationKey selected, McpModulePins measured, SigningIdentity signer, CancellationToken stop)
        {
            Require(stop.CanBeCanceled);
            var frame = await Receive(channel, Dispatch.FrameSize, stop).ConfigureAwait(false);
            var pair = Dispatch.Decode(frame, measured, target);
            Require(pair != null && pair.Key == selected);
            var proofs = McpHelperProofs.Create(frame, measured, signer, target, stop);
            Require(proofs != null);
            var helper = new Helper(channel, target, pair!, measured, proofs!, stop);
            try
            {
                await helper.Respond(channel, Op.Identity).ConfigureAwait(false);
                Require(new Guid(await Receive(channel, 16, stop).ConfigureAwait(false), true) == pair!.Identity);
                return helper;
            }
            catch { helper.Dispose(); throw; }
        }

#if UDDL_WAL_TARGET_READER
#if UDDL_WIN_REGISTERED_WAL
        private const int GrantSize = 164;
#else
        private const int GrantSize = 104;
#endif
        // Only for the native AcquirePinnedProjectionRead callback. SQLite
        // holds and verifies the actual shared handle. Never acquire by path.
#if UDDL_WIN_REGISTERED_WAL
        [SupportedOSPlatform("windows")]
#else
        [SupportedOSPlatform("linux")]
#endif
        internal async Task<PinnedGrant> AcquirePinned(Stream projection, McpModulePins loaded)
        {
            try
            {
                Require(Interlocked.CompareExchange(ref state, 1, 0) == 0 && loaded == measured &&
                    !ReferenceEquals(identityChannel, projection));
                stop.ThrowIfCancellationRequested();
                var fence = PinnedGrant.Fence(target);
                await Respond(projection, Op.AcquireProjectionRead).ConfigureAwait(false);
                var bytes = await Receive(projection, GrantSize, stop).ConfigureAwait(false);
                var grant = DecodeGrant(bytes, target, pair.Projection, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                var session = new PinnedGrant(this, grant, fence, PinnedGrant.Files(target), projection);
                Require(session.Current(loaded));
                return session;
            }
            catch { Dispose(); throw; }
        }

        internal static MutationRoutedProjectionRead DecodeGrant(ReadOnlySpan<byte> bytes,
            MutationDatabaseTarget target, Guid request, long now)
        {
            Require(bytes.Length == GrantSize && request != Guid.Empty && new Guid(bytes[..16], true) == request);
            var generation = new Guid(bytes[16..32], true);
            var horizon = BinaryPrimitives.ReadInt64LittleEndian(bytes[96..104]);
            Require(generation != Guid.Empty && horizon > now);
            return new(target, request, generation, false, Binary.Hex(bytes[32..96].ToArray()))
                {
                    ValidBeforeUtcMs = horizon,
#if UDDL_WIN_REGISTERED_WAL
                    WalObjects = Binary.Hex(bytes[104..].ToArray())
#endif
                };
        }

#if UDDL_WIN_REGISTERED_WAL
        [SupportedOSPlatform("windows")]
#else
        [SupportedOSPlatform("linux")]
#endif
        internal sealed class PinnedGrant(Helper owner, MutationRoutedProjectionRead grant, string fence,
#if UDDL_WIN_REGISTERED_WAL
            ProjectionStagingWriter.WindowsSet image, Stream channel)
#else
            WalReaderFiles image, Stream channel)
#endif
        {
            private int retired;
            private int closeBound;

            internal McpFenceClose BindClose(long connection, McpModulePins loaded)
            {
                Require(Interlocked.Exchange(ref closeBound, 1) == 0 && Current(loaded));
                return new McpFenceClose(connection, grant);
            }
#if UDDL_WIN_REGISTERED_WAL
            internal static string Fence(MutationDatabaseTarget t) => ProjectionPhysicalStorage.PhysicalFileIdentity(
                Path.Combine(t.InstanceRoot, ProjectionReadFence.Leaf));
            internal static ProjectionStagingWriter.WindowsSet Files(MutationDatabaseTarget t) =>
                ProjectionStagingWriter.WindowsSet.Observe(RegisteredOpenImage.ForTarget(t).Proposed());

#else
            // This embedded child runs as the existing service. Observe metadata
            // only: opening and closing SQLite files here can drop POSIX locks.
            internal static string Fence(MutationDatabaseTarget t) => WalReaderFiles.Fence(
                Path.Combine(t.InstanceRoot, ProjectionReadFence.Leaf), LinuxMutationEndpoint.Installed().ServiceUid);
            internal static WalReaderFiles Files(MutationDatabaseTarget t) =>
                WalReaderFiles.Observe(RegisteredOpenImage.ForTarget(t).Proposed().Main, LinuxMutationEndpoint.Installed().ServiceUid);
#endif
            internal bool Current(McpModulePins loaded)
            {
                if (Volatile.Read(ref retired) != 0) return false;
                bool valid = false;
                try
                {
                    valid = loaded == owner.measured && !owner.stop.IsCancellationRequested &&
#if UDDL_WIN_REGISTERED_WAL
                        grant.WalObjects == image.Objects &&
#endif
                        fence == Fence(grant.Target) &&
                        image == Files(grant.Target) && grant.ValidBeforeUtcMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() &&
#if UDDL_WIN_REGISTERED_WAL
                        ProjectionReadiness.Observe(channel is McpDuplex pair ? pair.Input : channel) == ProjectionReadiness.State.Ready &&
#else
                        ProjectionReadiness.Observe(channel) == ProjectionReadiness.State.Ready &&
#endif
                        Volatile.Read(ref owner.state) == 1;
                    return valid;
                }
                finally { if (!valid) Interlocked.Exchange(ref retired, 1); }
            }

            internal MutationRoutedProjectionRead? Snapshot(McpModulePins loaded) => Current(loaded) ? grant : null;
        }
#endif
        public void Dispose()
        {
            Interlocked.Exchange(ref state, 2);
            proofs.Dispose();
        }
    }
}
