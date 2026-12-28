namespace UserDimensions.Ledger;

internal sealed partial class MutationHost
{
    internal sealed partial class McpReadExpectation
    {
        internal sealed partial class BoundOpen
        {
            internal sealed partial class ServiceGate
            {
                private PinnedRead? retained;

                // Transport supplies the helper's exact selected target and obtains
                // signatures on the original two channels. No signing key crosses
                // this boundary. The launcher must supervise cancellation and exit.
                internal static async Task<PinnedRead?> AdmitAsync(MutationHost host, McpObservationLease lease,
                    McpObservationKey key, string trustedHelper, McpModulePins measured,
                    MutationDatabaseTarget selected, Stream readiness, CancellationToken stop,
                    Func<ReadOnlyMemory<byte>, MutationDatabaseChallenge, CancellationToken,
                        ValueTask<MutationDatabaseProof?>> exchange)
                {
                    ServiceGate? owner = null;
                    bool transferred = false;
                    PinnedRead? accepted = null;
                    try
                    {
                        owner = CreatePackaged(host, lease, key, trustedHelper, measured, stop);
                        if (owner?.Bootstrap(measured) is not { } frame) return null;

                        async Task<MutationDatabaseProof?> Respond(MutationCallOperation op)
                        {
                            if (owner.Challenge(frame, measured, selected, op) is not { } first ||
                                await exchange(frame, first, stop).ConfigureAwait(false) is not { } proof ||
                                owner.Canonical(proof, measured) is not { } canonical || stop.IsCancellationRequested)
                                return null;
                            return await exchange(frame, canonical, stop).ConfigureAwait(false);
                        }

                        var identity = await Respond(MutationCallOperation.Identity).ConfigureAwait(false);
                        if (identity == null ||
                            await owner.DispatchIdentityAsync(identity, measured).ConfigureAwait(false) is not
                                { ProjectionFileMissing: false }) return null;
                        var projection = await Respond(MutationCallOperation.AcquireProjectionRead).ConfigureAwait(false);
                        if (projection == null) return null;
                        transferred = true;
                        accepted = await owner.DispatchProjectionAsync(projection, measured, readiness)
                            .ConfigureAwait(false);
                        return accepted;
                    }
                    finally
                    {
                        try { if (accepted == null) owner?.Dispose(); }
                        finally { if (!transferred) CloseEndpoint(readiness); }
                    }
                }

                // The launcher owns a dedicated readiness channel per query. It
                // must already hold the physical fence. Never use the SQL stream.
                // This method takes ownership of the readiness endpoint on entry.
                private async Task<PinnedRead?> DispatchProjectionAsync(MutationDatabaseProof? canonical,
                    McpModulePins loaded, Stream readiness)
                {
                    var subscription = new ProjectionReadiness.Subscription(readiness);
                    var context = new ProjectionApplicationContext();
                    PinnedRead? result = null;
                    try
                    {
                        lock (gate)
                        {
                            if (!packaged || phase != Phase.Canonical ||
                                operation != MutationCallOperation.AcquireProjectionRead)
                                return Reject<PinnedRead>();
                        }

                        result = await QueueAsync<MutationRoutedProjectionRead, PinnedRead>(
                            MutationCallOperation.AcquireProjectionRead, canonical, loaded,
                            (service, call) => service.ProjectionRead(call, MutationCallOperation.AcquireProjectionRead,
                                open.Pair.Projection, null, MutationCallBinding.SubscribePinned, context, subscription),
                            reply =>
                            {
                                if (!dispatch.StillMatched(loaded) || !open.owner.MatchProjection(pending!, reply,
                                        DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))
                                    return Reject<PinnedRead>();
                                pending = null;
                                phase = Phase.Retained;
                                return retained = new PinnedRead(this, reply, subscription, context, readiness);
                            }).ConfigureAwait(false);
                        if (result == null) return null;
                        bool live = false;
                        try { return (live = result.Current(loaded)) ? result : null; }
                        finally { if (!live) result.Dispose(); }
                    }
                    finally
                    {
                        if (result == null) Release(subscription, context, readiness);
                    }
                }

                private static void CloseEndpoint(Stream stream)
                {
                    try { stream.Dispose(); }
                    catch (Exception error) { throw new McpCleanupFailure(error); }
                }

                private static void Release(ProjectionReadiness.Subscription subscription,
                    ProjectionApplicationContext context, Stream readiness)
                {
                    try
                    {
                        try { context.Disconnect(); }
                        finally
                        {
                            try { subscription.Dispose(); }
                            finally { readiness.Dispose(); }
                        }
                    }
                    catch (Exception error) { throw new McpCleanupFailure(error); }
                }

                internal sealed class PinnedRead(ServiceGate owner, MutationRoutedProjectionRead grant,
                    ProjectionReadiness.Subscription subscription, ProjectionApplicationContext context,
                    Stream readiness) : IDisposable
                {
                    private bool published, executing;
                    private int disposed;
                    internal MutationRoutedProjectionRead Grant => grant;

                    // Call only after successful transfer of the opening reply.
                    internal bool Published(McpModulePins loaded) => Check(loaded, publish: true);
                    internal bool DuringExecution(McpModulePins loaded) => Check(loaded, execute: true);
                    internal bool TryCommitDelivery(McpModulePins loaded) => Check(loaded, deliver: true);
                    internal bool Current(McpModulePins loaded) => Check(loaded);

                    private bool Check(McpModulePins loaded, bool publish = false, bool execute = false,
                        bool deliver = false)
                    {
                        lock (owner.gate)
                        {
                            if (owner.phase != Phase.Retained || !ReferenceEquals(owner.retained, this) ||
                                Volatile.Read(ref disposed) != 0 || !readiness.CanRead || !context.Connected ||
                                (deliver && !executing) || (publish && published) || ((execute || deliver) && !published) ||
                                !owner.dispatch.StillMatched(loaded)) return owner.Close();
                            if (publish)
                            {
                                subscription.Published();
                                published = true;
                            }
                            if (!subscription.Bound || subscription.Closed) return owner.Close();
                            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                            var expected = owner.open.owner;
                            bool accepted = deliver ? expected.TryCommitDelivery(grant, now)
                                                    : expected.DuringExecution(grant, now);
                            if (accepted && execute) executing = true;
                            if (!accepted || deliver) owner.Close();
                            return accepted;
                        }
                    }

                    // Retain even after failed checks until the helper is drained.
                    private Task? drain;
                    internal Task DrainAsync()
                    {
                        lock (owner.gate)
                        {
                            Volatile.Write(ref disposed, 1);
                            return drain ??= Task.Run(() =>
                            {
                                try { owner.Dispose(); }
                                finally { Release(subscription, context, readiness); }
                            });
                        }
                    }

                    public void Dispose() => DrainAsync().GetAwaiter().GetResult();
                }
            }
        }
    }
}
