using Op = UserDimensions.Ledger.MutationCallOperation;

namespace UserDimensions.Ledger;

internal sealed partial class MutationHost
{
    internal sealed partial class McpReadExpectation
    {
        internal sealed partial class BoundOpen
        {
            // One private exchange. Never expose a consumed canonical call or
            // route an embedded Identity through Resolve or AuthorizeFirstSetup.
            internal sealed partial class ServiceGate : IDisposable
            {
                private readonly BoundOpen open;
                private readonly BoundDispatch dispatch;
                private readonly McpModulePins pins;
                private readonly object gate = new();
                private enum Phase { Initial, First, Bound, Canonical, Dispatching, Retained, IdentityResult, Second, ProjectionResult, Closed }
                private Phase phase;
                private bool packaged;
                private Op operation;
                private MutationAuthenticatedCall? pending;

                private ServiceGate(BoundOpen exchange, McpModulePins expected)
                {
                    open = exchange;
                    pins = expected;
                    dispatch = new(exchange, expected);
                }

                internal static ServiceGate? Create(MutationHost host, McpObservationLease lease,
                    McpObservationKey key, McpModulePins expected, CancellationToken stop) =>
                    expected is { Valid: true } && Begin(host, lease, key, stop) is { } exchange
                        ? new(exchange, expected) : null;

                internal byte[]? Bootstrap(McpModulePins loaded)
                {
                    lock (gate)
                    {
                        if (phase != Phase.Initial || dispatch.Bootstrap(loaded) is not { } frame)
                            return Reject<byte[]>();
                        phase = Phase.First;
                        return frame;
                    }
                }

                internal MutationDatabaseChallenge? Challenge(ReadOnlySpan<byte> frame, McpModulePins loaded,
                    MutationDatabaseTarget target, Op requested)
                {
                    lock (gate)
                    {
                        if (phase is not (Phase.First or Phase.Second) ||
                            dispatch.Challenge(frame, loaded, target, requested) is not { } challenge)
                            return Reject<MutationDatabaseChallenge>();
                        operation = requested;
                        phase = Phase.Bound;
                        return challenge;
                    }
                }

                private MutationAuthenticatedCall.Challenges Connection =>
                    operation == Op.Identity ? open.identity : open.projection;

                private MutationCallBinding Intended() => operation == Op.Identity
                    ? MutationCallBinding.Create(open.OriginalTarget, Op.Identity, open.Pair.Identity)
                    : MutationCallBinding.Create(open.OriginalTarget, Op.AcquireProjectionRead,
                        open.Pair.Projection, position: MutationCallBinding.SubscribePinned);

                // RequireCall reconstructs the ordinary typed digest. Obtain its
                // own signature on this same connection, never rewrite a proof.
                internal MutationDatabaseChallenge? Canonical(MutationDatabaseProof proof, McpModulePins loaded)
                {
                    lock (gate)
                    {
                        if (phase != Phase.Bound || loaded != pins || !dispatch.Verify(operation, proof))
                            return Reject<MutationDatabaseChallenge>();
                        phase = Phase.Closed;
                        var challenge = Connection.Issue(Intended());
                        phase = Phase.Canonical;
                        return challenge;
                    }
                }

                // Called under host.gate. Registration equality by value cannot
                // admit an equal-looking replacement. No worker acquisition.
                private bool Selected()
                {
                    var owner = open.owner;
                    return owner.Current() &&
                        owner.host.contexts.TryGetValue(owner.original.Target.DatabasePath, out var context) &&
                        ReferenceEquals(context.Registration, owner.original);
                }

                internal bool Accept(MutationDatabaseProof? proof, McpModulePins loaded)
                {
                    lock (gate) return packaged ? Close() : Consume(proof, loaded);
                }

                private bool Consume(MutationDatabaseProof? proof, McpModulePins loaded)
                {
                    lock (gate)
                    {
                        if (phase != Phase.Canonical || proof == null || loaded != pins) return Close();
                        phase = Phase.Closed;
                        try { pending = Connection.Consume(Intended(), proof); }
                        catch (LedgerException) { return Close(); }
                        lock (open.owner.host.gate)
                        {
                            if (!Selected() || (operation == Op.Identity && !open.owner.MatchIdentity(pending)))
                                return Close();
                            phase = operation == Op.Identity ? Phase.IdentityResult : Phase.ProjectionResult;
                            return true;
                        }
                    }
                }

                // Owner-side response seams only. These do not submit work,
                // authorize SQL or assert that the returned image is installed.
                internal bool IdentityResult(MutationRoutedRegistration? result, McpModulePins loaded)
                {
                    lock (gate)
                    {
                        if (phase != Phase.IdentityResult || loaded != pins ||
                            !dispatch.ConfirmIdentity(pending!.Binding.Request, result)) return Close();
                        pending = null;
                        phase = Phase.Second;
                        return true;
                    }
                }

                internal bool ProjectionResult(MutationRoutedProjectionRead? result, long now, McpModulePins loaded)
                {
                    lock (gate)
                    {
                        if (phase != Phase.ProjectionResult || result is not { Target: not null } ||
                            !dispatch.StillMatched(loaded) || !open.owner.MatchProjection(pending!, result, now))
                            return Close();
                        Close();
                        return true;
                    }
                }

                private T? Reject<T>() where T : class { Close(); return null; }

                private bool Close()
                {
                    phase = Phase.Closed;
                    pending = null;
                    dispatch.Dispose();
                    return false;
                }

                public void Dispose() { lock (gate) Close(); }
            }
        }
    }
}
