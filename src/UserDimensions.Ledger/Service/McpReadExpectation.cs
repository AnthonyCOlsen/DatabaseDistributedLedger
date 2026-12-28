namespace UserDimensions.Ledger;

internal sealed partial class MutationHost
{
    // Owner-side continuity predicate only. No enrollment, path lookup, SQL permission
    // or replacement for native fence, image, grant and admission checks.
    internal sealed partial class McpReadExpectation
    {
        private readonly MutationHost host;
        private readonly McpObservationLease lease;
        private readonly McpObservationKey key;
        private readonly MutationDatabaseRegistration original;
        private readonly CancellationToken stop;
        private enum Stage { Identity, Projection, Execution, Terminal }
        private Stage stage;
        private MutationRoutedProjectionRead? pinned;

        internal Guid IdentityRequest { get; } = Guid.NewGuid();
        internal Guid ProjectionRequest { get; } = Guid.NewGuid();

        private McpReadExpectation(MutationHost owner, McpObservationLease reader,
            McpObservationKey selected, MutationDatabaseRegistration registration, CancellationToken cancellation)
        {
            host = owner;
            lease = reader;
            key = selected;
            original = registration;
            stop = cancellation;
        }

        internal static McpReadExpectation? Capture(MutationHost host, McpObservationLease lease,
            McpObservationKey key, CancellationToken stop)
        {
            lock (host.gate)
            {
                if (host.stopped || stop.IsCancellationRequested || host.mcp != lease ||
                    !lease.IsMember(key) || host.observations is not { } publisher) return null;
                MutationDatabaseRegistration? selected = null;
                foreach (var context in host.contexts.Values)
                {
                    if (publisher.SelectionFor(context.Registration) != key.Registration) continue;
                    if (selected != null) return null;
                    selected = context.Registration;
                }
                return selected == null ? null : new(host, lease, key, selected, stop);
            }
        }

        private bool Current() => !host.stopped && host.mcp == lease &&
            host.observations?.SelectionFor(original) == key.Registration &&
            lease.IsMember(key) && !stop.IsCancellationRequested;

        // Called with already consumed authenticated proofs. A failed step is final.
        internal bool MatchIdentity(MutationAuthenticatedCall call)
        {
            lock (host.gate)
            {
                bool match = stage == Stage.Identity && call.Binding.Operation == MutationCallOperation.Identity &&
                    call.Binding.Request == IdentityRequest && MutationCallBinding.SameTarget(original.Target, call.Binding.Target) && Current();
                stage = match ? Stage.Projection : Stage.Terminal;
                return match;
            }
        }

        internal bool MatchProjection(MutationAuthenticatedCall call, MutationRoutedProjectionRead grant, long nowUtcMs)
        {
            var expected = MutationCallBinding.Create(original.Target, MutationCallOperation.AcquireProjectionRead,
                ProjectionRequest, position: MutationCallBinding.SubscribePinned);
            lock (host.gate)
            {
                bool match = stage == Stage.Projection &&
                    expected.Matches(call.Binding) && grant.Correlation == ProjectionRequest &&
                    MutationCallBinding.SameTarget(original.Target, grant.Target) &&
                    !grant.Released && grant.Generation != Guid.Empty &&
                    grant.ImageHash is { Length: 128 } hash && hash.All(char.IsAsciiHexDigitLower) &&
                    grant.ValidBeforeUtcMs > nowUtcMs && Current();
                pinned = match ? grant : null;
                stage = match ? Stage.Execution : Stage.Terminal;
                return match;
            }
        }

        // Require the same retained grant object. No reacquisition or refresh here.
        internal bool DuringExecution(MutationRoutedProjectionRead retained, long nowUtcMs)
        {
            lock (host.gate)
            {
                if (stage == Stage.Execution && ReferenceEquals(pinned, retained) &&
                    retained.ValidBeforeUtcMs > nowUtcMs && Current()) return true;
                stage = Stage.Terminal;
                return false;
            }
        }

        internal bool TryCommitDelivery(MutationRoutedProjectionRead retained, long nowUtcMs)
        {
            lock (host.gate)
            {
                bool match = DuringExecution(retained, nowUtcMs);
                stage = Stage.Terminal;
                return match;
            }
        }
    }
}
