using Op = UserDimensions.Ledger.MutationCallOperation;
using Dispatch = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundDispatch;

namespace UserDimensions.Ledger;

// Private helper side of one owner-issued pair. The signing identity is
// borrowed. The dedicated transport must supply the original channel and
// independently measured pins. Connection IDs alone do not prove provenance.
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
internal sealed class McpHelperProofs : IDisposable
{
    private readonly object gate = new();
    private readonly MutationDatabaseTarget original;
    private readonly McpBindingPair pair;
    private readonly McpModulePins pins;
    private readonly CancellationToken stop;
    private SigningIdentity? signer;
    private MutationDatabaseChallenge? bound;
    private Guid firstConnection;
    private enum Phase { Identity, IdentityCanonical, Projection, ProjectionCanonical, Closed }
    private Phase phase;

    private McpHelperProofs(SigningIdentity identity, MutationDatabaseTarget target,
        McpBindingPair expected, McpModulePins loaded, CancellationToken token)
    {
        signer = identity;
        original = target;
        pair = expected;
        pins = loaded;
        stop = token;
    }

    internal static McpHelperProofs? Create(ReadOnlySpan<byte> frame, McpModulePins loaded,
        SigningIdentity identity, MutationDatabaseTarget target, CancellationToken stop) =>
        !stop.IsCancellationRequested && Dispatch.Decode(frame, loaded, target) is { } expected
            ? new(identity, target, expected, loaded, stop) : null;

    // Each step consumes the previous state even when signing or validation fails.
    internal MutationDatabaseProof? Sign(MutationDatabaseChallenge? challenge, McpModulePins loaded)
    {
        lock (gate)
        {
            var current = phase;
            var key = signer;
            var prior = bound;
            Close();
            if (key == null || pins != loaded || stop.IsCancellationRequested ||
                challenge is not { Call: { Diagnostic: null, Target: { DatabasePath: not null, InstanceRoot: not null } }, Nonce: { Length: 64 } } ||
                !challenge.Nonce.All(char.IsAsciiHexDigitLower)) return null;

            var op = current is Phase.Identity or Phase.IdentityCanonical ? Op.Identity : Op.AcquireProjectionRead;
            try
            {
                if (current is Phase.Identity or Phase.Projection)
                {
                    if (challenge.Connection == firstConnection) return null;
                    var proof = new McpBoundSigner(key, original, pair).Sign(challenge, op);
                    if (stop.IsCancellationRequested) return null;
                    if (op == Op.Identity) firstConnection = challenge.Connection;
                    bound = challenge;
                    signer = key;
                    phase = op == Op.Identity ? Phase.IdentityCanonical : Phase.ProjectionCanonical;
                    return proof;
                }
                if (prior == null || challenge.Connection != prior.Connection ||
                    challenge.Id == prior.Id || challenge.Nonce == prior.Nonce) return null;
                var intended = op == Op.Identity
                    ? MutationCallBinding.Create(original, op, pair.Identity)
                    : MutationCallBinding.Create(original, op, pair.Projection, position: MutationCallBinding.SubscribePinned);
                var canonical = new MutationDatabaseProofSigner(key, original).Sign(challenge, intended);
                if (stop.IsCancellationRequested) return null;
                if (op == Op.Identity)
                {
                    signer = key;
                    phase = Phase.Projection;
                }
                return canonical;
            }
            catch (LedgerException) { return null; }
        }
    }

    private void Close()
    {
        phase = Phase.Closed;
        signer = null;
        bound = null;
    }

    public void Dispose() { lock (gate) Close(); }
}
