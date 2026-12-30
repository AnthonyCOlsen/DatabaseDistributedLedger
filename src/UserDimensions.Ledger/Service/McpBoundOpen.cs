using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private typed prerequisite only. Never encode as an ordinary pipe request.
// Both independent connections must sign the entire owner-issued pair.
internal sealed record McpBindingPair(McpObservationKey Key, Guid Identity, Guid Projection)
{
    internal MutationCallBinding Bind(MutationDatabaseTarget target, MutationCallOperation operation)
    {
        var selection = Key.Registration;
        Errors.Require(selection.HostRun != Guid.Empty && selection.Feed != Guid.Empty &&
            selection.Ordinal > 0 && Key.Activation != Guid.Empty && Identity != Guid.Empty &&
            Projection != Guid.Empty && Identity != Projection &&
            operation is MutationCallOperation.Identity or MutationCallOperation.AcquireProjectionRead,
            "SERVICE_BINDING_MISMATCH", 4, "Invalid embedded read binding.");
        var call = operation == MutationCallOperation.Identity
            ? MutationCallBinding.Create(target, operation, Identity)
            : MutationCallBinding.Create(target, operation, Projection, position: MutationCallBinding.SubscribePinned);
        Errors.Require(MutationCallBinding.SameTarget(call.Target, target),
            "SERVICE_BINDING_MISMATCH", 4, "Expected original target spelling.");
        using var bytes = new MemoryStream();
        using var writer = new BinaryWriter(bytes, Binary.Utf8, true);
        writer.Write("UDDL-EMBEDDED-MCP-OPEN-v1"u8);
        writer.Write(Binary.GuidBytes(selection.HostRun));
        writer.Write(Binary.GuidBytes(selection.Feed));
        writer.Write(selection.Ordinal);
        writer.Write(Binary.GuidBytes(Key.Activation));
        writer.Write(Binary.GuidBytes(Identity));
        writer.Write(Binary.GuidBytes(Projection));
        writer.Write(StrictJson.Hex(call.ContentHash, 32));
        return call with { ContentHash = Binary.Hex(SHA256.HashData(bytes.ToArray())) };
    }
}

// Reconstruct from the intended request, never from a peer-provided digest.
internal sealed class McpBoundSigner(SigningIdentity identity, MutationDatabaseTarget original, McpBindingPair expected)
{
    internal MutationDatabaseProof Sign(MutationDatabaseChallenge challenge, MutationCallOperation phase)
    {
        var intended = expected.Bind(original, phase);
        Errors.Require(identity.InstanceId == original.InstanceId && Binary.Hex(identity.PublicKey) == original.Signer &&
            intended.Matches(challenge.Call) && challenge.Call.Diagnostic is null,
            "DATABASE_PROOF_MISMATCH", 4, "Challenge differs from the expected embedded read.");
        return new(challenge.Id, Binary.Hex(identity.Sign((challenge with { Call = intended }).Message())));
    }
}

internal sealed partial class MutationHost
{
    internal sealed partial class McpReadExpectation
    {
        // One per query. Own both connection challenge sets. No authenticated call
        // escapes into ordinary Resolve, enrollment or mutation handling.
        internal sealed partial class BoundOpen : IDisposable
        {
            private enum Phase { Identity, IdentityProof, IdentityResult, Projection, ProjectionProof, Matched, Closed }
            private readonly object sync = new();
            private readonly MutationAuthenticatedCall.Challenges identity = new();
            private readonly MutationAuthenticatedCall.Challenges projection = new();
            private readonly McpReadExpectation owner;
            private Phase phase;

            internal McpBindingPair Pair { get; }
            internal MutationDatabaseTarget OriginalTarget => owner.original.Target;
            internal bool CurrentOwner => Live();

            private BoundOpen(McpReadExpectation expectation)
            {
                owner = expectation;
                Pair = new(owner.key, owner.IdentityRequest, owner.ProjectionRequest);
            }

            internal static BoundOpen? Begin(MutationHost host, McpObservationLease lease, McpObservationKey key,
                CancellationToken stop) => Capture(host, lease, key, stop) is { } captured ? new(captured) : null;

            private bool Live()
            {
                lock (owner.host.gate) return owner.Current();
            }

            internal MutationDatabaseChallenge? Challenge(McpBindingPair pair, MutationDatabaseTarget target,
                MutationCallOperation operation)
            {
                lock (sync)
                {
                    bool first = phase == Phase.Identity && operation == MutationCallOperation.Identity;
                    bool second = phase == Phase.Projection && operation == MutationCallOperation.AcquireProjectionRead;
                    phase = Phase.Closed;
                    if ((!first && !second) || pair != Pair ||
                        !MutationCallBinding.SameTarget(owner.original.Target, target) || !Live()) return null;
                    var challenge = (first ? identity : projection).Issue(Pair.Bind(owner.original.Target, operation));
                    phase = first ? Phase.IdentityProof : Phase.ProjectionProof;
                    return challenge;
                }
            }

            // Consume before any service operation. Success is only a continuity
            // check, never permission to enroll a target or execute a query.
            internal bool Verify(MutationCallOperation operation, MutationDatabaseProof proof)
            {
                lock (sync)
                {
                    bool first = phase == Phase.IdentityProof && operation == MutationCallOperation.Identity;
                    bool second = phase == Phase.ProjectionProof && operation == MutationCallOperation.AcquireProjectionRead;
                    phase = Phase.Closed;
                    if (!first && !second) return false;
                    var expected = Pair.Bind(owner.original.Target, operation);
                    try { _ = (first ? identity : projection).Consume(expected, proof); }
                    catch (LedgerException) { return false; }
                    if (!Live()) return false;
                    phase = first ? Phase.IdentityResult : Phase.Matched;
                    return true;
                }
            }

            // Only the owner may supply the result from this invocation.
            internal bool ConfirmIdentity(Guid request, MutationRoutedRegistration? result)
            {
                lock (sync)
                {
                    var target = owner.original.Target;
                    // Match the existing MutationPipeResults.Registration contract,
                    // including its positive signed-64-bit wire epoch.
                    bool ok = phase == Phase.IdentityResult && request == Pair.Identity &&
                        result is { Target: { } observed, Registration: { } registration } &&
                        MutationCallBinding.SameTarget(target, observed) &&
                        registration.Application == target.InstanceId &&
                        registration.Principal == "UDDL-DATABASE-KEY-v1" &&
                        registration.ImageHash == MutationCallBinding.TargetDigest(target) &&
                        registration.Epoch is > 0 and <= long.MaxValue && Live();
                    phase = ok ? Phase.Projection : Phase.Closed;
                    return ok;
                }
            }

            internal bool StillMatched()
            {
                lock (sync)
                {
                    if (phase == Phase.Matched && Live()) return true;
                    phase = Phase.Closed;
                    return false;
                }
            }

            public void Dispose()
            {
                lock (sync)
                {
                    phase = Phase.Closed;
                    identity.Dispose();
                    projection.Dispose();
                }
            }
        }
    }
}
