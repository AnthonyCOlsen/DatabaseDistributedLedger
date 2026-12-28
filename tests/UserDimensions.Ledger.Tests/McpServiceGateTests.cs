using UserDimensions.Ledger;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Dispatch = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundDispatch;
using Op = UserDimensions.Ledger.MutationCallOperation;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static Action ServiceGateChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, MutationDatabaseTarget foreign)
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS service gate " + label);
        }
        var pins = new McpModulePins(new('1', 64), new('2', 64), new('3', 64));
        var other = pins with { Reader = new string('4', 64) };
        Gate New(CancellationToken token = default) => Gate.Create(host, lease, key, pins, token)!;
        var signer = new MutationDatabaseProofSigner(identity, target);
        MutationDatabaseProof Prepare(Gate gate, byte[] frame, Op op)
        {
            var pair = Dispatch.Decode(frame, pins, target)!;
            var first = gate.Challenge(frame, pins, target, op)!;
            var bound = new McpBoundSigner(identity, target, pair).Sign(first, op);
            var next = gate.Canonical(bound, pins)!;
            var intended = op == Op.Identity ? MutationCallBinding.Create(target, op, pair.Identity)
                : MutationCallBinding.Create(target, op, pair.Projection, position: MutationCallBinding.SubscribePinned);
            if (first.Connection != next.Connection || first.Id == next.Id ||
                first.Call.ContentHash == next.Call.ContentHash || !intended.Matches(next.Call))
                throw new InvalidOperationException("same connection, fresh challenge, canonical digest required");
            return signer.Sign(next, intended);
        }

        var exact = DecodedIdentity(target);
        using var good = New();
        var frame = good.Bootstrap(pins)!;
        var pair = Dispatch.Decode(frame, pins, target)!;
        Check(good.Accept(Prepare(good, frame, Op.Identity), pins) && good.IdentityResult(exact, pins),
            "two authenticated identity challenges");
        var grant = new MutationRoutedProjectionRead(target, pair.Projection, Guid.NewGuid(), false,
            new string('a', 128)) { ValidBeforeUtcMs = 200 };
        Check(good.Accept(Prepare(good, frame, Op.AcquireProjectionRead), pins) &&
            good.ProjectionResult(grant, 100, pins) && !good.ProjectionResult(grant, 100, pins),
            "same owner pinned proof and grant once");

        using var wrong = New();
        var w = wrong.Bootstrap(pins)!;
        Check(wrong.Challenge(w, pins, foreign, Op.Identity) == null &&
            wrong.Challenge(w, pins, target, Op.Identity) == null, "foreign target terminal");
        using var skipped = New();
        var s = skipped.Bootstrap(pins)!;
        Check(skipped.Challenge(s, pins, target, Op.AcquireProjectionRead) == null &&
            skipped.Challenge(s, pins, target, Op.Identity) == null, "no skipped identity");
        using var confused = New();
        var c = confused.Bootstrap(pins)!;
        var valid = Prepare(confused, c, Op.Identity);
        using var separate = new MutationAuthenticatedCall.Challenges();
        var intended = MutationCallBinding.Create(target, Op.Identity, Dispatch.Decode(c, pins, target)!.Identity);
        var unrelated = signer.Sign(separate.Issue(intended), intended);
        Check(!confused.Accept(unrelated, pins) && !confused.Accept(valid, pins), "separate exact proof terminal");
        using var duplicate = New();
        var d = Prepare(duplicate, duplicate.Bootstrap(pins)!, Op.Identity);
        Check(duplicate.Accept(d, pins) && !duplicate.Accept(d, pins) &&
            !duplicate.IdentityResult(exact, pins), "duplicate consumes exchange");
        using var changed = New();
        var p = Prepare(changed, changed.Bootstrap(pins)!, Op.Identity);
        Check(!changed.Accept(p, other) && !changed.Accept(p, pins), "module turnover");
        using var stop = new CancellationTokenSource();
        using var cancelled = New(stop.Token);
        var a = Prepare(cancelled, cancelled.Bootstrap(pins)!, Op.Identity);
        stop.Cancel();
        Check(!cancelled.Accept(a, pins) && !cancelled.IdentityResult(exact, pins), "cancel before acceptance");
        using var stale = New();
        var b = stale.Bootstrap(pins)!;
        Check(stale.Accept(Prepare(stale, b, Op.Identity), pins) &&
            !stale.IdentityResult(DecodedIdentity(foreign), pins) && !stale.IdentityResult(exact, pins) &&
            stale.Challenge(b, pins, target, Op.AcquireProjectionRead) == null, "neighbor result no rescue");
        using var confusedGrant = New();
        var g = confusedGrant.Bootstrap(pins)!;
        Check(confusedGrant.Accept(Prepare(confusedGrant, g, Op.Identity), pins) &&
            confusedGrant.IdentityResult(exact, pins) &&
            confusedGrant.Accept(Prepare(confusedGrant, g, Op.AcquireProjectionRead), pins) &&
            !confusedGrant.ProjectionResult(grant, 100, pins) &&
            !confusedGrant.ProjectionResult(grant with { Correlation = Dispatch.Decode(g, pins, target)!.Projection },
                100, pins), "other query grant terminal");
        Check(host.RegisteredContextCount == 2, "original registration count");
        var retiring = New();
        var late = Prepare(retiring, retiring.Bootstrap(pins)!, Op.Identity);
        return () =>
        {
            using (retiring)
                Check(!retiring.Accept(late, pins) && !retiring.IdentityResult(exact, pins),
                    "activation replaced while canonical proof pending");
        };
    }
}
