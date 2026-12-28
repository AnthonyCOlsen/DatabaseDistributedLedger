using UserDimensions.Ledger;
using Exchange = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen;
using Op = UserDimensions.Ledger.MutationCallOperation;

internal static partial class Tests
{
    private static MutationRoutedRegistration DecodedIdentity(MutationDatabaseTarget target)
    {
        MutationRoutedRegistration result = new(target, new(target.InstanceId, "UDDL-DATABASE-KEY-v1",
            MutationCallBinding.TargetDigest(target), 1), false);
        return MutationPipeResults.Registration(System.Text.Json.JsonSerializer.SerializeToElement(result), target);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static Exchange BoundProofChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, MutationDatabaseTarget foreign)
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS bound " + label);
        }
        const Op first = Op.Identity, second = Op.AcquireProjectionRead;
        Exchange Begin(CancellationToken stop = default) => Exchange.Begin(host, lease, key, stop)!;
        MutationDatabaseChallenge Ask(Exchange q, Op op) => q.Challenge(q.Pair, target, op)!;
        MutationDatabaseProof Sign(Exchange q, MutationDatabaseChallenge c, Op op) =>
            new McpBoundSigner(identity, target, q.Pair).Sign(c, op);
        var result = DecodedIdentity(target);
        Guid Identify(Exchange q)
        {
            var c = Ask(q, first);
            if (!q.Verify(first, Sign(q, c, first))) throw new InvalidOperationException();
            return c.Connection;
        }
        void Confirm(Exchange q)
        {
            if (!q.ConfirmIdentity(q.Pair.Identity, result)) throw new InvalidOperationException();
        }
        using var good = Begin();
        var feed = Identify(good);
        Confirm(good);
        var read = Ask(good, second);
        var proof = Sign(good, read, second);
        Check(feed != read.Connection && good.Verify(second, proof) && good.StillMatched(), "two independent connections");
        Check(!good.Verify(second, proof) && !good.StillMatched(), "replay terminal");

        var valid = result.Registration;
        foreach (var (label, registration) in new (string, MutationRegistration)[]
        {
            ("neighbor digest", DecodedIdentity(foreign).Registration),
            ("support-root digest", valid with { ImageHash = MutationCallBinding.TargetDigest(
                target with { InstanceRoot = foreign.InstanceRoot }) }),
            ("other instance", valid with { Application = Guid.NewGuid() }),
            ("wrong domain", valid with { Principal = "synthetic" }),
            ("zero epoch", valid with { Epoch = 0 }),
            ("overflow epoch", valid with { Epoch = ulong.MaxValue }),
            ("placeholder", new(Guid.NewGuid(), "synthetic", new string('a', 128), 1)),
            ("malformed digest", valid with { ImageHash = new string('g', 64) })
        })
        {
            using var item = Begin();
            Identify(item);
            var bad = result with { Registration = registration };
            bool decoded = false;
            try
            {
                _ = MutationPipeResults.Registration(System.Text.Json.JsonSerializer.SerializeToElement(bad), target);
                decoded = true;
            }
            catch (LedgerException) { }
            Check(!decoded && !item.ConfirmIdentity(item.Pair.Identity, bad) &&
                !item.ConfirmIdentity(item.Pair.Identity, result) && Ask(item, second) == null &&
                !item.StillMatched(), label + " terminal");
        }
        using var retired = Begin();
        Identify(retired);
        retired.Dispose();
        Check(!retired.ConfirmIdentity(retired.Pair.Identity, result) && Ask(retired, second) == null,
            "disposed before identity completion");

        using var location = Begin();
        Check(location.Challenge(location.Pair, foreign, first) == null && Ask(location, first) == null, "same ledger other path");
        using var missing = Begin();
        Check(missing.Challenge(null!, target, first) == null && Ask(missing, first) == null, "absent pair");
        using var early = Begin();
        Check(Ask(early, second) == null && Ask(early, first) == null, "projection before identity");
        using var route = Begin();
        Check(Ask(route, Op.Route) == null && Ask(route, first) == null, "unrelated operation");
        using var noResult = Begin();
        Identify(noResult);
        Check(Ask(noResult, second) == null && !noResult.ConfirmIdentity(noResult.Pair.Identity, result), "no identity result");
        using var badResult = Begin();
        Identify(badResult);
        Check(!badResult.ConfirmIdentity(badResult.Pair.Identity, result with { Target = foreign }) &&
            Ask(badResult, second) == null, "different identity result");
        using var wrongId = Begin();
        Identify(wrongId);
        Check(!wrongId.ConfirmIdentity(good.Pair.Identity, result), "wrong result correlation");
        using var left = Begin();
        using var right = Begin();
        Identify(left);
        Identify(right);
        Confirm(left);
        Confirm(right);
        var l = Ask(left, second);
        var r = Ask(right, second);
        Check(!left.Verify(second, Sign(right, r, second)) && !left.Verify(second, Sign(left, l, second)),
            "another owner request cannot satisfy or revive");
        using var mixed = Begin();
        var issued = Ask(mixed, first);
        var otherPair = mixed.Pair with { Projection = right.Pair.Projection };
        try
        {
            _ = new McpBoundSigner(identity, target, otherPair).Sign(issued, first);
            throw new InvalidOperationException("mixed pair signed");
        }
        catch (LedgerException e) when (e.Code == "DATABASE_PROOF_MISMATCH") { }
        var altered = issued with { Call = otherPair.Bind(target, first) };
        var forged = new McpBoundSigner(identity, target, otherPair).Sign(altered, first);
        Check(!mixed.Verify(first, forged) && !mixed.Verify(first, Sign(mixed, issued, first)),
            "other half of pair covered by signature");
        using var ordinary = Begin();
        var challenge = Ask(ordinary, first);
        var plain = MutationCallBinding.Create(target, first, ordinary.Pair.Identity);
        var plainProof = new MutationDatabaseProofSigner(identity, target).Sign(challenge with { Call = plain }, plain);
        Check(!ordinary.Verify(first, plainProof), "ordinary signature refused");
        using var cancel = new CancellationTokenSource();
        using var interrupted = Begin(cancel.Token);
        Identify(interrupted);
        Confirm(interrupted);
        var waiting = Sign(interrupted, Ask(interrupted, second), second);
        cancel.Cancel();
        Check(!interrupted.Verify(second, waiting), "cancellation at projection");
        using var stopped = Begin();
        var late = Sign(stopped, Ask(stopped, first), first);
        stopped.Dispose();
        Check(!stopped.Verify(first, late), "disposed before identity proof");
        var retained = Begin();
        Identify(retained);
        Confirm(retained);
        Check(retained.Verify(second, Sign(retained, Ask(retained, second), second)) && retained.StillMatched(),
            "pair live before lease retirement");
        Check(host.RegisteredContextCount == 2, "catalog unchanged");
        return retained;
    }
}
