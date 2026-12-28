using UserDimensions.Ledger;
using Dispatch = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundDispatch;
using Op = UserDimensions.Ledger.MutationCallOperation;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void BootstrapChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, MutationDatabaseTarget foreign)
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS bootstrap " + label);
        }

        const Op first = Op.Identity, second = Op.AcquireProjectionRead;
        var pins = new McpModulePins(new('a', 64), new('b', 64), new('c', 64));
        var ordinary = pins with { Bridge = new string('d', 64) };
        Dispatch New(CancellationToken token = default) => Dispatch.Create(host, lease, key, pins, token)!;
        using var good = New();
        var frame = good.Bootstrap(pins)!;
        var pair = Dispatch.Decode(frame, pins, target)!;
        Check(pair.Key == key && frame.Length == 224 && Dispatch.Decode(frame, ordinary, target) == null &&
            Dispatch.Decode(frame, pins, foreign) == null, "exact frame and local target");
        var signer = new McpBoundSigner(identity, target, pair);
        var one = good.Challenge(frame, pins, target, first)!;
        Check(good.Verify(first, signer.Sign(one, first)) &&
            good.ConfirmIdentity(pair.Identity, DecodedIdentity(target)),
            "verified identity");
        var two = good.Challenge(frame, pins, target, second)!;
        Check(one.Connection != two.Connection && good.Verify(second, signer.Sign(two, second)) &&
            good.StillMatched(pins), "distinct bound projection connection");
        Check(!good.StillMatched(ordinary) && !good.StillMatched(pins), "late bridge change terminal");

        foreach (var changed in new[] { ordinary, pins with { Reader = ordinary.Bridge },
            pins with { Helper = ordinary.Bridge }, new(pins.Reader, pins.Helper, pins.Bridge) })
        {
            using var refused = New();
            Check(refused.Bootstrap(changed) == null && refused.Bootstrap(pins) == null, "module mismatch terminal");
        }
        using var neighbor = New();
        var local = neighbor.Bootstrap(pins)!;
        var expected = Dispatch.Decode(local, pins, target)!;
        var initial = neighbor.Challenge(local, pins, target, first)!;
        var signed = new McpBoundSigner(identity, target, expected).Sign(initial, first);
        var exact = DecodedIdentity(target);
        Check(neighbor.Verify(first, signed) &&
            !neighbor.ConfirmIdentity(expected.Identity, exact with { Registration = DecodedIdentity(foreign).Registration }) &&
            !neighbor.ConfirmIdentity(expected.Identity, exact) &&
            neighbor.Challenge(local, pins, target, second) == null && !neighbor.StillMatched(pins),
            "neighbor registration rejected permanently");

        using var missing = New();
        Check(missing.Challenge(frame, pins, target, first) == null && missing.Bootstrap(pins) == null, "unarmed");
        using var replay = New();
        Check(replay.Bootstrap(pins) != null && replay.Challenge(frame, pins, target, first) == null,
            "different request on same registration");
        using var wrong = New();
        Check(wrong.Challenge(wrong.Bootstrap(pins)!, pins, foreign, first) == null, "foreign location");
        using var duplicate = New();
        var valid = duplicate.Bootstrap(pins)!;
        Check(duplicate.Bootstrap(pins) == null && duplicate.Challenge(valid, pins, target, first) == null,
            "duplicate bootstrap");
        using var stop = new CancellationTokenSource();
        using var cancelled = New(stop.Token);
        var request = cancelled.Bootstrap(pins)!;
        stop.Cancel();
        Check(cancelled.Challenge(request, pins, target, first) == null, "cancelled before challenge");

        foreach (int index in Enumerable.Range(-2, Dispatch.FrameSize + 2))
        {
            using var item = New();
            var original = item.Bootstrap(pins)!;
            byte[] changed = index switch { -2 => [.. original, 0], -1 => original[..^1], _ => original.ToArray() };
            if (index >= 0) changed[index] ^= 1;
            if (item.Challenge(changed, pins, target, first) != null ||
                item.Challenge(original, pins, target, first) != null)
                throw new InvalidOperationException($"accepted altered frame {index}");
        }
        Check(host.RegisteredContextCount == 2, "224 single-byte changes, trailing and truncated rejected without enrollment");
    }
}
