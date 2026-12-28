using UserDimensions.Ledger;
using Expectation = UserDimensions.Ledger.MutationHost.McpReadExpectation;

internal static partial class Tests
{
    internal static int McpBindingChecks()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        return CheckSupportedBinding();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static int CheckSupportedBinding()
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS " + label);
        }

        using var identity = SigningIdentity.Create();
        MutationDatabaseRegistration Row(string label)
        {
            var dir = Path.GetFullPath(Path.Combine("synthetic-mcp", label));
            return new(new(Path.Combine(dir, "ABC.DLDB"), Path.Combine(dir, "ABC"),
                identity.InstanceId, Binary.Hex(identity.PublicKey), new string('b', 64), new string('c', 128)),
                Path.Combine(dir, "service"), Path.Combine(dir, "checkpoints"));
        }
        var north = Row("North");
        var south = Row("South");
        using var host = new MutationHost([north, south]);
        using var lease = host.TryAttachMcp()!;
        var selections = lease.Capture()!.Registrations;
        var key = new McpObservationKey(lease.Activation, selections[0]);
        Expectation Select(CancellationToken token = default) => Expectation.Capture(host, lease, key, token)!;

        using var challenges = new MutationAuthenticatedCall.Challenges();
        MutationAuthenticatedCall Proof(MutationDatabaseTarget target, Guid request,
            MutationCallOperation operation = MutationCallOperation.Identity, int position = -1, Guid? generation = null)
        {
            var call = MutationCallBinding.Create(target, operation, request, position: position, projectionGeneration: generation);
            var signer = new MutationDatabaseProofSigner(identity, target);
            var proof = signer.Sign(challenges.Issue(call), call, projectionGeneration: generation);
            return challenges.Consume(call, proof);
        }

        // Determine which same-basename row owns this ordinal without assuming enumeration order.
        var probe = Select();
        var isNorth = probe.MatchIdentity(Proof(north.Target, probe.IdentityRequest));
        var target = isNorth ? north.Target : south.Target;
        var foreign = isNorth ? south.Target : north.Target;
        Expectation Open(CancellationToken token = default)
        {
            var item = Select(token);
            if (!item.MatchIdentity(Proof(target, item.IdentityRequest))) throw new InvalidOperationException();
            return item;
        }
        MutationAuthenticatedCall ReadProof(Expectation item, Guid? generation = null) =>
            Proof(target, item.ProjectionRequest, MutationCallOperation.AcquireProjectionRead,
                MutationCallBinding.SubscribePinned, generation);
        MutationRoutedProjectionRead Decode(MutationRoutedProjectionRead grant) =>
            MutationPipeResults.ProjectionRead(System.Text.Json.JsonSerializer.SerializeToElement(grant),
                target, grant.Correlation, null, false, subscribed: true);
        MutationRoutedProjectionRead Grant(Expectation item) =>
            Decode(new(target, item.ProjectionRequest, Guid.NewGuid(), false, new string('a', 128))
            {
#if UDDL_WIN_REGISTERED_WAL
                WalObjects = new string('b', 120),
#endif
                ValidBeforeUtcMs = 200
            });
        MutationRoutedProjectionRead Pin(Expectation item)
        {
            var grant = Grant(item);
            if (!item.MatchProjection(ReadProof(item), grant, 100)) throw new InvalidOperationException();
            return grant;
        }

        var valid = Grant(Select());
        try
        {
            _ = Decode(valid with { ImageHash = new string('a', 64) });
            throw new InvalidOperationException("short image hash accepted");
        }
        catch (LedgerException e) when (e.Code == "IDENTITY_MISMATCH")
        {
            Check(valid.ImageHash?.Length == 128, "decoder accepts 64 bytes and rejects 32");
        }

        foreach (var (label, hash) in new (string, string?)[]
        {
            ("null", null), ("empty", ""), ("short", new string('a', 64)), ("long", new string('a', 129)),
            ("nonhex", new string('g', 128)), ("uppercase", new string('A', 128))
        })
        {
            var item = Open();
            var malformed = Grant(item) with { ImageHash = hash };
            bool decoded = false;
            try { _ = Decode(malformed); decoded = true; }
            catch (LedgerException) { }
            Check(!decoded && !item.MatchProjection(ReadProof(item), malformed, 100) &&
                !item.DuringExecution(malformed, 101) && !item.TryCommitDelivery(malformed, 102),
                label + " hash rejected by decoder and owner");

            // Retry immediately on an independent expectation, before any execution
            // or delivery check could itself have closed the failed expectation.
            var retry = Open();
            var clean = Grant(retry);
            Check(!retry.MatchProjection(ReadProof(retry), clean with { ImageHash = hash }, 100) &&
                !retry.MatchProjection(ReadProof(retry), clean, 101) &&
                !retry.TryCommitDelivery(clean, 102), label + " hash rejection terminal");
        }

        // Keep the database and adjacent support basename paired even on Linux.
        var folder = Path.GetDirectoryName(target.DatabasePath)!;
        var cased = target with
        {
            DatabasePath = Path.Combine(folder, "abc.DLDB"),
            InstanceRoot = Path.Combine(folder, "abc")
        };
        var spelling = Select();
        var exact = Grant(spelling);
        Check(!spelling.MatchIdentity(Proof(cased, spelling.IdentityRequest)) &&
            !spelling.MatchIdentity(Proof(target, spelling.IdentityRequest)) &&
            !spelling.MatchProjection(ReadProof(spelling), exact, 100) &&
            !spelling.TryCommitDelivery(exact, 101), "case-only identity terminal");
        var projection = Open();
        var original = Grant(projection);
        Check(!projection.MatchProjection(Proof(cased, projection.ProjectionRequest,
                MutationCallOperation.AcquireProjectionRead, MutationCallBinding.SubscribePinned), original, 100) &&
            !projection.MatchProjection(ReadProof(projection), original, 100) &&
            !projection.TryCommitDelivery(original, 101), "case-only projection proof terminal");
        foreach (var changed in new[] { cased, target with { DatabasePath = cased.DatabasePath },
            target with { InstanceRoot = cased.InstanceRoot } })
        {
            var item = Open();
            var grant = Grant(item);
            Check(!item.MatchProjection(ReadProof(item), grant with { Target = changed }, 100) &&
                !item.MatchProjection(ReadProof(item), grant, 100) &&
                !item.TryCommitDelivery(grant, 101), "case-only grant terminal " +
                (changed.DatabasePath != target.DatabasePath ? "database " : "") +
                (changed.InstanceRoot != target.InstanceRoot ? "support" : ""));
        }

        var wrong = Select();
        Check(!wrong.MatchIdentity(Proof(foreign, wrong.IdentityRequest)) &&
            !wrong.MatchIdentity(Proof(target, wrong.IdentityRequest)), "same signer and ledger, wrong location terminal");
        var id = Select();
        Check(!id.MatchIdentity(Proof(target, Guid.NewGuid())), "foreign request");
        var other = Select();
        Check(!other.MatchIdentity(Proof(target, other.IdentityRequest, MutationCallOperation.Route)), "wrong operation");
        var swapped = Open();
        Check(!swapped.MatchProjection(ReadProof(swapped), Grant(swapped) with { Target = foreign }, 100), "foreign grant");
        var refresh = Open();
        Check(!refresh.MatchProjection(ReadProof(refresh, Guid.NewGuid()), Grant(refresh), 100), "refresh as first grant");
        var released = Open();
        Check(!released.MatchProjection(ReadProof(released), Grant(released) with { Released = true }, 100), "released grant");
        var expired = Open();
        Check(!expired.MatchProjection(ReadProof(expired), Grant(expired), 200), "expired at open");
        var replaced = Open();
        var old = Pin(replaced);
        Check(!replaced.DuringExecution(old with { }, 101) && !replaced.TryCommitDelivery(old, 102), "equal replacement terminal");
        var late = Open();
        Check(!late.TryCommitDelivery(Pin(late), 200), "expired at handoff");
        using var stop = new CancellationTokenSource();
        var cancelled = Open(stop.Token);
        var pending = Pin(cancelled);
        stop.Cancel();
        Check(!cancelled.TryCommitDelivery(pending, 110), "cancelled at handoff");
        var good = Open();
        var live = Pin(good);
        Check(good.DuringExecution(live, 101) && good.TryCommitDelivery(live, 102) &&
            !good.TryCommitDelivery(live, 103), "one delivery decision");
        HelperProofChecks(identity, host, lease, key, target, foreign);
        var verifyRevoked = ServiceGateChecks(identity, host, lease, key, target, foreign);
        BootstrapChecks(identity, host, lease, key, target, foreign);
        using var bound = BoundProofChecks(identity, host, lease, key, target, foreign);
        var stale = Open();
        var retained = Pin(stale);
        using var dashboard = host.TryAttachDashboard()!;
        lease.Dispose();
        using var next = host.TryAttachMcp()!;
        verifyRevoked();
        Check(!bound.StillMatched(), "bound old pair revoked on MCP turnover");
        Check(!stale.TryCommitDelivery(retained, 103) && Expectation.Capture(host, next, key, default) == null &&
            dashboard.Reader.Capture()!.Rows.Length == 2, "activation turnover fences late delivery");
        return 0;
    }
}
