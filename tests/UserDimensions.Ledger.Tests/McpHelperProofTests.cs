using UserDimensions.Ledger;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Op = UserDimensions.Ledger.MutationCallOperation;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void HelperProofChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, MutationDatabaseTarget foreign)
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS helper " + label);
        }
        var pins = new McpModulePins(new('1', 64), new('2', 64), new('3', 64));
        LifetimeChecks(identity, host, lease, key, target, pins).GetAwaiter().GetResult();
#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
        if (OperatingSystem.IsWindows()) LauncherChecks(lease, key, target, foreign, pins).GetAwaiter().GetResult();
#endif
        var metadata = typeof(Gate).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
            .Cast<System.Reflection.AssemblyMetadataAttribute>().Where(x => x.Key.StartsWith("UddlMcp", StringComparison.Ordinal))
            .ToDictionary(x => x.Key, x => x.Value);
        Check(Gate.CreatePackaged(host, lease, key, pins.Helper, pins, default) == null, "no unpinned package");
        if (metadata.Count != 0)
        {
            var package = new McpModulePins(pins.Helper, metadata["UddlMcpReaderSha256"]!, metadata["UddlMcpBridgeSha256"]!);
            WireChecks(identity, host, lease, key, target, foreign, package).GetAwaiter().GetResult();
            using var matched = Gate.CreatePackaged(host, lease, key, pins.Helper, package, default);
            Check(matched?.Bootstrap(package) != null, "host package pair");
            using var bypass = Gate.CreatePackaged(host, lease, key, pins.Helper, package, default)!;
            var ticket = bypass.Bootstrap(package)!;
            using var exact = McpHelperProofs.Create(ticket, package, identity, target, default)!;
            var first = bypass.Challenge(ticket, package, target, Op.Identity)!;
            var canonical = bypass.Canonical(exact.Sign(first, package)!, package)!;
            Check(!bypass.Accept(exact.Sign(canonical, package), package) &&
                !bypass.IdentityResult(DecodedIdentity(target), package) &&
                bypass.Challenge(ticket, package, target, Op.AcquireProjectionRead) == null,
                "packaged gate cannot simulate identity result");

            foreach (var mode in new[] { "wrong helper", "foreign", "missing", "cancel", "crossed", "unready", "fault" })
            {
                using var peer = new MemoryStream();
                using var abort = new CancellationTokenSource();
                McpHelperProofs? signer = null;
                int calls = 0;
                try
                {
                    var result = Gate.AdmitAsync(host, lease, key, pins.Helper, mode == "wrong helper" ? pins : package,
                        mode == "foreign" ? foreign : target, peer, abort.Token, (frame, challenge, token) =>
                        {
                            calls++;
                            if (challenge.Call.Operation != Op.Identity) throw new InvalidOperationException("unexpected grant");
                            if (mode == "fault") throw new IOException("synthetic disconnect");
                            signer ??= McpHelperProofs.Create(frame.Span, package, identity, target, token)!;
                            var proof = signer.Sign(challenge, package)!;
                            if (mode == "cancel") abort.Cancel();
                            return ValueTask.FromResult<MutationDatabaseProof?>(mode == "missing" ? null :
                                mode == "crossed" && calls == 2 ? proof with { ChallengeId = first.Id } : proof);
                        }).GetAwaiter().GetResult();
                    Check(mode is not ("unready" or "fault") && result == null, "entry refused " + mode);
                }
                catch (LedgerException ex) when (mode == "unready" && ex.Code == "CONTEXT_RETIRED")
                {
                    Check(host.RegisteredContextCount == 2, "entry unready without setup");
                }
                catch (IOException ex) when (mode == "fault" && ex.Message == "synthetic disconnect")
                {
                    Check(calls == 1, "entry transport failure propagated");
                }
                finally { signer?.Dispose(); }
                Check(!peer.CanRead && calls == (mode switch
                {
                    "wrong helper" or "foreign" => 0,
                    "missing" or "cancel" or "fault" => 1,
                    _ => 2
                }), "entry closed without retry " + mode);
            }
            foreach (var mismatch in new[] { package with { Helper = pins.Reader }, package with { Reader = pins.Reader },
                package with { Bridge = pins.Bridge }, package with { Bridge = package.Reader, Reader = package.Bridge } })
                Check(Gate.CreatePackaged(host, lease, key, pins.Helper, mismatch, default) == null, "package mismatch");
        }
        var other = pins with { Bridge = new string('4', 64) };
        using var gate = Gate.Create(host, lease, key, pins, default)!;
        var frame = gate.Bootstrap(pins)!;
        McpHelperProofs New(CancellationToken token = default) =>
            McpHelperProofs.Create(frame, pins, identity, target, token)!;
        Check(McpHelperProofs.Create(frame, other, identity, target, default) == null &&
            McpHelperProofs.Create(frame, pins, identity, foreign, default) == null, "pins and location");
        using var good = New();
        var a = gate.Challenge(frame, pins, target, Op.Identity)!;
        var b = gate.Canonical(good.Sign(a, pins)!, pins)!;
        Check(gate.Accept(good.Sign(b, pins), pins) && gate.IdentityResult(DecodedIdentity(target), pins),
            "canonical identity accepted by owner");
        var c = gate.Challenge(frame, pins, target, Op.AcquireProjectionRead)!;
        var d = gate.Canonical(good.Sign(c, pins)!, pins)!;
        Check(gate.Accept(good.Sign(d, pins), pins) && good.Sign(d, pins) == null,
            "pinned projection accepted once");

        foreach (var wrong in new[] { b with { Connection = c.Connection }, b with { Id = a.Id },
            b with { Nonce = a.Nonce }, b with { Call = b.Call with { Target = foreign } },
            b with { Call = b.Call with { Request = d.Call.Request } },
            b with { Call = b.Call with { Operation = Op.Status } }, b with { Call = a.Call },
            b with { Nonce = new string('g', 64) }, d, null })
        {
            using var test = New();
            Check(test.Sign(a, pins) != null && test.Sign(wrong, pins) == null &&
                test.Sign(b, pins) == null, "invalid continuation terminal");
        }
        foreach (var wrong in new[] { d with { Connection = a.Connection },
            d with { Call = d.Call with { Position = -1 } }, d with { Call = b.Call } })
        {
            using var test = New();
            Check(test.Sign(a, pins) != null && test.Sign(b, pins) != null && test.Sign(c, pins) != null &&
                test.Sign(wrong, pins) == null && test.Sign(d, pins) == null, "wrong projection terminal");
        }
        using var reused = New();
        Check(reused.Sign(a, pins) != null && reused.Sign(b, pins) != null &&
            reused.Sign(c with { Connection = a.Connection }, pins) == null && reused.Sign(c, pins) == null,
            "identity connection reused");
        using var changed = New();
        Check(changed.Sign(a, pins) != null && changed.Sign(b, other) == null && changed.Sign(b, pins) == null,
            "pin turnover");
        using var stop = new CancellationTokenSource();
        using var cancelled = New(stop.Token);
        Check(cancelled.Sign(a, pins) != null, "first before cancellation");
        stop.Cancel();
        Check(cancelled.Sign(b, pins) == null && cancelled.Sign(a, pins) == null, "cancelled");
        foreach (var mode in new[] { "unready", "crossed", "cancel", "pin" })
        {
            using var abort = new CancellationTokenSource();
            using var owner = Gate.Create(host, lease, key, pins, abort.Token)!;
            var bytes = owner.Bootstrap(pins)!;
            using var signer = McpHelperProofs.Create(bytes, pins, identity, target, default)!;
            var initial = owner.Challenge(bytes, pins, target, Op.Identity)!;
            var next = owner.Canonical(signer.Sign(initial, pins)!, pins)!;
            var proof = signer.Sign(next, pins)!;
            if (mode == "cancel") abort.Cancel();
            try
            {
                var result = owner.DispatchIdentityAsync(mode == "crossed" ? proof with
                    { ChallengeId = b.Id } : proof, mode == "pin" ? other : pins).GetAwaiter().GetResult();
                Check(mode != "unready" && result == null, "dispatch refused " + mode);
            }
            catch (LedgerException ex) when (mode == "unready" && ex.Code == "CONTEXT_RETIRED")
            {
                Check(host.RegisteredContextCount == 2, "no enrollment on unavailable worker");
            }
            Check(owner.DispatchIdentityAsync(proof, pins).GetAwaiter().GetResult() == null &&
                !owner.IdentityResult(DecodedIdentity(target), pins), "terminal " + mode);
        }
        using var disposed = New();
        disposed.Dispose();
        Check(disposed.Sign(a, pins) == null, "disposed");
    }
}
