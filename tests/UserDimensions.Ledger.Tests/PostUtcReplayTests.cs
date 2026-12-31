#if UDDL_POST_UTC_PROBE
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    public static void RunPostUtcComparison()
    {
        Directory.CreateDirectory(Scratch);
        Check("actual signing gate: identical, callback, shared-only, revocation and equal UTC", () =>
        {
            foreach (var source in new[] { "local", "general-equal", "general-extra", "general-revoked", "general-restored", "general-error" })
                PostUtcSource(source);
            PostUtcOwner(false);
            PostUtcOwner(true);
        });
    }

    [SupportedOSPlatform("windows")]
    private static void PostUtcOwner(bool peerExtra)
    {
        var area = Path.Combine(Scratch, peerExtra ? "owner-extra" : "owner-equal");
        var files = new DurableFiles();
        files.Directory(area);
        SignedBlock? genesis = null;
        byte[]? extra = null;
        (MutationDatabaseTarget Target, string Service, string Witness) Setup(string name, bool first)
        {
            string db = Path.Combine(area,name), svc = db+"-service", witness = db+"-witness";
            LedgerInstance.Initialize(db);
            using var ledger = LedgerInstance.OpenOwned(db);
            if (first)
            {
                genesis = ledger.InitializeLedger();
                using var signer = SigningIdentity.Decode(File.ReadAllBytes(Path.Combine(db,"signing-key.v1.json")));
                extra = signer.CreateBlock(genesis.LedgerId, Guid.NewGuid(), genesis.Timestamp+1, EventCodec.Encode(new(0x11,Guid.NewGuid())));
            }
            else
            {
                ledger.Join(genesis!.LedgerId,genesis.Hash,genesis.Raw);
                if (peerExtra) ledger.Import(extra!,out _);
            }
            var target = MutationOriginalIdentity.Target(db+".DLDB");
            MutationServiceStorage.Provision(ledger,svc,witness,files,target:target);
            return (target,svc,witness);
        }
        var a = Setup("a",true);
        var b = Setup("b",false);
        var shared = new MutationSharedHistory([a.Target,b.Target]);
        var stop = new IOException("owned pre-sign observation");
        using var owner = MutationService.Open(a.Target.InstanceRoot,a.Service,a.Witness,
            new DurableFiles(s=>{if(s=="mutation-before-sign")throw stop;}),a.Target);
        using var peer = MutationService.Open(b.Target.InstanceRoot,b.Service,b.Witness,files,b.Target);
        owner.BindSharedHistory(shared);
        peer.BindSharedHistory(shared);
        using var identity = MutationOriginalIdentity.ReadOriginal(a.Target);
        var signer = new MutationDatabaseProofSigner(identity,a.Target);
        var request = Guid.NewGuid();
        MutationAuthenticatedCall Auth(MutationCallOperation op,FrozenIntent? packet=null)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var call=MutationCallBinding.Create(a.Target,op,request,packet);
            return challenges.Consume(call,signer.Sign(challenges.Issue(call),call));
        }
        var registration = owner.DescribeBinding(Auth(MutationCallOperation.Identity),request);
        var intent = FrozenIntent.Capture(new(request,Guid.NewGuid(),new InstanceManifest(a.Target.InstanceId,
            a.Target.Signer,new LedgerBinding(a.Target.LedgerId,a.Target.GenesisHash)),registration.Epoch),
            [new(Guid.NewGuid(),EventCodec.Encode(new(0x11,Guid.NewGuid())))]);
        owner.Prepare(Auth(MutationCallOperation.Prepare,intent),intent);
        SigningReplayProbe.FixedUtc = null;
        SigningReplayProbe.Reference = false;
        SigningReplayProbe.Calls = 0;
        SigningReplayProbe.PostTicks = -1;
        var start=Stopwatch.GetTimestamp();
        try { owner.Advance(request); throw new Exception("missing owned pre-sign checkpoint"); }
        catch(IOException e) when(ReferenceEquals(e,stop)) { }
        var elapsed=Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        Console.WriteLine(FormattableString.Invariant($"POSTUTC owner={(peerExtra ? "shared-only-block" : "equal")} replay={SigningReplayProbe.Calls} post_us={SigningReplayProbe.PostTicks*1_000_000.0/Stopwatch.Frequency:F2} advance_ms={elapsed:F3}"));
        Assert(SigningReplayProbe.Calls==(peerExtra ? 4 : 2) && SigningReplayProbe.PostTicks>=0);
    }

    [SupportedOSPlatform("windows")]
    private static void PostUtcSource(string source)
    {
        string area = Path.Combine(Scratch, source);
        string db = Path.Combine(area, "db"), witness = Path.Combine(area, "witness"), requests = Path.Combine(area, "requests");
        var stop = new IOException("test observed pre-sign checkpoint");
        var files = new DurableFiles(stage => { if (stage == "mutation-before-sign") throw stop; });
        files.Directory(area);
        files.Directory(witness);
        files.Directory(requests);
        LedgerInstance.Initialize(db);
        using var ledger = LedgerInstance.OpenOwned(db, files);
        using var localKey = SigningIdentity.Decode(File.ReadAllBytes(Path.Combine(db, "signing-key.v1.json")));
        var seed = RandomNumberGenerator.GetBytes(32);
        var ledgerId = Binary.Hex(Signing.PublicKey(seed));
        SignedBlock Signed(Guid id, long utc, LedgerEvent? e) => BlockCodec.Parse(BlockCodec.Create(ledgerId, id, utc, seed,
            e is null ? null : EventCodec.Encode(e)));
        var genesis = Signed(Guid.NewGuid(), 100, null);
        ledger.Join(ledgerId, genesis.Hash, genesis.Raw);
        var grant = Signed(Guid.Parse("80000000-0000-0000-0000-000000000000"), 200, new(0x20, PublicKey: localKey.PublicKey));
        ledger.Import(grant.Raw, out _);
        for (int i = 0; i < 8; i++)
            ledger.Import(Signed(Guid.NewGuid(), 210 + i, new(0x11, Guid.NewGuid())).Raw, out _);
        var extra = Signed(Guid.NewGuid(), 250, new(0x11, Guid.NewGuid()));
        var revoke = Qa014Revoke(ledgerId, 260, seed, localKey.PublicKey, localKey.PublicKey, localKey.Sign);
        var restore = Signed(Guid.NewGuid(), 450, new(0x20, PublicKey: localKey.PublicKey));
        CryptographicOperations.ZeroMemory(seed);
        int sharedCalls = 0;
        if (source != "local") ledger.BindMutationSharedHistory(blocks =>
        {
            sharedCalls++;
            return source switch
            {
                "general-equal" => blocks,
                "general-extra" => blocks.Append(extra).ToArray(),
                "general-revoked" => blocks.Append(revoke).ToArray(),
                "general-restored" => blocks.Concat(new[] { revoke, restore }).ToArray(),
                _ => throw new LedgerException("SHARED_HISTORY_UNRESOLVED", 4, "fixture peer unavailable")
            };
        });
        var manifest = ledger.Manifest;
        var target = new MutationDatabaseTarget(db + ".DLDB", db, manifest.InstanceId, manifest.PublicKey, ledgerId, genesis.Hash);
        var key = RandomNumberGenerator.GetBytes(32);
        MutationCheckpoints.Provision(witness, manifest, key, files);
        using var cps = new MutationCheckpoints(witness, manifest, key, files);
        using var journal = new MutationJournal(requests, manifest, key, files, cps);
        CryptographicOperations.ZeroMemory(key);
        var original = Qa014Inventory(db);
        var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
        var reg = new MutationRegistration(target.InstanceId, "UDDL-DATABASE-KEY-v1", MutationCallBinding.TargetDigest(target), 1);
        void Pair(string label, long? clock, bool lower, string? prerequisite, string expected, int baseline, int optimized)
        {
            // Alternate order for the timing pairs; every arm has its own fresh original request and block GUID.
            foreach (bool reference in label.EndsWith("-B", StringComparison.Ordinal) ? new[] { false,true } : new[] { true,false })
            {
                var id = Guid.Parse((lower ? "1" : "f") + Guid.NewGuid().ToString("N")[1..]);
                var intent = FrozenIntent.Capture(new(Guid.NewGuid(), Guid.NewGuid(), manifest, reg.Epoch), [new(id, body)]);
                journal.Prepare(intent, reg);
                var acceptance = journal.ConfirmAcceptance(intent.Request);
                SigningReplayProbe.Reference = reference;
                SigningReplayProbe.FixedUtc = clock;
                SigningReplayProbe.Calls = 0;
                SigningReplayProbe.PostTicks = -1;
                string result;
                bool started = false;
                int callsBefore = sharedCalls;
                var start = Stopwatch.GetTimestamp();
                try
                {
                    ledger.PublishMutationEvent(target, acceptance, 0, id, body, prerequisite,
                        (_, _, _) => throw new Exception("unexpected publication"), out started, out _);
                    throw new Exception("missing pre-sign checkpoint");
                }
                catch (IOException e) when (ReferenceEquals(e, stop)) { result = "PRE_SIGN"; }
                catch (LedgerException e) { result = e.Code + ":" + e.ExitCode; }
                var ms = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                double postUs = SigningReplayProbe.PostTicks < 0 ? -1 :
                    SigningReplayProbe.PostTicks * 1_000_000.0 / Stopwatch.Frequency;
                Console.WriteLine(FormattableString.Invariant($"POSTUTC source={source} case={label} arm={(reference ? "ref" : "opt")} utc={(clock.HasValue ? "fixed" : "live")} result={result} replay={SigningReplayProbe.Calls} post_us={postUs:F2} gate_ms={ms:F3}"));
                Assert(result == expected && !started && SigningReplayProbe.Calls == (reference ? baseline : optimized));
                Assert(sharedCalls - callsBefore == (source == "local" ? 0 : 1));
            }
        }

        switch (source)
        {
            case "local":
                Pair("live-A", null, false, null, "PRE_SIGN", 4, 2);
                Pair("live-B", null, false, null, "PRE_SIGN", 4, 2);
                Pair("before-grant", 200, true, null, "AUTHORITY_UNRESOLVED:4", 4, 2);
                Pair("after-grant", 200, false, grant.Hash, "PRE_SIGN", 4, 2);
                Pair("prerequisite-first", 200, true, grant.Hash, "SIGNING_ORDER_BLOCKED:4", 2, 1);
                break;
            case "general-revoked":
                Pair("tip-denial-first", null, false, genesis.Hash, "NOT_AUTHORIZED:4", 2, 2);
                break;
            case "general-restored":
                Pair("shared-only-prefix-revocation", 350, false, null, "AUTHORITY_UNRESOLVED:4", 4, 4);
                break;
            case "general-error":
                Pair("unresolved-first", null, false, null, "SHARED_HISTORY_UNRESOLVED:4", 0, 0);
                break;
            default:
                Pair("live-A", null, false, null, "PRE_SIGN", 4, 4);
                break;
        }
        Assert(original.SequenceEqual(Qa014Inventory(db)));
    }
}
#endif
