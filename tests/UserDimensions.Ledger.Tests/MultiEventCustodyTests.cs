using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static void MultiEventCustody()
    {
        string root = Path.Combine(Scratch, "multi-custody");
        string db = Path.Combine(root, "db"), service = Path.Combine(root, "service");
        string witness = Path.Combine(root, "checkpoints");
        var setup = new DurableFiles();
        Assert(!Directory.Exists(root));
        setup.Directory(root);
        LedgerInstance.Initialize(db);
        InstanceManifest original;
        SignedBlock genesis;
        using (var ledger = LedgerInstance.Open(db))
        {
            genesis = ledger.InitializeLedger();
            original = ledger.Manifest;
        }
        var target = MutationOriginalIdentity.Target(db + ".DLDB");
        using (var ledger = LedgerInstance.Open(db))
            MutationServiceStorage.Provision(ledger, service, witness, setup, target: target);
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        var request = Guid.NewGuid();
        var business = Guid.NewGuid();
        MutationAuthenticatedCall Authenticate(MutationCallOperation op, FrozenIntent? packet = null)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var binding = MutationCallBinding.Create(target, op, request, packet);
            return challenges.Consume(binding, signer.Sign(challenges.Issue(binding), binding));
        }

        // All owner lifetimes use this same observer. Count permitted signing entries
        // independently of final files, including any attempt to sign the same bytes twice.
        int signEntries = 0, publications = 0;
        var stopBeforeSign = new IOException("synthetic accepted cut");
        var stopAfterPublish = new IOException("synthetic original cut");
        bool acceptedCut = false;
        var files = new DurableFiles(point =>
        {
            if (point == "mutation-before-sign")
            {
                if (!acceptedCut) { acceptedCut = true; throw stopBeforeSign; }
                signEntries++;
            }
            if (point.StartsWith("after-publish:", StringComparison.Ordinal) &&
                point.EndsWith(".BLK", StringComparison.Ordinal) && ++publications == 2)
                throw stopAfterPublish;
        });
        MutationService Open() => MutationService.Open(db, service, witness, files, target);
        MutationRegistration registration;
        using (var owner = Open())
            registration = owner.DescribeBinding(Authenticate(MutationCallOperation.Identity), request);
        IntentEvent[] events = Enumerable.Range(0, 3).Select(_ =>
            new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))).ToArray();
        var intent = FrozenIntent.Capture(new(request, business, original, registration.Epoch), events);
        var manifest = intent.ManifestCopy();
        var payload = intent.PayloadCopy();
        var digest = MutationCallBinding.ContentDigest(intent);
        FrozenIntent Original() => FrozenIntent.Restore(manifest.ToArray(), payload.ToArray(), original);
        var signed = new Dictionary<Guid, byte[]>();

        // Inspect authenticated custody only with the service owner closed. Use
        // positive journal, checkpoint and signed inventory evidence, never log silence.
        void Verify(bool accepted, int physical, int confirmed)
        {
            Assert(acceptedCut == accepted && signEntries == physical && publications == physical);
            using var key = MutationCredential.Open(service, original);
            using var checkpoints = new MutationCheckpoints(witness, original, key.Key, setup);
            using var journal = new MutationJournal(Path.Combine(service, "requests"), original, key.Key, setup, checkpoints);
            var state = journal.Read(request);
            Assert(state.PreparationConfirmed && state.HeadPresent == accepted && state.AcceptanceConfirmed == accepted);
            Assert(state.Registration == registration && state.Intent.Request == request && state.Intent.Business == business);
            Assert(state.Intent.ManifestCopy().SequenceEqual(manifest) && state.Intent.PayloadCopy().SequenceEqual(payload));
            Assert(state.Ahead is null && state.ConfirmedPublicationCount == confirmed &&
                state.RecordedPublications.Count == confirmed);
            var blocks = Directory.EnumerateFiles(db, "*.BLK", SearchOption.AllDirectories)
                .Select(path => BlockCodec.Parse(File.ReadAllBytes(path))).ToArray();
            Assert(blocks.Length == physical + 1 && blocks.Single(b => b.IsGenesis).Raw.SequenceEqual(genesis.Raw));
            using var history = new MutationHistory(Path.Combine(service, "history"), original, key.Key, setup, checkpoints);
            for (int i = physical; i < events.Length; i++)
                Assert(history.ReadCandidate(events[i].BlockId, new ResourceLimits()) is null);
            for (int i = 0; i < physical; i++)
            {
                var block = blocks.Single(b => b.Id == events[i].BlockId);
                Assert(block.LedgerId == genesis.LedgerId && block.Signer.SequenceEqual(genesis.Signer) &&
                    block.Compression == 0 && block.EventBytes.SequenceEqual(events[i].Body));
                if (!signed.TryAdd(block.Id, block.Raw)) Assert(signed[block.Id].SequenceEqual(block.Raw));
                if (i >= confirmed)
                {
                    var retained = history.ReadCandidate(block.Id, new ResourceLimits());
                    Assert(retained is not null && retained.Request == request && retained.Position == i &&
                        retained.Block.Raw.SequenceEqual(block.Raw));
                }
                else
                    Assert(state.RecordedPublications[i] == new MutationRecordedPublication(i, block.Id, block.Hash));
            }
        }

        void Lookup(int physical, int confirmed)
        {
            using var owner = Open();
            var packet = Original();
            var result = owner.Lookup(Authenticate(MutationCallOperation.Lookup, packet), request, packet);
            Assert(result.Request == request && result.FrozenContentHash == digest && result.PreparationConfirmed &&
                result.AcceptanceConfirmed == acceptedCut && result.PublicationComplete == (confirmed == 3) &&
                result.Events.Count == 3);
            for (int i = 0; i < events.Length; i++)
            {
                var row = result.Events[i];
                Assert(row.Position == i && row.Block == events[i].BlockId && row.RecordedDurable == (i < confirmed));
                Assert(row.Hash == (i < physical ? BlockCodec.Parse(signed[row.Block]).Hash : null));
            }
        }
        void Resume(IOException? cut = null)
        {
            using var owner = Open();
            var packet = Original();
            try
            {
                // Deliberately discard the reply. Only a fresh original lookup supplies the result.
                _ = owner.Resume(Authenticate(MutationCallOperation.Resume, packet), packet);
                Assert(cut is null);
            }
            catch (IOException error) when (ReferenceEquals(error, cut)) { }
        }

        using (var owner = Open())
            _ = owner.Prepare(Authenticate(MutationCallOperation.Prepare, intent), intent);
        Verify(false, 0, 0);
        Lookup(0, 0);
        using (var owner = Open())
        {
            var altered = FrozenIntent.Capture(new(request, business, original, registration.Epoch), events.Reverse().ToArray());
            Throws("REQUEST_CONFLICT", () => owner.Resume(Authenticate(MutationCallOperation.Resume, altered), altered));
        }
        Verify(false, 0, 0);
        Resume(stopBeforeSign);
        Verify(true, 0, 0);
        Lookup(0, 0);
        Resume();
        Verify(true, 1, 1);
        Lookup(1, 1);
        Resume(stopAfterPublish);
        Verify(true, 2, 1);
        Lookup(2, 1);
        Resume();
        Verify(true, 2, 2);
        Lookup(2, 2);
        Resume();
        Verify(true, 3, 3);
        Lookup(3, 3);
        Resume(); // A terminal same-request resume must be observation only.
        Verify(true, 3, 3);
        Lookup(3, 3);
        Verify(true, 3, 3);
    }
}
