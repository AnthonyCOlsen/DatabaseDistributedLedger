using UserDimensions.Ledger;

internal static partial class Tests
{
    // This in-process fixture uses the portable Windows owner without a packaged projector.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void ReceiptPositions()
    {
        string root = Path.Combine(Scratch, "positions-" + Guid.NewGuid().ToString("N"));
        string db = Path.Combine(root, "db"), service = Path.Combine(root, "service");
        string witness = Path.Combine(root, "witness");
        var files = new DurableFiles();
        files.Directory(root);
        LedgerInstance.Initialize(db);
        var events = Enumerable.Range(0, 3).Select(_ =>
            new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))).ToArray();
        InstanceManifest manifest;
        SignedBlock[] blocks;
        using (var ledger = LedgerInstance.Open(db))
        {
            var genesis = ledger.InitializeLedger();
            manifest = ledger.Manifest;
            blocks = events.Select((e, i) =>
                ledger.PublishForTesting(e.Body, e.BlockId, genesis.Timestamp + i + 1).Block).ToArray();
        }
        var target = MutationOriginalIdentity.Target(db + ".DLDB");
        using (var ledger = LedgerInstance.Open(db))
            MutationServiceStorage.Provision(ledger, service, witness, files, target: target);
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        var request = Guid.NewGuid();
        MutationAuthenticatedCall Authenticate(MutationCallOperation op)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var binding = MutationCallBinding.Create(target, op, request);
            return challenges.Consume(binding, signer.Sign(challenges.Issue(binding), binding));
        }
        MutationService Open() => MutationService.Open(db, service, witness, files, target);
        MutationRegistration registration;
        using (var owner = Open())
            registration = owner.DescribeBinding(Authenticate(MutationCallOperation.Identity), request);
        var intent = FrozenIntent.Capture(new(request, Guid.NewGuid(), manifest, registration.Epoch), events);
        int[] order = [2, 0, 1];
        for (int count = 0; count <= order.Length; count++)
        {
            MutationJournalRead state;
            using (var key = MutationCredential.Open(service, manifest))
            using (var checkpoints = new MutationCheckpoints(witness, manifest, key.Key, files))
            using (var journal = new MutationJournal(Path.Combine(service, "requests"), manifest, key.Key, files, checkpoints))
            {
                if (count == 0) journal.Prepare(intent, registration);
                var acceptance = journal.ConfirmAcceptance(request);
                if (count > 0)
                {
                    int position = order[count - 1];
                    var confirmed = journal.RecordPublication(acceptance, position, blocks[position].Hash);
                    Assert(confirmed.Intent.Request == request && confirmed.Registration == registration &&
                        confirmed.HeadPresent && confirmed.AcceptanceConfirmed && confirmed.Ahead is null &&
                        confirmed.ConfirmedPublicationCount == count);
                    Assert(confirmed.RecordedPublications.SequenceEqual(order.Take(count).Select(i =>
                        new MutationRecordedPublication(i, events[i].BlockId, blocks[i].Hash))));
                }
                state = journal.Read(request);
            }
            using var owner = Open();
            var actual = owner.Lookup(Authenticate(MutationCallOperation.Lookup), request);
            Assert(actual.Code == (count == 3 ? "PUBLICATION_COMPLETE" : "ACCEPTANCE_OBSERVED"));
            Assert(actual.PublicationComplete == (count == 3) && actual.Events.Count == events.Length);
            for (int i = 0; i < events.Length; i++)
            {
                var row = actual.Events[i];
                Assert(row.Position == i && row.Block == events[i].BlockId && row.Hash == blocks[i].Hash &&
                    row.RecordedDurable == order.Take(count).Contains(i));
            }
            if (count != 3) continue;

            // Inject transient and malformed reads only in memory. Leave durable evidence intact.
            var observe = typeof(MutationService).GetMethod("ObserveCore",
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                .CreateDelegate<Func<MutationJournalRead, MutationRequestObservation>>(owner);
            var recorded = state.RecordedPublications;
            var partial = observe(state with { ConfirmedPublicationCount = 1 });
            Assert(!partial.PublicationComplete && partial.Events.Select(e => e.RecordedDurable)
                .SequenceEqual(new[] { false, false, true }));
            var duplicate = state with { RecordedPublications = [recorded[0], recorded[0]] };
            Assert(ObservationError(() => observe(duplicate with { ConfirmedPublicationCount = 2 })) ==
                "REQUEST_EVIDENCE_INVALID:4");
            try
            {
                observe(duplicate with { ConfirmedPublicationCount = 1 });
                throw new Exception("Expected duplicate outside confirmed prefix");
            }
            catch (InvalidOperationException error)
            {
                try { recorded.Concat(recorded).SingleOrDefault(r => r.Position == 2); }
                catch (InvalidOperationException expected) { Assert(error.Message == expected.Message); }
            }
            var earlier = duplicate with { ConfirmedPublicationCount = 1,
                RecordedPublications = [recorded[0], recorded[0], recorded[1] with { Hash = blocks[2].Hash }] };
            Assert(ObservationError(() => observe(earlier)) == "REQUEST_HISTORY_INCOMPLETE:4");
            Assert(observe(state).PublicationComplete);
        }
    }
}
