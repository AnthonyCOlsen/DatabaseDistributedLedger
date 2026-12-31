using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private static FrozenIntent ObservationIntent(LedgerInstance ledger, params IntentEvent[] events) =>
        FrozenIntent.Capture(new(Guid.NewGuid(), Guid.NewGuid(), ledger.Manifest, 17), events);

    private static string ObservationValue(BlockDisposition? value) => value is null ? "missing" :
        string.Join("|", value.Block.Hash, value.Status, value.Authorization, value.Reason,
            Convert.ToHexString(value.Block.Raw));

    private static string[] ObserveBatch(LedgerInstance ledger, FrozenIntent intent)
    {
        var values = new List<string>();
        ledger.ObserveMutationOriginals(intent, (_, value) => values.Add(ObservationValue(value)));
        return values.ToArray();
    }

    private static string ObservationError(Action action)
    {
        try { action(); }
        catch (LedgerException error) { return error.Code + ":" + error.ExitCode; }
        throw new Exception("Expected a ledger refusal");
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void CheckReceiptObservation()
    {
        var area = Path.Combine(Scratch, "receipts-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(area, "ledger");
        var requests = Path.Combine(area, "requests");
        var witness = Path.Combine(area, "witness");
        var files = new DurableFiles(stage => {
            if (stage == "after-publish:0002.event") throw new IOException("Interrupted before head");
        });
        files.Directory(requests);
        files.Directory(witness);
        LedgerInstance.Initialize(root);
        using var ledger = LedgerInstance.Open(root);
        var genesis = ledger.InitializeLedger();
        var events = Enumerable.Range(0, 3).Select(_ =>
            new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))).ToArray();
        var published = events.Select((e, i) =>
            ledger.PublishForTesting(e.Body, e.BlockId, genesis.Timestamp + i + 1).Block).ToArray();
        var intent = ObservationIntent(ledger, events);
        var key = RandomNumberGenerator.GetBytes(32);
        MutationCheckpoints.Provision(witness, ledger.Manifest, key, files);
        using var checkpoints = new MutationCheckpoints(witness, ledger.Manifest, key, files);
        using var journal = new MutationJournal(requests, ledger.Manifest, key, files, checkpoints);
        journal.Prepare(intent, new(Guid.NewGuid(), "fixture", new string('0', 64), 17));
        var path = ledger.BlockPath(published[2], false);
        File.Move(path, Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path)));
        int scans = 0;
        ledger.BindMutationConfirmationEvidence(b => { scans++; return b.Hash == published[2].Hash; });

        void Scalar(FrozenIntent source, IReadOnlyList<MutationRecordedPublication> receipts)
        {
            foreach (var r in receipts)
            {
                var e = source.EventAt(r.Position);
                var original = ledger.ObserveMutationOriginal(e.BlockId, e.Body);
                if (r.Block != e.BlockId || original?.Block.Hash != r.Hash)
                    throw new LedgerException("REQUEST_HISTORY_INCOMPLETE", 4, "Unmatched original");
            }
        }
        void Reconcile() => journal.ReconcilePublicationProgress(intent.Request,
            receipts => ledger.VerifyPublicationOriginals(intent, receipts));
        int Validations(Action observe)
        {
            var sink = LogRoot();
            using (var writer = new EventLogWriter("LEDGER_SERVICE", "receipt-control", _ => { }))
            {
                using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
                observe();
                EventDiagnostics.RequireHealthy();
            }
            return TriggerRows(sink, "OPERATION_FINISHED").Count(row =>
                row.GetProperty("details").GetProperty("operation").GetString() == "VALIDATE");
        }
        // Durable receipt sequence 2,0 deliberately skips position 1.
        int[] order = [2, 0, 1];
        for (int count = 0; count <= 2; count++)
        {
            var acceptance = journal.ConfirmAcceptance(intent.Request);
            var recorded = journal.Read(intent.Request).RecordedPublications;
            Assert(recorded.Select(r => r.Position).SequenceEqual(order.Take(count)));
            var before = Qa014Inventory(area);
            scans = 0;
            int oldParses = Validations(() => Scalar(intent, recorded));
            int oldScans = scans;
            scans = 0;
            int parses = Validations(Reconcile);
            Assert(oldScans == count && scans == Math.Min(count, 1));
            Assert(oldParses == 4 * oldScans && parses == 4 * scans);
            Assert(before.SequenceEqual(Qa014Inventory(area)));
            Console.WriteLine($"RECEIPT_COST count={count} before_inventory={oldScans} after_inventory={scans} before_validate={oldParses} after_validate={parses}");
            int position = order[count];
            try { journal.RecordPublication(acceptance, position, published[position].Hash); }
            catch (IOException e) when (count == 2 && e.Message == "Interrupted before head") { }
        }

        var pending = journal.Read(intent.Request);
        Assert(pending.Ahead?.Position == 1 && pending.RecordedPublications.Count == 2);
        var prefix = pending.RecordedPublications;
        var conflict = ObservationIntent(ledger, events[0] with { Body = events[1].Body }, events[1], events[2]);
        void Refusal(IReadOnlyList<MutationRecordedPublication> receipts, string error)
        {
            Assert(ObservationError(() => Scalar(conflict, receipts)) == error);
            Assert(ObservationError(() => ledger.VerifyPublicationOriginals(conflict, receipts)) == error);
        }
        Refusal(prefix, "BLOCK_GUID_CONFLICT:4");
        Refusal([prefix[0] with { Hash = published[1].Hash }, prefix[1]], "REQUEST_HISTORY_INCOMPLETE:4");

        // Removing a recorded original, then the ahead original, must prevent promotion.
        var originals = Qa014Inventory(root);
        foreach (int missing in new[] { 0, 1 })
        {
            var source = ledger.BlockPath(published[missing], false);
            var held = Path.Combine(area, "held");
            File.Move(source, held);
            var before = Qa014Inventory(area);
            scans = 0;
            Assert(ObservationError(Reconcile) == "REQUEST_HISTORY_INCOMPLETE:4");
            Assert(scans == missing + 1 && journal.Read(intent.Request).Ahead == pending.Ahead);
            Assert(before.SequenceEqual(Qa014Inventory(area)));
            File.Move(held, source);
        }
        scans = 0;
        Reconcile();
        var recovered = journal.Read(intent.Request);
        Assert(scans == 2 && recovered.Ahead is null && recovered.ConfirmedPublicationCount == 3);
        Assert(recovered.RecordedPublications.Select(r => r.Position).SequenceEqual(order));
        Assert(originals.SequenceEqual(Qa014Inventory(root)));

        // A general callback can mutate retained arrays. Reacquire before the next receipt.
        int calls = 0;
        ledger.BindMutationSharedHistory(local => {
            if (++calls == 1) local.Single(b => b.Id == published[0].Id).EventBytes[0] ^= 1;
            return local;
        });
        scans = 0;
        ledger.VerifyPublicationOriginals(intent, prefix);
        Assert(calls == 2 && scans == 2 && originals.SequenceEqual(Qa014Inventory(root)));
    }

    public static void RunMutationObservationView()
    {
        Directory.CreateDirectory(Scratch);
#if !UDDL_WIN_REGISTERED_WAL
        if (OperatingSystem.IsWindows())
            Check("receipt positions preserve confirmation, event order and first errors", ReceiptPositions);
#endif
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
            Check("recorded receipts share one inventory, ahead recovery verifies fresh originals", CheckReceiptObservation);
        Check("projection validates every shared observation, including matching originals", () =>
        {
            var test = Qa014ActivePublication("projection-shared");
            using var ledger = LedgerInstance.Open(test.Root);
            var expected = ledger.CaptureProjectionHistory();
            var localBlocks = expected.Active.ToArray();
            var inventory = localBlocks.Select(b => (b, ledger.BlockPath(b, false))).ToList();
            // Known appends peer originals then retains the first block per hash.
            var peer = localBlocks.Select(b => BlockCodec.Parse(b.Raw.ToArray())).ToArray();
            Assert(localBlocks.Length > 1 && peer.Length == localBlocks.Length);
            Assert(LedgerInstance.SameProjectionInputs(inventory,
                localBlocks.Concat(peer).DistinctBy(b => b.Hash).ToArray()));
            Assert(!LedgerInstance.SameProjectionInputs(inventory, peer));
            Assert(!LedgerInstance.SameProjectionInputs(inventory, localBlocks.Reverse().ToArray()));
            Assert(!LedgerInstance.SameProjectionInputs(inventory, localBlocks.Append(test.Late).ToArray()));
            Assert(!LedgerInstance.SameProjectionInputs(inventory, localBlocks.Append(localBlocks[0]).ToArray()));
            Assert(!LedgerInstance.SameProjectionInputs(inventory, localBlocks.Skip(1).ToArray()));

            int calls = 0;
            ledger.BindMutationSharedHistory(local => ++calls switch
            {
                1 => local.ToArray(),
                2 => local.Concat(local).DistinctBy(b => b.Hash).ToArray(),
                3 => local.Append(test.Late).ToArray(),
                4 => throw new LedgerException("SHARED_HISTORY_UNRESOLVED", 4, "Untrusted location"),
                5 => local.Reverse().ToArray(),
                _ => local.Select(b => BlockCodec.Parse(b.Raw.ToArray())).ToArray()
            });
            void SameCut()
            {
                var actual = ledger.CaptureProjectionHistory();
                Assert(actual.Local.Blocks.Select(ObservationValue).SequenceEqual(expected.Local.Blocks.Select(ObservationValue)));
                Assert(actual.Local.AuthorizedKeys.SetEquals(expected.Local.AuthorizedKeys));
                Assert(LedgerInstance.EncodeProjectionHistoryFrame(actual.Active)
                    .SequenceEqual(LedgerInstance.EncodeProjectionHistoryFrame(expected.Active)));
            }
            SameCut();
            SameCut();
            Assert(ObservationError(() => ledger.CaptureProjectionHistory()) == "HISTORY_RECONCILIATION_REQUIRED:4");
            Assert(ObservationError(() => ledger.CaptureProjectionHistory()) == "SHARED_HISTORY_UNRESOLVED:4");
            SameCut();
            SameCut();
            Assert(calls == 6);
        });

        Check("projection never trusts reference equality across an arbitrary callback", () =>
        {
            var test = Qa014ActivePublication("projection-alias");
            using var ledger = LedgerInstance.Open(test.Root);
            ledger.BindMutationSharedHistory(local =>
            {
                local.Single(b => b.Id == test.Original.Id).Signer[0] ^= 1;
                return local;
            });
            Assert(ObservationError(() => ledger.CaptureProjectionHistory()) == "HISTORY_RECONCILIATION_REQUIRED:4");
        });

        Check("observation view preserves 128-event results and reduces full inventories 128 to 1", () =>
        {
            var root = Path.Combine(Scratch, "observation-count-" + Guid.NewGuid().ToString("N"));
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.Open(root);
            var genesis = ledger.InitializeLedger();
            var events = Enumerable.Range(0, 128).Select(_ =>
                new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))).ToArray();
            var published = events.Take(8).Select((e, i) =>
                ledger.PublishForTesting(e.Body, e.BlockId, genesis.Timestamp + i + 1).Block).ToArray();
            var intent = ObservationIntent(ledger, events);
            var path = ledger.BlockPath(published[0], false);
            var marker = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
            File.Move(path, marker);
            int inventories = 0, authorizations = 0;
            // One signed confirmation artifact is encountered exactly once per
            // full inventory. This uses the existing internal evidence callback;
            // there is no production counter or new instrumentation seam.
            ledger.BindMutationConfirmationEvidence(block => {
                inventories++;
                return block.Hash == published[0].Hash;
            });
            ledger.BindMutationSharedHistory(blocks => { authorizations++; return blocks; });
            var before = Qa014Inventory(root);
            var single = events.Select(e => ObservationValue(ledger.ObserveMutationOriginal(e.BlockId, e.Body))).ToArray();
            int oldInventories = inventories, oldAuthorizations = authorizations;
            inventories = authorizations = 0;
            var bulk = ObserveBatch(ledger, intent);
            Assert(single.SequenceEqual(bulk) && bulk.Take(8).All(x => x != "missing") &&
                bulk.Skip(8).All(x => x == "missing"));
            Assert(oldInventories == 128 && inventories == 1, "Inventory count must be one coherent capture");
            Assert(oldAuthorizations == 8 && authorizations == 1, "Authorization view must be evaluated once");
            Assert(before.SequenceEqual(Qa014Inventory(root)), "Observation changed retained evidence");
            Console.WriteLine($"OBSERVATION_COST events=128 before_inventory={oldInventories} after_inventory={inventories} before_authorization={oldAuthorizations} after_authorization={authorizations}");
        });

        Check("one retained scan for local history and originals, fresh evidence on failure", () =>
        {
            var root = Path.Combine(Scratch, "one-view-" + Guid.NewGuid().ToString("N"));
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.Open(root);
            var genesis = ledger.InitializeLedger();
            var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
            var block = ledger.PublishForTesting(body, Guid.NewGuid(), genesis.Timestamp + 1).Block;
            var intent = ObservationIntent(ledger, new IntentEvent(block.Id, body));
            var path = ledger.BlockPath(block, false);
            var marker = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
            File.Move(path, marker);
            int scans = 0, shared = 0;
            ledger.BindMutationConfirmationEvidence(b => { scans++; return b.Hash == block.Hash; });
            ledger.BindMutationSharedHistory(local => { shared++; return local; });
            var expected = ledger.EvaluateRetained().Blocks.Select(ObservationValue).ToArray();
            var originals = ObserveBatch(ledger, intent);
            int baseline = scans;
            scans = shared = 0;
            var view = new LedgerInstance.RetainedObservation(ledger);
            Assert(expected.SequenceEqual(view.EvaluateLocal().Blocks.Select(ObservationValue)));
            Assert(shared == 0);
            var actual = new List<string>();
            view.Visit(intent, (_, value) => actual.Add(ObservationValue(value)));
            Assert(originals.SequenceEqual(actual) && shared == 1 && baseline == 2 && scans == 1);
            Console.WriteLine($"RETAINED_COST before_inventory={baseline} after_inventory={scans}");

            File.WriteAllBytes(marker, block.Raw[..20]);
            string Refusal(LedgerInstance.RetainedObservation prior, bool fresh)
            {
                try
                {
                    if (fresh) _ = new LedgerInstance.RetainedObservation(ledger);
                    else prior.Visit(intent, (_, _) => throw new Exception("Stale original"), refresh: true);
                }
                catch (LedgerException e) { return e.Code; }
                throw new Exception("Expected corrupt history refusal");
            }
            Assert(Refusal(view, false) == "RECOVERY_REQUIRED" && Refusal(view, true) == "RECOVERY_REQUIRED");
        });

        Check("observation view refreshes after publication and confirmation recovery", () =>
        {
            var root = Path.Combine(Scratch, "observation-fresh-" + Guid.NewGuid().ToString("N"));
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.Open(root);
            var genesis = ledger.InitializeLedger();
            var e = new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())));
            var intent = ObservationIntent(ledger, e);
            Assert(ObserveBatch(ledger, intent).Single() == "missing");
            var published = ledger.PublishForTesting(e.Body, e.BlockId, genesis.Timestamp + 1).Block;
            Assert(ObserveBatch(ledger, intent).Single() == ObservationValue(ledger.ObserveMutationOriginal(e.BlockId, e.Body)));
            var path = ledger.BlockPath(published, false);
            var marker = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
            File.Move(path, marker);
            Assert(ObservationError(() => ObserveBatch(ledger, intent)).StartsWith("RECOVERY_REQUIRED:"));
            ledger.BindMutationConfirmationEvidence(block => block.Hash == published.Hash);
            Assert(ObserveBatch(ledger, intent).Single() != "missing");
            File.Move(marker, path);
            Assert(ObserveBatch(ledger, intent).Single() == ObservationValue(ledger.ObserveMutationOriginal(e.BlockId, e.Body)));
            File.Delete(path);
            Assert(ObserveBatch(ledger, intent).Single() == "missing", "An earlier view survived a later observation");
        });

        Check("observation view refreshes local revocation and restored authority", () =>
        {
            var test = Qa014ActivePublication("observation-local");
            using var ledger = LedgerInstance.Open(test.Root);
            var intent = ObservationIntent(ledger, new IntentEvent(test.Original.Id, test.Original.EventBytes));
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
            ledger.Import(test.Late.Raw, out _);
            var archived = ObserveBatch(ledger, intent).Single();
            Assert(archived.Contains("|quarantined|unauthorized|") &&
                archived == ObservationValue(ledger.ObserveMutationOriginal(test.Original.Id, test.Original.EventBytes)));
            Assert(ObservationError(ledger.RequireMutationAuthority).StartsWith("NOT_AUTHORIZED:"));
            ledger.Import(BlockCodec.Create(test.Original.LedgerId, Guid.NewGuid(), 250, test.ParentSeed,
                EventCodec.Encode(new(0x20, PublicKey: test.OwnerKey))), out _);
            ledger.RequireMutationAuthority();
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
        });

        Check("observation view refreshes shared known-history authority between calls", () =>
        {
            var test = Qa014ActivePublication("observation-shared");
            using var ledger = LedgerInstance.Open(test.Root);
            bool revoked = false;
            ledger.BindMutationSharedHistory(local => revoked ? local.Append(test.Late).ToArray() : local);
            var intent = ObservationIntent(ledger, new IntentEvent(test.Original.Id, test.Original.EventBytes));
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
            revoked = true;
            Assert(ObserveBatch(ledger, intent).Single().Contains("|quarantined|unauthorized|"));
            Assert(ObservationError(ledger.RequireMutationAuthority).StartsWith("NOT_AUTHORIZED:"));
            revoked = false;
            ledger.RequireMutationAuthority();
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
        });

        Check("observation view refreshes pending authority after late revocation and repair", () =>
        {
            var root = Path.Combine(Scratch, "observation-pending-" + Guid.NewGuid().ToString("N"));
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.Open(root);
            var parentSeed = RandomNumberGenerator.GetBytes(32);
            var middleSeed = RandomNumberGenerator.GetBytes(32);
            var middleKey = Signing.PublicKey(middleSeed);
            var ledgerId = Binary.Hex(Signing.PublicKey(parentSeed));
            var genesis = BlockCodec.Parse(BlockCodec.Create(ledgerId, Guid.NewGuid(), 0, parentSeed, null));
            ledger.Join(ledgerId, genesis.Hash, genesis.Raw);
            ledger.Import(BlockCodec.Create(ledgerId, Guid.NewGuid(), 100, parentSeed,
                EventCodec.Encode(new(0x20, PublicKey: middleKey))), out _);
            ledger.Import(BlockCodec.Create(ledgerId, Guid.NewGuid(), 150, middleSeed,
                EventCodec.Encode(new(0x20, PublicKey: Convert.FromHexString(ledger.PublicKey)))), out _);
            var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
            var original = ledger.PublishForTesting(body, timestamp: 300).Block;
            var intent = ObservationIntent(ledger, new IntentEvent(original.Id, body));
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
            var late = Qa014Revoke(ledgerId, 125, parentSeed, middleKey, middleKey,
                bytes => Signing.Sign(middleSeed, bytes));
            ledger.Import(late.Raw, out _);
            var pending = ObserveBatch(ledger, intent).Single();
            Assert(pending.Contains("|pending|pending|") &&
                pending == ObservationValue(ledger.ObserveMutationOriginal(original.Id, body)));
            ledger.Import(BlockCodec.Create(ledgerId, Guid.NewGuid(), 140, parentSeed,
                EventCodec.Encode(new(0x20, PublicKey: middleKey))), out _);
            Assert(ObserveBatch(ledger, intent).Single().Contains("|retained|authorized|"));
        });

        foreach (var damage in new[] { "truncated", "bad-integrity", "wrong-name", "missing-genesis", "wrong-body", "temporary", "signed-temporary", "conflicting-guid" })
            Check("observation view preserves refusal and bytes for " + damage, () =>
            {
                var test = Qa014Data("observation-" + damage);
                using var ledger = LedgerInstance.Open(test.Root);
                var original = test.Block;
                byte[] body = original.EventBytes;
                Guid id = original.Id;
                var path = ledger.BlockPath(original, false);
                switch (damage)
                {
                    case "truncated": File.WriteAllBytes(path, original.Raw[..20]); break;
                    case "bad-integrity":
                        var corrupt = original.Raw.ToArray(); corrupt[^1] ^= 1; File.WriteAllBytes(path, corrupt); break;
                    case "wrong-name": File.Move(path, path + ".wrong.BLK"); break;
                    case "missing-genesis": File.Delete(ledger.BlockPath(test.Genesis, false)); break;
                    case "wrong-body": body = EventCodec.Encode(new(0x11, Guid.NewGuid())); break;
                    case "signed-temporary":
                        File.Move(path, Path.Combine(test.Root, "BLK", ".uddl-original.tmp")); break;
                    case "conflicting-guid":
                        var conflicting = BlockCodec.Parse(BlockCodec.Create(original.LedgerId, original.Id,
                            original.Timestamp + 1, RandomNumberGenerator.GetBytes(32), body));
                        File.WriteAllBytes(ledger.BlockPath(conflicting, false), conflicting.Raw); break;
                    case "temporary":
                        id = Guid.NewGuid();
                        File.WriteAllBytes(Path.Combine(test.Root, "BLK", ".uddl-observation.tmp"), [1, 2, 3]); break;
                }
                var intent = ObservationIntent(ledger, new IntentEvent(id, body));
                var before = Qa014Inventory(test.Root);
                var expected = ObservationError(() => ledger.ObserveMutationOriginal(id, body));
                Assert(expected == ObservationError(() => ObserveBatch(ledger, intent)));
                Assert(before.SequenceEqual(Qa014Inventory(test.Root)), "Refusal modified evidence");
            });

        Check("fresh Prepare preserves shared refusal before corrupt local history", () =>
        {
            var test = Qa014Data("observation-shared-first");
            using var ledger = LedgerInstance.Open(test.Root);
            var path = ledger.BlockPath(test.Block, false);
            File.WriteAllBytes(path, test.Block.Raw[..20]);
            var intent = ObservationIntent(ledger, new IntentEvent(test.Block.Id, test.Block.EventBytes));
            var before = Qa014Inventory(test.Root);
            var shared = ObservationError(() => ledger.ObserveMutationOriginals(intent,
                (_, _) => throw new Exception("Unexpected local result"), block => {
                    Assert(block == test.Block.Id);
                    throw new LedgerException("SHARED_HISTORY_UNRESOLVED", 4, "Synthetic shared refusal");
                }));
            Assert(shared == "SHARED_HISTORY_UNRESOLVED:4");
            var local = ObservationError(() => ledger.ObserveMutationOriginals(intent, (_, _) => { },
                block => Assert(block == test.Block.Id)));
            Assert(local == "RECOVERY_REQUIRED:4" && before.SequenceEqual(Qa014Inventory(test.Root)));
        });

        Check("observation visitor preserves earlier receipt-error precedence and releases its view", () =>
        {
            var test = Qa014Data("observation-order");
            using var ledger = LedgerInstance.Open(test.Root);
            var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
            var later = ledger.PublishForTesting(body, timestamp: test.Block.Timestamp + 1).Block;
            var intent = ObservationIntent(ledger, new IntentEvent(test.Block.Id, test.Block.EventBytes),
                new IntentEvent(later.Id, EventCodec.Encode(new(0x11, Guid.NewGuid()))));
            var error = ObservationError(() => ledger.ObserveMutationOriginals(intent, (i, _) => {
                if (i == 0) throw new LedgerException("REQUEST_HISTORY_INCOMPLETE", 4, "Synthetic earlier receipt refusal");
            }));
            Assert(error == "REQUEST_HISTORY_INCOMPLETE:4");
            var good = ObservationIntent(ledger, new IntentEvent(later.Id, body));
            Assert(ObserveBatch(ledger, good).Single() != "missing");
        });
    }
}
