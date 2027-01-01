using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static void WritableParseComparison()
    {
        Directory.CreateDirectory(Scratch);
        Check("writable history accepts only private exact final parses", () =>
        {
            var root = Path.Combine(Scratch, "ledger");
            var state = Path.Combine(Scratch, "history");
            var directory = Path.Combine(state, "candidates");
            var witness = Path.Combine(Scratch, "witness");
            var files = new DurableFiles();
            files.Directory(state);
            files.Directory(directory);
            files.Directory(witness);
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.OpenOwned(root);
            var genesis = ledger.InitializeLedger();
            var target = MutationOriginalIdentity.Target(root + ".DLDB");
            var key = RandomNumberGenerator.GetBytes(32);
            MutationCheckpoints.Provision(witness, ledger.Manifest, key, files);
            using var checkpoints = new MutationCheckpoints(witness, ledger.Manifest, key, files);
            using var history = new MutationHistory(state, ledger.Manifest, key, files, checkpoints);
            using var generations = new MutationRetainedGenerations(new(target, state, witness), files);
            history.Initialize(ledger.EvaluateRetained());

            void Reference()
            {
                var snapshot = ledger.EvaluateRetained();
                history.Verify(snapshot);
                generations.VerifyKnownHistory(snapshot);
                _ = generations.CaptureClaims();
                ledger.RequireSettledMutationArtifacts();
                history.VerifySharedCandidates(snapshot, ledger.Limits);
            }
            void Compare(string name, int before, int after, string? expected = null)
            {
                var saved = Qa014Inventory(Scratch);
                int Count(Action check)
                {
                    var log = LogRoot();
                    string? error = null;
                    using (var writer = new EventLogWriter("LEDGER_SERVICE", "writable-control", _ => { }))
                    {
                        using var context = EventDiagnostics.Enter(new(writer, log, "SERVICE", new()));
                        try { check(); }
                        catch (LedgerException e) { error = e.Code; }
                        catch (InvalidDataException e) { error = e.Message; }
                        EventDiagnostics.RequireHealthy();
                    }
                    Assert(error == expected && saved.SequenceEqual(Qa014Inventory(Scratch)));
                    var starts = TriggerRows(log, "OPERATION_STARTED").Select(r => r.GetProperty("details"))
                        .Where(d => d.GetProperty("operation").GetString() == "VALIDATE")
                        .Select(d => d.GetProperty("operation_id").GetString()).ToArray();
                    var ends = TriggerRows(log, "OPERATION_FINISHED").Select(r => r.GetProperty("details"))
                        .Where(d => d.GetProperty("operation").GetString() == "VALIDATE").ToArray();
                    Assert(starts.Distinct().Count() == ends.Length &&
                        starts.SequenceEqual(ends.Select(d => d.GetProperty("operation_id").GetString())));
                    Assert(ends.Count(d => d.GetProperty("result").GetString() == "FAILURE") ==
                        (expected == "BAD_SIGNATURE" ? 1 : 0));
                    return ends.Length;
                }
                int oldCount = Count(Reference);
                int newCount = Count(() => history.VerifyWritableHistory(ledger, generations));
                Console.WriteLine($"WRITABLE {name} before={oldCount} after={newCount} {expected}");
                Assert(oldCount == before && newCount == after);
            }
            Compare("empty", 1, 1);
            var request = Guid.NewGuid();
            SignedBlock block = genesis;
            for (int i = 1; i <= 3; i++)
            {
                block = ledger.PublishForTesting(EventCodec.Encode(new(0x11, Guid.NewGuid())),
                    Guid.NewGuid(), genesis.Timestamp + i, compress: i == 2).Block;
                var snapshot = ledger.EvaluateRetained();
                history.StagePublication(snapshot, block, request, i - 1, ledger.Limits);
                history.Complete(snapshot);
                Compare($"final-{i}", 2 * i + 1, i + 1);
                if (i != 1) continue;
                var path = Path.Combine(directory, block.Id.ToString("N") + ".candidate");
                foreach (var leaf in new[] { ".confirm-" + Path.GetFileName(path), $".uddl-{Guid.NewGuid():N}.tmp" })
                {
                    var held = Path.Combine(directory, leaf);
                    File.Move(path, held);
                    try { Compare(leaf.StartsWith(".confirm-", StringComparison.Ordinal) ? "confirm" : "temporary", 3, 3); }
                    finally { File.Move(held, path); }
                }
                var good = File.ReadAllBytes(path);
                var changed = good.ToArray();
                changed[^33] ^= 1;
                var loose = Path.Combine(root, "BLK", "unexplained.tmp");
                try
                {
                    File.WriteAllBytes(path, changed);
                    File.WriteAllBytes(loose, [1]);
                    try { Compare("settled-first", 2, 2, "SHARED_PUBLICATION_UNRESOLVED"); }
                    finally { File.Delete(loose); }
                    Compare("envelope", 2, 2, "Untrusted signed candidate envelope.");
                    HMACSHA256.HashData(key, changed.AsSpan(..^32), changed.AsSpan(^32));
                    File.WriteAllBytes(path, changed);
                    Compare("changed-payload", 3, 3, "BAD_SIGNATURE");
                }
                finally { File.WriteAllBytes(path, good); }
            }
            CryptographicOperations.ZeroMemory(key);
            var original = ledger.BlockPath(block, false);
            var marker = Path.Combine(Path.GetDirectoryName(original)!, ".confirm-" + Path.GetFileName(original));
            int callbacks = 0;
            ledger.BindMutationConfirmationEvidence(b => { callbacks++; return b.Hash == block.Hash; });
            File.Move(original, marker);
            try { Compare("retained-confirm", 7, 7); }
            finally { File.Move(marker, original); }
            Assert(callbacks == 2);
            ledger.BindMutationSharedHistory(_ => throw new Exception("Unexpected peer access"));
            Compare("external", 7, 7);
        });
    }

    [SupportedOSPlatform("windows")]
    internal static void CandidateParseComparison()
    {
        Directory.CreateDirectory(Scratch);
        Check("owned candidate parses and independent evidence checks", () =>
        {
            var root = Path.Combine(Scratch, "ledger");
            var state = Path.Combine(Scratch, "history");
            var directory = Path.Combine(state, "candidates");
            var witness = Path.Combine(Scratch, "witness");
            var files = new DurableFiles();
            files.Directory(state);
            files.Directory(directory);
            files.Directory(witness);
            LedgerInstance.Initialize(root);
            using var ledger = LedgerInstance.OpenOwned(root);
            var genesis = ledger.InitializeLedger();
            var target = MutationOriginalIdentity.Target(root + ".DLDB");
            var blocks = Enumerable.Range(1, 3).Select(i =>
                ledger.PublishForTesting(EventCodec.Encode(new(0x11, Guid.NewGuid())),
                    Guid.NewGuid(), genesis.Timestamp + i, compress: i == 2).Block).ToArray();
            var key = RandomNumberGenerator.GetBytes(32);
            MutationCheckpoints.Provision(witness, ledger.Manifest, key, files);
            using var checkpoints = new MutationCheckpoints(witness, ledger.Manifest, key, files);
            using var history = new MutationHistory(state, ledger.Manifest, key, files, checkpoints);
            using var generations = new MutationRetainedGenerations(new(target, state, witness), files);
            var snapshot = ledger.EvaluateRetained();
            history.Initialize(snapshot);

            IReadOnlyList<SignedBlock> Reference()
            {
                var captured = ledger.CaptureSettledProjectionHistory(history);
                history.Verify(captured.Local);
                generations.VerifyKnownHistory(captured.Local);
                history.VerifySharedCandidates(captured.Local, ledger.Limits);
                return captured.Active;
            }
            IReadOnlyList<SignedBlock> Candidate() => history.CaptureVerifiedProjection(ledger, generations);
            bool peerCopies = false;
            void Measure(string scenario, int count, int extra)
            {
                var before = Qa014Inventory(Scratch);
                int Count(Func<IReadOnlyList<SignedBlock>>? capture, out byte[] frame)
                {
                    var retained = new LedgerInstance.RetainedObservation(ledger);
                    var local = retained.EvaluateLocal();
                    history.Verify(local);
                    var log = LogRoot();
                    using (var writer = new EventLogWriter("LEDGER_SERVICE", "candidate-control", _ => { }))
                    {
                        using var context = EventDiagnostics.Enter(new(writer, log, "SERVICE", new()));
                        var active = capture is null ? history.CaptureVerifiedProjection(ledger, generations, retained) : capture();
                        if (capture is null)
                            Assert(active.All(block => local.Blocks.Any(x => ReferenceEquals(x.Block, block)) == ledger.HasOwnerOnlyHistory));
                        frame = LedgerInstance.EncodeProjectionHistoryFrame(active);
                        EventDiagnostics.RequireHealthy();
                    }
                    var rows = TriggerRows(log, "OPERATION_FINISHED").Select(r => r.GetProperty("details"))
                        .Where(d => d.GetProperty("operation").GetString() == "VALIDATE").ToArray();
                    Assert(rows.All(d => d.GetProperty("result").GetString() == "SUCCESS"));
                    var starts = TriggerRows(log, "OPERATION_STARTED").Select(r => r.GetProperty("details"))
                        .Where(d => d.GetProperty("operation").GetString() == "VALIDATE")
                        .Select(d => d.GetProperty("operation_id").GetString()).ToArray();
                    Assert(starts.Distinct().Count() == rows.Length &&
                        starts.SequenceEqual(rows.Select(d => d.GetProperty("operation_id").GetString())));
                    return rows.Length;
                }
                int oldCount = Count(Reference, out var expected);
                int newCount = Count(Candidate, out var actual);
                int observed = Count(null, out var observedFrame);
                Assert(observed == (ledger.HasOwnerOnlyHistory ? extra : newCount) && expected.SequenceEqual(observedFrame));
                Console.WriteLine($"OBSERVE {scenario} projection={observed}");
                Console.WriteLine($"CANDIDATE {scenario} before={oldCount} after={newCount}");
                Assert(oldCount == 4 + count + (peerCopies ? 4 : 0) && newCount == 4 + extra);
                Assert(actual.SequenceEqual(expected) && before.SequenceEqual(Qa014Inventory(Scratch)));
            }
            Measure("zero", 0, 0);
            // A changed setting or binding invalidates every prior parse, even for identical bytes.
            void Changed(string property, object value)
            {
                var info = typeof(LedgerInstance).GetProperty(property)!;
                var saved = info.GetValue(ledger);
                var view = new LedgerInstance.RetainedObservation(ledger);
                var prior = view.EvaluateLocal();
                try
                {
                    info.SetValue(ledger, value);
                    var fresh = view.ReadProjectionInventory(ledger);
                    Assert(fresh.Count == 4 && fresh.All(x => prior.Blocks.All(y => !ReferenceEquals(x.Block, y.Block))));
                }
                finally { info.SetValue(ledger, saved); }
            }
            Changed(nameof(ledger.Limits), ledger.Limits with { PerBlockTimeoutSeconds = 61 });
            Changed(nameof(ledger.Manifest), ledger.Manifest with { Binding = null });
            var original = ledger.BlockPath(blocks[0], false);
            var archive = ledger.BlockPath(blocks[0], true);
            var priorView = new LedgerInstance.RetainedObservation(ledger);
            var ordered = priorView.ReadProjectionInventory(ledger);
            var moved = ordered.Single(x => x.Path == original);
            File.Move(original, archive);
            try
            {
                var fresh = priorView.ReadProjectionInventory(ledger);
                Assert(!ReferenceEquals(moved.Block, fresh.Single(x => x.Path == archive).Block));
            }
            finally { File.Move(archive, original); }
            // Removing an early entry shifts later paths. No matches beyond the first difference.
            var first = ordered.Take(3).First(x => !x.Block.IsGenesis);
            File.Move(first.Path, first.Path + ".held");
            try
            {
                var fresh = priorView.ReadProjectionInventory(ledger);
                Assert(fresh.Count == 3 && fresh.Skip(ordered.IndexOf(first)).All(x =>
                    ordered.All(y => !ReferenceEquals(x.Block, y.Block))));
            }
            finally { File.Move(first.Path + ".held", first.Path); }
            var raw = File.ReadAllBytes(original);
            var damaged = raw.ToArray();
            damaged[^1] ^= 1;
            var loose = Path.Combine(root, "BLK", "unexplained.tmp");
            File.WriteAllBytes(original, damaged);
            File.WriteAllBytes(loose, [1]);
            try
            {
                var log = LogRoot();
                using (var writer = new EventLogWriter("LEDGER_SERVICE", "malformed-control", _ => { }))
                {
                    using var context = EventDiagnostics.Enter(new(writer, log, "SERVICE", new()));
                    try { ledger.CaptureSettledProjectionHistory(history, priorView); throw new Exception("Damage missed"); }
                    catch (LedgerException ex) when (ex.Code == "RECOVERY_REQUIRED") { }
                    EventDiagnostics.RequireHealthy();
                }
                var start = TriggerRows(log, "OPERATION_STARTED").Single().GetProperty("details");
                var finish = TriggerRows(log, "OPERATION_FINISHED").Single().GetProperty("details");
                Assert(start.GetProperty("operation").GetString() == "VALIDATE" &&
                    start.GetProperty("operation_id").GetString() == finish.GetProperty("operation_id").GetString() &&
                    finish.GetProperty("result").GetString() == "FAILURE");
            }
            finally { File.Delete(loose); File.WriteAllBytes(original, raw); }
            int calls = 0;
            ledger.BindMutationConfirmationEvidence(b => { calls++; return b.Hash == blocks[0].Hash; });
            var marker = Path.Combine(Path.GetDirectoryName(original)!, ".confirm-" + Path.GetFileName(original));
            File.Move(original, marker);
            try
            {
                var marked = new LedgerInstance.RetainedObservation(ledger);
                try { ledger.CaptureSettledProjectionHistory(history, marked); throw new Exception("Marker admitted"); }
                catch (LedgerException ex) when (ex.Code == "RECOVERY_REQUIRED") { }
                Assert(calls == 2);
            }
            finally { File.Move(marker, original); }
            var request = Guid.NewGuid();
            for (int i = 0; i < blocks.Length; i++)
            {
                history.StagePublication(snapshot, blocks[i], request, i, ledger.Limits, retainUnchangedCandidate: true);
                history.Complete(snapshot);
                if (i == 0) Measure("one", 1, 0);
            }
            Measure("three", 3, 0);
            var path = Path.Combine(directory, blocks[0].Id.ToString("N") + ".candidate");
            foreach (var leaf in new[] { ".confirm-" + Path.GetFileName(path), $".uddl-{Guid.NewGuid():N}.tmp" })
            {
                var held = Path.Combine(directory, leaf);
                File.Move(path, held);
                try { Measure(leaf.StartsWith(".confirm-", StringComparison.Ordinal) ? "confirm" : "temporary", 3, 1); }
                finally { File.Move(held, path); }
            }

            var good = File.ReadAllBytes(path);
            void Refuse(byte[] bytes, string error)
            {
                File.WriteAllBytes(path, bytes);
                try
                {
                    var before = Qa014Inventory(Scratch);
                    foreach (var read in new Func<IReadOnlyList<SignedBlock>>[] { Reference, Candidate })
                    {
                        try { read(); throw new Exception("Invalid candidate accepted"); }
                        catch (InvalidDataException ex) when (ex.Message == error) { }
                        catch (LedgerException ex) when (ex.Code == error) { }
                        Assert(before.SequenceEqual(Qa014Inventory(Scratch)));
                    }
                }
                finally { File.WriteAllBytes(path, good); }
            }
            var changed = good.ToArray();
            changed[^1] ^= 1;
            Refuse(changed, "Untrusted signed candidate envelope.");
            // Valid envelope, same ID, altered inner signature must force a full parse.
            changed[^33] ^= 1;
            HMACSHA256.HashData(key, changed.AsSpan(..^32), changed.AsSpan(^32));
            Refuse(changed, "BAD_SIGNATURE");
            CryptographicOperations.ZeroMemory(key);
            Throws("RESOURCE_LIMIT", () => history.VerifySharedCandidates(snapshot,
                ledger.Limits with { MaxRawBlockBytes = 1 }));
            int peers = 0;
            ledger.BindMutationSharedHistory(local =>
            {
                peers++;
                return peerCopies ? local.Select(x => BlockCodec.Parse(x.Raw)).ToArray() : local;
            });
            Measure("general-callback", 3, 3);
            Assert(peers == 3);
            peers = 0;
            peerCopies = true;
            Measure("independent-peer-copies", 3, 7);
            Assert(peers == 3);
        });
    }
}
