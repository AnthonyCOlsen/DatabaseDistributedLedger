using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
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
            void Measure(string scenario, int count, int extra)
            {
                var before = Qa014Inventory(Scratch);
                int Count(Func<IReadOnlyList<SignedBlock>> capture, out byte[] frame)
                {
                    var log = LogRoot();
                    using (var writer = new EventLogWriter("LEDGER_SERVICE", "candidate-control", _ => { }))
                    {
                        using var context = EventDiagnostics.Enter(new(writer, log, "SERVICE", new()));
                        frame = LedgerInstance.EncodeProjectionHistoryFrame(capture());
                        EventDiagnostics.RequireHealthy();
                    }
                    var rows = TriggerRows(log, "OPERATION_FINISHED").Select(r => r.GetProperty("details"))
                        .Where(d => d.GetProperty("operation").GetString() == "VALIDATE").ToArray();
                    Assert(rows.All(d => d.GetProperty("result").GetString() == "SUCCESS"));
                    return rows.Length;
                }
                int oldCount = Count(Reference, out var expected);
                int newCount = Count(Candidate, out var actual);
                Console.WriteLine($"CANDIDATE {scenario} before={oldCount} after={newCount}");
                Assert(oldCount == 4 + count && newCount == 4 + extra);
                Assert(actual.SequenceEqual(expected) && before.SequenceEqual(Qa014Inventory(Scratch)));
            }
            Measure("zero", 0, 0);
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
            ledger.BindMutationSharedHistory(local => local);
            Measure("general-callback", 3, 3);
        });
    }
}
