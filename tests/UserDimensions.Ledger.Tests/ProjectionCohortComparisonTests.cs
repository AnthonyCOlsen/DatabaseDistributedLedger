using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static void RunProjectionCohortComparison()
    {
        Directory.CreateDirectory(Scratch);
        var root = Path.Combine(Scratch, "projection-cohort");
        var historyRoot = Path.Combine(Scratch, "history");
        var witness = Path.Combine(Scratch, "witness");
        var files = new DurableFiles();
        files.Directory(historyRoot);
        files.Directory(witness);
        LedgerInstance.Initialize(root);
        using var ledger = LedgerInstance.OpenOwned(root);
        var genesis = ledger.InitializeLedger();
        SignedBlock last = genesis;
        for (int i = 1; i <= 4; i++)
            last = ledger.PublishForTesting(EventCodec.Encode(new(0x11, Guid.NewGuid())),
                Guid.NewGuid(), genesis.Timestamp + i).Block;
        var key = RandomNumberGenerator.GetBytes(32);
        MutationCheckpoints.Provision(witness, ledger.Manifest, key, files);
        using var checkpoints = new MutationCheckpoints(witness, ledger.Manifest, key, files);
        using var history = new MutationHistory(historyRoot, ledger.Manifest, key, files, checkpoints);
        CryptographicOperations.ZeroMemory(key);
        history.Initialize(ledger.EvaluateRetained());

        (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) Original()
        {
            history.Verify(ledger.EvaluateRetained());
            ledger.RequireSettledMutationArtifacts();
            var capture = ledger.CaptureProjectionHistory();
            history.Verify(capture.Local);
            return capture;
        }

        (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) Candidate()
        {
            var capture = ledger.CaptureSettledProjectionHistory(history);
            history.Verify(capture.Local);
            return capture;
        }

        var path = ledger.BlockPath(last, false);
        var marker = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
        bool allow = true;
        int confirmations = 0;
        ledger.BindMutationConfirmationEvidence(block => {
            confirmations++;
            return allow && block.Hash == last.Hash;
        });
        Check("settled cohort preserves strict marker and first refusal on every capture", () =>
        {
            var before = Qa014Inventory(root);
            File.Move(path, marker);
            void Refused(string code)
            {
                var held = Qa014Inventory(root);
                Assert(ObservationError(() => Original()) == code);
                Assert(ObservationError(() => Candidate()) == code);
                Assert(held.SequenceEqual(Qa014Inventory(root)));
            }
            // A successful confirmation still cannot admit a noncanonical file.
            Refused("RECOVERY_REQUIRED:4");
            var unexplained = Path.Combine(root, "BLK", "unexplained.tmp");
            File.WriteAllBytes(unexplained, [1]);
            Refused("SHARED_PUBLICATION_UNRESOLVED:4");
            allow = false;
            Refused("RECOVERY_REQUIRED:4");
            Assert(confirmations == 6);
            File.Delete(unexplained);
            File.Move(marker, path);
            byte[] good = File.ReadAllBytes(path);
            _ = Candidate();
            File.WriteAllBytes(path, good[..^1]);
            Refused("RECOVERY_REQUIRED:4");
            File.WriteAllBytes(path, good);
            Assert(Candidate().Active.Count == 5 && before.SequenceEqual(Qa014Inventory(root)));
        });

        Check("five exact signed blocks: paired capture validation counts and elapsed time", () =>
        {
            var before = Qa014Inventory(Scratch);
            var expected = Original();
            byte[] frame = LedgerInstance.EncodeProjectionHistoryFrame(expected.Active);
            string[] dispositions = expected.Local.Blocks.Select(ObservationValue).ToArray();
            void Measure(string name, bool optimized)
            {
                var sink = LogRoot();
                long started;
                double ms;
                (AuthorizationSnapshot Local, IReadOnlyList<SignedBlock> Active) actual;
                using (var writer = new EventLogWriter("LEDGER_SERVICE", "cohort-control", _ => { }))
                {
                    using var context = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
                    started = Stopwatch.GetTimestamp();
                    actual = optimized ? Candidate() : Original();
                    ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    EventDiagnostics.RequireHealthy();
                }
                var rows = TriggerRows(sink, "OPERATION_FINISHED")
                    .Select(row => row.GetProperty("details")).Where(d => d.GetProperty("operation").GetString() == "VALIDATE").ToArray();
                Assert(rows.All(d => d.GetProperty("result").GetString() == "SUCCESS"));
                Assert(rows.Length == (optimized ? 5 : 10));
                Assert(LedgerInstance.EncodeProjectionHistoryFrame(actual.Active).AsSpan().SequenceEqual(frame));
                Assert(dispositions.SequenceEqual(actual.Local.Blocks.Select(ObservationValue)));
                Assert(actual.Local.AuthorizedKeys.SetEquals(expected.Local.AuthorizedKeys));
                Console.WriteLine(FormattableString.Invariant($"COHORT {name} validations={rows.Length} elapsed_ms={ms:F3}"));
            }
            Measure("reference-A", false);
            Measure("candidate-A", true);
            Measure("candidate-B", true);
            Measure("reference-B", false);
            Assert(before.SequenceEqual(Qa014Inventory(Scratch)));
        });
    }
}
