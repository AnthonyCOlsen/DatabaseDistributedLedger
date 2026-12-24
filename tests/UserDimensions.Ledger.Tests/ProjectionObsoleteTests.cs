using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using Decision = UserDimensions.Ledger.ProjectionReplayImage.UnsignedDisposition;
using Recovery = UserDimensions.Ledger.ProjectionObsoleteJournal.Recovery;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionObsoleteTests
{
    private static void Check(bool ok, string fact)
    {
        if (!ok) throw new InvalidOperationException(fact);
    }

    private static void Refused(string code, Action action)
    {
        try { action(); }
        catch (LedgerException e) when (e.Code == code) { return; }
        throw new InvalidOperationException("Expected " + code);
    }

    internal static void Run(bool store)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try { Exercise(key, store); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static void Exercise(byte[] key, bool store)
    {
        var signer = Binary.Hex(Signing.PublicKey(key));
        var genesis = BlockCodec.Create(signer, Guid.NewGuid(), 1, key, null);
        var support = Path.GetFullPath("obsolete-sample");
        var target = new MutationDatabaseTarget(support + ".DLDB", support, Guid.NewGuid(),
            signer, signer, BlockCodec.Parse(genesis).Hash);
        var original = new InstanceManifest(target.InstanceId, signer, new(signer, target.GenesisHash));
        var binding = new IntentBinding(Guid.NewGuid(), Guid.NewGuid(), original, 1);
        var table = Guid.NewGuid();
        var row = Guid.NewGuid();
        var gone = new ColumnDefinition(Guid.NewGuid(), "gone", "INTEGER", false, null);
        var kept = new ColumnDefinition(Guid.NewGuid(), "kept", "INTEGER", false, null);
        byte[] Sign(long time, LedgerEvent change) =>
            BlockCodec.Create(signer, Guid.NewGuid(), time, key, EventCodec.Encode(change));
        var create = Sign(2, new(0x10, table, Name: "items", Columns: [gone, kept]));
        var insert = Sign(3, new(1, table, row, Fields:
            [new(gone.Id, LedgerValue.Integer(1)), new(kept.Id, LedgerValue.Integer(2))]));
        var update = new LedgerEvent(2, table, row, Fields: [new(gone.Id, LedgerValue.Integer(7))]);
        var published = Sign(4, update);
        var drop = Sign(5, new(0x14, table, gone.Id));
        byte[][] inventory = [drop, insert, genesis, published, create];
        var cut = ProjectionReplayPlan.Create(target, inventory, 5, new());
        var expected = new[] { create, insert, published, drop }.Select(b => BlockCodec.Parse(b)).ToArray();
        Check(cut.OrderedOriginals().SequenceEqual(expected.Select(b => (b.Id, b.Hash))), "canonical cut");
        var applied = expected.ToDictionary(b => b.Id, b => b.Hash);
        // Synthetic checkpoint input, not an installed image or a readiness claim.
        var progress = new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(), Guid.NewGuid(),
            Binary.Sha512("fixture"u8.ToArray()), cut.HistoryDigest, 5, applied, 0);
        var item = new IntentEvent(Guid.NewGuid(), EventCodec.Encode(update));
        var intent = FrozenIntent.Capture(binding, [item]);
        var manifest = intent.ManifestCopy();
        var payload = intent.PayloadCopy();
        var proof = ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut, progress, out var decision)
            ?? throw new InvalidOperationException("Missing signed deletion proof");
        Check(decision == Decision.WhollyObsolete && proof.Block == item.BlockId &&
            proof.Request == binding.Request && proof.Position == 0 && proof.History == cut.HistoryDigest &&
            proof.Generation == progress.Generation && proof.Checkpoint == progress.Checkpoint, "evidence binding");
        using (var doc = JsonDocument.Parse(proof.Bytes))
        {
            var d = doc.RootElement.GetProperty("deletions").EnumerateArray().Single();
            Check(d.GetProperty("id").GetGuid() == expected[3].Id &&
                d.GetProperty("signed_sha512").GetString() == expected[3].Hash &&
                d.GetProperty("table").GetGuid() == table && d.GetProperty("entity").GetGuid() == gone.Id,
                "wrong deletion witness");
        }
        var copy = ProjectionObsoleteEvidence.Read(proof.Bytes.ToArray(), target, intent, 0);
        Check(copy.Block == proof.Block && copy.Request == proof.Request && copy.Bytes.SequenceEqual(proof.Bytes),
            "round trip");
        Refused("PROJECTION_CUT_CHANGED", () => ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut,
            progress with { CutoffUtcMs = 4 }));
        Refused("PROJECTION_CUT_CHANGED", () => ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut,
            progress with { Applied = expected.Reverse().ToDictionary(b => b.Id, b => b.Hash) }));
        Refused("PROJECTION_CUT_CHANGED", () => ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut,
            progress with { Applied = new Dictionary<Guid, string>(applied) { [expected[3].Id] = expected[2].Hash } }));
        var foreign = target with { InstanceId = Guid.NewGuid() };
        Refused("PROJECTION_CUT_CHANGED", () => ProjectionObsoleteEvidence.Evaluate(foreign, intent, 0, cut, progress));
        Refused("PROJECTION_RECOVERY_REQUIRED", () => ProjectionObsoleteEvidence.Read(proof.Bytes, foreign, intent, 0));
        var already = FrozenIntent.Capture(binding, [item with { BlockId = expected[2].Id }]);
        Refused("PUBLICATION_UNCERTAIN", () => ProjectionObsoleteEvidence.Evaluate(target, already, 0, cut, progress));
        var changed = FrozenIntent.Capture(binding with { Request = Guid.NewGuid() }, [item]);
        Refused("PROJECTION_RECOVERY_REQUIRED", () => ProjectionObsoleteEvidence.Read(proof.Bytes, target, changed, 0));

        var anotherBusiness = FrozenIntent.Capture(binding with { Business = Guid.NewGuid() }, [item]);
        Refused("PROJECTION_RECOVERY_REQUIRED", () => ProjectionObsoleteEvidence.Read(proof.Bytes, target, anotherBusiness, 0));

        void NoProof(LedgerEvent change, Decision wanted, ProjectionStagingWriter.VerifiedProgress state)
        {
            var other = FrozenIntent.Capture(binding, [item with { Body = EventCodec.Encode(change) }]);
            var evidence = ProjectionObsoleteEvidence.Evaluate(target, other, 0, cut, state, out var result);
            Check(evidence is null && result == wanted, "unexpected disposition " + result);
        }
        NoProof(update with { EntityId = Guid.NewGuid() }, Decision.Unresolved, progress);
        NoProof(update, Decision.Unresolved, progress with { Deferred = new HashSet<Guid> { expected[3].Id } });
        NoProof(new(2, table, row, Fields: [new(kept.Id, LedgerValue.Integer(8))]), Decision.Applicable, progress);
        var partial = new LedgerEvent(2, table, row, Fields:
            [new(gone.Id, LedgerValue.Integer(7)), new(kept.Id, LedgerValue.Integer(8))]);
        NoProof(partial, Decision.PartiallyOmitted, progress);
        var changedBody = FrozenIntent.Capture(binding, [item with { Body = EventCodec.Encode(partial) }]);
        Refused("PROJECTION_RECOVERY_REQUIRED", () => ProjectionObsoleteEvidence.Read(proof.Bytes, target, changedBody, 0));
        // A distinct signed fixture event checks the materialized survivor. Never sign the frozen original.
        var survivor = Sign(6, partial);
        var replay = ProjectionReplayImage.Build(ProjectionReplayPlan.Create(target, [.. inventory, survivor], 6, new()));
        var values = replay.Tables.Single().Rows[row];
        Check(values.Count == 1 && values[kept.Id] == LedgerValue.Integer(8) &&
            replay.Omissions.Single() == new ProjectionReplayImage.Omission(BlockCodec.Parse(survivor).Id, table, row, gone.Id)
            && replay.FullyOmitted.Count == 0 && replay.Deferred.Count == 0, "partial survivor");

        var repeated = ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut, progress)!;
        var replaced = ProjectionObsoleteEvidence.Evaluate(target, intent, 0, cut,
            progress with { Checkpoint = Guid.NewGuid() })!;
        Check(ProjectionObsoleteJournal.AssessCandidate(proof.Bytes, repeated.Bytes, true) == Recovery.Confirm &&
            ProjectionObsoleteJournal.AssessCandidate(proof.Bytes, replaced.Bytes, true) == Recovery.Archive &&
            ProjectionObsoleteJournal.AssessCandidate(proof.Bytes, null, true) == Recovery.Archive &&
            ProjectionObsoleteJournal.AssessCandidate(proof.Bytes, repeated.Bytes, false) == Recovery.Wait &&
            ProjectionObsoleteJournal.AssessCandidate(proof.Bytes, null, false) == Recovery.Wait, "recovery decisions");
        if (store && OperatingSystem.IsLinux()) Reopen(target, original, intent, proof, replaced);
        Check(intent.ManifestCopy().SequenceEqual(manifest) && intent.PayloadCopy().SequenceEqual(payload),
            "frozen bytes changed");
        Console.WriteLine("PASS obsolete evidence, refusal, partial survivor and recovery decisions");
    }

    // The caller supplies an empty, private, disposable Linux working directory.
    [SupportedOSPlatform("linux")]
    private static void Reopen(MutationDatabaseTarget target, InstanceManifest original, FrozenIntent intent,
        ProjectionObsoleteEvidence proof, ProjectionObsoleteEvidence replaced)
    {
        var root = Directory.GetCurrentDirectory();
        LinuxServicePaths.RequirePrivateRoot(root);
        Check(!Directory.EnumerateFileSystemEntries(root).Any(), "expected empty private workspace");
        var files = new DurableFiles();
        var service = Path.Combine(root, "service");
        var witness = Path.Combine(root, "witness");
        var spool = Path.Combine(root, "spool");
        files.Directory(service);
        files.Directory(witness);
        files.Directory(spool);
        Check(new FrozenIntentStore(spool, files).Stage(intent) == FrozenReadiness.WriteCompleted, "freeze");
        var credential = RandomNumberGenerator.GetBytes(32);
        try
        {
            MutationCheckpoints.Provision(witness, original, credential, files);
            using (var first = new MutationCheckpoints(witness, original, credential, files))
            {
                var journal = new ProjectionObsoleteJournal(service, target, first, files);
                Check(journal.Read(intent, 0) is null, "unexpected initial evidence");
                journal.Confirm(intent, 0, proof);
            }
            string[] Inventory() => Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                .Order(StringComparer.Ordinal).Select(path => path + "=" + Binary.Sha512(File.ReadAllBytes(path))).ToArray();
            var before = Inventory();
            var slot = Path.Combine(spool, intent.Request.ToString("N"));
            var restored = FrozenIntent.Restore(File.ReadAllBytes(Path.Combine(slot, "manifest")),
                File.ReadAllBytes(Path.Combine(slot, "payload")), original);
            Check(restored.Request == intent.Request && restored.Business == intent.Business &&
                restored.ManifestCopy().SequenceEqual(intent.ManifestCopy()) &&
                restored.PayloadCopy().SequenceEqual(intent.PayloadCopy()), "restored custody mismatch");
            using var reopened = new MutationCheckpoints(witness, original, credential, files);
            var reader = new ProjectionObsoleteJournal(service, target, reopened, files);
            var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(proof.Bytes)));
            Check(reopened.ReadProjectionObsolete(proof.Block) == new MutationCheckpointView(expected, null) &&
                reader.Read(restored, 0) is { } saved && saved.Request == intent.Request && saved.Block == proof.Block &&
                saved.Bytes.SequenceEqual(proof.Bytes), "independent witness or original receipt changed");
            reader.Confirm(restored, 0, proof);
            Refused("PROJECTION_RECOVERY_REQUIRED", () => reader.Confirm(restored, 0, replaced));
            Check(new FrozenIntentStore(spool, files).Observe(intent) == FrozenReadiness.ObservedExact &&
                before.SequenceEqual(Inventory()), "reconfirmation changed custody or duplicated a receipt");
            Console.WriteLine("PASS reopened frozen intent, committed witness and idempotent receipt");
        }
        finally { CryptographicOperations.ZeroMemory(credential); }
    }
}
