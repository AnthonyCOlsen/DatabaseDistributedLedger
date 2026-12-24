#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
internal static partial class WalWriterComponent
{
    // Simulated interruption at existing durable file callbacks, not a process death.
    private static void Interrupt(string point, Action<DurableFiles> action)
    {
        var fault = new IOException("fixture " + point);
        int hits = 0;
        var files = new DurableFiles(step =>
        {
            if (step != point) return;
            hits++;
            throw fault;
        });
        try { action(files); throw new InvalidOperationException("Missed " + point); }
        catch (IOException ex) when (ReferenceEquals(ex, fault)) { Check(hits == 1); }
    }

    private static void Refused(string code, Action attempt)
    {
        try { attempt(); throw new InvalidOperationException("Expected " + code); }
        catch (LedgerException ex) when (ex.Code == code) { }
    }

    private static void InitialStat(MutationDatabaseTarget target, string service, string store,
        InstanceManifest manifest, byte[] credential, ProjectionNativeImage engine, string hash,
        ProjectionInstallReceipt receipts, MutationCheckpoints checkpoints,
        ProjectionStagingWriter.Stage stage, ProjectionInstallEvidence original, byte[][] inventory)
    {
        var files = new DurableFiles();
        var candidate = Path.Combine(service, "projection-install.v1.next");
        var current = Path.Combine(service, "projection-install.v1.json");
        var bytes = original.Encode(target);
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        Check(original.PredecessorAbsent && original.WalReplacement && !original.WalCommit &&
            MutationLocation.ProjectionMissing(target.DatabasePath) && receipts.ReadConfirmedEvidence() is null);
        using (ProjectionReadFence.AcquireWriter(target, files))
        {
            receipts.Reserve(original);
            Interrupt("before-rename:" + Path.GetFileName(target.DatabasePath),
                io => ProjectionImageInstaller.Publish(target, stage, null, io, predecessorAbsent: true));
        }

        void Pending(MutationCheckpoints witness)
        {
            var cut = witness.ReadProjectionInstall(target.InstanceId);
            Check(cut.Pending == expected && cut.Committed is null && cut.LastAbandoned is null &&
                File.ReadAllBytes(candidate).SequenceEqual(bytes) && !Paths.ExistsOrRefuse(current) &&
                MutationLocation.ProjectionMissing(target.DatabasePath) &&
                ProjectionImageInstaller.MatchesClosedImage(stage.Path, original.ImageHash));
        }
        Pending(checkpoints);
        var cold = new ProjectionReconstruction(target);
        Check(cold.Observe().LastProgress is null);
        Closed(cold);
        Refused("PROJECTION_RECOVERY_REQUIRED", () => receipts.VerifyCommitted());
        Console.WriteLine($"INITIAL pending {target.InstanceId:D} {original.ReplayId:D} {expected.Digest}");

        // Fresh witness and receipt readers. Reauthenticate the original blocks
        // in a different inventory order, without rebuilding or signing again.
        using var restarted = new MutationCheckpoints(store, manifest, credential, files);
        var recovery = new ProjectionInstallReceipt(service, target, restarted, files, engine);
        var plan = ProjectionReplayPlan.Create(target, inventory, 3, new());
        Check(plan.PendingByAge == 1 && plan.EventIds.Count == 2);
        bool Exact(ProjectionStagingWriter.VerifiedProgress p) =>
            p.Generation == original.Generation && p.Checkpoint == original.Checkpoint &&
            p.ImageHash == original.ImageHash && p.HistoryDigest == plan.HistoryDigest &&
            p.CutoffUtcMs == plan.CutoffUtcMs && p.PendingByAge == plan.PendingByAge &&
            p.MaterializedCount == 2 && p.Applied.Select(pair => (pair.Key, pair.Value))
                .SequenceEqual(plan.OrderedOriginals());
        using (ProjectionReadFence.AcquireWriter(target, files, requireExisting: true))
        {
            Refused("PROJECTION_RECOVERY_REQUIRED", () => recovery.ReadRecovery(Guid.NewGuid()));
            Pending(restarted);
            var entry = recovery.ReadRecovery(original.ReplayId) ?? throw new InvalidDataException();
            Check(entry.Evidence == original && entry.PendingWitness && entry.CandidatePresent);
            int visits = 0;
            var verified = recovery.Reconcile(entry, progress =>
            {
                visits++;
                Closed(cold);
                Check(Exact(progress));
                return true;
            });
            Check(visits == 1 && verified is not null && Exact(verified));
            Check(!Exact(verified! with { Checkpoint = Guid.NewGuid() }) &&
                  !Exact(verified! with { HistoryDigest = new string('0', 64) }));
            Check(!Paths.ExistsOrRefuse(stage.Path) && !Paths.ExistsOrRefuse(candidate) &&
                File.ReadAllBytes(current).SequenceEqual(bytes) && recovery.ReadConfirmedEvidence() == original &&
                Exact(recovery.VerifyCommitted()!));
        }
        var committed = restarted.ReadProjectionInstall(target.InstanceId);
        Check(committed.Committed == expected && committed.Pending is null && committed.LastAbandoned is null);
        Closed(cold);
        Console.WriteLine($"INITIAL recovered {original.Generation:D} {original.Checkpoint:D} {plan.HistoryDigest}");

        var blocks = inventory.Select(raw => BlockCodec.Parse(raw)).ToArray();
        Check(blocks[3].IsGenesis && blocks[3].Hash == target.GenesisHash &&
            plan.OrderedOriginals().SequenceEqual(blocks.Take(2).Select(b => (b.Id, b.Hash))) &&
            blocks[2].Timestamp > plan.CutoffUtcMs);
        var root = Path.Combine(target.InstanceRoot, "STAT");
        string Leaf(SignedBlock block) => ProjectionStatManager.StatPath(target.InstanceRoot, block);
        var names = blocks.Select(Leaf).ToArray();
        Check(names.Distinct().Count() == 4);
        var states = new[] { "evaluated", "evaluated", "pending", "not_relational" };
        void Inventory(int count)
        {
            var found = Directory.Exists(root) ? Directory.GetFiles(root, "*", SearchOption.AllDirectories) : [];
            Check(found.Length == count && found.ToHashSet().SetEquals(names.Take(count)));
            for (int i = 0; i < count; i++)
            {
                var expectedStat = StrictJson.Write(new
                {
                    format = "UDDL-PROJECTION-STAT", version = 1, block_id = blocks[i].Id,
                    block_sha512 = blocks[i].Hash, generation = original.Generation,
                    checkpoint = original.Checkpoint, state = states[i],
                    omission_count = i < 2 ? 0 : (int?)null
                });
                Check(File.ReadAllBytes(names[i]).SequenceEqual(expectedStat));
            }
        }

        using (var writer = new ProjectionStagingWriter.RegisteredWriter(target, service, original, hash))
        {
            var progress = writer.Current;
            Check(Exact(progress));
            var owner = new ProjectionApplicationContext();
            var active = new ProjectionReconstruction(target);
            active.RestoreVerified(owner, progress);
            void Consistent()
            {
                Check(active.Observe() == (progress, true) && active.OwnsCheckpoint(owner) &&
                    Exact(writer.Current) && restarted.ReadProjectionInstall(target.InstanceId) == committed &&
                    File.ReadAllBytes(current).SequenceEqual(bytes) && !Paths.ExistsOrRefuse(candidate));
                using var admission = active.Enter(original.Generation);
                Check(admission.ImageHash == original.ImageHash && admission.Generation == original.Generation);
                Closed(cold);
            }
            Inventory(0);
            Consistent();
            Interrupt("after-publish:" + Path.GetFileName(names[0]),
                io => new ProjectionStatManager(target, io, service).Regenerate(blocks, progress));
            Inventory(1);
            var first = File.ReadAllBytes(names[0]);
            Consistent();
            Console.WriteLine($"STAT partial {blocks[0].Id:D} {blocks[0].Hash}");
            new ProjectionStatManager(target, new DurableFiles(), service).Regenerate(blocks, progress);
            Inventory(4);
            Check(first.SequenceEqual(File.ReadAllBytes(names[0])));
            Consistent();
            foreach (var (block, state) in blocks.Zip(states))
                Console.WriteLine($"STAT final {block.Id:D} {block.Hash} {state}");
            using var fence = ProjectionReadFence.AcquireWriter(target, files, requireExisting: true);
            writer.Retire(original);
        }
        ProjectionStagingWriter.RequireNoSidecars(target.DatabasePath);
        Check(Exact(recovery.VerifyCommitted()!) && restarted.ReadProjectionInstall(target.InstanceId) == committed);
    }
}
#endif
