using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static void StatRotationRecovery()
    {
        string[] cuts = ["before-rename:DEL2", "after-rename:DEL2",
            "after-publish:projection-stat-prepared.v1.json", "before-rename:STAT", "after-rename:STAT"];
        foreach (var cut in cuts)
            Check("STAT rotation " + cut, () => StatRotationCase(cuts, cut));
    }

    // Component only. No host, cleanup worker, database admission or replay submission.
    // Linux after-rename runs AFTER the parent flush, not between rename and fsync.
    [SupportedOSPlatform("linux")]
    private static void StatRotationCase(string[] cuts, string cut)
    {
        string root = Path.Combine(Scratch, "stat-" + Guid.NewGuid().ToString("N"));
        string db = Path.Combine(root, "db"), state = Path.Combine(root, "private");
        string active = Path.Combine(db, "STAT"), reserved = Path.Combine(db, "DEL1"), retired = Path.Combine(db, "DEL2");
        string custody = Path.Combine(state, "projection-stat-retirement", "DEL2.json");
        string prepared = Path.Combine(state, "projection-stat-prepared.v1.json");
        var files = new DurableFiles();
        files.Directory(Scratch);
        Assert(!Paths.ExistsOrRefuse(root));
        files.Directory(state);
        LedgerInstance.Initialize(db);
        SignedBlock genesis;
        using (var ledger = LedgerInstance.Open(db)) genesis = ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(db + ".DLDB");
        var replay = Guid.NewGuid();
        files.Publish(Path.Combine(active, "marker"), "old"u8.ToArray());
        files.Publish(Path.Combine(reserved, "marker"), "reserved"u8.ToArray());
        Assert(!Paths.ExistsOrRefuse(retired) && !Paths.ExistsOrRefuse(prepared));
        string Identity(string path) => ProjectionPhysicalStorage.PhysicalDirectoryIdentity(path);
        var old = Identity(active);
        var occupied = Identity(reserved);
        var record = StrictJson.Write(new { version = 1, target.InstanceId, target.InstanceRoot, leaf = "DEL2", identity = old });
        var receipt = StrictJson.Write(new { version = 1, target = MutationCallBinding.TargetDigest(target), replay_id = replay });

        void Observe(bool moved, bool recorded, bool recreated)
        {
            Assert(Identity(reserved) == occupied && File.ReadAllText(Path.Combine(reserved, "marker")) == "reserved");
            Assert(Directory.EnumerateFileSystemEntries(db, "DEL*").ToHashSet().SetEquals(
                moved ? new[] { reserved, retired } : new[] { reserved }));
            Assert(File.ReadAllBytes(custody).SequenceEqual(record));
            string original = moved ? retired : active;
            Assert(Identity(original) == old && File.ReadAllText(Path.Combine(original, "marker")) == "old");
            Assert(recorded ? File.ReadAllBytes(prepared).SequenceEqual(receipt) : !Paths.ExistsOrRefuse(prepared));
            if (moved && !recreated) Assert(!Paths.ExistsOrRefuse(active));
            if (recreated) Assert(Identity(active) != old && !Directory.EnumerateFileSystemEntries(active).Any());
            Assert(MutationOriginalIdentity.Target(target.DatabasePath) == target);
            string block = Directory.GetFiles(Path.Combine(db, "BLK"), "*.BLK", SearchOption.AllDirectories).Single();
            Assert(File.ReadAllBytes(block).SequenceEqual(genesis.Raw));
        }

        var trace = new List<string>();
        var interruption = new IOException("STAT fixture " + cut);
        var storage = new DurableFiles(step => {
            if (!cuts.Contains(step)) return;
            trace.Add(step);
            if (step == cut) throw interruption;
        });
        var first = new ProjectionStatManager(target, storage, state);
        try { first.BeginReplay(replay); throw new Exception("missed STAT interruption " + cut); }
        catch (IOException error) when (ReferenceEquals(error, interruption)) { }
        Assert(trace.SequenceEqual(cuts.TakeWhile(step => step != cut).Append(cut)));
        bool moved = cut != "before-rename:DEL2";
        bool recorded = cut is not ("before-rename:DEL2" or "after-rename:DEL2");
        bool recreated = cut == "after-rename:STAT";
        Observe(moved, recorded, recreated);
        string? installed = recreated ? Identity(active) : null;
        if (cut == "before-rename:STAT")
        {
            var temporary = Directory.EnumerateDirectories(db, ".uddl-dir-*.tmp").Single();
            Assert(Identity(temporary) != old && !Directory.EnumerateFileSystemEntries(temporary).Any());
        }

        // Reconcile the very same ID using only retained state. A completed rotation
        // must not rotate the newly installed directory on confirmation.
        var restart = new ProjectionStatManager(target, new DurableFiles(), state);
        Assert(restart.BeginReplay(replay) == (moved ? null : retired));
        Observe(true, true, true);
        var current = Identity(active);
        Assert(installed is null || installed == current);
        Assert(restart.BeginReplay(replay) is null && Identity(active) == current);
        var wrong = new ProjectionStatManager(target with { InstanceId = Guid.NewGuid() }, new DurableFiles(), state);
        Throws("PROJECTION_RECOVERY_REQUIRED", () => wrong.BeginReplay(replay));
        Observe(true, true, true);
        Assert(Identity(active) == current);
    }
}
