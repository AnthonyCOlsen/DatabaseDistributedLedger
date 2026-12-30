#if UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Runtime.Versioning;
using UserDimensions.Ledger;
using Op = UserDimensions.Ledger.MutationCallOperation;

[SupportedOSPlatform("windows")]
internal static partial class McpFunctional
{
    // The owner supplies a fresh single-target host, a native writer at projection age zero
    // and a handle to the helper from its own job. It owns supervision and cleanup.
    // Each callback completes one explicit native COMMIT or throws. Never resubmit it.
    internal static async Task<(int HelperPid, int? Occupied, int? Released)> CheckAsync(
        MutationHost host, MutationDatabaseTarget target, Func<CancellationToken, Task> createSchema,
        Func<CancellationToken, Task> insertRows, Func<Process> openOwnedHelper, CancellationToken stop)
    {
        var log = host.EventLog ?? throw new InvalidOperationException("Missing service log.");
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        using var session = host.Connect(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        void Healthy()
        {
            stop.ThrowIfCancellationRequested();
            log.ForTarget(target).Check();
        }

        Dictionary<Guid, SignedBlock> History()
        {
            var blocks = Directory.EnumerateFiles(Path.Combine(target.InstanceRoot, "BLK"), "*.BLK",
                SearchOption.AllDirectories).Select(path => BlockCodec.Parse(Paths.ReadBounded(path, 2 * 1024 * 1024)))
                .ToDictionary(block => block.Id);
            Require(blocks.Values.Single(b => b.IsGenesis).Hash == target.GenesisHash &&
                blocks.Values.All(b => b.LedgerId == target.LedgerId && Binary.Hex(b.Signer) == target.Signer),
                "signed history binding");
            return blocks;
        }

        async Task<ProjectionStatusCheckpoint> Ready(Dictionary<Guid, SignedBlock> blocks)
        {
            var plan = ProjectionReplayPlan.Create(target, blocks.Values.Select(b => b.Raw), long.MaxValue, new(), stop);
            while (true)
            {
                Healthy();
                var id = Guid.NewGuid();
                var proof = signer.Sign(session.Challenge(target, Op.Status, id),
                    MutationCallBinding.Create(target, Op.Status, id));
                var status = await session.Status(target, proof, id).WaitAsync(stop);
                Healthy();
                var p = status.Projection;
                Require(status.Authorized && status.Correlation == id && MutationCallBinding.SameTarget(status.Target, target)
                    && p.State != "failed" && status.QuarantinedCount == 0 && status.ReplayRecoveryCode == null, "status");
                if (p.State == "ready" && p.Checkpoint is { } cp && cp.AppliedEventCount == blocks.Count - 1)
                {
                    Require(p.ReadGateReason == null && p.Availability == "available" && p.ReconstructionRequired == false &&
                        cp.Id != Guid.Empty && cp.Generation != Guid.Empty && cp.HistoryRevision == plan.HistoryDigest &&
                        p.PendingByAge == 0 && p.PendingAuthorization == 0 && p.RecoveryCode == null && status.PendingCount == 0,
                        "checkpoint and read readiness");
                    return cp;
                }
                await Task.Delay(250, stop);
            }
        }

        Healthy();
        var genesis = History();
        Require(genesis.Count == 1, "fresh genesis");
        await createSchema(stop);
        Healthy();
        var schema = History();
        var first = await Ready(schema);
        var ddl = Publication(log.ForTarget(target), target, genesis, schema);

        Healthy();
        await insertRows(stop);
        Healthy();
        var full = History();
        var table = schema.Values.Select(b => b.Event).Single(e => e?.Kind == 0x10)!;
        Require(table.Name == "samples" && schema.Values.All(b => b.IsGenesis ||
            (b.Event!.Kind is 0x10 or 0x13 && b.Event.TableId == table.TableId)), "schema events");
        var inserts = full.Keys.Except(schema.Keys).Select(id => full[id].Event!).ToArray();
        Require(inserts.Length == 3 && inserts.All(e => e.Kind == 1 && e.TableId == table.TableId) &&
            inserts.Select(e => e.EntityId).Distinct().Count() == 3, "three signed inserts");
        var second = await Ready(full);
        Require(first.Id != second.Id && first.Generation == second.Generation, "checkpoint progression");
        var rows = Publication(log.ForTarget(target), target, schema, full);
        Require(rows.Request != ddl.Request, "distinct requests");

        async Task VerifyCut()
        {
            Healthy();
            var current = History();
            Require(current.Count == full.Count && Prefix(full, current) && await Ready(current) == second,
                "unchanged history and checkpoint");
            Require(Observe(target, ddl.Request, out _) == ddl && Observe(target, rows.Request, out _) == rows, "unchanged frozen intents");
            Replay(target, current, second, stop);
            Healthy();
        }

        await VerifyCut();
        var observation = await ReadAsync(host, target, openOwnedHelper, stop);
        await VerifyCut();
        return observation;
    }

    private static bool Prefix(Dictionary<Guid, SignedBlock> before, Dictionary<Guid, SignedBlock> after) =>
        before.All(pair => after.TryGetValue(pair.Key, out var block) && block.Hash == pair.Value.Hash);

    private static void Replay(MutationDatabaseTarget target, Dictionary<Guid, SignedBlock> blocks,
        ProjectionStatusCheckpoint checkpoint, CancellationToken stop)
    {
        var plan = ProjectionReplayPlan.Create(target, blocks.Values.Select(b => b.Raw), long.MaxValue, new(), stop);
        var image = ProjectionReplayImage.Build(plan, stop);
        Require(plan.HistoryDigest == checkpoint.HistoryRevision && image.Omissions.Count == 0 &&
            image.Deferred.Count == 0 && image.FullyOmitted.Count == 0 && image.ConflictedTables().Count == 0, "replay");
        var table = image.Tables.Single();
        var columns = table.Columns.ToDictionary(c => c.Name);
        Require(table.Name == "samples" && columns.Count == 3 && columns["i"].DeclaredType == "INTEGER" &&
            columns["t"].DeclaredType == "TEXT" && columns["v"].DeclaredType == "BLOB", "sample schema");
        var expected = new Dictionary<long, (string Text, string Blob)>
        {
            [1] = ("red", "0001FF"), [2] = ("green", "020003"), [3] = ("blue", "040500")
        };
        foreach (var row in table.Rows.Values)
        {
            var i = row[columns["i"].Id];
            var t = row[columns["t"].Id];
            var v = row[columns["v"].Id];
            Require(row.Count == 3 && i.Tag == 1 && t.Tag == 3 && v.Tag == 4 &&
                expected.Remove((long)i.Value!, out var item) && item.Text == (string)t.Value! &&
                item.Blob == Convert.ToHexString((byte[])v.Value!), "typed replay row");
        }
        Require(expected.Count == 0, "complete replay");
    }

    private static void Require(bool condition, string stage)
    {
        if (!condition) throw new InvalidDataException("Embedded MCP assertion failed at " + stage);
    }
}
#endif
