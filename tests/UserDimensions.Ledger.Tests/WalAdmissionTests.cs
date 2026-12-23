using UserDimensions.Ledger;

internal static class WalAdmissionTests
{
    internal static void Run()
    {
        var gate = new ProjectionGenerationGate();
        var generation = Guid.NewGuid();
        string first = new('a', 128), second = new('b', 128), third = new('c', 128);
        Refuses("REPLAY_IN_PROGRESS", () => gate.Enter());
        gate.RestoreCheckpoint(generation, first);
        using var old = gate.EnterWalSnapshot(generation, first);
        Refuses("PROJECTION_CUT_CHANGED", () => gate.EnterWalSnapshot(generation, second));
        Refuses("REPLAY_REOPEN_REQUIRED", () => gate.EnterWalSnapshot(Guid.NewGuid(), first));
        Refuses("REPLAY_IN_PROGRESS", () => gate.Advance(generation, first, Unexpected));
        using (gate.Enter())
            Refuses("REPLAY_IN_PROGRESS", () => gate.AdvanceWal(generation, first, Unexpected));
        Console.WriteLine("PASS WAL closed, mismatched and mixed admissions");

        int commits = 0;
        gate.AdvanceWal(generation, first, () =>
        {
            commits++;
            Refuses("REPLAY_IN_PROGRESS", () => gate.Enter());
            Refuses("REPLAY_IN_PROGRESS", () => gate.StartRebuild());
            Refuses("PROJECTION_CUT_CHANGED", () => gate.AdvanceWal(generation, first, Unexpected));
            return second;
        });
        Refuses("PROJECTION_CUT_CHANGED", () => gate.EnterWalSnapshot(generation, first));
        Refuses("PROJECTION_CUT_CHANGED", () => gate.AdvanceWal(generation, first, Unexpected));
        using var fresh = gate.EnterWalSnapshot(generation, second);
        gate.AdvanceWal(generation, second, () => { commits++; return third; });
        using (var newest = gate.Enter(generation))
            Check(old.ImageHash == first && fresh.ImageHash == second && newest.ImageHash == third && commits == 2);
        Console.WriteLine("PASS WAL grants remain bound across two advances");

        var replay = gate.StartRebuild();
        Refuses("REPLAY_IN_PROGRESS", () => gate.Enter());
        Refuses("PROJECTION_CUT_CHANGED", () => gate.AdvanceWal(generation, third, Unexpected));
        Refuses("PROJECTION_GENERATION_UNCONFIRMED", () => gate.Activate(replay, replay.Generation, third));
        fresh.Dispose();
        fresh.Dispose();
        Check(!replay.WhenDrained.IsCompleted);
        old.Dispose();
        Check(replay.WhenDrained.IsCompletedSuccessfully);
        gate.Activate(replay, replay.Generation, third);
        Refuses("REPLAY_REOPEN_REQUIRED", () => gate.EnterWalSnapshot(generation, third));
        Console.WriteLine("PASS WAL replay requires final release and retires old grants");

        using var pinned = gate.EnterWalSnapshot(replay.Generation, third);
        try
        {
            gate.AdvanceWal(replay.Generation, third, () => { commits++; throw new IOException("uncertain"); });
            throw new Exception("Expected original failure");
        }
        catch (IOException e) when (e.Message == "uncertain") { }
        Refuses("REPLAY_IN_PROGRESS", () => gate.Enter());
        Refuses("PROJECTION_CUT_CHANGED", () => gate.AdvanceWal(replay.Generation, third, Unexpected));
        Refuses("REPLAY_IN_PROGRESS", () => gate.RestoreCheckpoint(replay.Generation, third));
        Check(commits == 3 && pinned.ImageHash == third);
        Console.WriteLine("PASS WAL uncertain advance stays closed without retry");
        TableChanges();
        SignedCut();
    }

#if UDDL_WAL_TARGET_READER
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void RegisteredReader(MutationDatabaseTarget target)
    {
        const string unavailable = "PROJECTION_RECOVERY_REQUIRED";
        var main = new WalReaderFiles.File(50, 2, 10, 1, 0x81a0);
        var wal = main with { Inode = 11 };
        var shm = main with { Inode = 12 };
        WalReaderFiles Inspect(WalReaderFiles.File node, uint client = 51) =>
            WalReaderFiles.Validate(client, 50, 2, main, wal, node);
        Check(Inspect(shm) == new WalReaderFiles(50, 2, 10, 11, 12));
        Check(Inspect(shm with { Inode = 13 }) != Inspect(shm));
        foreach (var invalid in new[] { main, wal, default, shm with { Links = 2 }, shm with { MountId = 3 },
            shm with { Mode = 0xa1a0 }, shm with { Mode = 0x81b0 }, shm with { Mode = 0x81a2 },
            shm with { Owner = 51 }, shm with { Inode = 0 } })
            Refuses(unavailable, () => Inspect(invalid));
        Check(Inspect(shm, 50) == Inspect(shm) && Inspect(shm, 0) == Inspect(shm));
        Check(WalReaderFiles.Validate(0, 0, 2, main with { Owner = 0 }, wal with { Owner = 0 },
            shm with { Owner = 0 }) == new WalReaderFiles(0, 2, 10, 11, 12));
        Refuses(unavailable, () => Inspect(shm, uint.MaxValue));
        Refuses(unavailable, () => WalReaderFiles.Validate(51, 50, 0, main, wal, shm));
        Refuses(unavailable, () => WalReaderFiles.Validate(51, 50, 2, main, wal with { Owner = 51 }, shm));
        Refuses(unavailable, () => WalReaderFiles.Validate(51, 50, 2, main with { Mode = 0x81b0 }, wal, shm));
        Console.WriteLine("PASS WAL protected registered file set across account choices");

        // Synthetic inputs test witness binding, not the SQLite file format or disk durability.
        var generation = Guid.NewGuid();
        var checkpoint = Guid.NewGuid();
        var header = new byte[4096];
        "UDDL database 1\0"u8.CopyTo(header);
        header[18] = header[19] = 2;
        header[43] = 7;
        var map = ProjectionIdentityMap.Encode(target, generation, 7, []);
        var progress = StrictJson.Write(new { format = "UDDL-PROJECTION-PROGRESS", version = 1,
            target = MutationCallBinding.TargetDigest(target), generation, checkpoint,
            history_sha256 = new string('1', 64), cutoff_utc_ms = "0", applied = Array.Empty<object>(),
            pending_by_age = 0, omissions = Array.Empty<object>() });
        var evidence = new ProjectionInstallEvidence(Guid.NewGuid(), generation, checkpoint,
            Binary.Sha512(header), Binary.Sha512(map), Binary.Sha512(progress));
        var verified = ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target, evidence, header, map, progress);
        var witness = verified.WalSnapshot!;
        Check(witness.Matches(target, verified) && !witness.Matches(target, verified with { }) &&
            !witness.Matches(target with { InstanceId = Guid.NewGuid() }, verified));
        Refuses("PROJECTION_STAGE_INVALID", () => ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target,
            evidence with { Checkpoint = Guid.NewGuid() }, header, map, progress));
        Refuses(unavailable, () => ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target,
            evidence with { Generation = Guid.NewGuid() }, header, map, progress));
        Refuses(unavailable, () => ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target,
            evidence, header, map, []));
        header[43]++;
        Refuses(unavailable, () => ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target,
            evidence with { ImageHash = Binary.Sha512(header) }, header, map, progress));
        header[43]--;
        header[19] = 1;
        Refuses(unavailable, () => ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target,
            evidence with { ImageHash = Binary.Sha512(header) }, header, map, progress));
        Console.WriteLine("PASS WAL target, schema, generation, checkpoint and progress witness binding");

        header[19] = 2;
        var receipt = evidence with { WalCommit = true };
        Check(ProjectionInstallEvidence.Decode(receipt.Encode(target), target) == receipt &&
            ProjectionInstallEvidence.Decode(evidence.Encode(target), target) == evidence);
        foreach (var absent in new[] { false, true })
        {
            var stage = evidence with { WalReplacement = true, PredecessorAbsent = absent,
                StageLeaf = ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage" };
            Check(ProjectionInstallEvidence.Decode(stage.Encode(target), target) == stage);
            var legacy = stage with { WalReplacement = false };
            Check(ProjectionInstallEvidence.Decode(legacy.Encode(target), target) == legacy);
            Refuses(unavailable, () => ProjectionInstallEvidence.Decode(
                (stage with { StageLeaf = null }).Encode(target), target));
        }
        Console.WriteLine("PASS WAL private replacement scope distinct from legacy stage and missing predecessor");
        var live = ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target, receipt, header, map, progress);
        Check(live.WalSnapshot!.Confirms(target, live, receipt) && !witness.Confirms(target, verified, receipt));
        Check(!live.WalSnapshot.Confirms(target, live, receipt with { ReplayId = Guid.NewGuid() }) &&
            !live.WalSnapshot.Confirms(target, live, receipt with { ProgressHash = new string('1', 128) }));
        Refuses(unavailable, () => ProjectionInstallEvidence.Decode(receipt.Encode(target),
            target with { InstanceId = Guid.NewGuid() }));
        Refuses(unavailable, () => ProjectionInstallEvidence.Decode((receipt with {
            StageLeaf = ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage" }).Encode(target), target));
        Console.WriteLine("PASS WAL live receipt binds exact replay, operation kind, target and hashes");
        var interrupted = new ProjectionInstallReceipt.Recovery(receipt, true, true);
        MutationService.RequireWalRecovery(interrupted, true);
        MutationService.RequireWalRecovery(interrupted with { CandidatePresent = false }, true);
        MutationService.RequireWalRecovery(new(receipt, false, false), true);
        Refuses(unavailable, () => MutationService.RequireWalRecovery(interrupted, false));
        Refuses(unavailable, () => MutationService.RequireWalRecovery(new(receipt, false, true), true));
        Refuses(unavailable, () => MutationService.RequireWalRecovery(new(evidence, true, true), true));
        Refuses(unavailable, () => MutationService.RequireWalRecovery(new(receipt with {
            PredecessorAbsent = true }, true, true), true));
        Console.WriteLine("PASS WAL recovery requires a connected owner and independently witnessed transition");

        var gate = new ProjectionGenerationGate();
        var digest = verified.ImageHash;
        var next = new string('d', 128);
        gate.RestoreCheckpoint(generation, digest);
        using var peer = new MemoryStream();
        using var connection = new ProjectionReadiness.Subscription(peer);
        Check(gate.CanAdvanceWal);
        using (gate.Enter()) Check(!gate.CanAdvanceWal);
        int releases = 0;
        void Bind(string expected) =>
            gate.BindWalSnapshot(connection, generation, expected, () => releases++, default);
        Check(MutationCallBinding.SubscribePinned == 3);
        Refuses("PROJECTION_CUT_CHANGED", () => Bind(next));
        Bind(digest);
        Refuses("REPLAY_IN_PROGRESS", () => Bind(digest));
        connection.Published();
        gate.AdvanceWal(generation, digest, () => next);
        Check(peer.Length == 0 && releases == 0 && gate.CanAdvanceWal && !gate.Drained);
        var replay = gate.StartRebuild();
        connection.Revoke(ProjectionReadiness.State.Replay);
        Check(!gate.CanAdvanceWal);
        Check(peer.ToArray().SequenceEqual(new[] { (byte)ProjectionReadiness.State.Replay }) &&
            connection.Closed && !replay.WhenDrained.IsCompleted);
        connection.Dispose();
        connection.Dispose();
        Check(replay.WhenDrained.IsCompletedSuccessfully && releases == 1);
        gate.Activate(replay, replay.Generation, next);
        Refuses("REPLAY_REOPEN_REQUIRED", () => Bind(digest));
        Refuses("REPLAY_IN_PROGRESS", () => gate.BindWalSnapshot(connection, replay.Generation, next,
            () => releases++, default));
        using var lostPeer = new MemoryStream();
        using var lost = new ProjectionReadiness.Subscription(lostPeer);
        Refuses("REPLAY_IN_PROGRESS", () => gate.BindWalSnapshot(lost, replay.Generation, next,
            () => releases++, new CancellationToken(true)));
        Check(lost.Closed && gate.StartRebuild().WhenDrained.IsCompletedSuccessfully && releases == 1);
        lost.Dispose();
        Check(releases == 2);
        Console.WriteLine("PASS WAL pinned subscription, withdrawal, actual disposal and retired generation");
    }
#endif

    private static void SignedCut()
    {
        // In-memory protocol data only. No instance, file or service is opened.
        var seed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var signer = Binary.Hex(Signing.PublicKey(seed));
        var genesis = BlockCodec.Create(signer, Guid.NewGuid(), 1, seed, null);
        string path = Path.GetFullPath("unused-wal-admission");
        var target = new MutationDatabaseTarget(path + ".DLDB", path, Guid.NewGuid(), signer, signer,
            BlockCodec.Parse(genesis).Hash);
#if UDDL_WAL_TARGET_READER
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) RegisteredReader(target);
        else throw new PlatformNotSupportedException();
#endif
        var table = Guid.NewGuid();
        var row = Guid.NewGuid();
        var column = new ColumnDefinition(Guid.NewGuid(), "value", "INTEGER", false, null);
        byte[] Sign(long time, LedgerEvent change) =>
            BlockCodec.Create(signer, Guid.NewGuid(), time, seed, EventCodec.Encode(change));
        var create = Sign(2, new(0x10, table, Name: "items", Columns: [column]));
        var insert = Sign(4, new(1, table, row, Fields: [new(column.Id, LedgerValue.Integer(7))]));
        var update = Sign(5, new(2, table, row, Fields: [new(column.Id, LedgerValue.Integer(9))]));
        var old = ProjectionReplayPlan.Create(target, [insert, genesis, create], 4, new());
        var applied = old.OrderedOriginals().ToDictionary(e => e.Id, e => e.Hash);
        var cut = ProjectionReplayPlan.Create(target, [update, genesis, insert, create], 5, new());
        var before = ProjectionReplayImage.Predecessor(cut, applied, default).Tables.Single();
        var after = ProjectionReplayImage.Build(cut).Tables.Single();
        Check(before.Rows[row][column.Id] == LedgerValue.Integer(7) &&
            after.Rows[row][column.Id] == LedgerValue.Integer(9) &&
            ProjectionTableDelta.Retain(before, after, default) == 0);
        Console.WriteLine("PASS WAL predecessor from canonical signed prefix and typed update");

        var late = Sign(3, new(0x12, table, Name: "renamed"));
        var changed = ProjectionReplayPlan.Create(target, [update, genesis, late, create, insert], 5, new());
        Refuses("PROJECTION_CUT_CHANGED", () => ProjectionReplayImage.Predecessor(changed, applied, default));
        Refuses("PROJECTION_CUT_CHANGED", () => ProjectionReplayImage.Predecessor(old, applied, default));
        applied[old.EventIds[0]] = new string('0', 128);
        Refuses("PROJECTION_CUT_CHANGED", () => ProjectionReplayImage.Predecessor(cut, applied, default));
        Console.WriteLine("PASS WAL rejects late history, unchanged cut and mismatched signed hash");

        var extra = new ColumnDefinition(Guid.NewGuid(), "extra", "INTEGER", false, LedgerValue.Integer(12));
        var add = Sign(6, new(0x13, table, Columns: [extra]));
        var other = Guid.NewGuid();
        var newTable = Sign(7, new(0x10, other, Name: "empty",
            Columns: [new(Guid.NewGuid(), "text", "TEXT", true, null)]));
        var ddl = ProjectionReplayPlan.Create(target, [add, update, newTable, insert, genesis, create], 7, new());
        var ddlImage = ProjectionReplayImage.Build(ddl);
        var changedTable = ddlImage.Tables.Single(t => t.Id == table);
        Check(ddlImage.Tables.Count == 2 && ddlImage.Tables.Single(t => t.Id == other).Rows.Count == 0 &&
            changedTable.Rows[row][extra.Id] == LedgerValue.Integer(12) &&
            ProjectionTableDelta.Retain(after, changedTable, default) is null);
        var delete = Sign(8, new(3, table, row));
        var deleted = ProjectionReplayPlan.Create(target,
            [delete, add, update, newTable, insert, genesis, create], 8, new());
        var empty = ProjectionReplayImage.Build(deleted).Tables.Single(t => t.Id == table);
        Check(empty.Rows.Count == 0 && ProjectionTableDelta.Retain(changedTable, empty, default) == 0);
        Console.WriteLine("PASS WAL signed ADD COLUMN backfill, second table and deletion");
    }

    private static void TableChanges()
    {
        var table = Guid.NewGuid();
        var column = new ColumnDefinition(Guid.NewGuid(), "value", "BLOB", true, LedgerValue.Blob([1, 2]));
        var ids = Enumerable.Range(0, 7).Select(_ => Guid.NewGuid()).ToArray();
        ProjectionReplayImage.Table Sample()
        {
            var result = new ProjectionReplayImage.Table(table, "items", [column with { Default = LedgerValue.Blob([1, 2]) }]);
            LedgerValue[] values = [LedgerValue.Blob([7, 8]), LedgerValue.Integer(1),
                LedgerValue.Real(0.0), LedgerValue.Text("x"), LedgerValue.Null];
            for (int i = 0; i < values.Length; i++)
                result.Rows.Add(ids[i], new() { [column.Id] = values[i] });
            return result;
        }

        var previous = Sample();
        int? Prefix(ProjectionReplayImage.Table t) => ProjectionTableDelta.Retain(previous, t, default);
        var extended = Sample();
        extended.Rows.Add(ids[5], new() { [column.Id] = LedgerValue.Integer(9) });
        Check(Prefix(extended) == 5);
        extended.Rows[ids[3]][column.Id] = LedgerValue.Text("X");
        Check(Prefix(extended) == 3);
        extended.Rows[ids[2]][column.Id] = LedgerValue.Real(-0.0);
        Check(Prefix(extended) == 2);
        extended.Rows[ids[1]][column.Id] = LedgerValue.Real(1.0);
        Check(Prefix(extended) == 1);
        extended.Rows[ids[0]][column.Id] = LedgerValue.Blob([7, 9]);
        Check(Prefix(extended) == 0);
        Console.WriteLine("PASS WAL typed values, signed zero and blob content");

        var removed = Sample();
        removed.Rows.Remove(ids[1]);
        Check(Prefix(removed) == 1);
        var changed = Sample();
        changed.Rows.Remove(ids[4]);
        changed.Rows.Add(ids[6], new() { [column.Id] = LedgerValue.Null });
        Check(Prefix(changed) == 4);
        changed.Rows.Clear();
        Check(Prefix(changed) == 0);
        Check(ProjectionTableDelta.Retain(changed, previous, default) == 0);
        Console.WriteLine("PASS WAL deletions, changed stable row IDs and empty tables");

        var schema = Sample();
        schema.Name = "renamed";
        Check(Prefix(schema) is null);
        schema = Sample();
        schema.Columns[0] = column with { Default = LedgerValue.Blob([1, 3]) };
        Check(Prefix(schema) is null);
        schema.Columns[0] = column with { Id = Guid.NewGuid() };
        Check(Prefix(schema) is null);
        schema.Columns[0] = column with { DeclaredType = "TEXT" };
        Check(Prefix(schema) is null);
        schema = Sample();
        schema.Columns.Add(new(Guid.NewGuid(), "extra", "INTEGER", false, LedgerValue.Integer(0)));
        Check(Prefix(schema) is null);
        Check(Prefix(new(Guid.NewGuid(), "items", [column])) is null);
        Console.WriteLine("PASS WAL table and column identities, names, defaults and schema changes");
    }

    private static string Unexpected() => throw new Exception("Writer must not run");
    private static void Check(bool condition)
    {
        if (!condition) throw new Exception("Unexpected projection grant");
    }
    private static void Refuses(string code, Action action)
    {
        try { action(); }
        catch (LedgerException e) when (e.Code == code) { return; }
        throw new Exception("Expected " + code);
    }
}
