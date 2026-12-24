#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;

// Same Linux writer and schema as --wal-writer-component. One boundary per
// empty disposable root. No listener, service, installed client or replay.
internal static partial class WalWriterComponent
{
    private sealed record Seed(MutationDatabaseTarget Target, byte[] Receipt, Guid Writer,
        WalReaderFiles Files, byte[][] History);

    private static void Closed(ProjectionReconstruction gate)
    {
        Check(!gate.Observe().Ready);
        try
        {
            using var entry = gate.Enter();
            throw new InvalidOperationException("Unverified admission.");
        }
        catch (LedgerException e) when (e.Code == "REPLAY_IN_PROGRESS") { }
    }

    private static Action<string> Arm(string boundary, string root, MutationDatabaseTarget target,
        ProjectionInstallEvidence old, Guid writer, WalReaderFiles files, byte[][] history,
        ProjectionReconstruction gate, MutationCheckpoints checkpoints, ProjectionInstallReceipt receipts)
    {
        Check(gate.Observe().Ready && receipts.ReadConfirmedEvidence() == old);
        var seed = JsonSerializer.SerializeToUtf8Bytes(new Seed(target, old.Encode(target), writer, files, history));
        new DurableFiles().Publish(Path.Combine(root, "signed-input.json"), seed);
        Console.WriteLine($"INPUT {Binary.Sha512(seed)}");
        int phase = 0;
        return point =>
        {
            // This DurableFiles instance belongs only to the fixture's one
            // append. Reservation version 1 follows seed pair 0000/0001.
            if (point == "after-publish:projection-install.v1.next")
            {
                Check(phase == 0);
                phase = 1;
                return;
            }
            if (point == "after-publish:0002.checkpoint")
            {
                Check(phase == 1);
                phase = 2;
                if (boundary == "after") return;
            }
            else if (point == "before-rename:projection-install.v1.json")
                Check(phase == 2 && boundary == "after");
            else return;

            Closed(gate);
            var pending = Pending(checkpoints, receipts, target, old);
            Check(files == WalReaderFiles.ObserveWriter(target.DatabasePath));
            Console.WriteLine($"CUT {boundary} {point} {pending.Checkpoint:D} {pending.ImageHash}");
            Console.Out.Flush();
            // Same process-exit method as ProcessTests. Never throw through
            // Append: the catch there can execute a managed ROLLBACK.
            Environment.Exit(boundary == "before" ? 77 : 78);
        };
    }

    private static ProjectionInstallEvidence Pending(MutationCheckpoints checkpoints,
        ProjectionInstallReceipt receipts, MutationDatabaseTarget target, ProjectionInstallEvidence old)
    {
        var pair = checkpoints.ReadProjectionInstall(target.InstanceId);
        var recovery = receipts.ReadRecovery(old.ReplayId) ?? throw new InvalidDataException();
        Check(recovery.PendingWitness && recovery.CandidatePresent);
        MutationService.RequireWalRecovery(recovery, connected: true);
        var next = recovery.Evidence;
        string Digest(ProjectionInstallEvidence e) => Binary.Hex(SHA256.HashData(e.Encode(target)));
        Check(old.WalReplacement && next.WalCommit && old.ReplayId == next.ReplayId &&
            old.Generation == next.Generation && old.Checkpoint != next.Checkpoint &&
            old.ImageHash != next.ImageHash && old.MapHash != next.MapHash && old.ProgressHash != next.ProgressHash &&
            pair.Committed == new MutationCheckpointValue(0, Digest(old)) &&
            pair.Pending == new MutationCheckpointValue(1, Digest(next)));
        try
        {
            _ = receipts.ReadConfirmedEvidence();
            throw new InvalidOperationException("Unsettled evidence admitted.");
        }
        catch (LedgerException e) when (e.Code == "PROJECTION_RECOVERY_REQUIRED") { }
        return next;
    }

    internal static void Interruption(string[] args)
    {
        string root = Directory.GetCurrentDirectory();
        Check(Path.GetFileName(root).StartsWith("writer-case-", StringComparison.Ordinal) &&
            !Directory.EnumerateFileSystemEntries(root).Any() && LinuxServicePaths.EffectiveUid() != 0);
        LinuxServicePaths.RequirePrivateRoot(root);
        bool after = args[1] == "after";
        var start = new ProcessStartInfo(Environment.ProcessPath!) {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true };
        if (Path.GetFileName(start.FileName) == "dotnet") start.ArgumentList.Add(typeof(WalWriterComponent).Assembly.Location);
        start.ArgumentList.Add("--wal-append-child");
        foreach (string arg in args.Skip(1)) start.ArgumentList.Add(arg);
        var credential = RandomNumberGenerator.GetBytes(32);
        using var child = Process.Start(start) ?? throw new InvalidOperationException();
        var transcript = child.StandardOutput.ReadToEndAsync();
        child.StandardInput.WriteLine(Convert.ToBase64String(credential));
        child.StandardInput.Close();
        if (!child.WaitForExit(60000))
        {
            child.Kill();
            child.WaitForExit(5000);
            throw new TimeoutException("Owned writer missed the selected callback.");
        }
        Check(child.ExitCode == (after ? 78 : 77));
        var lines = transcript.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult().Split('\n');
        var path = Path.Combine(root, "signed-input.json");
        var raw = Paths.ReadBounded(path, 65536);
        Check(lines.Single(line => line.StartsWith("INPUT ", StringComparison.Ordinal)) == $"INPUT {Binary.Sha512(raw)}");
        var seed = JsonSerializer.Deserialize<Seed>(raw) ?? throw new InvalidDataException();
        var target = seed.Target;
        var service = Path.Combine(root, "private");
        var old = ProjectionInstallEvidence.Decode(seed.Receipt, target);
        Check(target.DatabasePath == Path.Combine(root, "case.DLDB") && target.InstanceRoot == Path.Combine(root, "case") &&
            target.Signer == target.LedgerId && seed.History.Length == 4 &&
            seed.Files == WalReaderFiles.ObserveWriter(target.DatabasePath));
        var blocks = seed.History.Select(bytes => BlockCodec.Parse(bytes)).ToArray();
        Check(blocks[0].IsGenesis && blocks[0].Hash == target.GenesisHash &&
            blocks.Select(b => b.Timestamp).SequenceEqual(new long[] { 1, 2, 3, 4 }) &&
            blocks.All(b => b.LedgerId == target.LedgerId && Binary.Hex(b.Signer) == target.Signer));
        var manifest = new InstanceManifest(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash));
        var files = new DurableFiles();
        using var checkpoints = new MutationCheckpoints(Path.Combine(root,"checkpoints"), manifest, credential, files);
        CryptographicOperations.ZeroMemory(credential);
        using var engine = ProjectionNativeImage.OpenInstalled(service);
        Check(engine.ModuleHash == args[3]);
        var receipts = new ProjectionInstallReceipt(service, target, checkpoints, files, engine);
        var next = Pending(checkpoints, receipts, target, old);
        string point = after ? "before-rename:projection-install.v1.json" : "after-publish:0002.checkpoint";
        Check(lines.Single(line => line.StartsWith("CUT ", StringComparison.Ordinal)) ==
            $"CUT {args[1]} {point} {next.Checkpoint:D} {next.ImageHash}");
        Check(File.ReadAllBytes(Path.Combine(service, "projection-install.v1.json")).SequenceEqual(seed.Receipt));
        string sink = Path.Combine(root, "eventlog");
        EventLogCustody.Ticket debt;
        // Release the old writer lock before discovery. A live incarnation is skipped.
        using (var custody = new EventLogCustody(sink, seed.Writer, recover: true))
            debt = custody.Pending().Single(t => t.Event == "PROJECTION_CHECKPOINT_COMMITTED");
        var proof = debt.Recovery as CheckpointLogRecovery ?? throw new InvalidDataException();
        Check(debt.Correlation.DatabaseId == target.InstanceId && proof.TargetDigest == MutationCallBinding.TargetDigest(target)
            && proof.Matches(next));
        var gate = new ProjectionReconstruction(target);
        Closed(gate);
        using var fence = ProjectionReadFence.AcquireWriter(target, files, requireExisting: true);
        var journal = new ProjectionReplayJournal(service, target, checkpoints, files);
        var entry = journal.ReadLatestForOwner(reconcile: false) ?? throw new InvalidDataException();
        Check(entry.State == "complete" && !entry.Automatic && entry.ReplayId == old.ReplayId &&
            entry.Generation == old.Generation && entry.EvaluatedEvents == 2 &&
            ProjectionInstallReceipt.Unfinished(service, target, checkpoints));
        var location = debt.Correlation.LocationId ?? throw new InvalidDataException();
        Check(location != Guid.Empty && debt.Writer == seed.Writer && debt.Record != Guid.Empty &&
            debt.Correlation.GenerationId == next.Generation && debt.Correlation.ReplayId is null &&
            proof.InstallReplay == entry.ReplayId && next.WalCommit);
        var route = new EventLogSchema.Correlation(DatabaseId: target.InstanceId, LocationId: location);
        Console.WriteLine($"FIRST cut={point} exit={child.ExitCode} writer={debt.Writer:D} record={debt.Record:D} " +
            $"replay={entry.ReplayId:D} old={old.Checkpoint:D} pending={next.Checkpoint:D} input={Binary.Sha512(raw)}");
        Console.Out.Flush();
        using var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
        log.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), sink, "SERVICE");
        Check(log.WriterId != seed.Writer && log.Outstanding(target).Single() == debt &&
            log.Replacement(route) is null);
        // Exercise the ordinary same-route probe, never a replacement permit.
        // This component has no authenticated service owner to settle the ticket.
        try
        {
            log.Check(route, sink, "SERVICE");
            throw new InvalidOperationException("Outstanding append did not fence target.");
        }
        catch (EventLogFailure e) when (e.HistoricalFence && e.Token == "EVENT_LOG_UNAVAILABLE") { }
        Check(log.Outstanding(target).Single() == debt && Pending(checkpoints, receipts, target, old) == next);
        Closed(gate);
        var cut = ProjectionReplayPlan.Create(target, after ? seed.History : seed.History[..3], after ? 4 : 3, new());
        var expected = after ? next : old;
        if (!after)
        {
            // Pending is not evidence that SQLite committed. This is the
            // RegisteredWriter open used by the owner's OpenVerified path.
            try
            {
                using var wrong = new ProjectionStagingWriter.RegisteredWriter(target, service, next, args[3]);
                throw new InvalidOperationException("Uncommitted successor accepted.");
            }
            catch (LedgerException e) when (e.Code == "PROJECTION_RECOVERY_REQUIRED") { }
            Closed(gate);
        }
        var prior = receipts.WalPredecessor(next);
        Check(prior == old);
        try
        {
            _ = receipts.WalPredecessor(next with { Checkpoint=Guid.NewGuid() });
            throw new InvalidOperationException("Unwitnessed WAL alternative accepted.");
        }
        catch (LedgerException e) when (e.Code == "PROJECTION_RECOVERY_REQUIRED") { }
        using (var reopened = new ProjectionStagingWriter.RegisteredWriter(target, service, next, args[3], prior))
        {
            var progress = reopened.Current;
            Check(progress.WalSnapshot?.Confirms(target, progress, after ? old : next) == false);
            Check(progress.WalSnapshot?.Confirms(target, progress, expected) == true &&
                progress.Applied.Select(e => (e.Key, e.Value)).SequenceEqual(cut.OrderedOriginals()) &&
                progress.HistoryDigest == cut.HistoryDigest && progress.CutoffUtcMs == cut.CutoffUtcMs &&
                progress.MaterializedCount == (after ? 3 : 2) &&
                (proof.VerifiedDetail(next, progress) is not null) == after);
        }
        InspectCut(engine.Api, target, expected, blocks, after);
        Check(Pending(checkpoints, receipts, target, old) == next &&
            File.ReadAllBytes(path).SequenceEqual(raw) && seed.Files == WalReaderFiles.ObserveWriter(target.DatabasePath));
        Closed(gate);
        Check(log.Outstanding(target).Single() == debt && log.Replacement(route) is null &&
            journal.ReadLatestForOwner(reconcile: false) == entry &&
            ProjectionInstallReceipt.Unfinished(service, target, checkpoints) &&
            File.ReadAllBytes(Path.Combine(service, "projection-install.v1.json")).SequenceEqual(seed.Receipt));
        using (var retained = new EventLogCustody(sink, seed.Writer, recover: true))
            Check(retained.Pending().Single(t => t.Event == debt.Event) == debt);
        Console.WriteLine($"DISCOVERY_ONLY fence=EVENT_LOG_UNAVAILABLE settlement=unproven " +
            $"successor={(after ? "verified" : "refused")} " +
            $"component {point} exit={child.ExitCode} original={old.Checkpoint:D} " +
            $"reservation={next.Checkpoint:D} observed={expected.Checkpoint:D} generation={expected.Generation:D} " +
            $"history={cut.HistoryDigest} map={expected.MapHash} progress={expected.ProgressHash} " +
            $"typed_rows={(after ? 2 : 1)} debt={debt.Record:D} admission=closed");
    }

    // One fresh, read-only transaction on the same pinned projector module.
    // Match real typed rows and physical rowids to signed identities. Read
    // the map, progress and committed page image before ending this snapshot.
    private static void InspectCut(ProjectionSqliteApi api, MutationDatabaseTarget target,
        ProjectionInstallEvidence expected, SignedBlock[] blocks, bool after)
    {
        Check(api.OpenLedger(target.DatabasePath, out var db, 0) == 0 && db != IntPtr.Zero);
        void Query(string sql, Action<IntPtr> read)
        {
            Check(api.PrepareV2(db, sql, -1, out var stmt, IntPtr.Zero) == 0);
            try { read(stmt); Check(api.Step(stmt) == 101); }
            finally { Check(api.Finalize(stmt) == 0); }
        }
        byte[] Blob(string sql)
        {
            byte[] bytes = [];
            Query(sql, stmt =>
            {
                Check(api.Step(stmt) == 100 && api.ColumnType(stmt, 0) == 4);
                int length = api.ColumnBytes(stmt, 0);
                Check(length is > 0 and <= 4 * 1024 * 1024);
                bytes = new byte[length];
                Marshal.Copy(api.ColumnBlob(stmt, 0), bytes, 0, length);
            });
            return bytes;
        }
        uint Scalar(string sql)
        {
            uint result = 0;
            Query(sql, stmt =>
            {
                Check(api.Step(stmt) == 100 && api.ColumnType(stmt, 0) == 1);
                result = checked((uint)api.ColumnInt64(stmt, 0));
            });
            return result;
        }
        try
        {
            Query("BEGIN", _ => { });
            var table = blocks[1].Event!;
            var field = table.Columns!.Single();
            Check(table.Kind == 0x10 && table.Name == "items" && field.Name == "value" && field.DeclaredType == "INTEGER");
            var schema = Scalar("PRAGMA schema_version");
            var page = Scalar("SELECT rootpage FROM sqlite_schema WHERE name='items' AND type='table'");
            var expectedRows = new Dictionary<long,Guid>();
            for (int i = 2; i < blocks.Length; i++)
            {
                var insert = blocks[i].Event!;
                var value = insert.Fields!.Single();
                long n = i == 2 ? 7 : 9;
                Check(insert.Kind == 1 && insert.TableId == table.TableId &&
                    value.ColumnId == field.Id && value.Value == LedgerValue.Integer(n));
                if (i == 2 || after) expectedRows.Add(n, insert.EntityId);
            }
            var addresses = new List<(long, Guid)>();
            Query("SELECT rowid, value FROM items ORDER BY rowid", stmt =>
            {
                while (expectedRows.Count > 0)
                {
                    Check(api.Step(stmt) == 100 && api.ColumnType(stmt, 0) == 1 && api.ColumnType(stmt, 1) == 1);
                    Check(expectedRows.Remove(api.ColumnInt64(stmt, 1), out var id));
                    addresses.Add((api.ColumnInt64(stmt, 0), id));
                }
            });
            var map = Blob("SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_identity");
            var progress = Blob("SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_projection");
            Check(map.SequenceEqual(ProjectionIdentityMap.Encode(target, expected.Generation, schema,
                [new(page, table.TableId, [field.Id], addresses)])));
            Check(api.LedgerPages(db, 0, out var memory, out var size) == 0);
            try
            {
                Check(memory != IntPtr.Zero && size is >= 100 and <= 64 * 1024 * 1024);
                var pages = new byte[(int)size];
                Marshal.Copy(memory, pages, 0, pages.Length);
                var cut = ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target, expected, pages, map, progress);
                Check(cut.Applied.Select(p => (p.Key,p.Value)).SequenceEqual(
                    blocks.Skip(1).Take(after ? 3 : 2).Select(b => (b.Id,b.Hash))));
            }
            finally { api.Free(memory); }
            Query("COMMIT", _ => { }); // End the observer read only.
        }
        finally { Check(api.CloseLedger(db, 0) == 0); }
    }
}
#endif
