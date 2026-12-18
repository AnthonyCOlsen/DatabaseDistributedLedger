#if UDDL_WAL_PILOT
namespace UserDimensions.Ledger;

internal static partial class ProjectionStagingWriter
{
    private static void WritePilotMetadata(Database db, byte[] map, byte[] progress, bool append)
    {
        db.Execute(append ? "UPDATE sqlite_uddl_identity SET value=? WHERE rowid=1" :
            "INSERT INTO sqlite_uddl_identity (rowid,value) VALUES (1,?)", LedgerValue.Blob(map));
        db.Execute(append ? "UPDATE sqlite_uddl_projection SET value=? WHERE rowid=1" :
            "INSERT INTO sqlite_uddl_projection (rowid,value) VALUES (1,?)", LedgerValue.Blob(progress));
        Errors.Require(db.ReadBlob("SELECT value FROM sqlite_uddl_identity").SequenceEqual(map) &&
            db.ReadBlob("SELECT value FROM sqlite_uddl_projection").SequenceEqual(progress),
            "PROJECTION_STAGE_INVALID", 4, "The mapping and checkpoint must match before commit.");
    }

    // The fixture supports signed INTEGER values only. Reject a numerically
    // equal REAL/TEXT before relying on sqlite3_column_int64 conversion.
    internal static bool MatchesPilotInteger(int storageClass, long value, LedgerValue signed) =>
        storageClass == 1 && signed is { Tag: 1, Value: long expected } && value == expected;

    private sealed partial class Database
    {
        internal bool HasPilotRows(int count, IReadOnlyList<LedgerValue>? signed = null)
        {
            // Read the storage class before any numeric conversion.
            const int SqliteInteger = 1;
            Verify(api.PrepareV2(handle, "SELECT rowid,v FROM pilot ORDER BY rowid", -1, out var raw, IntPtr.Zero));
            using var rows = new Statement(api, raw);
            for (int expected = 1; expected <= count; expected++)
            {
                if (rows.Step() != 100 || rows.Integer() != expected) return false;
                var type = api.ColumnType(raw, 1);
                if (type != SqliteInteger) return false;
                var value = api.ColumnInt64(raw, 1);
                if (value != expected || (signed is not null &&
                    !MatchesPilotInteger(type, value, signed[expected - 1]))) return false;
            }
            return rows.Step() == 101;
        }

        internal void EnableWal()
        {
            using (var mode = Prepare("PRAGMA journal_mode=WAL"))
                Errors.Require(mode.Step() == 100 && mode.Text() == "wal" && mode.Step() == 101,
                    "PROJECTION_STAGE_INVALID", 4, "WAL activation failed.");
            Execute("PRAGMA synchronous=FULL");
            Errors.Require(Integer("PRAGMA synchronous") == 2 && Integer("PRAGMA busy_timeout") == 0,
                "PROJECTION_STAGE_INVALID", 4, "The SQLite writer is not synchronous FULL.");
        }

        internal void SealPrivateWal(byte[] identity, byte[] progress)
        {
            Errors.Require(OriginalFile() && ReadBlob("SELECT value FROM sqlite_uddl_identity").SequenceEqual(identity) &&
                ReadBlob("SELECT value FROM sqlite_uddl_projection").SequenceEqual(progress),
                "PROJECTION_STAGE_INVALID", 4, "B has incomplete projection metadata.");
            CheckpointForRetirement();
            // The existing installation verifier accepts a closed rollback-format
            // image. Only SQLite may change the file format, never edit WAL headers.
            using var mode = Prepare("PRAGMA journal_mode=DELETE");
            Errors.Require(mode.Step() == 100 && mode.Text() == "delete" && mode.Step() == 101,
                "PROJECTION_STAGE_INVALID", 4, "B did not leave WAL mode.");
        }

        internal void CheckpointForRetirement()
        {
            Verify(api.PrepareV2(handle, "PRAGMA wal_checkpoint(TRUNCATE)", -1, out var raw, IntPtr.Zero));
            using var result = new Statement(api, raw);
            Errors.Require(result.Step() == 100 && result.Integer() == 0 &&
                api.ColumnInt64(raw, 1) == 0 && api.ColumnInt64(raw, 2) == 0 && result.Step() == 101,
                "PROJECTION_RECOVERY_REQUIRED", 4, "The retiring WAL did not drain.");
        }

        internal bool OriginalFile()
        {
            // A second open/close here would drop process-scoped POSIX locks.
            int moved = 1;
            return api.FileControl(handle, IntPtr.Zero, 20, ref moved) == 0 && moved == 0;
        }
    }

    // One disposable append and at most one fenced replay. Never resume from
    // the closed seed as a substitute for unresolved companion evidence.
    // Only the service knows the writer module and its protected installation.
    internal sealed class PilotWriter : IDisposable
    {
        internal const string Target = "/work/case/db.DLDB";
        internal const string Companion = Target + ".pilot";
        private readonly ProjectionNativeImage engine;
        private const string Reservation = "/work/case/private/wal-pilot-reserved.json";
        private const string Completion = "/work/case/private/wal-pilot-committed.json";
        private readonly DurableFiles files;
        private readonly Database db;
        private readonly MutationDatabaseTarget target;
        private readonly string seedHash;
        private string witness = Target;
        private Stage? appended;
        private ExpectedCut? appendCut;
        private bool failed, disposed;
        private readonly bool replacement;
        private const string Map = "SELECT value FROM sqlite_uddl_identity";
        private const string Progress = "SELECT value FROM sqlite_uddl_projection";
        internal const string PrivateB = "/work/case/private/wal-pilot-B.sqlite";
        internal const string PrivateRefresh = "/work/case/private/wal-pilot-B-cut.sqlite";
        internal const string Retired = "/work/case/private/wal-pilot-retired.sqlite";
        internal const string Cutover = "/work/case/private/wal-pilot-cutover.json";
        internal VerifiedProgress Current { get; private set; }
        internal string Snapshot { get; private set; }

        private static void Check(bool ok)
        {
            if (!ok) throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Pilot evidence mismatch.");
        }

        internal static void RequireFresh(MutationDatabaseTarget target, string root)
        {
            Check(OperatingSystem.IsLinux() && target.DatabasePath == Target && root == "/work/case/private" &&
                target.InstanceRoot == "/work/case/db" && !Paths.ExistsOrRefuse(Companion) &&
                !Paths.ExistsOrRefuse(PrivateB) && !Paths.ExistsOrRefuse(PrivateRefresh) &&
                !Paths.ExistsOrRefuse(Retired) && !Paths.ExistsOrRefuse(Cutover) &&
                !Paths.ExistsOrRefuse(Reservation) && !Paths.ExistsOrRefuse(Completion));
            RequireNoSidecars(Companion);
            RequireNoSidecars(PrivateB);
            RequireNoSidecars(PrivateRefresh);
        }

        // Only the two stopped, drained states of this test. Nothing in this
        // layout authorizes admission. The owner must verify its separate witness.
        internal static void RequireStopped(MutationDatabaseTarget target, string root)
        {
            Check(OperatingSystem.IsLinux() && target.DatabasePath == Target &&
                target.InstanceRoot == "/work/case/db" && root == "/work/case/private" &&
                !Paths.ExistsOrRefuse(Companion) && !Paths.ExistsOrRefuse(PrivateRefresh) &&
                !Paths.ExistsOrRefuse(Cutover));
            foreach (var path in new[] { Companion, Target, Retired, PrivateB, PrivateRefresh })
                RequireNoSidecars(path);
            foreach (var path in new[] { PrivateB, Retired, Reservation, Completion })
                MutationPrivateStorage.ValidatePrivateFile(path);
        }

        internal static ProjectionReplayPlan CheckInterrupted(MutationDatabaseTarget target, string root,
            ProjectionInstallEvidence evidence, ProjectionNativeImage engine, IReadOnlyList<SignedBlock> history,
            long horizon)
        {
            RequireStopped(target, root);
            Check(!evidence.PredecessorAbsent && evidence.StageLeaf is not null);
            var staged = Path.Combine(Path.GetDirectoryName(Target)!, evidence.StageLeaf!);
            var published = ProjectionImageInstaller.MatchesClosedImage(Target, evidence.ImageHash);
            Check(published != Paths.ExistsOrRefuse(staged));
            var path = published ? Target : staged;
            var stage = new Stage(path, evidence.Generation, evidence.Checkpoint, evidence.ImageHash,
                evidence.MapHash, evidence.ProgressHash);
            var progress = VerifyImage(path, stage, target, engine);
            var plan = ProjectionReplayPlan.FromOwnedHistory(target, new(target, history),
                progress.CutoffUtcMs, CancellationToken.None, null, null);
            Check(plan.EventIds.Count == 3 && horizon >= progress.CutoffUtcMs &&
                MutationService.ExactPilotCut(history, plan) && plan.HistoryDigest == progress.HistoryDigest &&
                progress.MaterializedCount == 3 && progress.PendingByAge == 0 &&
                progress.Applied.Select(x => (x.Key, x.Value)).SequenceEqual(plan.OrderedOriginals()) &&
                ReadImage(path, evidence.ImageHash).SequenceEqual(Paths.ReadBounded(PrivateB, MaxImageBytes)));
            // Prior receipts are corroboration only. Never serve the retired file.
            var reserved = Paths.ReadBounded(Reservation, 4096);
            using var ticket = StrictJson.Parse(reserved);
            using var done = StrictJson.Parse(Paths.ReadBounded(Completion, 4096));
            var old = ticket.RootElement;
            var committed = done.RootElement;
            Check(old.GetProperty("target").GetString() == MutationCallBinding.TargetDigest(target) &&
                old.GetProperty("block").GetGuid() == plan.EventIds[2] &&
                old.GetProperty("signed").GetString() == plan.SignedHashes[2] &&
                committed.GetProperty("reserved").GetString() == Binary.Sha512(reserved) &&
                committed.GetProperty("generation").GetGuid() == old.GetProperty("Generation").GetGuid() &&
                committed.GetProperty("checkpoint").GetGuid() == old.GetProperty("Checkpoint").GetGuid() &&
                committed.GetProperty("generation").GetGuid() != evidence.Generation &&
                committed.GetProperty("checkpoint").GetGuid() != evidence.Checkpoint);
            return plan;
        }

        internal static PilotWriter RestoreStopped(MutationDatabaseTarget target, string root, DurableFiles files,
            VerifiedProgress progress, ProjectionInstallEvidence evidence, ProjectionReplayPlan plan)
        {
            Check(PilotTrace.Restart && progress.Generation == evidence.Generation &&
                progress.Checkpoint == evidence.Checkpoint && progress.ImageHash == evidence.ImageHash);
            var successor = new PilotWriter(target, root, files, progress, recovered: true);
            try
            {
                var stage = new Stage(Target, evidence.Generation, evidence.Checkpoint, evidence.ImageHash,
                    evidence.MapHash, evidence.ProgressHash);
                successor.VerifyLogical(successor.db, ExpectedCut.Decode(plan), stage, progress);
                Check(successor.Matches(progress));
                return successor;
            }
            catch { successor.Dispose(); throw; }
        }

        internal PilotWriter(MutationDatabaseTarget target, string root, DurableFiles files, VerifiedProgress seed,
            PilotWriter? predecessor = null, bool recovered = false)
        {
            replacement = predecessor is not null || recovered;
            if (recovered) RequireStopped(target, root);
            else if (predecessor is null) RequireFresh(target, root);
            else
            {
                Check(predecessor.disposed && predecessor.failed && !predecessor.replacement &&
                    MutationCallBinding.SameTarget(target, predecessor.target) && seed.Generation != predecessor.Current.Generation &&
                    seed.Checkpoint != predecessor.Current.Checkpoint && root == "/work/case/private" &&
                    Paths.ExistsOrRefuse(Retired) && !Paths.ExistsOrRefuse(Companion));
                RequireNoSidecars(Companion);
                RequireNoSidecars(Retired);
            }
            Check((replacement ? seed.Applied.Count >= 3 : seed.Applied.Count == 2) &&
                seed.MaterializedCount == seed.Applied.Count && seed.PendingByAge == 0 &&
                ProjectionImageInstaller.MatchesClosedImage(Target, seed.ImageHash));
            this.target = target;
            this.files = files;
            Current = seed;
            seedHash = seed.ImageHash;
            var bytes = ReadImage(Target, seedHash);
            PilotTrace.Phase("publish-companion");
            files.Publish(Companion, bytes);
            _ = ProjectionPhysicalStorage.PhysicalFileIdentity(Companion);
            engine = ProjectionNativeImage.OpenInstalled(root);
            try
            {
                PilotTrace.Phase("open-companion");
                db = new Database(engine.Api, Companion);
                try
                {
                    PilotTrace.Phase("enable-wal");
                    db.EnableWal();
                    PilotTrace.Phase("seed-rows");
                    CheckRows(db, seed.Applied.Count - 1);
                    Snapshot = Digest();
                    PilotTrace.Phase("seed-verified");
                }
                catch (Exception error) { PilotTrace.Failure("seed", error); db.Dispose(); throw; }
            }
            catch { engine.Dispose(); throw; }
        }

        private static byte[] ReadImage(string path, string hash)
        {
            var bytes = Paths.ReadBounded(path, MaxImageBytes);
            Check(Binary.Sha512(bytes) == hash && bytes.AsSpan(0,16).SequenceEqual("UDDL database 1\0"u8));
            "SQLite format 3\0"u8.CopyTo(bytes);
            return bytes;
        }

        private string Digest()
        {
            var bytes = db.Serialize();
            Check(bytes[18] == 2 && bytes[19] == 2);
            return Binary.Sha512(bytes);
        }

        internal bool Matches(VerifiedProgress progress) =>
            !failed && !disposed && progress.Generation == Current.Generation && progress.Checkpoint == Current.Checkpoint &&
            progress.ImageHash == Current.ImageHash &&
            db.OriginalFile() &&
            ProjectionImageInstaller.MatchesClosedImage(Target, seedHash) &&
            ProjectionImageInstaller.MatchesClosedImage(witness, Current.ImageHash) && Digest() == Snapshot;

        private static void CheckRows(Database database, int n, IReadOnlyList<LedgerValue>? signed = null)
        {
            // This fork rejects application SQL functions, including aggregates.
            using (var tables = database.Prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name"))
            {
                Check(tables.Step() == 100 && tables.Text() == "pilot" &&
                    tables.Step() == 100 && tables.Text() == "sqlite_uddl_identity" &&
                    tables.Step() == 100 && tables.Text() == "sqlite_uddl_projection" && tables.Step() == 101);
            }
            Check(n is >= 1 and <= ProjectionReplayPlan.MaxOrdinaryAppendEvents && database.HasPilotRows(n, signed));
        }

        internal VerifiedProgress Advance(ProjectionExecutionWork.Built built, CancellationToken stop)
        {
            var stage = built.Stage;
            var plan = built.Plan;
            Check(Matches(Current) && witness == Target && plan.EventIds.Count == 3 &&
                plan.OrderedOriginals().Take(2).SequenceEqual(Current.Applied.Select(kv => (kv.Key,kv.Value))) &&
                plan.ReadEvent(2).Event.Kind == 1 && stage.Generation == Current.Generation);
            var canonical = CanonicalTable(plan, stop);
            var signedCut = ExpectedCut.Decode(plan);
            var next = VerifyImage(stage.Path, stage, target, engine);
            Check(next.MaterializedCount == 3 && next.PendingByAge == 0 &&
                next.Applied.Select(kv => (kv.Key,kv.Value)).SequenceEqual(plan.OrderedOriginals()));
            using var expected = new Database(engine.Api, ":memory:", create: true);
            expected.LoadReadOnly(ReadImage(stage.Path, stage.ImageHash));
            CheckRows(expected, 2);
            const string map = "SELECT value FROM sqlite_uddl_identity";
            const string progress = "SELECT value FROM sqlite_uddl_projection";
            var identity = expected.ReadBlob(map);
            var checkpoint = expected.ReadBlob(progress);
            Check(Binary.Sha512(identity) == stage.MapHash && Binary.Sha512(checkpoint) == stage.ProgressHash);
            // Retain the entire verified canonical stage as an immutable logical
            // witness. Never interpret an uncertain commit as retryable.
            built.BeginReservation();
            failed = true;
            stop.ThrowIfCancellationRequested();
            var reservation = StrictJson.Write(new {
                target = MutationCallBinding.TargetDigest(target), predecessor = Current.Checkpoint, snapshot = Snapshot,
                stage.Generation, stage.Checkpoint, stage.ImageHash, stage.MapHash, stage.ProgressHash,
                block = plan.EventIds[2], signed = plan.SignedHashes[2]
            });
            files.Publish(Reservation, reservation);
            db.Execute("BEGIN IMMEDIATE");
            try
            {
                CheckRows(db, 1);
                Check(db.Integer("PRAGMA schema_version") == expected.Integer("PRAGMA schema_version") &&
                    db.Integer("SELECT rootpage FROM sqlite_schema WHERE name='pilot'") ==
                    expected.Integer("SELECT rootpage FROM sqlite_schema WHERE name='pilot'"));
                // Materialize the signed suffix through the same native SQL,
                // binding, row identity and readback path as the full rebuild.
                var addresses = WriteTable(db, canonical, stop, retainedRows: 1);
                var cookie = checked((uint)db.Integer("PRAGMA schema_version"));
                var priorMap = ProjectionIdentityMap.Encode(target, Current.Generation, cookie,
                    [addresses with { Rows = addresses.Rows.Take(1).ToArray() }]);
                Check(db.ReadBlob(Map).SequenceEqual(priorMap) &&
                    ProjectionIdentityMap.Encode(target, next.Generation, cookie, [addresses]).SequenceEqual(identity));
                WritePilotMetadata(db, identity, checkpoint, append: true);
                CheckRows(db, 2);
                Check(db.ReadBlob(map).SequenceEqual(identity) && db.ReadBlob(progress).SequenceEqual(checkpoint));
                stop.ThrowIfCancellationRequested();
            }
            catch (Exception error) { PilotTrace.Failure("append", error); db.Execute("ROLLBACK"); throw; }
            PilotTrace.Phase("wal-commit");
            db.Execute("COMMIT");
            CheckRows(db, 2);
            Check(db.ReadBlob(map).SequenceEqual(identity) && db.ReadBlob(progress).SequenceEqual(checkpoint));
            Snapshot = Digest();
            files.Publish(Completion, StrictJson.Write(new {
                reserved = Binary.Sha512(reservation), snapshot = Snapshot, checkpoint = stage.Checkpoint, generation = stage.Generation
            }));
            PilotTrace.Phase("wal-receipt-durable");
            appended = stage;
            appendCut = signedCut;
            witness = stage.Path;
            Current = next;
            failed = false;
            return next;
        }

        // The disposable fixture admits a single INTEGER table and canonical
        // insert history. Anything outside this shape needs its own coverage.
        private static ProjectionReplayImage.Table CanonicalTable(ProjectionReplayPlan plan, CancellationToken stop)
        {
            var image = ProjectionReplayImage.Build(plan, stop);
            Check(plan.PendingByAge == 0 && plan.EventIds.Count is >= 3 and <= ProjectionReplayPlan.MaxOrdinaryAppendEvents + 1 &&
                image.Tables.Count == 1 && image.Omissions.Count == 0 && image.FullyOmitted.Count == 0 &&
                image.Deferred.Count == 0 && image.ConflictedTables().Count == 0);
            var table = image.Tables.Single();
            Check(table.Name == "pilot" && table.Columns is [{ Name: "v", DeclaredType: "INTEGER", Nullable: false, Default: null }] &&
                table.Rows.Count == plan.EventIds.Count - 1 && plan.ReadEvent(0).Event.Kind == 0x10);
            int i = 0;
            foreach (var row in table.Rows)
            {
                var effect = plan.ReadEvent(++i).Event;
                Check(effect.Kind == 1 && effect.TableId == table.Id && effect.EntityId == row.Key &&
                    row.Value[table.Columns[0].Id] is { Tag: 1, Value: long value } && value == i);
            }
            return table;
        }

        internal bool CanReplace => !replacement && appended is not null && Matches(Current);

        // Independent of ProjectionReplayImage, WriteTable and the sibling image.
        // Freeze A's expected cut on append. Derive B's from its own signed plan.
        private sealed record ExpectedCut(Guid Table, Guid Column, Guid[] Rows, LedgerValue[] Values,
            (Guid Id, string Hash)[] Originals, string Digest, long Cutoff)
        {
            internal static ExpectedCut Decode(ProjectionReplayPlan plan)
            {
                var create = plan.ReadEvent(0).Event;
                Check(create is { Kind: 0x10, Name: "pilot", Columns: [{ Name: "v",
                    DeclaredType: "INTEGER", Nullable: false, Default: null }] } && plan.PendingByAge == 0);
                var column = create.Columns![0].Id;
                var ids = new Guid[plan.EventIds.Count - 1];
                var values = new LedgerValue[ids.Length];
                for (int i = 0; i < ids.Length; i++)
                {
                    var row = plan.ReadEvent(i + 1).Event;
                    Check(row.Kind == 1 && row.TableId == create.TableId && row.Fields is [var field] &&
                        field.ColumnId == column && field.Value is { Tag: 1, Value: long v } && v == i + 1);
                    ids[i] = row.EntityId;
                    values[i] = row.Fields![0].Value;
                }
                return new(create.TableId, column, ids, values, plan.OrderedOriginals().ToArray(),
                    plan.HistoryDigest, plan.CutoffUtcMs);
            }
        }

        private void VerifyLogical(Database image, ExpectedCut expected, Stage stage, VerifiedProgress position)
        {
            int count = expected.Rows.Length;
            CheckRows(image, count, expected.Values);
            using (var schema = image.Prepare("SELECT sql FROM sqlite_schema WHERE type='table' AND name='pilot'"))
                Check(schema.Step() == 100 && schema.Text() == "CREATE TABLE \"pilot\" (\"v\" \"INTEGER\" NOT NULL)" &&
                    schema.Step() == 101);
            var root = checked((uint)image.Integer("SELECT rootpage FROM sqlite_schema WHERE name='pilot'"));
            var addresses = new ProjectionIdentityMap.TableAddress(root, expected.Table, [expected.Column],
                expected.Rows.Select((id, index) => (index + 1L, id)).ToArray());
            var map = image.ReadBlob(Map);
            var progress = image.ReadBlob(Progress);
            Check(map.SequenceEqual(ProjectionIdentityMap.Encode(target, position.Generation,
                checked((uint)image.Integer("PRAGMA schema_version")), [addresses])) &&
                Binary.Sha512(map) == stage.MapHash && Binary.Sha512(progress) == stage.ProgressHash);
            var stored = DecodeProgress(progress, stage, target);
            Check(stored.Applied.Select(item => (item.Key, item.Value)).SequenceEqual(expected.Originals) &&
                stored.HistoryDigest == expected.Digest && stored.CutoffUtcMs == expected.Cutoff &&
                stored.Applied.SequenceEqual(position.Applied) && stored.HistoryDigest == position.HistoryDigest &&
                stored.CutoffUtcMs == position.CutoffUtcMs && stored.PendingByAge == 0 && stored.MaterializedCount == count + 1);
        }

        internal void ValidateReplacement(ProjectionReplayPlan plan, Stage stage, VerifiedProgress next, CancellationToken stop)
        {
            Check(CanReplace && next.Generation != Current.Generation && next.Checkpoint != Current.Checkpoint &&
                next.Applied.Take(Current.Applied.Count).SequenceEqual(Current.Applied) &&
                next.Applied.Count >= Current.Applied.Count && next.CutoffUtcMs >= Current.CutoffUtcMs &&
                !Paths.ExistsOrRefuse(Retired) && !Paths.ExistsOrRefuse(Cutover));
            RequireNoSidecars(Retired);
            _ = CanonicalTable(plan, stop);
            var replayCut = ExpectedCut.Decode(plan);
            using var candidate = new Database(engine.Api, ":memory:", create: true);
            candidate.LoadReadOnly(ReadImage(stage.Path, stage.ImageHash));
            PilotTrace.Phase("compare-A-signed-cut");
            VerifyLogical(db, appendCut!, appended!, Current);
            PilotTrace.Phase("compare-B-signed-cut");
            VerifyLogical(candidate, replayCut, stage, next);
            if (next.Applied.Count == Current.Applied.Count)
                Check(next.CutoffUtcMs == Current.CutoffUtcMs && next.HistoryDigest == Current.HistoryDigest &&
                    next.Applied.SequenceEqual(Current.Applied));
            PilotTrace.Phase("logical-comparison-verified");
        }

        // Only after the exclusive physical fence and durable reservation.
        // Do not unlink a sidecar, even on failure. Preserve A for inspection.
        internal void Retire()
        {
            Check(CanReplace);
            failed = true;
            db.CheckpointForRetirement();
            Check(db.OriginalFile());
            Dispose();
            RequireNoSidecars(Companion);
            files.Move(Companion, Retired);
            Check(!Paths.ExistsOrRefuse(Companion));
            RequireNoSidecars(Companion);
            RequireNoSidecars(Retired);
            PilotTrace.Phase("old-wal-closed-and-isolated");
        }

        internal PilotWriter OpenReplacement(string root, VerifiedProgress next)
        {
            var successor = new PilotWriter(target, root, files, next, this);
            try
            {
                Check(successor.Matches(next));
                files.Publish(Cutover, StrictJson.Write(new {
                    previous_generation = Current.Generation, previous_checkpoint = Current.Checkpoint,
                    generation = next.Generation, checkpoint = next.Checkpoint,
                    before_history = Current.HistoryDigest, history = next.HistoryDigest,
                    before_cutoff = Current.CutoffUtcMs, cutoff = next.CutoffUtcMs,
                    before_count = Current.Applied.Count, count = next.Applied.Count,
                    evaluated = next.Applied.Select(pair => new { id = pair.Key, hash = pair.Value }),
                    snapshot = successor.Snapshot
                }));
                return successor;
            }
            catch { successor.Dispose(); throw; }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            try { db.Dispose(); }
            finally { engine.Dispose(); }
        }
    }
}
#endif
