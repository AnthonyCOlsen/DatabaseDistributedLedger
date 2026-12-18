using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace UserDimensions.Ledger;

internal sealed record ProjectionSqliteFailure(
    [property: JsonPropertyName("native_extended_code")] int ExtendedCode)
{
    [JsonPropertyName("native_primary_code")]
    public int PrimaryCode => ExtendedCode & 255;
}

// The writer creates a private stage and cannot open the official database
// for writing. The customized engine receives only an in-memory destination.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static partial class ProjectionStagingWriter
{
    internal sealed record Stage(string Path, Guid Generation, Guid Checkpoint,
        string ImageHash, string MapHash, string ProgressHash);
    internal sealed record VerifiedProgress(Guid Generation, Guid Checkpoint, string ImageHash, string HistoryDigest,
        long CutoffUtcMs, IReadOnlyDictionary<Guid, string> Applied, int PendingByAge,
        IReadOnlyDictionary<Guid, int>? OmissionCounts = null,
        IReadOnlyDictionary<Guid, IReadOnlyList<ProjectionReplayImage.Omission>>? OmissionDetails = null,
        IReadOnlySet<Guid>? Deferred = null, IReadOnlySet<Guid>? SchemaConflicts = null,
        IReadOnlySet<Guid>? ValueConflicts = null, IReadOnlySet<Guid>? FullyOmitted = null)
    {
        // Applied is the evaluated ordered cut in legacy v1 images. Version 2
        // records skipped dependencies separately from evaluated omissions.
        internal int MaterializedCount => Applied.Count - (Deferred?.Count ?? 0) -
            (SchemaConflicts?.Count ?? 0) - (ValueConflicts?.Count ?? 0) - (FullyOmitted?.Count ?? 0);

        internal int VerifiedMaterializedCount(MutationDatabaseTarget target, IReadOnlyList<SignedBlock> history)
        {
            if (FullyOmitted is not null || OmissionCounts is not { Count: > 0 } omissions)
                return MaterializedCount;
            // Older images recorded omission details but did not distinguish
            // fully omitted effects. Re-evaluate only the exact witnessed cut.
            var originals = history.Where(block => block.Event is not { Kind: < 0x20 } ||
                Applied.GetValueOrDefault(block.Id) == block.Hash).ToArray();
            var cut = ProjectionReplayPlan.FromOwnedHistory(target, new(target, originals), CutoffUtcMs,
                CancellationToken.None, Applied.Values.ToHashSet(StringComparer.Ordinal), null);
            Errors.Require(cut.OrderedOriginals().SequenceEqual(Applied.Select(entry => (entry.Key, entry.Value))),
                "PROJECTION_RECOVERY_REQUIRED", 4, "The original checkpoint cut cannot be re-established.");
            var replay = ProjectionReplayImage.Build(cut);
            return MaterializedCount - replay.FullyOmitted.Count(omissions.ContainsKey);
        }
    }

    internal static Stage StageAppend(string stagingDirectory, ProjectionReplayPlan cut,
        ProjectionInstallEvidence previous, ProjectionNativeImage native, CancellationToken stop = default)
    {
        stop.ThrowIfCancellationRequested();
        var source = cut.Target.DatabasePath;
        var verified = VerifyImage(source,
            new Stage(source, previous.Generation, previous.Checkpoint, previous.ImageHash, previous.MapHash, previous.ProgressHash),
            cut.Target, native);
        var prefix = verified.Applied.Select(entry => (entry.Key, entry.Value));
        Errors.Require(cut.EventIds.Count > verified.Applied.Count &&
            cut.OrderedOriginals().Take(verified.Applied.Count).SequenceEqual(prefix),
            "PROJECTION_CUT_CHANGED", 4, "The new finite cut is not a strict append to the verified checkpoint.");
        return Write(stagingDirectory, cut, verified.Generation, stop, native);
    }

#if UDDL_WAL_PILOT
    internal static Stage Write(string stagingDirectory, ProjectionReplayPlan cut, Guid generation,
        CancellationToken stop = default, ProjectionNativeImage? native = null, string? privateWal = null)
#else
    internal static Stage Write(string stagingDirectory, ProjectionReplayPlan cut, Guid generation, CancellationToken stop = default, ProjectionNativeImage? native = null)
#endif
    {
        stop.ThrowIfCancellationRequested();
        Errors.Require(generation != Guid.Empty, "PROJECTION_STAGE_INVALID", 4, "The staging generation is missing.");
        var image = ProjectionReplayImage.Build(cut, stop);
        var conflictedTables = image.ConflictedTables();
        var deferred = image.Deferred.ToHashSet();
        var root = Paths.Absolute(stagingDirectory);
        Errors.Require(Directory.Exists(root), "PROJECTION_STAGE_INVALID", 4, "The private staging directory is unavailable.");
        var path = Path.Combine(root, ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage");
        if (OperatingSystem.IsLinux())
        {
            Errors.Require(native is not null, "PROJECTOR_NOT_INSTALLED", 4,
                "Linux staging requires the configured native projector.");
            _ = ProjectionPhysicalStorage.PhysicalPath(path);
        }
        var checkpoint = Guid.NewGuid();
        byte[] map, progress;
        byte[]? serialized = null;
        if (native is null)
        {
            using var empty = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }
#if UDDL_WAL_PILOT
        if (privateWal is not null)
        {
            if (!OperatingSystem.IsLinux() || native is null || cut.Target.DatabasePath != PilotWriter.Target ||
                privateWal is not (PilotWriter.PrivateB or PilotWriter.PrivateRefresh))
                throw new LedgerException("PROJECTION_STAGE_INVALID", 4, "Not the private WAL replay destination.");
            RequireNoSidecars(privateWal);
            using (var fresh = LinuxDurableFiles.CreateProjectionStage(privateWal)) fresh.Flush(true);
            MutationPrivateStorage.ValidatePrivateFile(privateWal);
        }
        using (var db = new Database(native?.Api ?? ProjectionSqliteApi.Inbox,
            privateWal ?? (native is null ? path : ":memory:"), create: native is not null && privateWal is null))
        {
            if (privateWal is not null) db.EnableWal();
            else db.Execute(native is null ? "PRAGMA journal_mode=DELETE" : "PRAGMA journal_mode=MEMORY");
#else
        using (var db = new Database(native?.Api ?? ProjectionSqliteApi.Inbox, native is null ? path : ":memory:",
            create: native is not null))
        {
            db.Execute(native is null ? "PRAGMA journal_mode=DELETE" : "PRAGMA journal_mode=MEMORY");
#endif
            db.Execute("PRAGMA synchronous=FULL");
            db.Execute("BEGIN IMMEDIATE");
            var addresses = new List<ProjectionIdentityMap.TableAddress>();
            var incompatibleTables = new HashSet<Guid>();
            foreach (var table in image.Tables.Where(table => !conflictedTables.Contains(table.Id)))
            {
                stop.ThrowIfCancellationRequested();
                db.Execute("SAVEPOINT projection_table");
                try { addresses.Add(WriteTable(db, table, stop)); }
                catch (LedgerException e) when (e.Code == "PROJECTION_VALUE_INCOMPATIBLE")
                {
                    db.Execute("ROLLBACK TO projection_table");
                    incompatibleTables.Add(table.Id);
                }
                db.Execute("RELEASE projection_table");
            }
            var conflictedEvents = new HashSet<Guid>();
            var incompatibleEvents = new HashSet<Guid>();
            if (conflictedTables.Count != 0 || incompatibleTables.Count != 0)
            {
                for (int i = 0; i < cut.EventIds.Count; i++)
                {
                    stop.ThrowIfCancellationRequested();
                    var entry = cut.ReadEvent(i);
                    if (deferred.Contains(entry.Id)) continue;
                    if (conflictedTables.Contains(entry.Event.TableId)) conflictedEvents.Add(entry.Id);
                    if (incompatibleTables.Contains(entry.Event.TableId)) incompatibleEvents.Add(entry.Id);
                }
            }

            // Enable reserved-name creation for these fixed, internal schemas only.
            db.Execute("PRAGMA writable_schema=ON");
            db.Execute("CREATE TABLE sqlite_uddl_identity (value BLOB NOT NULL)");
            db.Execute("CREATE TABLE sqlite_uddl_projection (value BLOB NOT NULL)");
            db.Execute("PRAGMA writable_schema=OFF");
            map = ProjectionIdentityMap.Encode(cut.Target, generation,
                checked((uint)db.Integer("PRAGMA schema_version")), addresses);
            progress = StrictJson.Write(new {
                format = "UDDL-PROJECTION-PROGRESS", version = 5,
                target = MutationCallBinding.TargetDigest(cut.Target),
                generation, checkpoint,
                history_sha256 = cut.HistoryDigest, cutoff_utc_ms = cut.CutoffUtcMs.ToString(CultureInfo.InvariantCulture),
                evaluated = cut.EventIds.Select((id, index) => new { id, signed_sha512 = cut.SignedHashes[index] }),
                pending_by_age = cut.PendingByAge,
                omissions = image.Omissions.Where(item => !conflictedEvents.Contains(item.EventId) &&
                    !incompatibleEvents.Contains(item.EventId)),
                deferred = image.Deferred, schema_conflicts = cut.EventIds.Where(conflictedEvents.Contains),
                value_conflicts = cut.EventIds.Where(incompatibleEvents.Contains),
                fully_omitted = image.FullyOmitted.Where(id => !conflictedEvents.Contains(id) && !incompatibleEvents.Contains(id))
            });
#if UDDL_WAL_PILOT
            WritePilotMetadata(db, map, progress, append: false);
#else
            db.Execute("INSERT INTO sqlite_uddl_identity (rowid,value) VALUES (1,?)", LedgerValue.Blob(map));
            db.Execute("INSERT INTO sqlite_uddl_projection (rowid,value) VALUES (1,?)", LedgerValue.Blob(progress));
#endif
            stop.ThrowIfCancellationRequested();
            db.Execute("COMMIT");
#if UDDL_WAL_PILOT
            if (privateWal is not null) db.SealPrivateWal(map, progress);
#endif
            if (native is not null) serialized = db.Serialize();
        }
#if UDDL_WAL_PILOT
        if (privateWal is not null)
        {
            RequireNoSidecars(privateWal);
            Errors.Require(serialized is not null && Paths.ReadBounded(privateWal, MaxImageBytes).SequenceEqual(serialized),
                "PROJECTION_STAGE_INVALID", 4, "B's closed main file differs from its checkpoint.");
            PilotTrace.Phase("private-wal-checkpointed-closed");
        }
#endif
        RequireNoSidecars(path);
        string imageHash;
        using (var file = OperatingSystem.IsLinux() ? LinuxDurableFiles.CreateProjectionStage(path) :
            new FileStream(path, serialized is null ? FileMode.Open : FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
        {
            if (serialized is not null) file.Write(serialized);
            file.Position = 0;
            Span<byte> header = stackalloc byte[20];
            file.ReadExactly(header);
            Errors.Require(header[..16].SequenceEqual("SQLite format 3\0"u8) && header[18] == 1 && header[19] == 1,
                "PROJECTION_STAGE_INVALID", 4, "Staged image is not in rollback-journal format.");
            file.Position = 0;
            file.Write("UDDL database 1\0"u8);
            file.Flush(flushToDisk: true);
            Errors.Require(file.Length <= MaxImageBytes, "PROJECTION_STAGE_INVALID", 4,
                "The staged image exceeds the closed-image verifier bound.");
            file.Position = 0;
            imageHash = Binary.Hex(SHA512.HashData(file));
        }
        var stage = new Stage(path, generation, checkpoint, imageHash,
            Binary.Sha512(map), Binary.Sha512(progress));
        _ = VerifyImage(path, stage, cut.Target, native);
        return stage;
    }

    private const int MaxImageBytes = 64 * 1024 * 1024;

    // Reopening the closed image is read-only. Evidence must come from the
    // trusted generation owner; a self-reported checkpoint is insufficient.
    internal static VerifiedProgress VerifyImage(string path, Stage expected, MutationDatabaseTarget target, ProjectionNativeImage? native = null)
    {
        path = Paths.Absolute(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        RequireNoSidecars(path);
        Errors.Require(file.Length is >= 100 and <= MaxImageBytes, "PROJECTION_STAGE_INVALID", 4,
            "Invalid closed projection image size.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        Errors.Require(bytes.AsSpan(0, 16).SequenceEqual("UDDL database 1\0"u8) &&
            bytes[18] == 1 && bytes[19] == 1 && Binary.Sha512(bytes) == expected.ImageHash,
            "PROJECTION_STAGE_INVALID", 4, "Closed image differs from its expected byte evidence.");
        "SQLite format 3\0"u8.CopyTo(bytes);
        using var db = new Database(native?.Api ?? ProjectionSqliteApi.Inbox, ":memory:", create: true);
        db.LoadReadOnly(bytes);
        using var check = db.Prepare("PRAGMA quick_check");
        Errors.Require(check.Step() == 100 && check.Text() == "ok" && check.Step() == 101,
            "PROJECTION_STAGE_INVALID", 4, "SQLite failed validation of the staged projection.");
        var map = db.ReadBlob("SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_identity");
        var progress = db.ReadBlob("SELECT CASE WHEN rowid=1 THEN value END FROM sqlite_uddl_projection");
        Errors.Require(Binary.Sha512(map) == expected.MapHash && Binary.Sha512(progress) == expected.ProgressHash,
            "PROJECTION_STAGE_INVALID", 4, "Projection map or transactional progress differs from expected evidence.");
        using var prefix = new MemoryStream();
        using var writer = new BinaryWriter(prefix);
        writer.Write("UDDLMAP1"u8);
        writer.Write(Binary.GuidBytes(target.InstanceId));
        writer.Write(StrictJson.Hex(target.Signer, 32));
        writer.Write(StrictJson.Hex(target.LedgerId, 32));
        writer.Write(StrictJson.Hex(target.GenesisHash, 64));
        writer.Write(Binary.GuidBytes(expected.Generation));
        writer.Write(checked((uint)db.Integer("PRAGMA schema_version")));
        Errors.Require(map.AsSpan().StartsWith(prefix.GetBuffer().AsSpan(0, (int)prefix.Length)),
            "PROJECTION_STAGE_INVALID", 4, "The native map differs from its target, generation or schema.");
        return DecodeProgress(progress, expected, target);
    }

    private static VerifiedProgress DecodeProgress(byte[] bytes, Stage expected, MutationDatabaseTarget target)
    {
        using var doc = StrictJson.Parse(bytes, MaxImageBytes);
        var root = doc.RootElement;
        long version = StrictJson.Integer(root, "version");
        bool legacy = version == 1;
        StrictJson.Fields(root, version switch
        {
            1 => ["format", "version", "target", "generation", "checkpoint", "history_sha256",
                "cutoff_utc_ms", "applied", "pending_by_age", "omissions"],
            2 => ["format", "version", "target", "generation", "checkpoint", "history_sha256",
                "cutoff_utc_ms", "evaluated", "pending_by_age", "omissions", "deferred"],
            3 => ["format", "version", "target", "generation", "checkpoint", "history_sha256",
                "cutoff_utc_ms", "evaluated", "pending_by_age", "omissions", "deferred", "schema_conflicts"],
            4 => ["format", "version", "target", "generation", "checkpoint", "history_sha256",
                "cutoff_utc_ms", "evaluated", "pending_by_age", "omissions", "deferred", "schema_conflicts", "value_conflicts"],
            _ => ["format", "version", "target", "generation", "checkpoint", "history_sha256",
                "cutoff_utc_ms", "evaluated", "pending_by_age", "omissions", "deferred", "schema_conflicts", "value_conflicts", "fully_omitted"]
        });
        var history = StrictJson.Text(root, "history_sha256");
        _ = StrictJson.Hex(history, 32);
        var cutoffText = StrictJson.Text(root, "cutoff_utc_ms");
        var age = StrictJson.Integer(root, "pending_by_age");
        var applied = root.GetProperty(legacy ? "applied" : "evaluated");
        var omissions = root.GetProperty("omissions");
        Errors.Require(StrictJson.Text(root, "format") == "UDDL-PROJECTION-PROGRESS" &&
            version is >= 1 and <= 5 && StrictJson.Text(root, "target") == MutationCallBinding.TargetDigest(target) &&
            StrictJson.Uuid(StrictJson.Text(root, "generation")) == expected.Generation &&
            StrictJson.Uuid(StrictJson.Text(root, "checkpoint")) == expected.Checkpoint &&
            age <= int.MaxValue && applied.ValueKind == JsonValueKind.Array && omissions.ValueKind == JsonValueKind.Array &&
            long.TryParse(cutoffText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _) &&
            long.Parse(cutoffText, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture) == cutoffText,
            "PROJECTION_STAGE_INVALID", 4, "Transactional progress does not match its original generation and checkpoint.");
        var ids = new Dictionary<Guid, string>();
        var hashes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in applied.EnumerateArray())
        {
            StrictJson.Fields(item, "id", "signed_sha512");
            var hash = StrictJson.Text(item, "signed_sha512");
            _ = StrictJson.Hex(hash, 64);
            Errors.Require(ids.TryAdd(StrictJson.Uuid(StrictJson.Text(item, "id")), hash) && hashes.Add(hash),
                "PROJECTION_STAGE_INVALID", 4, "Transactional progress repeats a signed original.");
        }
        var deferred = legacy ? new HashSet<Guid>() : ReadHeld("deferred");
        var conflicted = version < 3 ? new HashSet<Guid>() : ReadHeld("schema_conflicts");
        var incompatible = version < 4 ? new HashSet<Guid>() : ReadHeld("value_conflicts");
        Errors.Require(!conflicted.Overlaps(deferred) && !incompatible.Overlaps(deferred) &&
            !incompatible.Overlaps(conflicted), "PROJECTION_STAGE_INVALID", 4,
            "A projection effect has more than one unresolved state.");

        HashSet<Guid> ReadHeld(string name)
        {
            var held = root.GetProperty(name);
            Errors.Require(held.ValueKind == JsonValueKind.Array, "PROJECTION_STAGE_INVALID", 4,
                "Unresolved projection evidence is not an array.");
            var result = new HashSet<Guid>();
            foreach (var item in held.EnumerateArray())
            {
                var id = StrictJson.Uuid(item.GetString() ?? "");
                Errors.Require(ids.ContainsKey(id) && result.Add(id), "PROJECTION_STAGE_INVALID", 4,
                    "An unresolved effect must identify a unique evaluated block.");
            }
            return result;
        }
        var fullyOmitted = version < 5 ? null : ReadHeld("fully_omitted");
        var omissionCounts = new Dictionary<Guid, int>();
        var omissionDetails = new Dictionary<Guid, List<ProjectionReplayImage.Omission>>();
        foreach (var item in omissions.EnumerateArray())
        {
            StrictJson.Fields(item, "EventId", "TableId", "EntityId", "ColumnId");
            var table = StrictJson.Uuid(StrictJson.Text(item, "TableId"));
            var entity = StrictJson.Text(item, "EntityId");
            var entityId = entity == Guid.Empty.ToString("D") ? Guid.Empty : StrictJson.Uuid(entity);
            Guid? column = item.GetProperty("ColumnId").ValueKind == JsonValueKind.Null ? null :
                StrictJson.Uuid(StrictJson.Text(item, "ColumnId"));
            var eventId = StrictJson.Uuid(StrictJson.Text(item, "EventId"));
            Errors.Require(ids.ContainsKey(eventId) && !deferred.Contains(eventId) && !conflicted.Contains(eventId) &&
                !incompatible.Contains(eventId),
                "PROJECTION_STAGE_INVALID", 4, "An omission is not tied to the applied signed cut.");
            omissionCounts[eventId] = checked(omissionCounts.GetValueOrDefault(eventId) + 1);
            if (!omissionDetails.TryGetValue(eventId, out var entries)) omissionDetails.Add(eventId, entries = new());
            entries.Add(new(eventId, table, entityId, column));
        }
        Errors.Require(fullyOmitted is null || fullyOmitted.All(omissionCounts.ContainsKey),
            "PROJECTION_STAGE_INVALID", 4, "A fully omitted event lacks authenticated deletion details.");
        return new(expected.Generation, expected.Checkpoint, expected.ImageHash, history, long.Parse(cutoffText, CultureInfo.InvariantCulture),
            new System.Collections.ObjectModel.ReadOnlyDictionary<Guid, string>(ids), (int)age,
            new System.Collections.ObjectModel.ReadOnlyDictionary<Guid, int>(omissionCounts),
            omissionDetails.ToDictionary(item => item.Key, item => (IReadOnlyList<ProjectionReplayImage.Omission>)item.Value.AsReadOnly()),
            deferred, conflicted, incompatible, fullyOmitted);
    }

    internal static void RequireNoSidecars(string path)
    {
        foreach (string suffix in new[] { "-journal", "-wal", "-shm" })
            Errors.Require(!Paths.ExistsOrRefuse(path + suffix), "PROJECTION_STAGE_INVALID", 4,
                "A closed image still has a SQLite sidecar.");
    }

#if UDDL_WAL_PILOT
    private static ProjectionIdentityMap.TableAddress WriteTable(Database db, ProjectionReplayImage.Table table,
        CancellationToken stop, int retainedRows = 0)
#else
    private static ProjectionIdentityMap.TableAddress WriteTable(Database db, ProjectionReplayImage.Table table, CancellationToken stop)
#endif
    {
        var name = Identifier(table.Name);
        Errors.Require(table.Columns.Count != 0 && !table.Name.StartsWith("sqlite_", StringComparison.OrdinalIgnoreCase),
            "PROJECTION_SCHEMA_UNSUPPORTED", 4, "Table shape conflicts with SQLite projection metadata.");
        var rowid = new[] { "rowid", "_rowid_", "oid" }.FirstOrDefault(candidate =>
            !table.Columns.Any(column => candidate.Equals(column.Name, StringComparison.OrdinalIgnoreCase)));
        if (rowid is null) throw new LedgerException("PROJECTION_SCHEMA_UNSUPPORTED", 4, "Table hides every physical row address.");
#if UDDL_WAL_PILOT
        if (retainedRows == 0)
#endif
        db.Execute("CREATE TABLE " + name + " (" + string.Join(",", table.Columns.Select(Definition)) + ")");
        var rootPage = checked((uint)db.Integer("SELECT rootpage FROM sqlite_schema WHERE name=? AND type='table'",
            LedgerValue.Text(table.Name)));
        var columns = string.Join(",", table.Columns.Select(column => Identifier(column.Name)));
        using var insert = db.Prepare("INSERT INTO " + name + " (" + rowid + "," + columns + ") VALUES (" +
            string.Join(",", Enumerable.Repeat("?", table.Columns.Count + 1)) + ")");
        using var stored = db.Prepare("SELECT " + columns + " FROM " + name + " WHERE " + rowid + "=?");
        var addresses = new List<(long RowId, Guid Id)>();
        foreach (var row in table.Rows)
        {
            stop.ThrowIfCancellationRequested();
            long address = addresses.Count + 1L;
#if UDDL_WAL_PILOT
            // An append may retain only a verified prefix. Read every retained
            // value back through the same checks as rows written into fresh B.
            if (address > retainedRows)
#endif
            insert.Bind(1, LedgerValue.Integer(address));
            var values = table.Columns.Select(column => row.Value.GetValueOrDefault(column.Id) ?? LedgerValue.Null).ToArray();
            for (int i = 0; i < values.Length; i++)
            {
                Errors.Require(values[i].Tag != 0 || table.Columns[i].Nullable, "PROJECTION_VALUE_INCOMPATIBLE", 4,
                    "Authenticated NULL is incompatible with the current table definition.");
#if UDDL_WAL_PILOT
                if (address > retainedRows)
#endif
                insert.Bind(i + 2, values[i]);
            }
#if UDDL_WAL_PILOT
            if (address > retainedRows)
            {
                insert.Complete();
                insert.Reset();
            }
#else
            insert.Complete();
            insert.Reset();
#endif
            stored.Bind(1, LedgerValue.Integer(address));
            Errors.Require(stored.Step() == 100, "PROJECTION_STAGE_INVALID", 4, "The staged row cannot be read back.");
            for (int i = 0; i < values.Length; i++)
                Errors.Require(stored.MatchesValue(i, values[i]), "PROJECTION_VALUE_INCOMPATIBLE", 4,
                    "SQLite affinity changed an authenticated value without a lossless conversion.");
            stored.Complete();
            stored.Reset();
            addresses.Add((address, row.Key));
        }
        return new(rootPage, table.Id, table.Columns.Select(column => column.Id).ToArray(), addresses);
    }

    private static string Definition(ColumnDefinition column)
        => Identifier(column.Name) + (column.DeclaredType.Length == 0 ? "" : " " + Identifier(column.DeclaredType)) +
            (column.Nullable ? "" : " NOT NULL") + (column.Default is null ? "" : " DEFAULT " + Literal(column.Default));

    private static string Identifier(string value)
    {
        Errors.Require(value.Length > 0 && !value.Contains('\0'), "PROJECTION_SCHEMA_UNSUPPORTED", 4, "Invalid SQLite schema identifier.");
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private static string Literal(LedgerValue value) => value.Tag switch
    {
        0 => "NULL",
        1 => ((long)value.Value!).ToString(CultureInfo.InvariantCulture),
        2 => RealLiteral((double)value.Value!),
        3 when !((string)value.Value!).Contains('\0') => "'" + ((string)value.Value!).Replace("'", "''") + "'",
        4 => "X'" + Convert.ToHexString((byte[])value.Value!) + "'",
        _ => throw new LedgerException("PROJECTION_SCHEMA_UNSUPPORTED", 4, "Column default cannot be preserved in SQLite schema.")
    };

    private static string RealLiteral(double value)
    {
        if (double.IsPositiveInfinity(value)) return "9.0e999";
        if (double.IsNegativeInfinity(value)) return "-9.0e999";
        string text = value.ToString("R", CultureInfo.InvariantCulture);
        return text.Contains('.') || text.Contains('E') ? text : text + ".0";
    }

    private sealed partial class Database : IDisposable
    {
        private readonly IntPtr handle;
        private readonly ProjectionSqliteApi api;

        internal Database(ProjectionSqliteApi api, string path, bool create = false)
        {
            this.api = api;
            const int ReadWrite = 2, Create = 4, PrivateCache = 0x40000, ExtendedResultCodes = 0x02000000;
#if UDDL_WAL_PILOT
            var open = path is PilotWriter.Companion or PilotWriter.PrivateB or PilotWriter.PrivateRefresh
                ? api.OpenWriter ?? throw new LedgerException("PROJECTOR_NOT_INSTALLED", 4, "Pilot writer missing.")
                : api.OpenV2;
            int result = open(path, out handle,
#else
            int result = api.OpenV2(path, out handle,
#endif
                ReadWrite | PrivateCache | ExtendedResultCodes | (create ? Create : 0), IntPtr.Zero);
            if (result == 0) return;
            if (handle != IntPtr.Zero) _ = api.Close(handle);
            Verify(result);
        }

        internal Statement Prepare(string sql)
        {
            Verify(api.PrepareV2(handle, sql, -1, out var statement, IntPtr.Zero));
            return new(api, statement);
        }

        internal void Execute(string sql, params LedgerValue[] values)
        {
            using var statement = Prepare(sql);
            for (int i = 0; i < values.Length; i++) statement.Bind(i + 1, values[i]);
            int result;
            do { result = statement.Step(); } while (result == 100);
            RequireDone(result);
        }

        internal long Integer(string sql, params LedgerValue[] values)
        {
            using var statement = Prepare(sql);
            for (int i = 0; i < values.Length; i++) statement.Bind(i + 1, values[i]);
            Errors.Require(statement.Step() == 100, "PROJECTION_STAGE_INVALID", 4, "SQLite staging metadata is unavailable.");
            long value = statement.Integer();
            RequireDone(statement.Step());
            return value;
        }

        internal void LoadReadOnly(byte[] bytes)
        {
            var memory = api.Malloc64((ulong)bytes.LongLength);
            if (memory == IntPtr.Zero) throw SqliteFailure(7); // SQLITE_NOMEM
            Marshal.Copy(bytes, 0, memory, bytes.Length);
            // SQLite owns this allocation after the call, including on failure.
            const uint FreeOnClose = 1, ReadOnly = 4;
            Verify(api.Deserialize(handle, "main", memory, bytes.LongLength, bytes.LongLength, FreeOnClose | ReadOnly));
        }

        internal byte[] Serialize()
        {
            var memory = api.Serialize(handle, "main", out var size, 0);
            try
            {
                Errors.Require(memory != IntPtr.Zero && size is >= 100 and <= MaxImageBytes,
                    "PROJECTION_STAGE_INVALID", 4, "The transaction did not produce a bounded serialized image.");
                var bytes = new byte[(int)size];
                Marshal.Copy(memory, bytes, 0, bytes.Length);
                return bytes;
            }
            finally { if (memory != IntPtr.Zero) api.Free(memory); }
        }

        internal byte[] ReadBlob(string sql)
        {
            using var statement = Prepare(sql);
            Errors.Require(statement.Step() == 100, "PROJECTION_STAGE_INVALID", 4, "Projection metadata row is missing.");
            var bytes = statement.Blob();
            RequireDone(statement.Step());
            return bytes;
        }

        public void Dispose() => Verify(api.Close(handle));
    }

    private sealed class Statement(ProjectionSqliteApi api, IntPtr handle) : IDisposable
    {
        internal int Step()
        {
            int result = api.Step(handle);
            if (result is not (100 or 101)) throw SqliteFailure(result);
            return result;
        }
        internal long Integer() => api.ColumnInt64(handle, 0);
        internal string? Text() => Marshal.PtrToStringUTF8(api.ColumnText(handle, 0));

        internal bool MatchesValue(int index, LedgerValue expected)
        {
            int storedType = api.ColumnType(handle, index);
            return (expected.Tag, storedType) switch
            {
                (0, 5) => true,
                (1, 1) => (long)expected.Value! == api.ColumnInt64(handle, index),
                (1, 2) => ExactInteger(api.ColumnDouble(handle, index), (long)expected.Value!),
                (2, 1) => ExactInteger((double)expected.Value!, api.ColumnInt64(handle, index)),
                (2, 2) => BitConverter.DoubleToInt64Bits((double)expected.Value!) ==
                    BitConverter.DoubleToInt64Bits(api.ColumnDouble(handle, index)),
                (3, 3) => string.Equals((string)expected.Value!, Marshal.PtrToStringUTF8(
                    api.ColumnText(handle, index), api.ColumnBytes(handle, index)), StringComparison.Ordinal),
                (4, 4) => BlobMatches(index, (byte[])expected.Value!),
                _ => false
            };

            static bool ExactInteger(double real, long integer) => real >= -9223372036854775808.0 &&
                real < 9223372036854775808.0 && real == Math.Truncate(real) && (long)real == integer &&
                BitConverter.DoubleToInt64Bits(real) == BitConverter.DoubleToInt64Bits((double)integer);
        }

        private bool BlobMatches(int index, byte[] expected)
        {
            IntPtr value = api.ColumnBlob(handle, index);
            if (api.ColumnBytes(handle, index) != expected.Length) return false;
            if (expected.Length == 0) return true;
            if (value == IntPtr.Zero) return false;
            var bytes = new byte[expected.Length];
            Marshal.Copy(value, bytes, 0, bytes.Length);
            return bytes.AsSpan().SequenceEqual(expected);
        }
        internal byte[] Blob()
        {
            const int SqliteBlob = 4;
            Errors.Require(api.ColumnType(handle, 0) == SqliteBlob,
                "PROJECTION_STAGE_INVALID", 4, "Projection metadata is not a BLOB.");
            IntPtr pointer = api.ColumnBlob(handle, 0);
            int size = api.ColumnBytes(handle, 0);
            Errors.Require(pointer != IntPtr.Zero && size is > 0 and <= MaxImageBytes,
                "PROJECTION_STAGE_INVALID", 4, "Projection metadata has an invalid size.");
            var bytes = new byte[size];
            Marshal.Copy(pointer, bytes, 0, size);
            return bytes;
        }
        internal void Complete() => RequireDone(Step());
        internal void Reset() => Verify(api.Reset(handle));

        internal void Bind(int index, LedgerValue value)
        {
            var transient = new IntPtr(-1);
            int result = value.Tag switch
            {
                0 => api.BindNull(handle, index),
                1 => api.BindInt64(handle, index, (long)value.Value!),
                2 => api.BindDouble(handle, index, (double)value.Value!),
                3 => BindText(index, (string)value.Value!, transient),
                4 when ((byte[])value.Value!).Length == 0 => api.BindZeroblob(handle, index, 0),
                4 => api.BindBlob(handle, index, (byte[])value.Value!, ((byte[])value.Value!).Length, transient),
                _ => throw new LedgerException("PROJECTION_VALUE_UNSUPPORTED", 4, "Unknown typed projection value.")
            };
            Verify(result);
        }

        private int BindText(int index, string text, IntPtr transient)
        {
            var bytes = Binary.Utf8.GetBytes(text);
            return api.BindText(handle, index, bytes.Length == 0 ? [0] : bytes, bytes.Length, transient);
        }

        public void Dispose() => _ = api.Finalize(handle);
    }

    private static void RequireDone(int result)
    {
        if (result != 101)
            throw new LedgerException("PROJECTION_STAGE_INVALID", 4, "SQLite staging returned an unexpected extra row.");
    }

    private static LedgerException SqliteFailure(int result) => new("PROJECTION_SQLITE_FAILED", 4,
        $"SQLite staging returned {result}.", new ProjectionSqliteFailure(result));

    private static void Verify(int result)
    {
        if (result != 0)
            throw SqliteFailure(result);
    }
}
