#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using UserDimensions.Ledger;

// Explicit Linux-only component run. No service, IPC, application identity,
// installation or pre-existing database. The source of admission is synthetic.
[SupportedOSPlatform("linux")]
internal static partial class WalWriterComponent
{
    private static void Check(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Unexpected WAL component outcome.");
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr SourceId();

    // Check the executing symbol's mapping, not just the input path.
    private static string Loaded(string role, (IntPtr Open, IntPtr SourceId) symbols, string expected, string hash)
    {
        var inode = LinuxServicePaths.Inspect(expected).Inode;
        foreach (var symbol in new[] { symbols.Open, symbols.SourceId })
        {
            var address = (ulong)symbol;
            var map = File.ReadLines("/proc/self/maps").Select(line =>
                line.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries)).Single(fields =>
            {
                var range = fields[0].Split('-');
                return Convert.ToUInt64(range[0], 16) <= address && address < Convert.ToUInt64(range[1], 16);
            });
            Check(map.Length == 6 && map[1].Contains('x') && map[5] == expected &&
                map[4] == inode.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        using var file = File.OpenRead(expected);
        var actual = Binary.Hex(SHA256.HashData(file));
        Check(actual == hash);
        var id = Marshal.PtrToStringUTF8(Marshal.GetDelegateForFunctionPointer<SourceId>(symbols.SourceId)());
        Check(!string.IsNullOrEmpty(id));
        Console.WriteLine($"MODULE role={role} path={expected} sha256={actual} source_id={id}");
        return id!;
    }

    private static void CheckStageOpen(ProjectionSqliteApi api, MutationDatabaseTarget target)
    {
        var stage = Path.Combine(ProjectionStagingWriter.WalStageRoot(target, create: true),
            ".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage");
        using (var seed = LinuxDurableFiles.CreateProjectionStage(stage)) seed.Flush(true);
        int direct = api.OpenV2(stage, out var denied, 2, IntPtr.Zero);
        if (denied != IntPtr.Zero) Check(api.Close(denied) == 0);
        Check(direct == 14); // SQLITE_CANTOPEN outside the scoped writer
        ProjectionStagingWriter.RequireNoSidecars(stage);

        int rc = api.OpenLedger(stage, out var db, 1);
        if (rc != 0 || db == IntPtr.Zero)
            throw new InvalidOperationException($"Empty private WAL stage open returned {rc}.");
        try
        {
            rc = api.PrepareV2(db, "SELECT count(*) FROM sqlite_schema", -1, out var forbidden, IntPtr.Zero);
            Check(rc == 23 && forbidden == IntPtr.Zero); // SQLITE_AUTH, including for the writer
            Check(api.PrepareV2(db, "SELECT rootpage FROM sqlite_schema LIMIT 1", -1,
                out var read, IntPtr.Zero) == 0);
            try { Check(api.Step(read) == 101); } // SQLITE_DONE on the empty stage
            finally { Check(api.Finalize(read) == 0); }
        }
        finally { Check(api.CloseLedger(db, 0) == 0); } // No publication or claim of a drain.
        Console.WriteLine("PASS scoped empty WAL stage read, unscoped open and aggregate refused");
    }

    internal static void Run(string module, string expectedHash, string reader, string readerHash, string? boundary = null,
        bool initialStat = false)
    {
        string root = Directory.GetCurrentDirectory();
        Check(Path.GetFileName(root).StartsWith("writer-case-", StringComparison.Ordinal) &&
            !Directory.EnumerateFileSystemEntries(root).Any() && LinuxServicePaths.EffectiveUid() != 0);
        LinuxServicePaths.RequirePrivateRoot(root);
        Action<string>? armed = null;
        var files = boundary is null ? new DurableFiles() : new DurableFiles(point => armed?.Invoke(point));
        var support = Path.Combine(root, "case");
        var service = Path.Combine(root, "private");
        var store = Path.Combine(root, "checkpoints");
        files.InitializeSupportDirectory(support, existed: false);
        files.Directory(service);
        files.Directory(store);
        var library = Paths.ReadBounded(module, 32 * 1024 * 1024);
        var hash = Binary.Hex(SHA256.HashData(library));
        Check(hash == expectedHash);
        var installed = Path.Combine(service, "libsqlite3.projector.so");
        try
        {
            using var unexpected = ProjectionNativeImage.OpenInstalled(service);
            throw new InvalidOperationException("Unexpected engine fallback.");
        }
        catch (LedgerException ex) when (ex.Code == "PROJECTOR_NOT_INSTALLED") { }
        using (var input = File.OpenRead(reader))
            Check(Binary.Hex(SHA256.HashData(input)) == readerHash);
        string source;
        var binding = NativeLibrary.Load(reader);
        try
        {
            Check(!NativeLibrary.TryGetExport(binding, "uddlLedgerWalOpen", out _));
            source = Loaded("reader-library-only", (NativeLibrary.GetExport(binding, "sqlite3_open_v2"),
                NativeLibrary.GetExport(binding, "sqlite3_sourceid")), reader, readerHash);
        }
        finally { NativeLibrary.Free(binding); }
        files.Publish(Path.Combine(service, "projection-engine.v1.json"), StrictJson.Write(new {
            format = "UDDL-PROJECTION-ENGINE", version = 1, sqlite_sha256 = hash
        }));
        try
        {
            using var unexpected = ProjectionNativeImage.OpenInstalled(service);
            throw new InvalidOperationException("Unexpected fallback with no projector module.");
        }
        catch (LedgerException ex) when (ex.Code == "PROJECTOR_NOT_INSTALLED") { }
        files.Publish(installed, library);
        try
        {
            using var unexpected = new ProjectionNativeImage(installed, new string('0', 64));
            throw new InvalidOperationException("Unexpected unpinned engine.");
        }
        catch (LedgerException ex) when (ex.Code == "PROJECTION_ENGINE_MISMATCH") { }
        Console.WriteLine("PASS missing descriptor, absent module and wrong projector hash refused without fallback");
        using var engine = ProjectionNativeImage.OpenInstalled(service);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        string signer = Binary.Hex(Signing.PublicKey(key));
        byte[] genesis = BlockCodec.Create(signer, Guid.NewGuid(), 1, key, null);
        var target = new MutationDatabaseTarget(support + ".DLDB", support, Guid.NewGuid(), signer, signer,
            BlockCodec.Parse(genesis).Hash);
        CheckStageOpen(engine.Api, target);
        var table = Guid.NewGuid();
        var field = new ColumnDefinition(Guid.NewGuid(), "value", "INTEGER", false, null);
        byte[] Sign(long time, LedgerEvent change) =>
            BlockCodec.Create(signer, Guid.NewGuid(), time, key, EventCodec.Encode(change));
        var create = Sign(2, new(0x10, table, Name: "items", Columns: [field]));
        var insert = Sign(3, new(1, table, Guid.NewGuid(), Fields: [new(field.Id, LedgerValue.Integer(7))]));
        var second = Sign(4, new(1, table, Guid.NewGuid(), Fields: [new(field.Id, LedgerValue.Integer(9))]));
        var seed = ProjectionReplayPlan.Create(target,
            initialStat ? [insert, second, genesis, create] : [insert, genesis, create], 3, new());
        var manifest = new InstanceManifest(target.InstanceId, signer, new(signer, target.GenesisHash));
        byte[] credential = boundary is null ? RandomNumberGenerator.GetBytes(32) :
            Convert.FromBase64String(Console.ReadLine() ?? throw new EndOfStreamException());
        Check(credential.Length == 32);
        MutationCheckpoints.Provision(store, manifest, credential, files);
        using var checkpoints = new MutationCheckpoints(store, manifest, credential, files);
        using var logger = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
        var context = new EventDiagnosticContext(logger, Path.Combine(root, "eventlog"), "SERVICE",
            new(DatabaseId: target.InstanceId, LocationId: Guid.NewGuid(), AttemptId: Guid.NewGuid()));
        using var scope = EventDiagnostics.Enter(context);
        context.Check();
        var receipts = new ProjectionInstallReceipt(service, target, checkpoints, files, engine);
        var owner = new ProjectionApplicationContext();
        var reconstruction = new ProjectionReconstruction(target);
        var replay = Guid.NewGuid();
        var generation = Guid.NewGuid();
        ProjectionReplayJournal? journal = null;
        if (boundary is not null)
        {
            journal = new ProjectionReplayJournal(service, target, checkpoints, files);
            Check(!journal.Admit(replay, false, null, null).Existing);
            journal.MarkStarted(replay);
        }
        var stage = ProjectionStagingWriter.BuildWalStage(root, seed, generation, default, engine);
        Check(Loaded("replay-writer", engine.WriterSymbols, installed, hash) == source);
        var original = new ProjectionInstallEvidence(replay, generation, stage.Checkpoint, stage.ImageHash,
            stage.MapHash, stage.ProgressHash, Path.GetFileName(stage.Path), true) { WalReplacement = true };
        Check(Path.GetDirectoryName(stage.Path) == ProjectionStagingWriter.WalStageRoot(target) &&
            ProjectionInstallEvidence.Decode(original.Encode(target), target) == original);
        if (initialStat)
        {
            Check(boundary is null);
            InitialStat(target, service, store, manifest, credential, engine, hash, receipts, checkpoints,
                stage, original, [create, insert, second, genesis]);
            context.RequireHealthy();
            logger.Complete();
            Console.WriteLine("PASS first reserved image and individual STAT publication recovery");
            return;
        }
        using (ProjectionReadFence.AcquireWriter(target, files))
        {
            receipts.Reserve(original);
            ProjectionImageInstaller.Publish(target, stage, null, files, predecessorAbsent: true);
            Check(receipts.ConfirmReserved(replay).Checkpoint == original.Checkpoint);
            if (journal is not null) Check(journal.End(replay, generation, 2).State == "complete");
        }
        Console.WriteLine("PASS private WAL stage verified and published under the physical fence");
        ProjectionInstallEvidence next;
        using (var writer = new ProjectionStagingWriter.RegisteredWriter(target, service, original, hash))
        {
            var previous = writer.Current;
            reconstruction.RestoreVerified(owner, previous);
            var cut = ProjectionReplayPlan.Create(target, [second, insert, create, genesis], 4, new(),
                appendFrom: previous.Applied);
            var before = WalReaderFiles.ObserveWriter(target.DatabasePath);
            using var peer = new MemoryStream();
            using var subscription = new ProjectionReadiness.Subscription(peer);
            var retained = reconstruction.Subscribe(subscription, 3);
            subscription.Published();
            if (boundary is not null)
                armed = Arm(boundary, root, target, original, logger.WriterId, before,
                    [genesis, create, insert, second], reconstruction, checkpoints, receipts);
            var advanced = writer.Append(reconstruction, owner, receipts, original, cut, previous, default);
            Check(boundary is null);
            Check(Loaded("ordinary-writer", writer.WriterSymbols, installed, hash) == source);
            next = receipts.ReadConfirmedEvidence()!;
            Check(next.WalCommit && next.Generation == generation && next.ReplayId == replay &&
                next.Checkpoint != original.Checkpoint && advanced.Checkpoint == next.Checkpoint &&
                advanced.Applied.Select(x => (x.Key, x.Value)).SequenceEqual(cut.OrderedOriginals()) &&
                before == WalReaderFiles.ObserveWriter(target.DatabasePath) &&
                retained.ImageHash == original.ImageHash && peer.Length == 0 && !subscription.Closed &&
                advanced.MaterializedCount == 3 && reconstruction.Observe().Ready);
            Check(!ProjectionInstallReceipt.Unfinished(service, target, checkpoints));
            context.RequireHealthy();
            Console.WriteLine("PASS signed append with logical subscriber, exact post-COMMIT witness and unchanged file identities");
        }
        using (ProjectionReadFence.AcquireWriter(target, files, requireExisting: true))
        {
            using var reopened = new ProjectionStagingWriter.RegisteredWriter(target, service, next, hash);
            Check(reopened.Current.Checkpoint == next.Checkpoint && reopened.Current.MaterializedCount == 3);
            reopened.Retire(next);
            ProjectionStagingWriter.RequireNoSidecars(target.DatabasePath);
            Check(receipts.VerifyCommitted()!.ImageHash == next.ImageHash);
        }
        logger.Complete();
        Console.WriteLine("PASS original WAL reopen verified and retired to exact closed bytes");
    }
}
#endif
