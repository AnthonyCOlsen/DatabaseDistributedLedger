#if UDDL_WAL_PILOT
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private const string PilotRoot = "/work/case";
    private static IntPtr readerModule;
    private static bool checkReplacement;
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int BindPilot(IntPtr invoke, IntPtr log, IntPtr hash);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReaderState(IntPtr db);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr PilotErrorText(IntPtr db);

    [SupportedOSPlatform("linux")]
    internal static async Task WalPilot(string module, string digest, string reader, string readerHash, bool replace)
    {
        checkReplacement = replace;
        Assert(!Directory.Exists(PilotRoot) && LinuxServicePaths.EffectiveUid() != 0);
        var projector = File.ReadAllBytes(module);
        Assert(Binary.Hex(SHA256.HashData(projector)) == digest);
        using var pin = File.OpenRead(reader);
        Assert(Binary.Hex(SHA256.HashData(pin)) == readerHash && digest != readerHash);
        readerModule = NativeLibrary.Load("/proc/self/fd/" + pin.SafeFileHandle.DangerousGetHandle().ToInt32());
        // The test process is the .NET host. Bind the actual unmanaged entry points
        // before the first SQLite call. No test implementation of the wire ABI.
        static IntPtr Method(string name) => typeof(MutationNativeBridge).GetMethod(name,
            BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static)!.MethodHandle.GetFunctionPointer();
        var bind = Marshal.GetDelegateForFunctionPointer<BindPilot>(NativeLibrary.GetExport(readerModule,"bindPilot"));
        Assert(bind(Method("Invoke"), Method("EmitDiagnostic"), Method("HashProjectionImage")) == 0);
        await RunLinuxHostCheck(PilotRoot, diagnostics:true, projector:projector);
    }

    [SupportedOSPlatform("linux")]
    private static async Task ExerciseWal(MutationDatabaseTarget target, LinuxMutationEndpoint endpoint,
        MutationDatabaseProofSigner signer, CancellationToken stop)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        void Phase(string name) => Console.WriteLine($"PHASE {name} elapsed_ms={elapsed.ElapsedMilliseconds}");
        Phase("authenticated-startup");
        var route = new MutationClientRoute(MutationServiceStorage.ServicePrincipal(), Unix:endpoint);
        MutationClientSetup.Ensure(target,route,requireNew:true);
        using var config = new MutationPipeClient(target,signer,endpoint);
        Assert((await config.Configuration(new("projection_delay_seconds",0),stop)).Retrieved);
        using var client = MutationInstalledClient.Open(target,route);
        Assert((await client.Identity(Guid.NewGuid(),stop)).Retrieved);
        Assert(client.Feed is { Sequence:1, Current.Ready:false });
        var table = Guid.NewGuid();
        var column = Guid.NewGuid();
        long last = 0;
        var inventory = new List<SignedBlock>();

        async Task Publish(LedgerEvent effect)
        {
            // Avoid tied timestamps without altering clocks or signing policy.
            while (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() <= last) await Task.Delay(1,stop);
            var id = Guid.NewGuid();
            var bytes = EventCodec.Encode(effect);
            using var pending = client.CaptureRequest(Guid.NewGuid(), Guid.NewGuid(), [new(id,bytes)], 101);
            var result = await pending.Submit(stop);
            if (!result.AcceptanceConfirmed || !result.PublicationComplete)
                throw new IOException("Publication failed, do not retry: " + result.Code);
            var ack = result.Observation!.Events.Single();
            Assert(ack.Block == id && ack.RecordedDurable && ack.RetainedStatus == "retained");
            var blocks = Directory.GetFiles(Path.Combine(target.InstanceRoot,"BLK"),"*.BLK",SearchOption.AllDirectories)
                .Select(file => BlockCodec.Parse(File.ReadAllBytes(file))).ToArray();
            var block = blocks.Single(b=>b.Id == id);
            Assert(block.Hash == ack.Hash && block.EventBytes.SequenceEqual(bytes) && block.Timestamp > last &&
                block.LedgerId == target.LedgerId && Binary.Hex(block.Signer) == target.Signer);
            inventory.Add(block);
            Assert(blocks.Length == inventory.Count + 1 && inventory.All(b=>blocks.Count(x=>x.Hash==b.Hash)==1));
            last = block.Timestamp;
            Console.WriteLine($"SIGNED {id:D} {block.Hash}");
        }

        // The application owns one real authenticated projector session. Drive its
        // existing discovery/claim/execute calls explicitly to bound this test.
        using var projector = MutationInstalledClient.Open(target,route);
        Assert((await projector.Identity(Guid.NewGuid(),stop)).Retrieved);
        async Task<MutationRoutedProjectionExecution> Project()
        {
            // One explicit owner operation per test cut. Never use discovery
            // as the reader's update signal, readiness query or retry loop.
            Phase("project-cut");
            var replay = await projector.DiscoverProjectionWork(stop) ?? throw new IOException("No eligible work");
            var claim = await projector.ClaimProjection(replay,stop);
            Assert(claim.Drained);
            var result = await projector.ExecuteProjection(replay,stop);
            Assert(result.Generation == claim.Generation && result.ReplayId == replay);
            Console.WriteLine($"CHECKPOINT {result.Generation:D} {result.Checkpoint:D}");
            return result;
        }

        await Publish(new(0x10, table, Name:"pilot", Columns:[new(column,"v","INTEGER",false,null)]));
        await Publish(new(1,table,Guid.Parse("11111111-1111-4111-8111-111111111111"),
            Fields:[new(column,LedgerValue.Integer(1))]));
        var feed = projector.Feed ?? throw new IOException("No authenticated startup subscription");
        Assert(feed.Sequence == 1 && !feed.Current.Ready);
        var seed = await Project();
        var initial = new PilotPosition(seed.Generation, seed.Checkpoint);
        Assert(await feed.After(1, stop) == initial && feed.Sequence == 2);
        Phase("seed-ready");
        Console.WriteLine("PASS subscribed unavailable before seed then received durable checkpoint");

        // No request may restore a disconnected epoch. Exercise the actual
        // reconnect boundary on a disposable observer, never the publisher.
        using (var observer = MutationInstalledClient.Open(target,route))
        {
            Assert((await observer.Identity(Guid.NewGuid(),stop)).Retrieved);
            var originalFeed = observer.Feed!;
            Assert(originalFeed.Current == initial);
            observer.Reconnect();
            Assert(!originalFeed.Current.Ready && observer.Feed is null);
            Assert((await observer.Identity(Guid.NewGuid(),stop)).Retrieved);
            Assert(observer.Feed is { Sequence:1 } renewed && renewed.Epoch != originalFeed.Epoch && renewed.Current == initial);
        }
        await CheckFeedLoss(target.InstanceId, initial);
        Console.WriteLine("PASS stale epoch gap and disconnect close until authenticated refresh");
        MutationNativeBridge.PilotBinding = (target,route);
        var api = new ProjectionSqliteApi(readerModule);
        var pinned = Marshal.GetDelegateForFunctionPointer<ReaderState>(NativeLibrary.GetExport(readerModule,"pilotPinned"));
        const string query = "SELECT v FROM pilot ORDER BY rowid";
        static void Ok(int rc, string phase)
        {
            if (rc != 0) throw new IOException($"{phase} SQLite result {rc}");
        }
        IntPtr Open()
        {
            int rc = api.OpenV2(target.DatabasePath,out var db,1,IntPtr.Zero);
            if (rc!=0 && db!=IntPtr.Zero) _ = api.Close(db);
            Ok(rc,"managed open");
            Assert(pinned(db)==1);
            return db;
        }
        void Read(IntPtr db, int count)
        {
            Ok(api.PrepareV2(db,query,-1,out var stmt,IntPtr.Zero),"prepare");
            try
            {
                for (int i=1;i<=count;i++) Assert(api.Step(stmt)==100 && api.ColumnInt64(stmt,0)==i);
                Assert(api.Step(stmt)==101 && pinned(db)==1);
            }
            finally { Ok(api.Finalize(stmt),"finalize"); }
        }

        foreach (int flags in new[] { 1, 2 })
        {
            int rc = api.OpenV2(ProjectionStagingWriter.PilotWriter.Companion,out var raw,flags,IntPtr.Zero);
            if (raw!=IntPtr.Zero) Ok(api.Close(raw),"ordinary refusal close");
            Assert(rc==14);
        }
        Console.WriteLine("PASS raw companion open refused in reader");
        var old = Open();
        Console.WriteLine("PASS native reader main WAL SHM descriptors read-only");
        var oldFeed = MutationNativeBridge.PilotLastReader ?? throw new IOException("Missing reader subscription");
        try
        {
            Ok(api.PrepareV2(old,query,-1,out var cursor,IntPtr.Zero),"old prepare");
            try
            {
                Assert(api.Step(cursor)==100 && api.ColumnInt64(cursor,0)==1 && pinned(old)==1);
                Console.WriteLine("PASS original managed cursor on seed");
                Assert(oldFeed.Sequence == 1 && oldFeed.Current == initial);
                static (int Frames, int Calls, int Starts, int Discovery) Counts() =>
                    (Volatile.Read(ref MutationPipeClient.PilotFrames), Volatile.Read(ref MutationPipeClient.PilotCalls), Volatile.Read(ref MutationPipeClient.PilotWatches),
                    Volatile.Read(ref MutationPipeClient.PilotDiscoveries));
                var idle = Counts();
                if (!checkReplacement || InterruptAt is not null)
                {
                    await Task.Delay(2250,stop); // Cross two former advisory intervals with the cursor held.
                    var end = Counts();
                    Console.WriteLine($"IDLE frames={end.Frames-idle.Frames} calls={end.Calls-idle.Calls} subscriptions={end.Starts-idle.Starts} discoveries={end.Discovery-idle.Discovery} elapsed_ms={elapsed.ElapsedMilliseconds}");
                    Assert(end == idle && oldFeed.Current == initial && oldFeed.Sequence == 1);
                    Console.WriteLine("PASS zero idle readiness requests");
                }
                Phase("signed-append");
                await Publish(new(1,table,Guid.Parse("22222222-2222-4222-8222-222222222222"),
                    Fields:[new(column,LedgerValue.Integer(2))]));
                Assert(oldFeed.Sequence == 1 && oldFeed.Current == initial);
                var next = await Project();
                var advanced = new PilotPosition(next.Generation, next.Checkpoint);
                Assert(await oldFeed.After(1, stop) == advanced && oldFeed.Sequence == 2);
                Assert(await feed.After(2, stop) == advanced && feed.Sequence == 3);
                Assert(Counts().Starts == idle.Starts && Counts().Discovery == idle.Discovery + 1);
                Console.WriteLine($"IPC subscriptions={Counts().Starts} discoveries={Counts().Discovery} frames={Counts().Frames}");
                Console.WriteLine($"PUSH seq={oldFeed.Sequence} generation={next.Generation:D} checkpoint={next.Checkpoint:D} signed_head={inventory.Last().Hash}");
                Phase("append-ready");
                Console.WriteLine("PASS ordered durable checkpoint push to existing reader");
                Assert(next.Generation==seed.Generation && next.Checkpoint!=seed.Checkpoint && next.ReplayId==seed.ReplayId);
                string path=ProjectionStagingWriter.PilotWriter.Companion;
                Assert(new FileInfo(path+"-wal").Length>32 && File.Exists(path+"-shm") && pinned(old)==1);
                using var ticket = StrictJson.Parse(File.ReadAllBytes(PilotRoot+"/private/wal-pilot-reserved.json"));
                using var receipt = StrictJson.Parse(File.ReadAllBytes(PilotRoot+"/private/wal-pilot-committed.json"));
                Assert(ticket.RootElement.GetProperty("signed").GetString()==inventory.Last().Hash &&
                    ticket.RootElement.GetProperty("predecessor").GetGuid()==seed.Checkpoint &&
                    receipt.RootElement.GetProperty("checkpoint").GetGuid()==next.Checkpoint &&
                    receipt.RootElement.GetProperty("generation").GetGuid()==seed.Generation &&
                    receipt.RootElement.GetProperty("reserved").GetString()==Binary.Sha512(
                        File.ReadAllBytes(PilotRoot+"/private/wal-pilot-reserved.json")));
                Console.WriteLine("PASS signed append checkpoint with old cursor open");
                var fresh = Open();
                try
                {
                    var freshFeed = MutationNativeBridge.PilotLastReader!;
                    Assert(freshFeed.Epoch != oldFeed.Epoch && freshFeed.Sequence == 1 && freshFeed.Current == advanced);
                    Read(fresh,2);
                    Phase("fresh-snapshot");
                }
                finally { Ok(api.Close(fresh),"fresh close"); }
                Console.WriteLine("PASS fresh managed reader sees both rows once");
                Assert(pinned(old)==1 && api.Step(cursor)==101);
            }
            finally { Ok(api.Finalize(cursor),"cursor finalize"); }
            Read(old,1);
            Console.WriteLine("PASS original transaction still sees only seed");
        }
        finally { Ok(api.Close(old),"old close"); }
        Assert(feed.Current.Ready && feed.Sequence == 3);
        if (!checkReplacement)
        {
            Assert(!File.Exists(ProjectionStagingWriter.PilotWriter.PrivateB) &&
                !File.Exists(ProjectionStagingWriter.PilotWriter.Cutover));
            Console.WriteLine("PASS ordinary run without replay");
            Phase("complete");
            return;
        }

        // An equal converted value must not hide a different storage class.
        var integer = LedgerValue.Integer(2);
        Assert(ProjectionStagingWriter.MatchesPilotInteger(1,2,integer) &&
            !ProjectionStagingWriter.MatchesPilotInteger(2,2,integer) &&
            !ProjectionStagingWriter.MatchesPilotInteger(1,1,integer));
        Console.WriteLine("PASS typed control rejects equal REAL and wrong INTEGER");

        var message = Marshal.GetDelegateForFunctionPointer<PilotErrorText>(
            NativeLibrary.GetExport(readerModule,"sqlite3_errmsg"));
        void RequireNative(string phase, IntPtr handle, int result, int expected)
        {
            // Capture before reset, finalize or close can replace the diagnostic.
            string text = handle == IntPtr.Zero ? "" : Marshal.PtrToStringUTF8(message(handle)) ?? "";
            string token = new[] { "REPLAY_ABORTED", "REPLAY_TRANSACTION_INVALIDATED", "REPLAY_CONNECTION_RETIRED",
                "REPLAY_IN_PROGRESS", "retired transaction cleanup failed", "READ_BARRIER_UNAVAILABLE",
                "EVENT_LOG_PERSISTENCE_FAILED" }.FirstOrDefault(value => text.Contains(value, StringComparison.Ordinal))
                ?.Replace(' ', '_') ?? "other";
            string details = $"phase={phase} elapsed_ms={elapsed.ElapsedMilliseconds} rc={result} primary={result & 255} expected={expected} diagnostic={token}";
            Console.WriteLine("NATIVE " + details);
            if ((result & 255) != expected || (phase == "replay-open" && token != "REPLAY_IN_PROGRESS"))
                throw new IOException("First unexpected SQLite result " + details);
        }

        Phase("manual-replay");
        var before = feed.Current;
        var replayId = Guid.NewGuid();
        var retained = Open();
        try
        {
            var retiring = MutationNativeBridge.PilotLastReader!;
            Assert(retiring.Current == before);
            Ok(api.PrepareV2(retained,query,-1,out var statement,IntPtr.Zero),"retained prepare");
            try
            {
                Assert(api.Step(statement) == 100 && api.ColumnInt64(statement,0) == 1);
                var admitted = await config.Replay(replayId,stop);
                Assert(admitted.Retrieved && admitted.Replay?.RequestDurable == true &&
                    admitted.Replay.Replay.ReplayId == replayId && admitted.Replay.Replay.State == "pending");
                Assert(!(await retiring.After(1,stop)).Ready && !(await feed.After(3,stop)).Ready);
                RequireNative("retained-interrupt", retained, api.Step(statement), 9);
                RequireNative("retained-reset", retained, api.Reset(statement), 9);
                RequireNative("retained-restep", retained, api.Step(statement), 4);
                if (pinned(retained) != 1) throw new IOException("Retired reader lost the original physical read pin.");
                int openRc = api.OpenV2(target.DatabasePath,out var rejected,1,IntPtr.Zero);
                try { RequireNative("replay-open", rejected, openRc, 5); }
                finally { if (rejected != IntPtr.Zero) Ok(api.Close(rejected),"fenced open cleanup"); }
                Console.WriteLine("PASS replay admission closed and retained statement retired");
            }
            finally { _ = api.Finalize(statement); }
            // Finalizing the statement is not equivalent to closing the file.
            bool blocked = false;
            try { using var unexpected = ProjectionReadFence.AcquireWriter(target,new DurableFiles(),requireExisting:true); }
            catch (LedgerException e) when (e.Code == "REPLAY_IN_PROGRESS") { blocked = true; }
            Assert(blocked && !File.Exists(ProjectionStagingWriter.PilotWriter.Retired));
            Console.WriteLine("PASS exclusive fence blocked until old handle close");
        }
        finally { Ok(api.Close(retained),"retired close"); }

        Phase("rebuild-private-B");
        if (InterruptAt is not null)
        {
            Assert(await projector.DiscoverProjectionWork(stop) == replayId);
            var originalClaim = await projector.ClaimProjection(replayId,stop);
            Assert(originalClaim.Drained && originalClaim.Generation != before.Generation);
            var executing = projector.ExecuteProjection(replayId,stop);
            var held = interruptWorker!(replayId,originalClaim.Generation);
            if (await Task.WhenAny(executing,held) == executing && !held.IsCompleted)
                Console.WriteLine("Interrupted call ended before worker exit confirmation.");
            var nextInstall = await held;
            try
            {
                await executing;
                throw new InvalidOperationException("Interrupted execution reported success.");
            }
            catch (Exception error) when (error is IOException or LedgerException or System.Net.Sockets.SocketException)
            {
                Console.WriteLine("INTERRUPTED " + (error is LedgerException e ? e.Code : error.GetType().Name));
            }
            var prior = ReadInstall(target, pending:false);
            var priorHash = prior.ImageHash;
            var currentHash = Binary.Sha512(File.ReadAllBytes(target.DatabasePath));
            Assert(prior.Generation == before.Generation && nextInstall.Checkpoint != before.Checkpoint &&
                nextInstall.ImageHash != priorHash &&
                currentHash == (InterruptAt == "before" ? priorHash : nextInstall.ImageHash));
            var staged = Path.Combine(PilotRoot,nextInstall.StageLeaf!);
            Assert(File.Exists(staged) == (InterruptAt == "before"));
            if (InterruptAt == "before") Assert(Binary.Sha512(File.ReadAllBytes(staged)) == nextInstall.ImageHash);
            ProjectionStagingWriter.PilotWriter.RequireStopped(target,PilotRoot+"/private");
            // No process owns the drained companion now. Preserve both inert
            // sentinels outside the old namespace after checking the real guard.
            using (endpoint.AcquireOwnership())
            {
                foreach (string suffix in new[] { "-wal", "-shm" })
                {
                    string sentinel = ProjectionStagingWriter.PilotWriter.Companion + suffix;
                    using (var file = new FileStream(sentinel, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        file.Write("stale-test"u8);
                        file.Flush(true);
                    }
                    bool rejected = false;
                    try { ProjectionStagingWriter.PilotWriter.RequireStopped(target,PilotRoot+"/private"); }
                    catch (LedgerException e) when (e.Code == "PROJECTION_STAGE_INVALID") { rejected = true; }
                    Assert(rejected);
                    File.Move(sentinel,PilotRoot+"/sentinel"+suffix+".saved",overwrite:false);
                }
                ProjectionStagingWriter.PilotWriter.RequireStopped(target,PilotRoot+"/private");
            }
            Console.WriteLine("PASS stopped guard refuses stale WAL and SHM independently");
            var originals = inventory.Select(x => (x.Id,x.Hash)).ToArray();
            CheckInventory(target, originals);
            stoppedReplay = new(before, nextInstall, originals,
                Binary.Sha512(File.ReadAllBytes(ProjectionStagingWriter.PilotWriter.Retired)));
            Console.WriteLine("PASS exact stopped publication boundary and signed inventory");
            return;
        }
        var rebuilt = await Project();
        Assert(rebuilt.ReplayId == replayId && rebuilt.Generation != before.Generation &&
            rebuilt.Checkpoint != before.Checkpoint && feed.Sequence is 4 or 5 &&
            await feed.After(4,stop) == new PilotPosition(rebuilt.Generation, rebuilt.Checkpoint) && feed.Sequence == 5);
        using var cutover = StrictJson.Parse(File.ReadAllBytes(ProjectionStagingWriter.PilotWriter.Cutover));
        var proof = cutover.RootElement;
        Assert(proof.GetProperty("previous_generation").GetGuid() == before.Generation &&
            proof.GetProperty("previous_checkpoint").GetGuid() == before.Checkpoint &&
            proof.GetProperty("generation").GetGuid() == rebuilt.Generation &&
            proof.GetProperty("checkpoint").GetGuid() == rebuilt.Checkpoint &&
            proof.GetProperty("before_history").GetString() == proof.GetProperty("history").GetString() &&
            proof.GetProperty("before_cutoff").GetInt64() == proof.GetProperty("cutoff").GetInt64() &&
            proof.GetProperty("before_count").GetInt32() == 3 && proof.GetProperty("count").GetInt32() == 3 &&
            proof.GetProperty("evaluated").EnumerateArray().Select(e =>
                (e.GetProperty("id").GetGuid(),e.GetProperty("hash").GetString())).SequenceEqual(
                inventory.Select(block => (block.Id,(string?)block.Hash))));
        Console.WriteLine("PASS same canonical cut schema stable IDs integer rows and applied progress");
        foreach (var path in new[] { ProjectionStagingWriter.PilotWriter.PrivateB, ProjectionStagingWriter.PilotWriter.Retired })
        {
            Assert(File.Exists(path));
            ProjectionStagingWriter.RequireNoSidecars(path);
            foreach (int flags in new[] { 1, 2 })
            {
                int rc = api.OpenV2(path,out var raw,flags,IntPtr.Zero);
                if (raw != IntPtr.Zero) Ok(api.Close(raw),"private refusal close");
                Assert(rc == 14);
            }
        }
        Console.WriteLine("PASS B and retired A closed isolated and refused by reader");
        var reopened = Open();
        try
        {
            Assert(MutationNativeBridge.PilotLastReader!.Current == feed.Current);
            Read(reopened,2);
        }
        finally { Ok(api.Close(reopened),"new generation close"); }
        var final = Directory.GetFiles(Path.Combine(target.InstanceRoot,"BLK"),"*.BLK",SearchOption.AllDirectories)
            .Select(file=>BlockCodec.Parse(File.ReadAllBytes(file))).ToArray();
        Assert(final.Length == 4 && final.Count(b=>b.IsGenesis) == 1 &&
            inventory.All(b=>final.Count(x=>x.Hash == b.Hash && x.Id == b.Id)==1));
        Console.WriteLine($"SWAP prior={before.Generation:D} next={rebuilt.Generation:D} checkpoint={rebuilt.Checkpoint:D} signed_head={inventory.Last().Hash}");
        Console.WriteLine("PASS fresh generation has both rows without resubmission");
        Phase("complete");
    }

    internal static string? InterruptAt;
    private static Func<Guid,Guid,Task<ProjectionInstallEvidence>>? interruptWorker;
    private sealed record Stopped(PilotPosition Previous, ProjectionInstallEvidence Expected,
        (Guid Id,string Hash)[] Originals, string RetiredHash);
    private static Stopped? stoppedReplay;
    private static ProjectionInstallEvidence ReadInstall(MutationDatabaseTarget target, bool pending) =>
        ProjectionInstallEvidence.Decode(File.ReadAllBytes(PilotRoot+"/private/projection-install.v1."+
            (pending ? "next" : "json")),target);

    private static ProjectionReplayPlan CheckInventory(MutationDatabaseTarget target, (Guid Id,string Hash)[] originals,
        long? cutoff = null)
    {
        var raw = Directory.GetFiles(Path.Combine(target.InstanceRoot,"BLK"),"*.BLK",SearchOption.AllDirectories)
            .Select(File.ReadAllBytes).ToArray();
        var canonical = ProjectionReplayPlan.Create(target,raw,cutoff ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),new());
        Assert(raw.Length == 4 && originals.Length == 3 && canonical.PendingByAge == 0 &&
            canonical.OrderedOriginals().SequenceEqual(originals));
        return canonical;
    }

    [SupportedOSPlatform("linux")]
    private static void CheckRecoveredEvent(MutationDatabaseTarget target,ProjectionInstallEvidence expected)
    {
        var root = Path.Combine(PilotRoot,"host-state","eventlog");
        int matches = 0;
        foreach (var file in Directory.EnumerateFiles(root,"*.jsonl"))
        {
            Assert(new FileInfo(file).Length <= EventLogDirectory.MaximumSegment);
            foreach (var line in File.ReadLines(file))
            {
                using var doc = System.Text.Json.JsonDocument.Parse(line);
                var r = doc.RootElement;
                if (r.GetProperty("event").GetString() != "PROJECTION_CHECKPOINT_COMMITTED" ||
                    r.GetProperty("details").GetProperty("checkpoint_id").GetGuid() != expected.Checkpoint) continue;
                Assert(++matches == 1 && r.GetProperty("component").GetString() == "LEDGER_SERVICE" &&
                    r.GetProperty("sink").GetString() == "SERVICE" &&
                    r.GetProperty("evidence_origin").GetString() == "RECOVERED" &&
                    r.GetProperty("database_id").GetGuid() == target.InstanceId &&
                    r.GetProperty("generation_id").GetGuid() == expected.Generation &&
                    r.GetProperty("replay_id").GetGuid() == expected.ReplayId &&
                    r.GetProperty("details").GetProperty("applied_event_count").GetString() == "3");
                var id = r.GetProperty("record_id").GetGuid();
                var writer = r.GetProperty("writer_id").GetGuid();
                Console.WriteLine($"READABLE record={id:D} writer={writer:D} checkpoint={expected.Checkpoint:D}");
            }
        }
        Assert(matches == 1);
        Console.WriteLine("PASS original checkpoint record recovered exactly once");
    }

    [SupportedOSPlatform("linux")]
    private static async Task VerifyRestart(MutationDatabaseTarget target,LinuxMutationEndpoint endpoint,CancellationToken stop)
    {
        var saved = stoppedReplay!;
        var next = saved.Expected;
        var api = new ProjectionSqliteApi(readerModule);
        var pin = Marshal.GetDelegateForFunctionPointer<ReaderState>(NativeLibrary.GetExport(readerModule,"pilotPinned"));
        var route = new MutationClientRoute(MutationServiceStorage.ServicePrincipal(), Unix:endpoint);
        using var fresh = MutationInstalledClient.Open(target,route);
        int frames = Volatile.Read(ref MutationPipeClient.PilotFrames);
        int calls = Volatile.Read(ref MutationPipeClient.PilotCalls);
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        var identity = await fresh.Identity(Guid.NewGuid(),stop);
        if (!identity.Retrieved || identity.LoggingFailure || identity.Registration is null)
        {
            // Process totals, not proof of dispatch. Never print reply payloads or exception text.
            string code = identity.Code switch
            {
                "EVENT_LOG_PERSISTENCE_FAILED" or "EVENT_LOG_UNAVAILABLE" or "SERVICE_RESPONSE_INVALID"
                or "SERVICE_RESPONSE_UNAVAILABLE" or "CALL_INTERRUPTED" or "SERVICE_BINDING_MISMATCH"
                or "REQUEST_FAILED" or "PROJECTION_RECOVERY_REQUIRED" or "REPLAY_IN_PROGRESS" => identity.Code,
                _ => "OTHER"
            };
            Console.Error.WriteLine($"first_error=restart_identity code={code} retrieved={identity.Retrieved}" +
                $" logging_failure={identity.LoggingFailure} registration={identity.Registration is not null}" +
                $" possible_submission={identity.PossibleSubmission} cancelled={stop.IsCancellationRequested}" +
                $" frame_attempts={Volatile.Read(ref MutationPipeClient.PilotFrames)-frames}" +
                $" invocations_written={Volatile.Read(ref MutationPipeClient.PilotCalls)-calls}" +
                $" elapsed_ms={(long)System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds}");
        }
        Assert(identity.Retrieved);
        var subscription = fresh.Feed!;
        Assert(subscription.Sequence == 1 && !subscription.Current.Ready);
        int gate = api.OpenV2(target.DatabasePath,out var refused,1,IntPtr.Zero);
        try
        {
            var text = Marshal.GetDelegateForFunctionPointer<PilotErrorText>(NativeLibrary.GetExport(readerModule,"sqlite3_errmsg"));
            Assert(gate == 5 && refused != IntPtr.Zero &&
                Marshal.PtrToStringUTF8(text(refused))!.Contains("REPLAY_IN_PROGRESS",StringComparison.Ordinal));
        }
        finally { if (refused != IntPtr.Zero) Assert(api.Close(refused) == 0); }
        Console.WriteLine("PASS restarted admission closed BUSY REPLAY_IN_PROGRESS");
        // Resume only the original pending install. No Replay, Submit or re-sign.
        Assert(await fresh.DiscoverProjectionWork(stop) == next.ReplayId);
        var claim = await fresh.ClaimProjection(next.ReplayId,stop);
        Assert(claim.Generation == next.Generation && claim.Drained);
        var restored = await fresh.ExecuteProjection(next.ReplayId,stop);
        var ready = await subscription.After(1,stop);
        Assert(restored.Generation == next.Generation && restored.Checkpoint == next.Checkpoint &&
            restored.ReplayId == next.ReplayId && ready == new PilotPosition(next.Generation,next.Checkpoint) &&
            subscription.Sequence == 2 && ready.Generation != saved.Previous.Generation &&
            ready.Checkpoint != saved.Previous.Checkpoint && next == ReadInstall(target,false) &&
            !File.Exists(PilotRoot+"/private/projection-install.v1.next"));
        Console.WriteLine($"CHECKPOINT {next.Generation:D} {next.Checkpoint:D}");
        using (var image = ProjectionNativeImage.OpenInstalled(PilotRoot+"/private"))
        {
            var verified = ProjectionStagingWriter.VerifyImage(target.DatabasePath,
                new(target.DatabasePath,next.Generation,next.Checkpoint,next.ImageHash,next.MapHash,next.ProgressHash),target,image);
            var plan = CheckInventory(target,saved.Originals,verified.CutoffUtcMs);
            Assert(verified.HistoryDigest == plan.HistoryDigest && verified.MaterializedCount == 3 &&
                verified.PendingByAge == 0 && verified.Applied.Select(x=>(x.Key,x.Value)).SequenceEqual(saved.Originals));
        }
        Console.WriteLine("PASS witnessed checkpoint matches independently authenticated cut");
        foreach (var path in new[] {ProjectionStagingWriter.PilotWriter.Retired,ProjectionStagingWriter.PilotWriter.PrivateB})
        {
            ProjectionStagingWriter.RequireNoSidecars(path);
            int rc = api.OpenV2(path,out var raw,1,IntPtr.Zero);
            if (raw != IntPtr.Zero) Assert(api.Close(raw) == 0);
            Assert(rc == 14);
        }
        Assert(Binary.Sha512(File.ReadAllBytes(ProjectionStagingWriter.PilotWriter.Retired)) == saved.RetiredHash);
        Console.WriteLine("PASS retired image unchanged and private images refused");
        Assert(api.OpenV2(target.DatabasePath,out var db,1,IntPtr.Zero) == 0);
        try
        {
            Assert(pin(db) == 1 && MutationNativeBridge.PilotLastReader!.Current == ready);
            Assert(api.PrepareV2(db,"SELECT v FROM pilot ORDER BY rowid",-1,out var stmt,IntPtr.Zero)==0);
            try
            {
                for (int i=1;i<=2;i++)
                    Assert(api.Step(stmt)==100 && api.ColumnType(stmt,0)==1 && api.ColumnInt64(stmt,0)==i);
                Assert(api.Step(stmt)==101 && pin(db)==1);
            }
            finally { Assert(api.Finalize(stmt)==0); }
        }
        finally { Assert(api.Close(db)==0); }
        CheckInventory(target,saved.Originals);
        Console.WriteLine($"RECOVERED phase={InterruptAt} replay={next.ReplayId:D} generation={next.Generation:D} checkpoint={next.Checkpoint:D}");
        Console.WriteLine("PASS new generation exactly two integer rows without resubmission");
    }

    private static async Task CheckFeedLoss(Guid target, PilotPosition seed)
    {
        var epoch = Guid.NewGuid();
        foreach (var invalid in new[] { PilotWire.Frame(target,Guid.NewGuid(),2,seed),
            PilotWire.Frame(target,epoch,3,seed), PilotWire.Frame(Guid.NewGuid(),epoch,2,seed) })
        {
            var receiver = new PilotReceiver(target,epoch);
            receiver.Accept(PilotWire.Frame(target,epoch,1,seed));
            try { receiver.Accept(invalid); throw new Exception("Accepted invalid readiness"); }
            catch (IOException) { Assert(!receiver.Current.Ready); }
            try { receiver.Accept(PilotWire.Frame(target,epoch,2,seed)); throw new Exception("Reused invalid stream"); }
            catch (IOException) { Assert(!receiver.Current.Ready); }
        }
        var closed = new PilotReceiver(target,epoch);
        closed.Accept(PilotWire.Frame(target,epoch,1,seed));
        await closed.Read(new MemoryStream());
        Assert(!closed.Current.Ready);
    }
}
#endif
