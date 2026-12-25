#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Package-dependent component test. Each case owns a fresh database and log.
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal static void CheckRegisteredStartup(string? linuxPin)
    {
        foreach (var cut in new[] { "before", "after", "missing-witness", "conflicting-ticket" })
            Check("registered replacement startup " + cut, () => RegisteredStartup(cut, linuxPin));
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static void RegisteredStartup(string cut, string? linuxPin)
    {
        var root = Path.GetDirectoryName(LogRoot())!;
        var db = Path.Combine(root, "db");
        var service = Path.Combine(root, "service");
        var witness = Path.Combine(root, "witness");
        var host = Path.Combine(root, "host");
        var registryPath = Path.Combine(host, "registry.json");
        var files = new DurableFiles();
        MutationServiceStorage.CreatePrivateRoot(host, files);
        LedgerInstance.Initialize(db);
        using (var ledger = LedgerInstance.Open(db)) ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(db + ".DLDB");
        InstanceManifest manifest;
        using (var ledger = LedgerInstance.Open(db))
        {
            MutationServiceStorage.Provision(ledger, service, witness, files, target: target);
            manifest = ledger.Manifest;
        }
#if !UDDL_WIN_REGISTERED_WAL
        if (!OperatingSystem.IsLinux() || linuxPin is null) throw new PlatformNotSupportedException();
        ProjectionNativeImage.InstallAutomatic(service, linuxPin, files);
#endif
        var registration = new MutationDatabaseRegistration(target, service, witness);
        var registry = new MutationRegistry(Guid.NewGuid(), MutationServiceStorage.ServicePrincipal(), [registration]);
        var errors = new System.Collections.Concurrent.ConcurrentQueue<string>();
        ServiceEventLog.Provision(registry, registryPath, errors.Enqueue);
        using var key = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(key, target);
        var replay = Guid.NewGuid();
        var fault = new IOException("reserved replacement boundary");
        var point = cut == "missing-witness" ? "after-publish:projection-install.v1.next" :
            (cut == "after" ? "after-rename:" : "before-rename:") + Path.GetFileName(target.DatabasePath);
        bool armed = false;
        int hits = 0;
        var interrupted = new DurableFiles(step =>
        {
            if (armed && step == point) { hits++; throw fault; }
        });

        // The same signed challenge and recovery permit are required for each operation.
        T Invoke<T>(ServiceEventLog log, MutationCallOperation op, Guid? id,
            Func<MutationAuthenticatedCall, Guid, T> action, int position = -1)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var request = Guid.NewGuid();
            var binding = MutationCallBinding.Create(target, op, request, position:position, replayId:id);
            var call = challenges.Consume(binding, signer.Sign(challenges.Issue(binding), binding, replayId:id));
            var context = call.Diagnostic = log.For(binding);
            if (context.Writer.Replacement(context.Correlation) is { } bound)
                context.Pilot = bound.Authorize(call, id, null);
            using var scope = EventDiagnostics.Enter(context);
            context.Check();
            return action(call, request);
        }

        void Start(MutationService owner, EventDiagnosticContext route)
        {
            using var scope = EventDiagnostics.Enter(route);
            owner.ValidateTarget(target);
            owner.BindSharedOwnership(new([target]));
            owner.BindSharedHistory(new([target]));
            owner.ReconcileServiceLog(route);
            route.RequireHealthy();
        }

        Guid originalWriter;
        Guid? location;
        string sink;
        ProjectionStagingWriter.Stage predecessor, stage;
        using (var previous = ServiceEventLog.Read(registry, registryPath, errors.Enqueue))
        using (var owner = MutationService.Open(db, service, witness, interrupted, target))
        {
            var route = previous.ForTarget(target);
            Start(owner, route);
            sink = route.Root;
            location = route.Correlation.LocationId;
            originalWriter = route.Writer.WriterId;
            var app = new ProjectionApplicationContext();
            ProjectionStagingWriter.Stage Install(Guid id, bool stop)
            {
                var admitted = Invoke(previous, MutationCallOperation.RequestReplay, id,
                    (call, request) => owner.Replay(call, MutationCallOperation.RequestReplay, request, id));
                Assert(admitted.RequestDurable == true && admitted.Disposition == "admitted");
                var claim = Invoke(previous, MutationCallOperation.ClaimProjection, id,
                    (call, request) => owner.ClaimProjection(call, request, id, app));
                Assert(claim.Drained);
                return Invoke(previous, MutationCallOperation.ExecuteProjection, id, (call, request) =>
                {
                    Assert(owner.RecoverProjection(call, request, id, app) is null);
                    using var work = owner.PrepareProjection(call, request, id, app);
                    var batch = work.Build(default);
                    Assert(batch.Stage.Generation == claim.Generation);
                    armed = stop;
                    try
                    {
                        var installed = owner.FinishProjection(call, request, work, batch, default);
                        Assert(!stop && installed.Checkpoint == batch.Stage.Checkpoint);
                    }
                    catch (IOException error) when (stop && ReferenceEquals(error, fault)) { }
                    finally { armed = false; }
                    return batch.Stage;
                });
            }
            predecessor = Install(Guid.NewGuid(), false);
            stage = Install(replay, true);
            Assert(hits == 1 && stage.Generation != predecessor.Generation && stage.Checkpoint != predecessor.Checkpoint);
        }

        // Inspect persisted independent evidence with the first owner and writer closed.
        Assert(errors.IsEmpty && location is not null && location != Guid.Empty);
        EventLogCustody.Ticket original;
        using (var custody = new EventLogCustody(sink, originalWriter, recover:true))
            original = custody.Pending().Single(t => t.Sequence == 0);
        Assert(original.Writer == originalWriter && original.Record != Guid.Empty &&
            original.Correlation.LocationId == location && original.Correlation.ReplayId == replay &&
            original.Correlation.GenerationId == stage.Generation);
        var evidence = new ProjectionInstallEvidence(replay, stage.Generation, stage.Checkpoint, stage.ImageHash,
            stage.MapHash, stage.ProgressHash, Path.GetFileName(stage.Path)) { WalReplacement = true };
        Assert(original.Recovery is CheckpointLogRecovery proof && proof.Matches(evidence));
        using (var credential = MutationCredential.Open(service, manifest))
        using (var points = new MutationCheckpoints(witness, manifest, credential.Key, files))
        using (var engine = ProjectionNativeImage.OpenInstalled(service))
        {
            var entry = new ProjectionReplayJournal(service, target, points, files).ReadLatestForOwner(reconcile:false);
            Assert(entry is { State:"pending", Automatic:false, StartedUtcMs:not null } && entry.ReplayId == replay);
            var recovery = new ProjectionInstallReceipt(service, target, points, files, engine).ReadRecovery(replay);
            Assert(recovery is { CandidatePresent:true } && recovery.Evidence == evidence &&
                recovery.PendingWitness == (cut != "missing-witness"));
        }
        Assert(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath,
            cut == "after" ? stage.ImageHash : predecessor.ImageHash));
        if (cut == "after") Assert(!Paths.ExistsOrRefuse(stage.Path));
        else Assert(ProjectionImageInstaller.MatchesClosedImage(stage.Path, stage.ImageHash));
        if (cut == "conflicting-ticket")
        {
            using var extra = new EventLogCustody(sink, Guid.NewGuid());
            extra.Reserve(original.Event, original.Correlation,
                CheckpointLogRecovery.For(target, replay, stage with { Checkpoint = Guid.NewGuid() }));
        }

        using var restarted = ServiceEventLog.Read(registry, registryPath, errors.Enqueue);
        var context = restarted.ForTarget(target);
        var writer = context.Writer;
        Assert(context.Correlation.LocationId == location && writer.WriterId != original.Writer &&
            writer.Replacement(context.Correlation) is null && writer.Outstanding(target).Contains(original));
        using var current = MutationService.Open(db, service, witness, files, target);
        Start(current, context);
        var pending = writer.Replacement(context.Correlation);
        if (cut is "missing-witness" or "conflicting-ticket")
        {
            var debt = writer.Outstanding(target);
            Assert(errors.IsEmpty && pending is null && debt.Contains(original) &&
                debt.Length == (cut == "missing-witness" ? 1 : 2));
            try { writer.Check(context.Correlation, sink, "SERVICE"); Assert(false); }
            catch (EventLogFailure e) when (e.HistoricalFence) { }
            Assert(errors.TryDequeue(out var failure) && failure == "EVENT_LOG_PERSISTENCE_FAILED" && errors.IsEmpty);
            Assert(writer.Outstanding(target).Contains(original) && writer.Replacement(context.Correlation) is null);
            return;
        }
        Assert(pending is { Ordinary:false } && pending.Ticket == original && pending.Evidence == evidence);
        MutationRoutedStatus Status(Guid id) => Invoke(restarted, MutationCallOperation.ReadReplay, id,
            (call, request) => current.Status(call, request, id));
        Throws("PROJECTION_RECOVERY_REQUIRED", () => Status(Guid.NewGuid()));
        var status = Status(replay);
        Assert(status.SelectedReplay is { State:"pending", Generation:null } && status.SelectedReplay.ReplayId == replay &&
            status.ReplayRecoveryCode is null && status.Projection.State != "ready" && status.Projection.Checkpoint is null);
        var next = new ProjectionApplicationContext();
        Throws("REPLAY_IN_PROGRESS", () => Invoke(restarted, MutationCallOperation.AcquireProjectionRead, null,
            (call, request) => current.ProjectionRead(call, MutationCallOperation.AcquireProjectionRead, request,
                null, MutationCallBinding.UnpinnedOpenDiagnostic, next), MutationCallBinding.UnpinnedOpenDiagnostic));
        var retained = Invoke(restarted, MutationCallOperation.ClaimProjection, replay,
            (call, request) => current.ClaimProjection(call, request, replay, next));
        Assert(retained.Drained && retained.Generation == stage.Generation &&
            writer.Outstanding(target).Single() == original && !pending!.SettlementStarted);
        var result = Invoke(restarted, MutationCallOperation.ExecuteProjection, replay,
            (call, request) => current.RecoverProjection(call, request, replay, next));
        Assert(result?.Generation == stage.Generation && result.Checkpoint == stage.Checkpoint &&
            pending!.SettlementStarted && writer.Outstanding(target).Length == 0 && writer.Replacement(context.Correlation) is null);
        VerifySettlement();
        var ready = Status(replay);
        Assert(ready.SelectedReplay is { State:"complete" } && ready.SelectedReplay.Generation == stage.Generation &&
            ready.Projection.State == "ready" && ready.Projection.Checkpoint?.Id == stage.Checkpoint);
        current.ReconcileServiceLog(context);
        Assert(writer.Outstanding(target).Length == 0 && writer.Replacement(context.Correlation) is null && errors.IsEmpty);
        VerifySettlement();

        void VerifySettlement()
        {
            int count = 0;
            foreach (var line in Directory.EnumerateFiles(sink, "*.jsonl").SelectMany(LiveLogLines))
            {
                using var record = JsonDocument.Parse(line);
                var item = record.RootElement;
                if (item.GetProperty("event").GetString() != "PROJECTION_CHECKPOINT_COMMITTED" ||
                    item.GetProperty("details").GetProperty("checkpoint_id").GetGuid() != stage.Checkpoint) continue;
                count++;
                Assert(item.GetProperty("record_id").GetGuid() == original.Record &&
                    item.GetProperty("writer_id").GetGuid() == original.Writer &&
                    item.GetProperty("database_id").GetGuid() == target.InstanceId &&
                    item.GetProperty("location_id").GetGuid() == location &&
                    item.GetProperty("replay_id").GetGuid() == replay &&
                    item.GetProperty("generation_id").GetGuid() == stage.Generation &&
                    item.GetProperty("evidence_origin").GetString() == "RECOVERED");
            }
            Assert(count == 1);
        }
    }
}
#endif
