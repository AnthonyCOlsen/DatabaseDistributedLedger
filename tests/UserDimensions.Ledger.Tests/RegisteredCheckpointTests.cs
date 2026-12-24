#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static void RegisteredCheckpointRecovery()
    {
        var sink = LogRoot();
        using var key = SigningIdentity.Create();
        var target = new MutationDatabaseTarget(Path.Combine(sink, "data.DLDB"), Path.Combine(sink, "data"),
            key.InstanceId, Binary.Hex(key.PublicKey), new string('a', 64), new string('b', 128));
        var replay = Guid.NewGuid();
        var location = Guid.NewGuid();
        var entry = new ProjectionReplayEntry(replay, false, "pending", null);
        var stage = new ProjectionStagingWriter.Stage(".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage",
            Guid.NewGuid(), Guid.NewGuid(), new string('1', 128), new string('2', 128), new string('3', 128));
        var evidence = new ProjectionInstallEvidence(replay, stage.Generation, stage.Checkpoint, stage.ImageHash,
            stage.MapHash, stage.ProgressHash, stage.Path) { WalReplacement = true };
        var state = new ProjectionInstallReceipt.Recovery(evidence, true, true);
        var route = new EventLogSchema.Correlation(DatabaseId:target.InstanceId, LocationId:location);
        var correlation = route with { ReplayId=replay, GenerationId=stage.Generation };
        var proof = CheckpointLogRecovery.For(target, replay, stage);
        const string name = "PROJECTION_CHECKPOINT_COMMITTED";
        using (var previous = new EventLogWriter("LEDGER_SERVICE", "control", _ => { }))
        {
            previous.Emit("COMPONENT_STARTED", new { reason="PROCESS_START" }, new(), sink, "SERVICE");
            previous.Prepare(name, correlation, sink, "SERVICE", recovery:proof);
        }

        using var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
        log.Emit("COMPONENT_STARTED", new { reason="PROCESS_START" }, new(), sink, "SERVICE");
        var ticket = log.Outstanding(target).Single();
        var pending = PilotCheckpoint.Bind(target, location, entry, state, [ticket]);
        void Refuse(Action action) => Throws("PROJECTION_RECOVERY_REQUIRED", action);
        Refuse(() => PilotCheckpoint.Bind(target, location, entry, state, []));
        Refuse(() => PilotCheckpoint.Bind(target, location, entry, state, [ticket, ticket]));
        Refuse(() => PilotCheckpoint.Bind(target, Guid.NewGuid(), entry, state, [ticket]));
        Refuse(() => PilotCheckpoint.Bind(target, location, entry with { ReplayId=Guid.NewGuid() }, state, [ticket]));
        Refuse(() => PilotCheckpoint.Bind(target, location, entry, state with { PendingWitness=false }, [ticket]));
        Refuse(() => PilotCheckpoint.Bind(target, location, entry, state with { CandidatePresent=false }, [ticket]));
        foreach (var wrong in new[] { evidence with { Checkpoint=Guid.NewGuid() },
            evidence with { Generation=Guid.NewGuid() }, evidence with { ImageHash=stage.MapHash },
            evidence with { ProgressHash=stage.ImageHash }, evidence with { WalReplacement=false } })
            Refuse(() => PilotCheckpoint.Bind(target, location, entry, state with { Evidence=wrong }, [ticket]));
        var append = state with { Evidence = evidence with { WalReplacement=false, WalCommit=true, StageLeaf=null } };
        var completed = entry with { State="complete", Generation=stage.Generation };
        var ordinary = ticket with { Correlation = correlation with { ReplayId=null } };
        var recovery = PilotCheckpoint.BindOrdinary(target, location, completed, append, [ordinary]);
        Assert(recovery.Ordinary && recovery.MatchesEntry(completed) && !recovery.MatchesEntry(entry));
        Assert(!pending.Ordinary && !pending.MatchesEntry(completed));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, entry, append, [ordinary]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, state, [ordinary]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, Guid.NewGuid(), completed, append, [ordinary]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append, [ordinary, ticket]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append, [ticket]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append, [ordinary with { Sequence=1 }]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append with { CandidatePresent=false }, [ordinary]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append with { PendingWitness=false }, [ordinary]));
        Refuse(() => PilotCheckpoint.BindOrdinary(target, location, completed, append,
            [ordinary with { Recovery=proof with { ProgressHash=stage.MapHash } }]));
        var map = new Dictionary<Guid,EventLogCustody.Ticket> { [ticket.Record]=ticket };
        Assert(!pending.OnlyDebt([correlation, correlation], map));
        Assert(pending.OnlyDebt([correlation, route with { LocationId=Guid.NewGuid() }], map));
        map[ticket.Record] = ticket with { Writer=Guid.NewGuid() };
        Assert(!pending.OnlyDebt([correlation], map));

        using var challenges = new MutationAuthenticatedCall.Challenges();
        var signer = new MutationDatabaseProofSigner(key, target);
        PilotCheckpoint.Permit Permit(MutationCallOperation op, Guid? id=null, int position=-1)
        {
            var call = MutationCallBinding.Create(target, op, Guid.NewGuid(), position:position, replayId:id);
            var signed = signer.Sign(challenges.Issue(call), call, replayId:id);
            return pending.Authorize(challenges.Consume(call, signed), id, null);
        }
        var query = MutationCallBinding.Create(target, MutationCallOperation.Status, Guid.NewGuid());
        var auth = challenges.Consume(query, signer.Sign(challenges.Issue(query), query));
        var observe = recovery.Authorize(auth, null, null);
        Assert(recovery.Allows(observe, route, "COMPONENT_READY", true));
        Assert(!recovery.Allows(observe, route, name, false));
        Refuse(() => recovery.BeginSettlement(observe, append.Evidence));
        Refuse(() => log.ResolveAbandonedWal(recovery, sink));
        log.BindReplacement(pending);
        Assert(log.Replacement(route) == pending);
        var other = route with { LocationId=Guid.NewGuid() };
        Assert(log.Replacement(other) is null);
        log.Check(other, sink, "SERVICE");
        try { log.Check(route, sink, "SERVICE"); Assert(false); }
        catch (EventLogFailure e) when (e.HistoricalFence) { }
        // Match the installed status command's two independently authenticated calls.
        // A catalog lookup has no writer probe and cannot settle the checkpoint.
        var locate = Permit(MutationCallOperation.Route);
        Assert(!pending.Allows(locate, route, "COMPONENT_READY", true));
        Refuse(() => pending.BeginSettlement(locate, evidence));
        using (var host = new MutationHost([new(target, Path.Combine(sink, "service"), Path.Combine(sink, "points"))]))
        using (var session = host.Connect(target))
        {
            var correlationId = Guid.NewGuid();
            var binding = MutationCallBinding.Create(target, MutationCallOperation.Route, correlationId);
            var challenge = session.Challenge(target, binding.Operation, correlationId);
            var found = session.Locate(target, signer.Sign(challenge, binding), correlationId).GetAwaiter().GetResult();
            Assert(found.Registered && found.Target == target && found.Correlation == correlationId);
        }
        var status = new EventDiagnosticContext(log, sink, "SERVICE", route) {
            Pilot = Permit(MutationCallOperation.ReadReplay, replay)
        };
        status.Check();
        Assert(log.Outstanding(target).Single() == ticket && log.Replacement(route) == pending);
        var unrelated = target with { DatabasePath=Path.Combine(sink, "other.DLDB"), InstanceRoot=Path.Combine(sink, "other") };
        var otherRoute = MutationCallBinding.Create(unrelated, MutationCallOperation.Route, Guid.NewGuid());
        var otherSigner = new MutationDatabaseProofSigner(key, unrelated);
        var otherRouteProof = otherSigner.Sign(challenges.Issue(otherRoute), otherRoute);
        var otherRouteCall = challenges.Consume(otherRoute, otherRouteProof);
        Refuse(() => pending.Authorize(otherRouteCall, null, null));
        Refuse(() => Permit(MutationCallOperation.Resume));
        Refuse(() => Permit(MutationCallOperation.Status));
        var context = new EventDiagnosticContext(log, sink, "SERVICE", route);
        foreach (var op in new[] { MutationCallOperation.Identity, MutationCallOperation.WaitProjectionHint,
                     MutationCallOperation.DiscoverProjectionWork })
        {
            context.Pilot = Permit(op);
            context.Check();
        }
        context.Pilot = Permit(MutationCallOperation.AcquireProjectionRead, position:MutationCallBinding.SubscribePinned);
        context.Check();
        context.Pilot = Permit(MutationCallOperation.AcquireProjectionRead, position:MutationCallBinding.UnpinnedOpenDiagnostic);
        context.Check();
        context.Pilot = Permit(MutationCallOperation.ClaimProjection, replay);
        context.Check();
        context.Pilot = Permit(MutationCallOperation.ReadReplay, replay);
        context.Check();
        Assert(log.Outstanding(target).Single() == ticket);
        Assert(!pending.Allows(context.Pilot, other, "COMPONENT_READY", true));
        Assert(!pending.Allows(context.Pilot, route, "COMPONENT_READY", false));
        Refuse(() => Permit(MutationCallOperation.ReadReplay, Guid.NewGuid()));
        Refuse(() => Permit(MutationCallOperation.RequestReplay, replay));
        Refuse(() => Permit(MutationCallOperation.AcquireProjectionRead));
        Assert(!pending.Allows(context.Pilot, correlation, name, false));
        Refuse(() => pending.BeginSettlement(context.Pilot, evidence));
        context.Pilot = Permit(MutationCallOperation.ExecuteProjection, replay);
        context.Check();
        Refuse(() => pending.BeginSettlement(context.Pilot, evidence with { Checkpoint=Guid.NewGuid() }));
        pending.BeginSettlement(context.Pilot, evidence);
        Refuse(() => pending.BeginSettlement(context.Pilot, evidence));
        log.Establish(ticket, new { checkpoint_id=stage.Checkpoint.ToString("D"),
            history_revision=new string('4',128), applied_event_count="3" }, sink);
        Assert(log.Outstanding(target).Length == 0 && log.Replacement(route) is null);
        Assert(Directory.EnumerateFiles(sink, "*.jsonl").SelectMany(File.ReadLines)
            .Count(line => line.Contains(ticket.Record.ToString("D"), StringComparison.Ordinal)) == 1);
        log.Check(route, sink, "SERVICE");
        SettlementStatusWindow(target, signer, completed, append, proof);
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static void SettlementStatusWindow(MutationDatabaseTarget target, MutationDatabaseProofSigner signer,
        ProjectionReplayEntry completed, ProjectionInstallReceipt.Recovery append, CheckpointLogRecovery proof)
    {
        var parent = Path.GetDirectoryName(LogRoot())!;
        var root = Path.Combine(parent, "host");
        MutationServiceStorage.CreatePrivateRoot(root, new DurableFiles());
        var path = Path.Combine(root, "registry.json");
        var registration = new MutationDatabaseRegistration(target, Path.Combine(parent, "service"), Path.Combine(parent, "points"));
        var registry = new MutationRegistry(Guid.NewGuid(), MutationServiceStorage.ServicePrincipal(), [registration]);
        var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
        ServiceEventLog.Provision(registry, path, failures.Enqueue);
        EventLogCustody.Ticket original;
        using (var previous = ServiceEventLog.Read(registry, path, failures.Enqueue))
        {
            var old = previous.ForTarget(target);
            original = old.Writer.Prepare("PROJECTION_CHECKPOINT_COMMITTED",
                old.Correlation with { GenerationId=append.Evidence.Generation }, old.Root, old.Sink, recovery:proof);
        }

        using var log = ServiceEventLog.Read(registry, path, failures.Enqueue);
        var route = log.ForTarget(target);
        var writer = route.Writer;
        var ticket = writer.Outstanding(target).Single();
        // Submit charges elapsed wait to the caller only. Compare every persisted field.
        Assert(ticket == (original with { WaitedMilliseconds=0 }) && ticket.Sequence == 0 && failures.IsEmpty);
        var location = route.Correlation.LocationId;
        var pending = PilotCheckpoint.BindOrdinary(target, location, completed, append, [ticket]);
        writer.BindReplacement(pending);
        void Unchanged()
        {
            Assert(writer.Outstanding(target).Single() == ticket && writer.Replacement(route.Correlation) == pending);
            Assert(!pending.Abandoned && !File.Exists(target.DatabasePath) && !Directory.Exists(target.InstanceRoot) &&
                !Directory.Exists(registration.ServiceRoot) && !Directory.Exists(registration.CheckpointRoot));
            Assert(!Directory.EnumerateFiles(route.Root, "*.jsonl").SelectMany(LiveLogLines)
                .Any(line => line.Contains(original.Record.ToString("D"), StringComparison.Ordinal)));
        }

        using var host = new MutationHost(registry.Databases) { EventLog=log };
        using (var session = host.Connect(target))
        {
            var call = MutationCallBinding.Create(target, MutationCallOperation.Route, Guid.NewGuid());
            var signed = signer.Sign(session.Challenge(target, call.Operation, call.Request), call);
            var found = session.Locate(target, signed, call.Request).GetAwaiter().GetResult();
            Assert(found.Registered && found.Target == target && found.Correlation == call.Request &&
                session.LastDiagnostic?.Pilot?.Owner == pending);
        }

        using var challenges = new MutationAuthenticatedCall.Challenges();
        PilotCheckpoint.Permit Authenticate(MutationCallOperation op, Guid? id = null)
        {
            var call = MutationCallBinding.Create(target, op, Guid.NewGuid(), replayId:id);
            var signed = signer.Sign(challenges.Issue(call), call, replayId:id);
            return pending.Authorize(challenges.Consume(call, signed), id, null);
        }
        // Probe only the pre-settlement status permission. No database is opened.
        route.Pilot = Authenticate(MutationCallOperation.Status);
        route.Check();
        Throws("PROJECTION_RECOVERY_REQUIRED", () => pending.BeginSettlement(route.Pilot, append.Evidence));
        var execute = Authenticate(MutationCallOperation.ExecuteProjection, completed.ReplayId);
        Throws("PROJECTION_RECOVERY_REQUIRED", () => pending.BeginSettlement(execute,
            append.Evidence with { Checkpoint=Guid.NewGuid() }));
        Assert(!pending.SettlementStarted);
        Unchanged();

        // Deterministic boundary between claiming settlement and resolving the original ticket.
        pending.BeginSettlement(execute, append.Evidence);
        Assert(pending.SettlementStarted && !pending.Allows(route.Pilot, route.Correlation, "COMPONENT_READY", true));
        Unchanged();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        MutationPipeReply Refused(MutationCallOperation operation, EventCallCorrelation? diagnostic = null)
        {
            var request = MutationCallBinding.Create(target, operation, Guid.NewGuid()) with { Diagnostic=diagnostic };
            using var pipe = new SettlementExchange(request, signer);
            MutationStreamServer.Serve(host, pipe, stop.Token).GetAwaiter().GetResult();
            var reply = pipe.Result(stop.Token);
            Assert(reply is { Retrieved:false, Code:"PROJECTION_RECOVERY_REQUIRED",
                PossibleSubmission:false, Data:null, Status:null, Location:null });
            return reply;
        }
        IEnumerable<System.Text.Json.JsonElement> Rejections() =>
            Directory.EnumerateFiles(route.Root, "*.jsonl").SelectMany(LiveLogLines)
                .Select(line => System.Text.Json.JsonSerializer.Deserialize<System.Text.Json.JsonElement>(line))
                .Where(row => row.GetProperty("event").GetString() == "REQUEST_REJECTED");
        Guid CheckRefusal(EventCallCorrelation diagnostic, int count)
        {
            var records = Rejections().ToArray();
            Assert(records.Length == count);
            var row = records.Single(r => r.GetProperty("attempt_id").GetGuid() == diagnostic.Attempt);
            EventLogSchema.ValidateEncoded(row);
            Assert(row.GetProperty("statement_id").ValueKind == System.Text.Json.JsonValueKind.Null &&
                row.GetProperty("writer_id").GetGuid() == writer.WriterId &&
                row.GetProperty("database_id").GetGuid() == target.InstanceId &&
                row.GetProperty("location_id").GetGuid() == location &&
                row.GetProperty("evidence_origin").GetString() == "OBSERVED" &&
                row.GetProperty("details").GetProperty("reason").GetString() == "STATE" &&
                row.GetProperty("details").GetProperty("error").GetProperty("code").GetString() ==
                    "PROJECTION_RECOVERY_REQUIRED");
            return row.GetProperty("record_id").GetGuid();
        }

        var queries = new[] { MutationCallOperation.Route, MutationCallOperation.Status };
        foreach (var op in queries)
        {
            using var session = host.Connect(target);
            var query = MutationCallBinding.Create(target, op, Guid.NewGuid());
            var signed = signer.Sign(session.Challenge(target, op, query.Request), query);
            Throws("DATABASE_PROOF_MISMATCH", () => {
                if (op == MutationCallOperation.Route)
                    session.Locate(target, signed, Guid.NewGuid()).GetAwaiter().GetResult();
                else session.Status(target, signed, Guid.NewGuid()).GetAwaiter().GetResult();
            });
            Assert(session.LastDiagnostic is null);
            var binding = MutationCallBinding.Create(target, op, Guid.NewGuid());
            var callProof = signer.Sign(challenges.Issue(binding), binding);
            var verified = challenges.Consume(binding, callProof);
            verified.Diagnostic = log.For(binding) with { Correlation=route.Correlation with { LocationId=Guid.NewGuid() } };
            Throws("PROJECTION_RECOVERY_REQUIRED", () => pending.Authorize(verified, null, null));
            Assert(verified.Diagnostic is { Pilot:null, SettlementRefusal:null });
        }

        // Genuine signed calls for replay, identity, projection leases and publication resume.
        foreach (var op in new[] { MutationCallOperation.ReadReplay, MutationCallOperation.Identity,
            MutationCallOperation.AcquireProjectionRead, MutationCallOperation.ReleaseProjectionRead,
            MutationCallOperation.Resume })
        {
            Guid? id = op == MutationCallOperation.ReadReplay ? completed.ReplayId : null;
            Guid? generation = op == MutationCallOperation.ReleaseProjectionRead ? completed.Generation : null;
            int position = op == MutationCallOperation.AcquireProjectionRead ? MutationCallBinding.UnpinnedOpenDiagnostic : -1;
            var call = MutationCallBinding.Create(target, op, Guid.NewGuid(), position:position,
                replayId:id, projectionGeneration:generation);
            var proofForCall = signer.Sign(challenges.Issue(call), call, replayId:id, projectionGeneration:generation);
            var authenticated = challenges.Consume(call, proofForCall);
            authenticated.Diagnostic = log.For(call);
            Throws("PROJECTION_RECOVERY_REQUIRED", () => pending.Authorize(authenticated, id, generation));
            Assert(authenticated.Diagnostic is { Pilot:null, SettlementRefusal:null });
        }

        Assert(failures.IsEmpty && !Rejections().Any());
        var locate = new EventCallCorrelation(Guid.NewGuid(), Guid.NewGuid(), null);
        var status = new EventCallCorrelation(Guid.NewGuid(), Guid.NewGuid(), null);
        Assert(!Refused(MutationCallOperation.Route, locate).LoggingFailure && failures.IsEmpty);
        var first = CheckRefusal(locate, 1);
        Unchanged();
        Assert(!Refused(MutationCallOperation.Status, status).LoggingFailure && failures.IsEmpty);
        var second = CheckRefusal(status, 2);
        Assert(first != second && CheckRefusal(locate, 2) == first && pending.SettlementStarted);
        Unchanged();

        // Inspect separate denied calls without emitting any additional records.
        foreach (var op in queries)
        {
            using var session = host.Connect(target);
            var exact = MutationCallBinding.Create(target, op, Guid.NewGuid());
            var signed = signer.Sign(session.Challenge(target, op, exact.Request), exact);
            Throws("PROJECTION_RECOVERY_REQUIRED", () => {
                if (op == MutationCallOperation.Route)
                    session.Locate(target, signed, exact.Request).GetAwaiter().GetResult();
                else session.Status(target, signed, exact.Request).GetAwaiter().GetResult();
            });
            Assert(session.LastDiagnostic is { Pilot:null, SettlementRefusal:not null });
            var refusal = session.LastDiagnostic!.SettlementRefusal!;
            Assert(refusal.Operation == op && refusal.RefusalOnly == route.Correlation &&
                pending.Allows(refusal, route.Correlation, "REQUEST_REJECTED", false) &&
                !pending.Allows(refusal, route.Correlation, "COMPONENT_READY", true) &&
                !pending.Allows(refusal, route.Correlation, "PROJECTION_CHECKPOINT_COMMITTED", false) &&
                !pending.Allows(refusal, route.Correlation with { LocationId=Guid.NewGuid() }, "REQUEST_REJECTED", false));
            Throws("PROJECTION_RECOVERY_REQUIRED", () => pending.BeginSettlement(refusal, append.Evidence));
            foreach (var other in Enum.GetValues<MutationCallOperation>().Except(queries))
                Assert(!pending.Allows(refusal with { Operation=other }, route.Correlation, "REQUEST_REJECTED", false));
            var details = Rejections().First().GetProperty("details");
            Assert(refusal.TryRecordRefusal(details) && !refusal.TryRecordRefusal(details));
        }
        Assert(failures.IsEmpty);
        try { writer.Check(route.Correlation, route.Root, route.Sink); Assert(false); }
        catch (EventLogFailure e) when (e.HistoricalFence) { }
        Assert(failures.TryDequeue(out var token) && token == "EVENT_LOG_PERSISTENCE_FAILED" && failures.IsEmpty);

        // Real unavailability must still be reported alongside the original refusal.
        writer.Complete();
        try { writer.Check(route.Correlation, route.Root, route.Sink); Assert(false); }
        catch (EventLogFailure e) when (!e.HistoricalFence && e.Token == "EVENT_LOG_UNAVAILABLE") { }
        foreach (var op in queries)
        {
            Assert(Refused(op).LoggingFailure);
            Assert(CheckRefusal(locate, 2) == first && CheckRefusal(status, 2) == second);
            Unchanged();
        }
        Console.WriteLine("WAL settlement Route and Status: PROJECTION_RECOVERY_REQUIRED observed=1+1 " +
            "logging_failure=false original_outstanding=true closed_writer_logging_failure=true+true");
    }

    // One challenge and one invocation. The server writes real framed replies into this
    // stream. ReadAsync supplies the next request only after validating the challenge.
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private sealed class SettlementExchange(MutationCallBinding call, MutationDatabaseProofSigner signer) : MemoryStream
    {
        private readonly MemoryStream requests = new();
        private int frames;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (requests.Position == requests.Length)
            {
                if (frames == 2) return 0;
                MutationDatabaseProof? proof = null;
                if (frames == 1)
                {
                    var challenge = Decode(true, token);
                    Assert(challenge.Retrieved);
                    proof = signer.Sign(MutationPipeProtocol.ReadChallenge(challenge.Data!.Value, call), call);
                    SetLength(0);
                }
                requests.SetLength(0);
                await MutationPipeProtocol.Write(requests, MutationPipeProtocol.EncodeCall(call, null, proof), token);
                requests.Position = 0;
                frames++;
            }
            return await requests.ReadAsync(buffer, token);
        }

        private MutationPipeReply Decode(bool challenge, CancellationToken token)
        {
            using var input = new MemoryStream(ToArray());
            var body = MutationPipeProtocol.Read(input, token).GetAwaiter().GetResult();
            Assert(input.Position == input.Length);
            return MutationPipeProtocol.DecodeReply(body, call, challenge);
        }

        internal MutationPipeReply Result(CancellationToken token)
        {
            Assert(frames == 2 && requests.Position == requests.Length);
            return Decode(false, token);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) requests.Dispose();
            base.Dispose(disposing);
        }
    }
}
#endif
