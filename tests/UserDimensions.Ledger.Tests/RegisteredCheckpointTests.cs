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
    }
}
#endif
