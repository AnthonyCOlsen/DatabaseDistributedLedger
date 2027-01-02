using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private static (string Root, EventLogDirectory Directory) CustodyRoot()
    {
        string root=LogRoot();var sink=new EventLogDirectory(root,Guid.NewGuid());sink.EnsureRoot();
        return (root,sink);
    }
    private static byte[] CustodyLine(EventLogCustody.Ticket ticket) =>
        EventLogSchema.Encode(new(ticket.Event,"INFO",DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),0,
            ticket.Sequence,ticket.Correlation,EventLogSchema.Capture(ticket.Event,
                new{reason="PROCESS_START"},ticket.Correlation),ticket.Record),
            "LEDGER_SERVICE","v2-control",ticket.Writer,"SERVICE");
    private static byte[] CaptureLine(ref EventLogCustody.Ticket ticket,EventLogCustody custody)
    {
        byte[] bytes=Array.Empty<byte>();
        ticket=custody.Capture(ticket,assigned=>bytes=CustodyLine(assigned));
        return bytes;
    }
    public static void RunNativeEventLogV2(MutationDatabaseTarget? registered = null)
    {
        Check("v2 fork completion producer retains nested ordering and resolves unused override",()=>{
            Guid connection=Guid.NewGuid(),attempt=Guid.NewGuid(),statement=Guid.NewGuid();
            void Send(string name,object details) => NativeEventLog.Receive(JsonSerializer.SerializeToUtf8Bytes(new {
                @event=name,connection_id=connection,statement_id=statement,attempt_id=attempt,
                request_id=(Guid?)null,generation_id=(Guid?)null,details
            },EventLogSchema.Json),IntPtr.Zero,registered);
            Send("COMMIT_STARTED",new{boundary="EXPLICIT_COMMIT"});
            Send("OPERATION_STARTED",new{operation_id=attempt,operation="VALIDATE",budget_ms="1000"});
            Send("OPERATION_FINISHED",new{operation_id=attempt,operation="VALIDATE",result="SUCCESS",
                elapsed_ms="0",limit=new EventLogSchema.Limit("NONE"),error=new EventLogSchema.Error()});
            var detail=new {
                boundary="EXPLICIT_COMMIT",native_primary=101,native_extended=101,service_code=(string?)null,
                cleanup_primary=(int?)null,cleanup_extended=(int?)null,result="SUCCESS",terminal_reason="COMPLETED",
                limit=new EventLogSchema.Limit("NONE"),required_count="0",durable_count="0",acknowledged_count="0",
                last_ack_id=(Guid?)null,last_ack_coverage_first=(int?)null,last_ack_coverage_last=(int?)null,
                last_ack_elapsed_ms=(string?)null,publication_state="NOT_SUBMITTED",
                preparation_confirmed=(bool?)false,acceptance_confirmed=(bool?)false,possible_submission=(bool?)false
            };
            var noAck=JsonSerializer.SerializeToElement(detail,EventLogSchema.Json);
            foreach(bool disjoint in new[] { false, true })
            {
                var call=new EventCallCorrelation(connection,Guid.NewGuid(),statement);
                Guid request=Guid.NewGuid();
                PublicationEventLog.Range[] ranges=disjoint
                    ? [new(1,1,Guid.NewGuid()), new(3,3,Guid.NewGuid())] : [new(2,3,null)];
                var ack=new PublicationEventLog(Guid.NewGuid(),3,ranges);
                var target=new MutationDatabaseTarget("example.DLDB","instance",Guid.NewGuid(),"signer","ledger","genesis");
                NativeCommitEventLog.Bind(call,target,request,3);
                NativeCommitEventLog.Acknowledged(call,target,request,ack,17);
                var finished=NativeCommitEventLog.Finish(noAck,new(ConnectionId:connection,AttemptId:call.Attempt,
                    StatementId:statement),target,out var original);
                var correlation=new EventLogSchema.Correlation(ConnectionId:connection,AttemptId:call.Attempt,RequestId:original);
                var json=EventLogSchema.Capture("COMMIT_FINISHED",finished,correlation);
                Assert(original==request && json.GetProperty("last_ack_id").GetGuid()==ack.AckId &&
                    json.GetProperty("last_ack_elapsed_ms").GetString()=="17" &&
                    json.GetProperty("required_count").GetString()=="3" &&
                    json.GetProperty("durable_count").GetString()=="2" &&
                    json.GetProperty("acknowledged_count").GetString()=="2");
                foreach(string field in new[] { "required_count", "durable_count", "acknowledged_count" })
                {
                    var numericCount=JsonSerializer.SerializeToNode(json)!.AsObject();
                    numericCount[field]=field=="required_count" ? 3 : 2;
                    LogRefuses(()=>EventLogSchema.Capture("COMMIT_FINISHED",numericCount,correlation));
                }
                foreach(string field in new[] { "last_ack_coverage_first", "last_ack_coverage_last" })
                {
                    var value=json.GetProperty(field);
                    Assert(disjoint ? value.ValueKind==JsonValueKind.Null :
                        value.GetInt32()==(field=="last_ack_coverage_first" ? 2 : 3));
                    if(disjoint) continue;
                    var quoted=JsonSerializer.SerializeToNode(json)!.AsObject();
                    quoted[field]=value.GetRawText();
                    LogRefuses(()=>EventLogSchema.Capture("COMMIT_FINISHED",quoted,correlation));
                }
            }
            Send("COMMIT_FINISHED",detail);
            Send("@COMMIT_RETURN",new{native_primary=101,native_extended=101,overridden=false,
                publication_state="NOT_SUBMITTED",possible_submission=(bool?)false,next_action="WAIT_REPAIR"});
            string root=registered is null
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"UDDL","eventlog")
                : Path.Combine(registered.InstanceRoot,"eventlog");
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(l=>JsonDocument.Parse(l).RootElement.Clone())
                .Where(v=>v.GetProperty("attempt_id").ValueKind!=JsonValueKind.Null &&
                    v.GetProperty("attempt_id").GetGuid()==attempt).ToArray();
            Assert(rows.Select(row=>row.GetProperty("event").GetString()).SequenceEqual(
                new[]{"COMMIT_STARTED","OPERATION_STARTED","OPERATION_FINISHED","COMMIT_FINISHED"}));
            Assert(!rows.Any(v=>v.GetProperty("event").GetString()=="COMMIT_RETURN_OVERRIDDEN"));
            var sequences=rows.Select(v=>long.Parse(v.GetProperty("sequence").GetString()!)).ToArray();
            Assert(sequences.SequenceEqual(sequences.Order()) && sequences.Distinct().Count()==4);
            foreach(var path in Directory.GetFiles(Path.Combine(root,"health"),"*.json"))
                Assert(JsonDocument.Parse(File.ReadAllBytes(path)).RootElement.GetProperty("pending_count").GetString()=="0");
            // Same real private producer on a second attempt: select a logging
            // error after a captured SUCCESS, never rewrite that decision.
            attempt=Guid.NewGuid();
            Send("COMMIT_STARTED",new{boundary="EXPLICIT_COMMIT"});
            Send("COMMIT_FINISHED",detail);
            Send("@COMMIT_RETURN",new{native_primary=10,native_extended=10,overridden=true,
                publication_state="NOT_SUBMITTED",possible_submission=(bool?)false,next_action="WAIT_REPAIR"});
            rows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(l=>JsonDocument.Parse(l).RootElement.Clone())
                .Where(v=>v.GetProperty("attempt_id").ValueKind!=JsonValueKind.Null &&
                    v.GetProperty("attempt_id").GetGuid()==attempt).ToArray();
            Assert(rows.Length==3 && rows[1].GetProperty("details").GetProperty("result").GetString()=="SUCCESS" &&
                rows[2].GetProperty("event").GetString()=="COMMIT_RETURN_OVERRIDDEN");
            Assert(rows[2].GetProperty("details").GetProperty("supersedes_record_id").GetGuid()==
                rows[1].GetProperty("record_id").GetGuid());
            Assert(rows[2].GetProperty("details").GetProperty("native_extended").GetInt32()==10);
            // Cleanup lifecycle is separate from COMMIT. A refused native close
            // leaves a live handle and no future destruction debt; accepted v2
            // close keeps that debt until its actual final resource release.
            object CleanupDetails(string action,int? rc)=>new{action,native_primary=rc is {} n?(int?)(n&255):null,
                native_extended=rc,error_role=rc is >0?"CLEANUP":"NONE"};
            Send("CONNECTION_CLEANUP",CleanupDetails("CLOSE_REQUESTED",null));
            Send("CONNECTION_CLEANUP",CleanupDetails("CLOSE_RETURNED",5));
            foreach(var path in Directory.GetFiles(Path.Combine(root,"health"),"*.json"))
                Assert(JsonDocument.Parse(File.ReadAllBytes(path)).RootElement.GetProperty("pending_count").GetString()=="0");
            Send("CONNECTION_CLEANUP",CleanupDetails("CLOSE_V2_REQUESTED",null));
            Send("CONNECTION_CLEANUP",CleanupDetails("CLOSE_V2_RETURNED",0));
            Assert(Directory.GetFiles(Path.Combine(root,"health"),"*.json").Any(path=>
                JsonDocument.Parse(File.ReadAllBytes(path)).RootElement.GetProperty("pending_count").GetString()=="1"));
            Send("CONNECTION_CLEANUP",CleanupDetails("DESTROYED",null));
            var cleanupRows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone())
                .Where(v=>v.GetProperty("event").GetString()=="CONNECTION_CLEANUP").ToArray();
            Assert(cleanupRows.Select(v=>v.GetProperty("details").GetProperty("action").GetString()).SequenceEqual(
                new[]{"CLOSE_REQUESTED","CLOSE_RETURNED","CLOSE_V2_REQUESTED","CLOSE_V2_RETURNED","DESTROYED"}));
            foreach(var path in Directory.GetFiles(Path.Combine(root,"health"),"*.json"))
                Assert(JsonDocument.Parse(File.ReadAllBytes(path)).RootElement.GetProperty("pending_count").GetString()=="0");
            NativeEventLog.Shutdown();
        });
    }
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static void RunEventLogV2()
    {
        if(!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("These custody controls require qualified Linux or Windows persistence.");
        if (OperatingSystem.IsLinux()) RunCapacityWait();
        foreach (string scenario in new[] { "healthy", "closed", "unresolved", "missing receipt" })
        Check("v2 historical writer scan: " + scenario, () => {
            string root = LogRoot();
            Guid oldId;
            using (var old = new EventLogWriter("LEDGER_SERVICE", "v2-control", _ => {}))
            {
                oldId = old.WriterId;
                old.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), root, "SERVICE");
                if (scenario == "closed")
                    old.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), root, "SERVICE");
                if (scenario == "unresolved")
                    old.Prepare("PUBLICATION_DURABLE", new(DatabaseId: Guid.NewGuid()), root, "SERVICE");
            }
            string receipt = Path.Combine(root, "health", oldId.ToString("D") + ".json");
            byte[] before = File.ReadAllBytes(receipt);
            if (scenario == "missing receipt") File.Delete(receipt);
            using var current = new EventLogWriter("LEDGER_SERVICE", "v2-control", _ => {});
            current.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), root, "SERVICE");
            byte[] after = File.ReadAllBytes(receipt);
            using var health = JsonDocument.Parse(after);
            string? actual = health.RootElement.GetProperty("state").GetString();
            if (scenario is "healthy" or "closed")
                Assert(before.SequenceEqual(after) && actual == (scenario == "closed" ? "CLOSED" : "HEALTHY"));
            else
                Assert(actual == "RECOVERING" && health.RootElement.GetProperty("error_code").GetString()
                    == "EVENT_LOG_PERSISTENCE_FAILED");
        });
        foreach(bool unknown in new[]{false,true})
        Check("v2 live captured drain restores only classified target "+(unknown?"with unknown retained":"without unknown"),()=>{
            string root=LogRoot();var now=DateTimeOffset.UtcNow;
            using(var seed=new EventLogDirectory(root,Guid.NewGuid()))seed.Append(LogLine(Guid.NewGuid()),now.ToUnixTimeMilliseconds());
            string metadata=Path.Combine(root,"rotation.v1.json");
            var state=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(metadata))!;
            state["Dates"]![now.UtcDateTime.ToString("yyyy-MM-dd")]=999;
            File.WriteAllText(metadata,state.ToJsonString());
            var c=new EventLogSchema.Correlation(DatabaseId:Guid.NewGuid(),LocationId:Guid.NewGuid());
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{},utc:()=>now);
            EventLogCustody.Ticket? prepared=unknown?writer.Prepare("PUBLICATION_DURABLE",c,root,"SERVICE"):null;
            Guid captured=Guid.Empty;
            try {writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},c,root,"SERVICE");throw new Exception("Expected exhausted sink");}
            catch(EventLogFailure failure){Assert(failure.Token=="EVENT_LOG_EXHAUSTED");captured=failure.CapturedRecord??Guid.Empty;}
            Assert(captured!=Guid.Empty);
            string custody=Path.Combine(root,"custody.v3",writer.WriterId.ToString("D"));
            byte[] exact=File.ReadAllBytes(Path.Combine(custody,captured.ToString("D")+".record"));
            LogRefuses(()=>writer.Check(c,root,"SERVICE")); // No artificial extra date capacity.
            now=now.AddDays(1);
            if(unknown)LogRefuses(()=>writer.Check(c,root,"SERVICE"));
            else writer.Check(c,root,"SERVICE");
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone())
                .Where(row=>row.GetProperty("writer_id").GetGuid()==writer.WriterId).ToArray();
            var drained=rows.Single(row=>row.GetProperty("record_id").GetGuid()==captured);
            Assert(System.Text.Encoding.UTF8.GetBytes(drained.GetRawText()+"\n").SequenceEqual(exact));
            Assert(drained.GetProperty("evidence_origin").GetString()=="OBSERVED");
            if(unknown)
            {
                Assert(!rows.Any(row=>row.GetProperty("event").GetString()=="EVENT_LOG_RESUMED"));
                using var retained=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(custody,"state.v3.json")));
                Assert(retained.RootElement.GetProperty("Prepared").TryGetProperty(prepared!.Record.ToString("D"),out _));
                LogRefuses(()=>writer.Prepare("CONFIG_CHANGED",c,root,"SERVICE"));
                LogRefuses(()=>writer.Emit("COMPONENT_STOPPED",new{reason="CLEAN_SHUTDOWN"},new(),root,"SERVICE"));
            }
            else
            {
                var resumed=rows.Single(row=>row.GetProperty("event").GetString()=="EVENT_LOG_RESUMED");
                Assert(resumed.GetProperty("details").GetProperty("completeness").GetString()=="COMPLETE");
                writer.Emit("COMPONENT_READY",new{ready_scope="HOST"},c,root,"SERVICE");
                using var health=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer.WriterId.ToString("D")+".json")));
                Assert(health.RootElement.GetProperty("state").GetString()=="HEALTHY" &&
                    health.RootElement.GetProperty("pending_count").GetString()=="0");
            }
        });
        Check("v2 concurrent writer preserves capture sequence and elapsed ordering",()=>{
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            var tasks=Enumerable.Range(0,32).Select(_=>Task.Run(()=>writer.Emit("COMPONENT_STARTED",
                new{reason="PROCESS_START"},new(),root,"SERVICE"))).ToArray();
            Task.WhenAll(tasks).GetAwaiter().GetResult();
            var rows=Directory.GetFiles(root,"*.jsonl").Order().SelectMany(LiveLogLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone()).ToArray();
            Assert(rows.Length==32);
            Assert(rows.Select(row=>long.Parse(row.GetProperty("sequence").GetString()!)).SequenceEqual(Enumerable.Range(1,32).Select(n=>(long)n)));
            var clocks=rows.Select(row=>long.Parse(row.GetProperty("elapsed_ms").GetString()!)).ToArray();
            Assert(clocks.SequenceEqual(clocks.Order()));
        });
        Check("v2 projection activation captures outside its monitor and gates readiness",()=>{
            var target=new MutationDatabaseTarget("/unused/projection.DLDB","/unused/instance",
                Guid.NewGuid(),new string('a',64),new string('b',64),new string('c',128));
            var coordinator=new ProjectionReconstruction(target);
            var owner=new ProjectionApplicationContext();
            var sync=typeof(ProjectionReconstruction).GetField("sync",
                System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(coordinator)!;
            bool held=false,pendingObserved=false;
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{},utc:()=>{
                held|=Monitor.IsEntered(sync);
                var observed=coordinator.Observe();
                if(observed.LastProgress is not null){Assert(!observed.Ready);pendingObserved=true;}
                return DateTimeOffset.UtcNow;
            });
            using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new(DatabaseId:target.InstanceId,LocationId:Guid.NewGuid())));
            var attempt=coordinator.Acquire(owner,Guid.NewGuid());
            var progress=new ProjectionStagingWriter.VerifiedProgress(attempt.Generation,Guid.NewGuid(),
                new string('a',128),"synthetic-cut",0,new Dictionary<Guid,string>(),0);
            coordinator.CompleteVerified(attempt,owner,progress.Generation,progress.ImageHash,progress);
            Assert(!held && pendingObserved && coordinator.Observe().Ready);
            using(var admitted=coordinator.Enter())Assert(admitted.Generation==progress.Generation);
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(l=>JsonDocument.Parse(l).RootElement.Clone()).ToArray();
            var completed=rows.Single(v=>v.GetProperty("event").GetString()=="REPLAY_COMPLETED");
            Assert(completed.GetProperty("generation_id").GetGuid()==progress.Generation &&
                completed.GetProperty("details").GetProperty("checkpoint_id").GetGuid()==progress.Checkpoint);
        });
        Check("v2 failed activation observation retains installed facts and refuses fresh admission",()=>{
            var target=new MutationDatabaseTarget("/unused/projection.DLDB","/unused/instance",
                Guid.NewGuid(),new string('a',64),new string('b',64),new string('c',128));
            var coordinator=new ProjectionReconstruction(target);var owner=new ProjectionApplicationContext();
            var attempt=coordinator.Acquire(owner,Guid.NewGuid());
            var progress=new ProjectionStagingWriter.VerifiedProgress(attempt.Generation,Guid.NewGuid(),
                new string('a',128),"synthetic-cut",0,new Dictionary<Guid,string>(),0);
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{},utc:()=>{
                if(coordinator.Observe().LastProgress is not null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
                return DateTimeOffset.UtcNow;
            });
            using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new(DatabaseId:target.InstanceId,LocationId:Guid.NewGuid())));
            LogRefuses(()=>coordinator.CompleteVerified(attempt,owner,progress.Generation,progress.ImageHash,progress));
            Assert(coordinator.Observe().LastProgress==progress && !coordinator.Observe().Ready);
            LogRefuses(()=>coordinator.Enter());
            LogRefuses(()=>coordinator.RestoreAppend(owner,progress,true));
            Assert(!Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Any(l=>JsonDocument.Parse(l).RootElement.GetProperty("event").GetString()=="REPLAY_COMPLETED"));
        });
        Check("v2 generation publication releases its monitor and preserves failure fences",()=>{
            var gate=new ProjectionGenerationGate();Guid generation=Guid.NewGuid();
            string oldHash=new string('a',128),newHash=new string('b',128);
            gate.RestoreCheckpoint(generation,oldHash);
            var monitor=typeof(ProjectionGenerationGate).GetField("gate",
                System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(gate)!;
            gate.Advance(generation,oldHash,()=>{
                Assert(!Monitor.IsEntered(monitor));
                Throws("REPLAY_IN_PROGRESS",()=>gate.Enter());
                Throws("REPLAY_IN_PROGRESS",()=>gate.StartRebuild());
                Throws("REPLAY_IN_PROGRESS",()=>gate.RestoreCheckpoint(generation,oldHash));
                return newHash;
            });
            using(var admitted=gate.Enter())Assert(admitted.ImageHash==newHash);
            bool failed=false;
            try{gate.Advance(generation,newHash,()=>throw new IOException("synthetic install failure"));}
            catch(IOException){failed=true;}
            Assert(failed);
            Throws("REPLAY_IN_PROGRESS",()=>gate.Enter());
            Throws("REPLAY_REOPEN_REQUIRED",()=>gate.Enter(generation));
            var recovery=gate.StartRebuild();
            gate.Activate(recovery,recovery.Generation,oldHash);
            using(var admitted=gate.Enter())Assert(admitted.Generation==recovery.Generation);
        });
        Check("v2 checkpoint reserves before install and publishes evidence before readiness",()=>{
            var target=new MutationDatabaseTarget("/unused/projection.DLDB","/unused/instance",
                Guid.NewGuid(),new string('a',64),new string('b',64),new string('c',128));
            var coordinator=new ProjectionReconstruction(target);var owner=new ProjectionApplicationContext();
#if UDDL_WAL_TARGET_READER
            // Exercise the registered checkpoint path with two independently verified cuts.
            var generation = Guid.NewGuid();
            var replay = Guid.NewGuid();
            ProjectionStagingWriter.VerifiedProgress Cut(byte schema)
            {
                var checkpoint = Guid.NewGuid();
                var header = new byte[4096];
                "UDDL database 1\0"u8.CopyTo(header);
                header[18] = header[19] = 2;
                header[43] = schema;
                var map = ProjectionIdentityMap.Encode(target, generation, schema, []);
                var progress = StrictJson.Write(new { format = "UDDL-PROJECTION-PROGRESS", version = 1,
                    target = MutationCallBinding.TargetDigest(target), generation, checkpoint,
                    history_sha256 = new string('1', 64), cutoff_utc_ms = "0", applied = Array.Empty<object>(),
                    pending_by_age = 0, omissions = Array.Empty<object>() });
                var evidence = new ProjectionInstallEvidence(replay, generation, checkpoint,
                    Binary.Sha512(header), Binary.Sha512(map), Binary.Sha512(progress)) { WalCommit = true };
                return ProjectionStagingWriter.RegisteredWalSnapshot.Verify(target, evidence, header, map, progress);
            }
            var prior = Cut(7);
            var successor = Cut(8);
#else
            var prior=new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(),Guid.NewGuid(),
                new string('a',128),"synthetic-cut",0,new Dictionary<Guid,string>(),0);
            var successor=prior with {Checkpoint=Guid.NewGuid(),ImageHash=new string('b',128)};
#endif
            coordinator.RestoreVerified(owner,prior);
            string root=LogRoot();bool installed=false;
            using(var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{}))
            using(var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new(DatabaseId:target.InstanceId,LocationId:Guid.NewGuid()))))
            {
                var result=coordinator.AdvanceVerified(owner,prior,()=>{
                    Assert(!coordinator.Observe().Ready);
                    Throws("REPLAY_IN_PROGRESS",()=>coordinator.Enter());
                    installed=true;return successor;
                });
                Assert(installed && result==successor && coordinator.Observe().Ready);
                var line=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines).Single();
                Assert(JsonDocument.Parse(line).RootElement.GetProperty("event").GetString()=="PROJECTION_CHECKPOINT_COMMITTED");
            }
            string blocked=LogRoot();File.WriteAllText(blocked,"preserve");installed=false;
            using var failedWriter=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            using var failedScope=EventDiagnostics.Enter(new(failedWriter,blocked,"SERVICE",new(DatabaseId:target.InstanceId,LocationId:Guid.NewGuid())));
            LogRefuses(()=>coordinator.AdvanceVerified(owner,successor,()=>{installed=true;return prior;}));
            Assert(!installed && coordinator.Observe().LastProgress==successor && !coordinator.Observe().Ready);
        });
        Check("v2 real operation wrapper sequences nested completion at capture",()=>{
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            var context=new EventDiagnosticContext(writer,root,"SERVICE",new());
            using(var scope=EventDiagnostics.Enter(context))
            using(var parent=EventOperation.Service("PUBLICATION_CALL"))
            {
                using(var child=EventOperation.Service("VALIDATE"))child!.Finish(true);
                parent!.Finish(true);
            }
            context.RequireHealthy();
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(l=>JsonDocument.Parse(l).RootElement.Clone()).ToArray();
            Assert(rows.Length==4);
            for(int i=0;i<4;i++)Assert(rows[i].GetProperty("sequence").GetString()==(i+1).ToString());
            Assert(rows[0].GetProperty("event").GetString()=="OPERATION_STARTED" &&
                rows[1].GetProperty("event").GetString()=="OPERATION_STARTED" &&
                rows[2].GetProperty("event").GetString()=="OPERATION_FINISHED" &&
                rows[3].GetProperty("event").GetString()=="OPERATION_FINISHED");
            Assert(rows[0].GetProperty("details").GetProperty("operation_id").GetGuid()==
                rows[3].GetProperty("details").GetProperty("operation_id").GetGuid());
            Assert(rows[1].GetProperty("details").GetProperty("operation_id").GetGuid()==
                rows[2].GetProperty("details").GetProperty("operation_id").GetGuid());
            using var health=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer.WriterId+".json")));
            Assert(health.RootElement.GetProperty("pending_count").GetString()=="0");
        });
        Check("v2 operation wrapper refuses before body when custody is unavailable",()=>{
            string root=LogRoot();File.WriteAllText(root,"preserve");
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new()));
            bool entered=false;
            LogRefuses(()=>{using var operation=EventOperation.Service("PUBLICATION_CALL");entered=true;});
            Assert(!entered && File.ReadAllText(root)=="preserve");
        });
        Check("v2 prepared COMMIT binds its original request once before capture",()=>{
            var (root,sink)=CustodyRoot();Guid writer=Guid.NewGuid(),request=Guid.NewGuid();
            using(sink)
            {
                using(var custody=new EventLogCustody(root,writer))
                {
                    var ticket=custody.Reserve("COMMIT_FINISHED",new(AttemptId:Guid.NewGuid()));
                    var bound=custody.BindRequest(ticket,request);
                    Assert(bound.Record==ticket.Record && bound.Sequence==0 && custody.Allocated==0);
                    Assert(custody.BindRequest(bound,request)==bound);
                    LogRefuses(()=>custody.BindRequest(bound,Guid.NewGuid()));
                }
                using var reopened=new EventLogCustody(root,writer,recover:true);
                Assert(reopened.Pending().Single().Correlation.RequestId==request);
                Assert(!reopened.IsCaptured(reopened.Pending().Single()));
            }
        });
        Check("v2 uncertain payload capture cannot reuse its fresh public sequence",()=>{
            var (root,sink)=CustodyRoot();Guid writer=Guid.NewGuid();bool cut=false;
            EventLogCustody.Ticket first,second;
            using(sink)
            {
                var files=new DurableFiles(point=>{
                    if(cut && point.StartsWith("after-publish:",StringComparison.Ordinal) &&
                        point.EndsWith(".record",StringComparison.Ordinal))throw new IOException("test cut");
                });
                using(var custody=new EventLogCustody(root,writer,durable:files))
                {
                    first=custody.Reserve("COMPONENT_STARTED",new());
                    second=custody.Reserve("COMPONENT_STARTED",new());
                    cut=true;
                    bool interrupted=false;
                    try{custody.Capture(first,CustodyLine);}catch(IOException){interrupted=true;}
                    Assert(interrupted);
                    LogRefuses(()=>custody.Capture(second,CustodyLine));
                }
                using var reopened=new EventLogCustody(root,writer,recover:true);
                first=reopened.ReconcileCapturedPayload(first);
                Assert(first.Sequence==1 && reopened.IsCaptured(first));
                Assert(reopened.Pending().Single(t=>t.Record==second.Record).Sequence==0);
            }
        });
        Check("v2 canceled or expired shorter logging limits cannot begin an effect",()=>{
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            using var canceled=new CancellationTokenSource();canceled.Cancel();
            bool effect=false;
            LogRefuses(()=>{
                writer.Prepare("OPERATION_FINISHED",new(),root,"SERVICE",cancellation:canceled.Token);
                effect=true;
            });
            LogRefuses(()=>{
                writer.Prepare("OPERATION_FINISHED",new(),root,"SERVICE",
                    deadline:System.Diagnostics.Stopwatch.GetTimestamp()-1);
                effect=true;
            });
            Assert(!effect && !Directory.Exists(root));
        });
        Check("v2 private error receipt preserves native refusal with secondary logging marker",()=>{
            using var identity=new SigningIdentity(Guid.NewGuid(),System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var target=new MutationDatabaseTarget(Path.Combine(Repository(),"local","logging.DLDB"),
                Path.Combine(Repository(),"local","logging"),identity.InstanceId,Binary.Hex(identity.PublicKey),
                new string('a',64),new string('b',128));
            var call=MutationCallBinding.Create(target,MutationCallOperation.Status,Guid.NewGuid());
            var bytes=JsonSerializer.SerializeToUtf8Bytes(new {
                version=1,request_id=call.Request,operation=(int)call.Operation,
                binding=MutationPipeProtocol.ReplyBinding(new(false,call.Target,call.Operation,call.Request,-1,null,null)),
                ok=false,data=(object?)null,diagnostic=new{logging_failure=true},
                error=new{code="AUTHORITY_UNRESOLVED",possible_submission=false,
                    next=MutationPipeProtocol.DiagnosticNext(call.Operation)}
            });
            var reply=MutationPipeProtocol.DecodeReply(bytes,call,false);
            Assert(!reply.Retrieved && reply.LoggingFailure && reply.Code=="AUTHORITY_UNRESOLVED" && !reply.PossibleSubmission);
        });
        Check("v2 public completion cannot hide a captured routed logging failure",()=>{
            string root=Path.Combine(Path.GetDirectoryName(LogRoot())!,"instance");
            var target=new MutationDatabaseTarget(root+".DLDB",root,
                Guid.NewGuid(),new string('a',64),new string('b',64),new string('c',128));
            var call=MutationCallBinding.Create(target,MutationCallOperation.Status,Guid.NewGuid());
            using var output=new StringWriter();using var error=new StringWriter();
            bool observed=false;
            var files=new DurableFiles(point=>{
                if(!observed && point.StartsWith("before-write:",StringComparison.Ordinal))
                {
                    observed=true;
                    // Existing dependency seam supplies a routed outage while
                    // the local operation continues to its original completion.
                    EventLogBoundary.Observe(call,new(false,call.Request,call.Operation,true,
                        "EVENT_LOG_PERSISTENCE_FAILED",null){LoggingFailure=true});
                }
            });
            int rc=Management.Run(["--instance-root",root,"instance","init"],output,error,files);
            Assert(observed && File.Exists(Path.Combine(root,"instance.identity.json")));
            using var response=JsonDocument.Parse(output.ToString());
            var failure=response.RootElement.GetProperty("error");
            Assert(rc==6 && !response.RootElement.GetProperty("ok").GetBoolean() &&
                failure.GetProperty("code").GetString()=="EVENT_LOG_PERSISTENCE_FAILED");
            var details=failure.GetProperty("details");
            Assert(details.GetProperty("schema_version").GetInt32()==3 &&
                details.GetProperty("publication_state").GetString()=="UNKNOWN" &&
                details.GetProperty("possible_effect").ValueKind==JsonValueKind.Null);
        });
        Check("v2 public entry preserves earlier API details and exposes secondary logging failure",()=>{
            string root=Path.Combine(Path.GetDirectoryName(LogRoot())!,"instance");
            using var identity=new SigningIdentity(Guid.NewGuid(),System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var target=new MutationDatabaseTarget(Path.Combine(Repository(),"local","logging-secondary.DLDB"),
                Path.Combine(Repository(),"local","logging-secondary"),identity.InstanceId,Binary.Hex(identity.PublicKey),
                new string('a',64),new string('b',128));
            var call=MutationCallBinding.Create(target,MutationCallOperation.Status,Guid.NewGuid());
            using var output=new StringWriter();using var error=new StringWriter();
            var files=new DurableFiles(point=>{
                if(point.StartsWith("before-write:",StringComparison.Ordinal))
                {
                    EventLogBoundary.Observe(call,new(false,call.Request,call.Operation,false,"AUTHORITY_UNRESOLVED",null)
                        {LoggingFailure=true});
                    throw new LedgerException("AUTHORITY_UNRESOLVED",4,"Original refusal.",new{reason="PRESERVE"});
                }
            });
            int rc=Management.Run(["--instance-root",root,"instance","init"],output,error,files);
            using var doc=JsonDocument.Parse(output.ToString());
            var failure=doc.RootElement.GetProperty("error");
            Assert(rc==4 && failure.GetProperty("code").GetString()=="AUTHORITY_UNRESOLVED" &&
                failure.GetProperty("message").GetString()!.Contains("EVENT_LOG_PERSISTENCE_FAILED",StringComparison.Ordinal) &&
                failure.GetProperty("details").GetProperty("reason").GetString()=="PRESERVE");
        });
        Check("v2 reserve/restart never manufactures a completed observation",()=>{
            var (root,sink)=CustodyRoot();using(sink)
            {
                Guid writer=Guid.NewGuid();
                using(var custody=new EventLogCustody(root,writer))
                    _=custody.Reserve("COMPONENT_STARTED",new());
                using(var recovery=new EventLogCustody(root,writer,recover:true))
                {
                    var pending=recovery.Pending().Single();
                    Assert(!recovery.IsCaptured(pending));
                    recovery.PublishHealth(root,"RECOVERING",unknown:true);
                    Assert(!Directory.GetFiles(root,"*.jsonl").Any());
                    var h=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer+".json"))).RootElement;
                    Assert(h.GetProperty("captured_through").GetString()=="0" &&
                        h.GetProperty("readable_through").GetString()=="0" &&
                        h.GetProperty("pending_count").ValueKind==JsonValueKind.Null);
                }
            }
        });
        Check("v2 capture survives restart with original IDs bytes and clocks",()=>{
            var (root,sink)=CustodyRoot();using(sink)
            {
                Guid writer=Guid.NewGuid();EventLogCustody.Ticket ticket;byte[] expected;
                using(var custody=new EventLogCustody(root,writer))
                {
                    ticket=custody.Reserve("COMPONENT_STARTED",new());
                    expected=CaptureLine(ref ticket,custody);
                }
                using(var recovery=new EventLogCustody(root,writer,recover:true))
                {
                    Assert(recovery.IsCaptured(ticket)&&recovery.Read(ticket).SequenceEqual(expected));
                    sink.Append(expected,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                    recovery.MarkReadable(ticket,sink.CurrentSegment);recovery.PublishHealth(root,"RECOVERING");recovery.RetireReadable();
                }
                using(var reopened=new EventLogCustody(root,writer,recover:true))
                    Assert(reopened.Pending().Count==0 && reopened.Allocated==1);
                Assert(LiveLogBytes(Directory.GetFiles(root,"*.jsonl").Single()).SequenceEqual(expected));
            }
        });
        Check("v2 captured bytes cannot be replaced by a contradictory outcome",()=>{
            var (root,sink)=CustodyRoot();using(sink)using(var custody=new EventLogCustody(root,Guid.NewGuid()))
            {
                var ticket=custody.Reserve("COMPONENT_STARTED",new());
                byte[] line=CaptureLine(ref ticket,custody);
                var changed=System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8.GetString(line)
                    .Replace("PROCESS_START","MODULE_INITIALIZED"));
                LogRefuses(()=>custody.Capture(ticket,changed));
                Assert(custody.Read(ticket).SequenceEqual(line));
            }
        });
        Check("v2 payload publication cut reconciles without inventing a new record",()=>{
            var (root,sink)=CustodyRoot();using(sink)
            {
                Guid writer=Guid.NewGuid();EventLogCustody.Ticket ticket;byte[] expected;bool cut=false;
                var files=new DurableFiles(point=>{
                    if(cut && point=="before-write:state.v3.json")throw new IOException("test cut");
                });
                using(var custody=new EventLogCustody(root,writer,durable:files))
                {
                    ticket=custody.Reserve("COMPONENT_STARTED",new());expected=Array.Empty<byte>();
                    cut=true;
                    bool failed=false;try{custody.Capture(ticket,assigned=>expected=CustodyLine(assigned));}catch(IOException){failed=true;}
                    Assert(failed);
                }
                using(var recovery=new EventLogCustody(root,writer,recover:true))
                {
                    Assert(!recovery.IsCaptured(ticket));
                    ticket=recovery.ReconcileCapturedPayload(ticket);
                    Assert(recovery.IsCaptured(ticket)&&recovery.Read(ticket).SequenceEqual(expected));
                }
            }
        });
        Check("v2 pending corruption fails closed and leaves evidence",()=>{
            var (root,sink)=CustodyRoot();using(sink)using(var custody=new EventLogCustody(root,Guid.NewGuid()))
            {
                var ticket=custody.Reserve("COMPONENT_STARTED",new());var line=CaptureLine(ref ticket,custody);
                string path=Path.Combine(root,"custody.v3",ticket.Writer.ToString("D"),ticket.Record.ToString("D")+".record");
                var bad=line.ToArray();bad[bad.Length/2]^=1;File.WriteAllBytes(path,bad);
                bool failed=false;try{custody.Read(ticket);}catch(Exception e)when(e is IOException or InvalidDataException or LedgerException or JsonException){failed=true;}
                Assert(failed && File.ReadAllBytes(path).SequenceEqual(bad));
            }
        });
        foreach(string cutPoint in new[]{"before-eventlog-retire-payload","after-eventlog-retire-payload"})
            Check("v2 restart resumes readable custody retirement at "+cutPoint,()=>{
                string root=LogRoot();Guid old=Guid.NewGuid();EventLogCustody.Ticket ticket;
                byte[] expected;bool cut=false;
                using(var sink=new EventLogDirectory(root,old))
                {
                    sink.EnsureRoot();
                    using var custody=new EventLogCustody(root,old,durable:new DurableFiles(point=>{
                        if(cut && point==cutPoint)throw new IOException("synthetic retirement cut");
                    }));
                    ticket=custody.Reserve("COMPONENT_STARTED",new());
                    expected=CaptureLine(ref ticket,custody);
                    sink.BindCustody(root);
                    sink.Append(expected,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                    custody.MarkReadable(ticket,sink.CurrentSegment);
                    custody.PublishHealth(root,"HEALTHY");
                    cut=true;bool interrupted=false;
                    try{custody.RetireReadable();}catch(IOException){interrupted=true;}
                    Assert(interrupted && custody.Pending().Count==1);
                }
                using(var restarted=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{}))
                    restarted.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
                var copies=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                    .Where(line=>JsonDocument.Parse(line).RootElement.GetProperty("record_id").GetGuid()==ticket.Record).ToArray();
                Assert(copies.Length==1 && copies[0]==System.Text.Encoding.UTF8.GetString(expected).TrimEnd('\n'));
                using var reconciled=new EventLogCustody(root,old,recover:true);
                Assert(reconciled.Pending().Count==0 && reconciled.Allocated==1);
                string payload=Path.Combine(root,"custody.v3",old.ToString("D"),ticket.Record.ToString("D")+".record");
                Assert(!Paths.ExistsOrRefuse(payload));
                using var receipt=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",old.ToString("D")+".json")));
                Assert(receipt.RootElement.GetProperty("readable_through").GetString()=="1" &&
                    receipt.RootElement.GetProperty("state").GetString()=="RECOVERING");
            });
        Check("v2 readable custody corruption is preserved rather than retired",()=>{
            string root=LogRoot();Guid old=Guid.NewGuid();
            using var sink=new EventLogDirectory(root,old);sink.EnsureRoot();
            using var custody=new EventLogCustody(root,old);
            var ticket=custody.Reserve("COMPONENT_STARTED",new());var expected=CaptureLine(ref ticket,custody);
            sink.BindCustody(root);sink.Append(expected,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            custody.MarkReadable(ticket,sink.CurrentSegment);custody.PublishHealth(root,"HEALTHY");
            string payload=Path.Combine(root,"custody.v3",old.ToString("D"),ticket.Record.ToString("D")+".record");
            var bad=expected.ToArray();bad[bad.Length/2]^=1;File.WriteAllBytes(payload,bad);
            bool refused=false;
            try{custody.RetireReadable();}
            catch(Exception e)when(e is IOException or InvalidDataException or LedgerException or JsonException){refused=true;}
            Assert(refused && File.ReadAllBytes(payload).SequenceEqual(bad) && custody.Pending().Count==1);
            Assert(LiveLogBytes(sink.CurrentSegment!).SequenceEqual(expected));
        });
        Check("ordinary return is a readable record and health boundary",()=>{
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{});
            Guid record=writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
            var row=JsonDocument.Parse(LiveLogBytes(Directory.GetFiles(root,"*.jsonl").Single())).RootElement;
            EventLogSchema.ValidateEncoded(row);
            Assert(row.GetProperty("record_id").GetGuid()==record && row.GetProperty("schema_version").GetInt32()==EventLogSchema.CurrentVersion);
            var health=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer.WriterId+".json"))).RootElement;
            Assert(health.GetProperty("state").GetString()=="HEALTHY" &&
                health.GetProperty("captured_through").GetString()=="1" &&
                health.GetProperty("readable_through").GetString()=="1" &&
                health.GetProperty("pending_count").GetString()=="0");
        });
        Check("v2 more than memory queue capacity loses no successful obligations",()=>{
            string root=LogRoot();var ids=new HashSet<Guid>();
            using(var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{}))
                for(int i=0;i<300;i++)Assert(ids.Add(writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE")));
            var lines=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines).ToArray();
            Assert(lines.Length==300);
            var seen=lines.Select(l=>JsonDocument.Parse(l).RootElement.GetProperty("record_id").GetGuid()).ToHashSet();
            Assert(ids.SetEquals(seen));
        });
        Check("v2 unavailable sink refuses before a dependent effect",()=>{
            string root=LogRoot();File.WriteAllText(root,"preserve");
            bool effect=false,failed=false;var notices=new System.Collections.Concurrent.ConcurrentQueue<string>();
            using(var writer=new EventLogWriter("LEDGER_SERVICE","v2-control",notices.Enqueue))
                try{writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");effect=true;}
                catch(EventLogFailure){failed=true;}
            Assert(failed&&!effect&&File.ReadAllText(root)=="preserve" &&
                notices.Contains("EVENT_LOG_PERSISTENCE_FAILED"));
        });
        Check("v2 recovered captured record remains byte-identical after delivery restart",()=>{
            var (root,sink)=CustodyRoot();Guid old=Guid.NewGuid();byte[] expected;
            using(sink)using(var custody=new EventLogCustody(root,old))
            {
                var ticket=custody.Reserve("COMPONENT_STARTED",new());expected=CaptureLine(ref ticket,custody);
                sink.Append(expected,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                // Crash cut: no readable/retirement state committed.
            }
            using(var next=new EventLogWriter("LEDGER_SERVICE","v2-control",_=>{}))
            {
                next.Check(new(),root,"SERVICE");
                next.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
            }
            var currentRows=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone())
                .Where(row=>row.GetProperty("writer_id").GetGuid()!=old).ToArray();
            Assert(currentRows.Count(row=>row.GetProperty("event").GetString()=="EVENT_LOG_RESUMED")==1);
            string oldText=System.Text.Encoding.UTF8.GetString(expected).TrimEnd('\n');
            var copies=Directory.GetFiles(root,"*.jsonl").SelectMany(LiveLogLines)
                .Where(l=>JsonDocument.Parse(l).RootElement.GetProperty("writer_id").GetGuid()==old).ToArray();
            Assert(copies.Length==2 && copies.All(l=>l==oldText));
        });

        Check("v2 private parent reservation does not sequence or block nested capture",()=>{
            var (root,sink)=CustodyRoot();using(sink)using(var custody=new EventLogCustody(root,Guid.NewGuid()))
            {
                var parent=custody.Reserve("COMPONENT_STARTED",new());
                var child=custody.Reserve("COMPONENT_STARTED",new());
                Guid parentId=parent.Record;
                Assert(parent.Sequence==0 && child.Sequence==0 && custody.Allocated==0);
                var childBytes=CaptureLine(ref child,custody);
                Assert(child.Sequence==1 && parent.Sequence==0);
                sink.Append(childBytes,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                custody.MarkReadable(child,sink.CurrentSegment);custody.PublishHealth(root,"HEALTHY");
                using(var health=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",custody.Writer+".json"))))
                {
                    var value=health.RootElement;
                    Assert(value.GetProperty("state").GetString()=="HEALTHY" &&
                        value.GetProperty("captured_through").GetString()=="1" &&
                        value.GetProperty("readable_through").GetString()=="1" &&
                        value.GetProperty("pending_count").GetString()=="1");
                }
                LogRefuses(()=>custody.PublishHealth(root,"CLOSED"));
                var parentBytes=CaptureLine(ref parent,custody);
                Assert(parent.Record==parentId && parent.Sequence==2);
                sink.Append(parentBytes,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                custody.MarkReadable(parent,sink.CurrentSegment);custody.PublishHealth(root,"CLOSED");custody.RetireReadable();
                Assert(custody.Pending().Count==0);
                var rows=LiveLogLines(sink.CurrentSegment!).Select(x=>JsonDocument.Parse(x).RootElement.Clone()).ToArray();
                Assert(rows.Select(x=>x.GetProperty("sequence").GetString()).SequenceEqual(new[]{"1","2"}) &&
                    rows[1].GetProperty("record_id").GetGuid()==parentId);
            }
        });
        Check("v2 capture binds every retained correlation to the original obligation",()=>{
            var (root,sink)=CustodyRoot();using(sink)using(var custody=new EventLogCustody(root,Guid.NewGuid()))
            {
                var ticket=custody.Reserve("COMPONENT_STARTED",new(DatabaseId:Guid.NewGuid(),RequestId:Guid.NewGuid()));
                var altered=ticket with {Correlation=ticket.Correlation with {RequestId=Guid.NewGuid()}};
                LogRefuses(()=>custody.Capture(ticket,assigned=>CustodyLine(assigned with {Correlation=altered.Correlation})));
                Assert(!custody.IsCaptured(ticket));
                ticket=custody.Capture(ticket,CustodyLine);Assert(custody.IsCaptured(ticket));
            }
        });
        Check("v2 retention revision precedes deletion and cut reconciliation preserves identity",()=>{
            var (root,sink)=CustodyRoot();Guid writer=Guid.NewGuid();string segment;
            using(sink)using(var custody=new EventLogCustody(root,writer))
            {
                var ticket=custody.Reserve("COMPONENT_STARTED",new());
                byte[] bytes=CaptureLine(ref ticket,custody);
                sink.Append(bytes,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                segment=sink.CurrentSegment!;
                custody.MarkReadable(ticket,segment);custody.PublishHealth(root,"HEALTHY");custody.RetireReadable();
            }
            Assert(EventLogCustody.BeforePrune(root,writer,segment,1));
            using(var before=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer+".json"))))
                Assert(before.RootElement.GetProperty("retention_revision").GetString()=="1" && File.Exists(segment));
            // Metadata control, not a power-cut or filesystem qualification claim.
            File.Delete(segment);
            using(var recovery=new EventLogCustody(root,writer,recover:true))
                recovery.ReconcilePruning();
            using var after=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer+".json")));
            Assert(after.RootElement.GetProperty("writer_id").GetGuid()==writer &&
                after.RootElement.GetProperty("retention_revision").GetString()=="1" &&
                after.RootElement.GetProperty("oldest_retained_sequence").ValueKind==JsonValueKind.Null &&
                after.RootElement.GetProperty("readable_through").GetString()=="1");
        });
        Check("v2 recovered unknown clocks remain null without changing original identity",()=>{
            var c=new EventLogSchema.Correlation();
            var d=EventLogSchema.Capture("COMPONENT_STARTED",new{reason="PROCESS_START"},c);
            Guid record=Guid.NewGuid(),writer=Guid.NewGuid();
            byte[] bytes=EventLogSchema.Encode(new("COMPONENT_STARTED","INFO",null,null,1,c,d,record,"RECOVERED"),
                "LEDGER_SERVICE","v2-control",writer,"SERVICE");
            using var doc=JsonDocument.Parse(bytes);
            EventLogSchema.ValidateEncoded(doc.RootElement);
            Assert(doc.RootElement.GetProperty("record_id").GetGuid()==record &&
                doc.RootElement.GetProperty("writer_id").GetGuid()==writer &&
                doc.RootElement.GetProperty("timestamp_utc_ms").ValueKind==JsonValueKind.Null &&
                doc.RootElement.GetProperty("elapsed_ms").ValueKind==JsonValueKind.Null);
            LogRefuses(()=>EventLogSchema.Encode(new("COMPONENT_STARTED","INFO",null,null,1,c,d,record),
                "LEDGER_SERVICE","v2-control",writer,"SERVICE"));
        });

        Check("v2 public management entry maps primary logging failure to exact schema three",()=>{
            string root=Path.Combine(Path.GetDirectoryName(LogRoot())!,"instance");
            using var output=new StringWriter();using var error=new StringWriter();
            var files=new DurableFiles(point=>{
                if(point.StartsWith("before-write:",StringComparison.Ordinal))
                    throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
            });
            int rc=Management.Run(["--instance-root",root,"instance","init"],output,error,files);
            using var doc=JsonDocument.Parse(output.ToString());
            var envelope=doc.RootElement;var failure=envelope.GetProperty("error");
            Assert(rc==6 && !envelope.GetProperty("ok").GetBoolean() &&
                envelope.GetProperty("data").ValueKind==JsonValueKind.Null &&
                failure.GetProperty("code").GetString()=="EVENT_LOG_PERSISTENCE_FAILED");
            var details=failure.GetProperty("details");
            StrictJson.Fields(details,"schema_version","operation","correlation_id","target","request_id",
                "publication_state","possible_effect","next_action","logging_state");
            Assert(details.GetProperty("schema_version").GetInt32()==3 &&
                details.GetProperty("operation").GetString()=="instance.init" &&
                details.GetProperty("target").ValueKind==JsonValueKind.Null &&
                details.GetProperty("publication_state").GetString()=="UNKNOWN" &&
                details.GetProperty("possible_effect").ValueKind==JsonValueKind.Null &&
                details.GetProperty("next_action").GetString()=="WAIT_REPAIR" &&
                details.GetProperty("logging_state").GetString()=="UNAVAILABLE");
            Assert(!output.ToString().Contains(root,StringComparison.Ordinal));
        });
    }
}
