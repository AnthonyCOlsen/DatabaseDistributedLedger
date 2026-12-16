using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Open only for reading. A Windows reader must grant sharing to the
    // existing writer or the OS will reject the read before testing visibility.
    private static byte[] LiveLogBytes(string path)
    {
        using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
        byte[] bytes=new byte[stream.Length];
        stream.ReadExactly(bytes);
        if(bytes.Length==0 || bytes[^1]!=10)throw new InvalidDataException("missing LF");
        return bytes;
    }
    private static string[] LiveLogLines(string path) =>
        new System.Text.UTF8Encoding(false,true).GetString(LiveLogBytes(path))[..^1].Split('\n');
    private static string LogRoot()
    {
        string parent=Path.Combine(Repository(),"local","eventlog-"+Guid.NewGuid().ToString("N"));
        // Only this new synthetic root is owned by the test. Use the same
        // private creation path as service setup on inherited Windows volumes.
        if(OperatingSystem.IsWindows())MutationServiceStorage.CreatePrivateRoot(parent,new DurableFiles());
        else new DurableFiles().Directory(parent);
        return Path.Combine(parent,"eventlog");
    }
    private static byte[] LogLine(Guid writer,long sequence=1,string name="COMPONENT_STARTED")
    {
        var details=EventLogSchema.Capture(name,new { reason="PROCESS_START" },new());
        return EventLogSchema.Encode(new(name,"INFO",0,0,sequence,new(),details,Guid.NewGuid()),"LEDGER_SERVICE","test",writer,"SERVICE");
    }
    private static void LogRefuses(Action action)
    {
        try{action();}catch(Exception e)when(e is InvalidDataException or EventLogFailure){return;}
        throw new Exception("Expected diagnostic refusal");
    }
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void CheckConfigurationAttempt()
    {
        Check("configuration diagnostics retain one attempt through completion or refusal", () => {
            // Only a disposable diagnostic sink; no host, database, or configuration change.
            string host = Path.Combine(Path.GetDirectoryName(LogRoot())!,"fresh-host");
            if(Directory.Exists(host))throw new InvalidDataException();
            MutationServiceStorage.CreatePrivateRoot(host,new DurableFiles());
            string sink = Path.Combine(host,"eventlog");
            string registryPath = Path.Combine(host, "registry.json");
            string db = Path.Combine(Path.GetDirectoryName(host)!, "synthetic.DLDB");
            var target = new MutationDatabaseTarget(db, Path.ChangeExtension(db, null), Guid.NewGuid(),
                new string('a',64), new string('b',64), new string('c',128));
            var registry = new MutationRegistry(Guid.NewGuid(), MutationServiceStorage.ServicePrincipal(), []);
            ServiceEventLog.Provision(registry, registryPath, s => throw new Exception(s));
            using var log = ServiceEventLog.Read(registry, registryPath, s => throw new Exception(s), start:false);
            var binding = MutationCallBinding.Create(target, MutationCallOperation.Configure, Guid.NewGuid(),
                configuration:new("projection_delay_seconds",0));
            var accepted = log.For(binding);
            var rejected = log.For(binding);
            Assert(accepted.Correlation.AttemptId is Guid id && id != Guid.Empty &&
                rejected.Correlation.AttemptId is Guid other && other != Guid.Empty && id != other,
                "Separate authenticated config operations need distinct nonempty attempts");
            var inherited = new EventCallCorrelation(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
            Assert(log.For(binding with { Diagnostic=inherited }).Correlation.AttemptId == inherited.Attempt);
            var read = MutationCallBinding.Create(target, MutationCallOperation.ReadConfiguration, Guid.NewGuid());
            Assert(log.For(read).Correlation.AttemptId is null && log.ForTarget(target).Correlation.AttemptId is null);

            foreach (var context in new[] { accepted, rejected })
            {
                using var scope = EventDiagnostics.Enter(context);
                EventDiagnostics.Emit("CONFIG_CHANGE_REQUESTED", new { setting="projection_delay_seconds" });
                if (context == accepted)
                {
                    var changed = EventDiagnostics.Prepare("CONFIG_CHANGED")!;
                    Task.Run(() => changed.Complete(new { setting="projection_delay_seconds", old_value="60", new_value="0" }))
                        .GetAwaiter().GetResult();
                }
                else
                    Task.Run(() => EventDiagnostics.Emit("CONFIG_CHANGE_REJECTED", new {
                        setting="projection_delay_seconds", error=new EventLogSchema.Error("INVALID_ARGUMENT")
                    })).GetAwaiter().GetResult();
                EventDiagnostics.RequireHealthy();
            }
            var rows = Directory.GetFiles(sink,"*.jsonl").SelectMany(LiveLogLines)
                .Select(line => JsonDocument.Parse(line).RootElement.Clone())
                .OrderBy(row => long.Parse(row.GetProperty("sequence").GetString()!)).ToArray();
            Assert(rows.Select(row => row.GetProperty("event").GetString()).SequenceEqual(new[] {
                "CONFIG_CHANGE_REQUESTED","CONFIG_CHANGED","CONFIG_CHANGE_REQUESTED","CONFIG_CHANGE_REJECTED"
            }));
            for (int i=0; i<rows.Length; i++)
            {
                Assert(rows[i].GetProperty("attempt_id").GetGuid() ==
                    (i<2 ? accepted : rejected).Correlation.AttemptId);
                Assert(rows[i].GetProperty("database_id").GetGuid()==target.InstanceId &&
                    rows[i].GetProperty("request_id").ValueKind==JsonValueKind.Null);
            }
        });
    }
    public static void RunEventLog()
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) CheckConfigurationAttempt();



        Check("event log block validation observes the existing budget without changing signature refusal",()=>{
            string root=LogRoot();byte[] seed=System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            string ledger=Binary.Hex(Signing.PublicKey(seed));
            var block=BlockCodec.Create(ledger,Guid.NewGuid(),1,seed,null);
            using(var writer=new EventLogWriter("LEDGER_SERVICE","component-control",_=>{}))
            {
                using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new()));
                _=BlockCodec.Parse(block);
                var damaged=block.ToArray();damaged[^1]^=1;
                Throws("BAD_SIGNATURE",()=>BlockCodec.Parse(damaged));
            }
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(File.ReadAllLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone()).ToArray();
            Assert(rows.Length==4 && rows[0].GetProperty("details").GetProperty("budget_ms").GetString()=="60000");
            Assert(rows[0].GetProperty("details").GetProperty("operation_id").GetString()==rows[1].GetProperty("details").GetProperty("operation_id").GetString());
            Assert(rows[1].GetProperty("details").GetProperty("result").GetString()=="SUCCESS" &&
                rows[3].GetProperty("details").GetProperty("error").GetProperty("code").GetString()=="BAD_SIGNATURE" &&
                rows[3].GetProperty("details").GetProperty("limit").GetProperty("scope").GetString()=="UNKNOWN");
        });
        Check("event log retained reconciliation preserves original manifest ordinal and request",()=>{
            string root=LogRoot();Guid request=Guid.NewGuid(),block=Guid.NewGuid();
            using(var writer=new EventLogWriter("LEDGER_SERVICE","component-control",_=>{}))
            {
                using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new()));
                PublicationEventLog.Durable(request,block,2,8,retained:true);
            }
            var row=JsonDocument.Parse(Directory.GetFiles(root,"*.jsonl").Select(File.ReadAllText).Single()).RootElement;
            var detail=row.GetProperty("details");
            Assert(row.GetProperty("request_id").GetString()==request.ToString("D") &&
                detail.GetProperty("event_guid").GetString()==block.ToString("D") &&
                detail.GetProperty("ordinal").GetInt32()==3 && detail.GetProperty("required_count").GetString()=="8" &&
                detail.GetProperty("origin").GetString()=="RETAINED_RECONCILIATION" &&
                detail.GetProperty("ack_id").ValueKind==JsonValueKind.Null &&
                detail.GetProperty("coverage_first").ValueKind==JsonValueKind.Null &&
                detail.GetProperty("coverage_last").ValueKind==JsonValueKind.Null);
        });
        Check("synchronous admission refuses overload and publishes every successful record",()=>{
            string root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","component-control",_=>{});
            var capacity=(SemaphoreSlim)typeof(EventLogWriter).GetField("capacity",
                System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(writer)!;
            for(int i=0;i<EventLogWriter.MaximumParticipants;i++)Assert(capacity.Wait(0));
            try
            {
                for(int i=0;i<45;i++)
                    LogRefuses(()=>writer.Emit("COMPONENT_READY",new{ready_scope="HOST"},new(),root,"SERVICE"));
                Assert(!Directory.Exists(root));
            }
            finally { capacity.Release(EventLogWriter.MaximumParticipants); }
            var ids=new System.Collections.Concurrent.ConcurrentBag<Guid>();
            Parallel.For(0,256,new ParallelOptions{MaxDegreeOfParallelism=4},i=>{
                var id=writer.Emit("COMPONENT_READY",new{ready_scope="HOST"},new(),root,"SERVICE");
                using var stream=new FileStream(Directory.GetFiles(root,"*.jsonl").Single(),
                    FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                using var reader=new StreamReader(stream);
                if(!reader.ReadToEnd().Contains(id.ToString("D")))throw new InvalidDataException();
                ids.Add(id);
            });
            writer.Complete();
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(File.ReadAllLines)
                .Select(l=>JsonDocument.Parse(l).RootElement.Clone()).ToArray();
            Assert(ids.Count==256 && rows.Length==256 && ids.ToHashSet().SetEquals(
                rows.Select(r=>r.GetProperty("record_id").GetGuid())));
            Assert(rows.Select(r=>r.GetProperty("sequence").GetString()).SequenceEqual(
                Enumerable.Range(1,256).Select(i=>i.ToString())));
        });
        Check("event log rotates before growing beyond one segment",()=>{
            string root=LogRoot();long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using var sink=new EventLogDirectory(root,Guid.NewGuid());sink.Append(LogLine(Guid.NewGuid()),now);
            // Test-only sparse filled segment; no production clock or fault API.
            var stream=(FileStream)typeof(EventLogDirectory).GetField("segment",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.GetValue(sink)!;
            stream.SetLength(EventLogDirectory.MaximumSegment);stream.Flush();
            string metadata=Path.Combine(root,"rotation.v1.json");
            var state=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(metadata))!.AsObject();
            state["Reserved"]![Path.GetFileName(stream.Name)]=EventLogDirectory.MaximumSegment;
            File.WriteAllText(metadata,state.ToJsonString());
            sink.Append(LogLine(Guid.NewGuid(),2),now);
            var files=Directory.GetFiles(root,"*.jsonl").Order().ToArray();
            Assert(files.Length==2 && new FileInfo(files[0]).Length==EventLogDirectory.MaximumSegment &&
                new FileInfo(files[1]).Length<EventLogSchema.MaximumRecord);
        });
        Check("event log separate processes retain exclusive active segments",()=>{
            string root=LogRoot();
            var children=new List<System.Diagnostics.Process>();
            try
            {
                for(int i=0;i<2;i++)
                {
                    var start=new System.Diagnostics.ProcessStartInfo("dotnet"){
                        UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                    foreach(var arg in new[]{typeof(Tests).Assembly.Location,"--event-log-writer-child",root})start.ArgumentList.Add(arg);
                    var child=System.Diagnostics.Process.Start(start)!;children.Add(child);
                    Assert(child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult()=="READY");
                }
                Assert(Directory.GetFiles(root,"*.jsonl").Length==2);
                foreach(var child in children)
                {child.StandardInput.WriteLine("release");Assert(child.WaitForExit(10000)&&child.ExitCode==0);}
                var rows=Directory.GetFiles(root,"*.jsonl").Select(p=>JsonDocument.Parse(File.ReadAllText(p)).RootElement.Clone()).ToArray();
                Assert(rows.Select(v=>v.GetProperty("writer_id").GetString()).Distinct().Count()==2);
            }
            finally{foreach(var child in children){if(!child.HasExited){child.Kill();child.WaitForExit();}child.Dispose();}}
        });
        Check("event log active reservation cap refuses rather than deleting a writer",()=>{
            string root=LogRoot();long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var held=new List<EventLogDirectory>();
            try
            {
                for(int i=0;i<16;i++)
                {
                    var sink=new EventLogDirectory(root,Guid.NewGuid());held.Add(sink);sink.Append(LogLine(Guid.NewGuid()),now);
                }
                // Test-only accounting fixture: conservatively reserve each active
                // segment to its maximum. No product limit or injection is added.
                string metadata=Path.Combine(root,"rotation.v1.json");
                var state=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(metadata))!.AsObject();
                var reserved=state["Reserved"]!.AsObject();
                foreach(var key in reserved.Select(p=>p.Key).ToArray())reserved[key]=EventLogDirectory.MaximumSegment;
                File.WriteAllText(metadata,state.ToJsonString());
                using var excess=new EventLogDirectory(root,Guid.NewGuid());
                bool capacity=false;
                try{excess.Append(LogLine(Guid.NewGuid()),now);}catch(EventLogFailure e){capacity=e.Token=="EVENT_LOG_CAPACITY";}
                Assert(capacity && Directory.GetFiles(root,"*.jsonl").Length==16);
            }
            finally{foreach(var sink in held)sink.Dispose();}
        });
        Check("event log writer sequence exhaustion starts a new incarnation",()=>{
            string root=LogRoot();var warnings=new System.Collections.Concurrent.ConcurrentQueue<string>();
            Guid old,current;
            using(var writer=new EventLogWriter("LEDGER_SERVICE","component-control",warnings.Enqueue))
            {
                writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
                old=writer.WriterId;
                var custody=(EventLogCustody)typeof(EventLogWriter).GetField("custody",
                    System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.GetValue(writer)!;
                var field=typeof(EventLogCustody).GetField("state",
                    System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!;
                var state=(EventLogCustody.State)field.GetValue(custody)!;
                // Test-only boundary accounting, not claimed historical records.
                state.Allocated=state.Captured=state.Readable=long.MaxValue;
                new DurableFiles().Publish(Path.Combine(root,"custody.v3",old.ToString("D"),"state.v3.json"),
                    JsonSerializer.SerializeToUtf8Bytes(state),replace:true);
                writer.Check(new(),root,"SERVICE");
                writer.Emit("COMPONENT_READY",new{ready_scope="HOST"},new(),root,"SERVICE");
                current=writer.WriterId;Assert(current!=old);
            }
            var rows=Directory.GetFiles(root,"*.jsonl").SelectMany(File.ReadAllLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone())
                .Where(row=>row.GetProperty("writer_id").GetGuid()==current).ToArray();
            Assert(rows.Length==2 && rows[0].GetProperty("event").GetString()=="COMPONENT_STARTED" &&
                rows[0].GetProperty("sequence").GetString()=="1" &&
                rows[0].GetProperty("elapsed_ms").GetString()=="0" &&
                rows[1].GetProperty("sequence").GetString()=="2" && warnings.IsEmpty);
        });
        Check("event log monotonic elapsed cannot regress and errors cannot leak paths",()=>{
            string root=LogRoot();long tick=50;
            using(var writer=new EventLogWriter("LEDGER_SERVICE","component-control",_=>{},monotonic:()=>tick))
            {
                using var scope=EventDiagnostics.Enter(new(writer,root,"SERVICE",new()));
                ProductStorageEventLog.Failed("/private/not-to-log.DLDB","READ",new IOException("SECRET-VALUE"),false);
                tick=1;
                ProductStorageEventLog.Corrupt("/private/not-to-log.DLDB","RECOVERY_REQUIRED");
            }
            var lines=Directory.GetFiles(root,"*.jsonl").SelectMany(p=>File.ReadAllLines(p)).ToArray();
            Assert(lines.Length==2 && lines.All(l=>!l.Contains("SECRET-VALUE")&&!l.Contains("/private")));
            var elapsed=lines.Select(l=>long.Parse(JsonDocument.Parse(l).RootElement.GetProperty("elapsed_ms").GetString()!)).ToArray();
            Assert(elapsed.SequenceEqual(elapsed.Order()));
        });
        if(OperatingSystem.IsLinux())
            Check("event log protected host provisioning and authenticated publication survive restart",()=>{
                string root=Path.GetDirectoryName(LogRoot())!;
                if(OperatingSystem.IsLinux())RunLinuxHostCheck(root,diagnostics:true).GetAwaiter().GetResult();
            });

        Check("event log forward retention preserves active predecessor and refuses expired dates",()=>{
            string root=LogRoot();long day=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using var active=new EventLogDirectory(root,Guid.NewGuid());
            active.Append(LogLine(Guid.NewGuid()),day);
            string old=Directory.GetFiles(root,"*.jsonl").Single();var bytes=LiveLogBytes(old);
            using(var next=new EventLogDirectory(root,Guid.NewGuid()))
                next.Append(LogLine(Guid.NewGuid()),day+7*86400000L);
            Assert(bytes.SequenceEqual(LiveLogBytes(old)));
            using(var expired=new EventLogDirectory(root,Guid.NewGuid()))
                LogRefuses(()=>expired.Append(LogLine(Guid.NewGuid()),day));
            using var metadata=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"rotation.v1.json")));
            Assert(metadata.RootElement.GetProperty("Dates").EnumerateObject().Count()<=7);
        });

        Check("event log private correlation is signed and cannot be replaced after challenge",()=>{
            using var identity=new SigningIdentity(Guid.NewGuid(),System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var target=new MutationDatabaseTarget(Path.Combine(Repository(),"local","diagnostic-proof.DLDB"),
                Path.Combine(Repository(),"local","diagnostic-proof"),identity.InstanceId,
                Binary.Hex(identity.PublicKey),new string('a',64),new string('b',128));
            var call=MutationCallBinding.Create(target,MutationCallOperation.Identity,Guid.NewGuid()) with {
                Diagnostic=new(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid())};
            using var challenges=new MutationAuthenticatedCall.Challenges();
            var signer=new MutationDatabaseProofSigner(identity,target);
            var challenge=challenges.Issue(call);
            var proof=signer.Sign(challenge,call);
            Assert(challenges.Consume(call,proof).Binding.Diagnostic==call.Diagnostic);
            challenge=challenges.Issue(call);proof=signer.Sign(challenge,call);
            bool refused=false;
            try{challenges.Consume(call with {Diagnostic=call.Diagnostic with {Attempt=Guid.NewGuid()}},proof);}
            catch(LedgerException e){refused=e.Code=="DATABASE_PROOF_MISMATCH";}
            Assert(refused);
            var legacy=call with {Diagnostic=null};
            challenge=challenges.Issue(legacy);
            Assert(challenges.Consume(legacy,signer.Sign(challenge,legacy)).Binding.Diagnostic is null);
        });

        Check("event log logical ACK keeps exact disjoint manifest coverage and identity",()=>{
            var events=Enumerable.Range(0,5).Select(i=>new MutationEventObservation(i,Guid.NewGuid(),
                new string((char)('A'+i),128),i is 0 or 1 or 3,"retained")).ToArray();
            var observation=new MutationRequestObservation(Guid.NewGuid(),true,true,false,"COMPLETION_PENDING",events,new string('0',64))
                {PreparationConfirmed=true,AcceptanceConfirmed=true};
            var ack=PublicationEventLog.Observe(observation)!;
            Assert(ack.Ranges.Count==2 && ack.Ranges[0].First==1 && ack.Ranges[0].Last==2 &&
                ack.Ranges[0].Event is null && ack.Ranges[1].First==4 && ack.Ranges[1].Last==4 &&
                ack.Ranges[1].Event==events[3].Block && ack.Required==5);
            Assert(ack.AckId==PublicationEventLog.Observe(observation)!.AckId);
            var changed=observation with {Events=events.Select((e,i)=>i==4?e with {RecordedDurable=true}:e).ToArray()};
            Assert(ack.AckId!=PublicationEventLog.Observe(changed)!.AckId);
            foreach(var name in new[] { "PUBLICATION_ACK_SENT", "PUBLICATION_ACK_RECEIVED" })
            foreach(var range in ack.Ranges)
            {
                var detail=EventLogSchema.Capture(name,ack.Detail(range),new(RequestId:observation.Request));
                Assert(detail.GetProperty("coverage_first").GetInt32()==range.First &&
                    detail.GetProperty("coverage_last").GetInt32()==range.Last &&
                    detail.GetProperty("required_count").GetString()=="5" &&
                    detail.GetProperty("ack_id").GetGuid()==ack.AckId);
                var ordinal=detail.GetProperty("ordinal");
                Assert(range.Event is null ? ordinal.ValueKind==JsonValueKind.Null : ordinal.GetInt32()==range.First);
            }
        });
        Check("event log rejects quoted and fractional positions and unquoted counts",()=>{
            var ack=new PublicationEventLog(Guid.NewGuid(),3,[new(2,2,Guid.NewGuid())]);
            var correlation=new EventLogSchema.Correlation(RequestId:Guid.NewGuid());
            foreach(string field in new[] { "ordinal", "coverage_first", "coverage_last", "required_count" })
            {
                var detail=JsonSerializer.SerializeToNode(ack.Detail(ack.Ranges[0]))!.AsObject();
                if(field=="required_count") detail[field]=3;
                else detail[field]="2";
                LogRefuses(()=>EventLogSchema.Capture("PUBLICATION_ACK_SENT",detail,correlation));
            }
            var fractional=JsonSerializer.SerializeToNode(ack.Detail(ack.Ranges[0]))!.AsObject();
            fractional["ordinal"]=2.5;
            LogRefuses(()=>EventLogSchema.Capture("PUBLICATION_ACK_RECEIVED",fractional,correlation));
        });
        Check("event log ACK excludes unconfirmed and nonretained manifest members",()=>{
            var events=new[]{
                new MutationEventObservation(0,Guid.NewGuid(),new string('A',128),true,"missing"),
                new MutationEventObservation(1,Guid.NewGuid(),null,true,"retained"),
                new MutationEventObservation(2,Guid.NewGuid(),new string('B',128),false,"retained")};
            var observation=new MutationRequestObservation(Guid.NewGuid(),true,true,false,"COMPLETION_PENDING",events,new string('0',64));
            Assert(PublicationEventLog.Observe(observation) is null);
            Assert(PublicationEventLog.Observe(observation with {Events=[events[0] with {Position=2}]}) is null);
        });
        Check("event log ACK schema refuses a fabricated prefix or null single event",()=>{
            LogRefuses(()=>EventLogSchema.Capture("PUBLICATION_ACK_RECEIVED",new{
                event_guid=(string?)null,ordinal=(int?)null,required_count="3",
                ack_id=Guid.NewGuid(),coverage_first=1,coverage_last=4,origin="RETAINED_RECONCILIATION"
            },new(RequestId:Guid.NewGuid())));
            LogRefuses(()=>EventLogSchema.Capture("PUBLICATION_ACK_RECEIVED",new{
                event_guid=(string?)null,ordinal=(int?)null,required_count="3",
                ack_id=Guid.NewGuid(),coverage_first=1,coverage_last=1,origin="RETAINED_RECONCILIATION"
            },new(RequestId:Guid.NewGuid())));
        });
        Check("event log loss cannot claim zero and cleanup cannot claim destruction result",()=>{
            LogRefuses(()=>EventLogSchema.Capture("EVENT_LOG_RESUMED",new{
                first_omitted_sequence="1",last_omitted_sequence="1",omitted_count="0",completeness="KNOWN_RANGE"
            },new()));
            LogRefuses(()=>EventLogSchema.Capture("CONNECTION_CLEANUP",new{
                action="DESTROYED",native_primary=0,native_extended=0,error_role="NONE"
            },new()));
            EventLogSchema.Capture("EVENT_LOG_RESUMED",new{
                recovered_count="2",unresolved_count="0",completeness="COMPLETE"
            },new());
        });
        Check("event log refuses corrupt metadata without changing prior segment",()=>{
            string root=LogRoot();long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var sink=new EventLogDirectory(root,Guid.NewGuid()))sink.Append(LogLine(Guid.NewGuid()),now);
            string segment=Directory.GetFiles(root,"*.jsonl").Single();var before=File.ReadAllBytes(segment);
            File.WriteAllText(Path.Combine(root,"rotation.v1.json"),"{invalid");
            using(var sink=new EventLogDirectory(root,Guid.NewGuid()))
            {
                bool refused=false;try{sink.Append(LogLine(Guid.NewGuid()),now);}
                catch(Exception e)when(e is IOException or JsonException){refused=true;}
                Assert(refused);
            }
            Assert(before.SequenceEqual(File.ReadAllBytes(segment)) && Directory.GetFiles(root,"*.jsonl").Length==1);
        });
        Check("event log segment exhaustion refuses rather than widening date suffix",()=>{
            string root=LogRoot();long now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var sink=new EventLogDirectory(root,Guid.NewGuid()))sink.Append(LogLine(Guid.NewGuid()),now);
            string metadata=Path.Combine(root,"rotation.v1.json");
            var doc=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(metadata))!;
            string day=DateTimeOffset.FromUnixTimeMilliseconds(now).UtcDateTime.ToString("yyyy-MM-dd");
            doc["Dates"]![day]=999;File.WriteAllText(metadata,doc.ToJsonString());
            using(var sink=new EventLogDirectory(root,Guid.NewGuid()))
            {
                bool exhausted=false;try{sink.Append(LogLine(Guid.NewGuid()),now);}
                catch(EventLogFailure e){exhausted=e.Token=="EVENT_LOG_EXHAUSTED";}
                Assert(exhausted);
                sink.Append(LogLine(Guid.NewGuid()),now+86400000);
            }
            Assert(Directory.GetFiles(root,"*.jsonl").Length==2 && !Directory.GetFiles(root).Any(f=>f.Contains("1000")));
        });
        Check("event log closed schema rejects private fields, unbounded codes and false readiness",()=>{
            LogRefuses(()=>EventLogSchema.Capture("COMPONENT_STARTED",new { reason="PROCESS_START",path="private" },new()));
            LogRefuses(()=>EventLogSchema.Capture("REQUEST_REJECTED",new {reason="STATE",error=new EventLogSchema.Error("bad/path"),limit=new EventLogSchema.Limit()},new()));
            LogRefuses(()=>EventLogSchema.Capture("SQL_ADMISSION_DECIDED",new {
                operation="OPEN",disposition="ADMIT",gate_state="OPEN",generation_available=true,
                native_primary=(int?)null,native_extended=(int?)null,diagnostic=(string?)null
            },new()));
            LogRefuses(()=>EventLogSchema.Capture("COMPONENT_READY",new{ready_scope="DATABASE"},new()));
        });
        Check("event log UTF8 JSONL has exact top-level fields and nullable identities",()=>{
            var line=LogLine(Guid.NewGuid());
            Assert(line[^1]==10 && !line.Take(line.Length-1).Contains((byte)10));
            using var d=JsonDocument.Parse(line);
            Assert(d.RootElement.EnumerateObject().Count()==21);
            Assert(d.RootElement.GetProperty("database_id").ValueKind==JsonValueKind.Null);
            Assert(d.RootElement.GetProperty("sequence").GetString()=="1");
        });
        Check("event log each writer/restart reserves a distinct non-reused segment",()=>{
            string root=LogRoot();long utc=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var a=new EventLogDirectory(root,Guid.NewGuid()))a.Append(LogLine(Guid.NewGuid()),utc);
            using(var b=new EventLogDirectory(root,Guid.NewGuid()))b.Append(LogLine(Guid.NewGuid()),utc);
            var paths=Directory.GetFiles(root,"*.jsonl").Order().ToArray();
            Assert(paths.Length==2 && paths[0].EndsWith("001.jsonl") && paths[1].EndsWith("002.jsonl"));
            File.Delete(paths[0]);
            using(var c=new EventLogDirectory(root,Guid.NewGuid()))c.Append(LogLine(Guid.NewGuid()),utc);
            Assert(Directory.GetFiles(root,"*.jsonl").Any(p=>p.EndsWith("003.jsonl")));
        });
        Check("event log UTC rollover/backward dates preserve per-date high water",()=>{
            string root=LogRoot();long day=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var a=new EventLogDirectory(root,Guid.NewGuid()))
            {a.Append(LogLine(Guid.NewGuid()),day);a.Append(LogLine(Guid.NewGuid()),day+86400000);a.Append(LogLine(Guid.NewGuid()),day);}
            Assert(Directory.GetFiles(root,"*.jsonl").Length==3);
            Assert(Directory.GetFiles(root,"* 002.jsonl").Length==1);
        });
        Check("event log missing metadata preserves used directory and refuses reuse",()=>{
            string root=LogRoot();long utc=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var a=new EventLogDirectory(root,Guid.NewGuid()))a.Append(LogLine(Guid.NewGuid()),utc);
            var original=Directory.GetFiles(root,"*.jsonl").Single();var before=File.ReadAllBytes(original);
            File.Delete(Path.Combine(root,"rotation.v1.json"));
            using(var b=new EventLogDirectory(root,Guid.NewGuid()))LogRefuses(()=>b.Append(LogLine(Guid.NewGuid()),utc));
            Assert(before.SequenceEqual(File.ReadAllBytes(original))&&Directory.GetFiles(root,"*.jsonl").Length==1);
        });
        Check("event log preserves torn predecessor and does not append on restart",()=>{
            string root=LogRoot();long utc=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using(var a=new EventLogDirectory(root,Guid.NewGuid()))a.Append(LogLine(Guid.NewGuid()),utc);
            var path=Directory.GetFiles(root,"*.jsonl").Single();
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Write))f.SetLength(f.Length-1);
            var before=File.ReadAllBytes(path);
            using(var b=new EventLogDirectory(root,Guid.NewGuid()))b.Append(LogLine(Guid.NewGuid()),utc);
            Assert(before.SequenceEqual(File.ReadAllBytes(path))&&Directory.GetFiles(root,"*.jsonl").Length==2);
        });
        Check("event log writer completes ordered records at the independent readability boundary",()=>{
            string root=LogRoot();
            using(var writer=new EventLogWriter("LEDGER_SERVICE","test",_=>{}))
                for(int i=0;i<8;i++)writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
            var lines=Directory.GetFiles(root,"*.jsonl").SelectMany(File.ReadAllLines).Select(x=>JsonDocument.Parse(x)).ToArray();
            try{Assert(lines.Length==8);Assert(lines.Select(x=>long.Parse(x.RootElement.GetProperty("sequence").GetString()!)).SequenceEqual(Enumerable.Range(1,8).Select(x=>(long)x)));}
            finally{foreach(var d in lines)d.Dispose();}
        });
        Check("event log encoding rejection fails visibly without writing private payload",()=>{
            string root=LogRoot();var fallback=new List<string>();
            using(var writer=new EventLogWriter("LEDGER_SERVICE","test",t=>{lock(fallback)fallback.Add(t);}))
            {
                LogRefuses(()=>writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START",secret="DO_NOT_RECORD"},new(),root,"SERVICE"));
                writer.Emit("COMPONENT_STARTED",new{reason="PROCESS_START"},new(),root,"SERVICE");
            }
            foreach(var path in Directory.Exists(root)?Directory.GetFiles(root,"*.jsonl"):[])
                Assert(!File.ReadAllText(path).Contains("DO_NOT_RECORD"));
            lock(fallback)Assert(fallback.Contains("EVENT_LOG_PERSISTENCE_FAILED"));
        });
    }
}
