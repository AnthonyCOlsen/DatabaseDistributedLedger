using System.Diagnostics;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private static OperationCanceledException CanceledToken(CancellationToken token)
    {
        Assert(token.WaitHandle.WaitOne(TimeSpan.FromSeconds(5)));
        try { token.ThrowIfCancellationRequested(); }
        catch(OperationCanceledException e) { return e; }
        throw new Exception("Expected cancellation.");
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void CheckCommitOrigin()
    {
        Check("only the individual exchange expired", () => {
            using var scope=new OperationDeadline(CancellationToken.None,null,independentInput:true);
            using var current=scope.Enter();
            using var exchange=new OperationDeadline(scope.Token,25);
            var cause=OperationDeadline.Interrupted(CanceledToken(exchange.Token),scope.Token,exchange);
            Assert(cause is {Scope:"OPERATION",Budget:"25",Unit:"MILLISECONDS",Name:null} &&
                cause.OperationId==exchange.Id && long.Parse(cause.Observed!)<=exchange.Elapsed &&
                !scope.Token.IsCancellationRequested);
        });
        Check("enclosing timer before stream admission is never an exchange expiry", () => {
            using var outer=new OperationDeadline(CancellationToken.None,20,"OVERALL_COMMIT",true);
            using var current=outer.Enter();
            using var queue=new SemaphoreSlim(0);
            try { queue.Wait(TimeSpan.FromSeconds(5),outer.Token); throw new Exception("Expected interruption before admission."); }
            catch(OperationCanceledException canceled)
            {
                var cause=OperationDeadline.Interrupted(canceled,outer.Token,null);
                Assert(cause is {Scope:"OVERALL_COMMIT",Budget:"20",Unit:"MILLISECONDS"} &&
                    cause.OperationId==outer.Id && OperationDeadline.Reason(cause)=="OVERALL_COMMIT_LIMIT");
            }
        });
        if(OperatingSystem.IsLinux())
            Check("the real client refuses an already expired wait without entering an exchange or sending", CheckPreAdmission);
        Check("an enclosing bounded call firing during exchange retains its own identity and clock", () => {
            using var outer=new OperationDeadline(CancellationToken.None,30,independentInput:true);
            using var current=outer.Enter();
            using var exchange=new OperationDeadline(outer.Token,10000);
            var cause=OperationDeadline.Interrupted(CanceledToken(exchange.Token),outer.Token,exchange);
            Assert(cause.Scope=="OPERATION" && cause.OperationId==outer.Id && cause.Budget=="30");
        });
        Check("explicit connection stop, foreign token and simultaneous signals differ", () => {
            using var close=new CancellationTokenSource();
            using var native=new OperationDeadline(close.Token,null,independentInput:true);
            using var binding=native.Enter();
            using var exchange=new OperationDeadline(native.Token,5000);
            close.Cancel();
            var stopped=OperationDeadline.Interrupted(CanceledToken(exchange.Token),native.Token,exchange);
            Assert(stopped is {Scope:"CANCELLATION",Budget:null,Observed:null,OperationId:null});
            Assert(OperationDeadline.Interrupted(CanceledToken(native.Token),native.Token,null).Scope=="CANCELLATION");
            Assert(OperationDeadline.Interrupted(new OperationCanceledException(),native.Token,exchange).Scope=="UNKNOWN");
            using var both=new OperationDeadline(native.Token,10);
            Assert(SpinWait.SpinUntil(()=>both.Cause().Scope=="UNKNOWN",TimeSpan.FromSeconds(3)));
            Assert(OperationDeadline.Interrupted(CanceledToken(both.Token),native.Token,both).Scope=="UNKNOWN");
        });
        Check("an unowned linked token does not establish who fired", () => {
            using var input=new CancellationTokenSource(); input.Cancel();
            using var exchange=new OperationDeadline(input.Token,30000);
            Assert(OperationDeadline.Interrupted(CanceledToken(exchange.Token),input.Token,exchange).Scope=="UNKNOWN");
            Assert(OperationDeadline.Interrupted(CanceledToken(input.Token),input.Token,null).Scope=="UNKNOWN");
        });
        Check("distinct ACK coverage is bound to original request, connection and full target", () => {
            var c=new EventCallCorrelation(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid());
            var target=new MutationDatabaseTarget("main.DLDB","root",Guid.NewGuid(),"signer","ledger","genesis");
            var other=target with { GenesisHash="different" };
            var request=Guid.NewGuid();
            var sibling=Guid.NewGuid();
            NativeCommitEventLog.Bind(c,target,request,5);
            NativeCommitEventLog.Bind(c,other,sibling,5);
            var ack=new PublicationEventLog(Guid.NewGuid(),5,[new(1,1,Guid.NewGuid()),new(4,4,Guid.NewGuid())]);
            NativeCommitEventLog.Acknowledged(c,target,request,ack,5);
            var overlap=new PublicationEventLog(Guid.NewGuid(),5,[new(4,5,null)]);
            // The native bridge may have no capture-owner statement while the
            // final VDBE still has one. Both belong to the same COMMIT attempt.
            NativeCommitEventLog.Acknowledged(c with {Statement=null},target,request,overlap,8);
            NativeCommitEventLog.Acknowledged(c,target,request,overlap,9);
            var wrong=new PublicationEventLog(Guid.NewGuid(),5,[new(1,5,null)]);
            NativeCommitEventLog.Acknowledged(c,other,request,wrong,10);
            NativeCommitEventLog.Acknowledged(c,target,sibling,wrong,11);
            NativeCommitEventLog.Acknowledged(c with {Connection=Guid.NewGuid()},target,request,wrong,12);
            NativeCommitEventLog.Acknowledged(c,target,request,wrong with {Required=6},13);
            NativeCommitEventLog.Acknowledged(c,target,request,wrong with {Ranges=[new(0,6,null)]},14);
            var correlation=new EventLogSchema.Correlation(ConnectionId:c.Connection,StatementId:c.Statement,AttemptId:c.Attempt);
            var original=JsonSerializer.SerializeToElement(new {result="FAILURE",terminal_reason="UNKNOWN"});
            var invalid=NativeCommitEventLog.Finish(original,correlation,other,out var invalidRequest);
            Assert(invalidRequest is null && !invalid.TryGetProperty("acknowledged_count",out _));
            NativeCommitEventLog.Terminated(c,other,request,"CALL_INTERRUPTED",new("CANCELLATION"));
            var budget=new EventLogSchema.Limit("OPERATION",null,Guid.NewGuid(),"30000","30004","MILLISECONDS");
            NativeCommitEventLog.Terminated(c,target,request,"CALL_INTERRUPTED",budget);
            NativeCommitEventLog.Returned(c,target,request,"EVENT_LOG_PERSISTENCE_FAILED");
            var final=NativeCommitEventLog.Finish(original,correlation,target,out var actual);
            Assert(actual==request && final.GetProperty("required_count").GetString()=="5" &&
                final.GetProperty("acknowledged_count").GetString()=="3" && final.GetProperty("durable_count").GetString()=="3" &&
                final.GetProperty("last_ack_id").GetGuid()==overlap.AckId && final.GetProperty("last_ack_elapsed_ms").GetString()=="9" &&
                final.GetProperty("last_ack_coverage_first").GetInt32()==4 && final.GetProperty("last_ack_coverage_last").GetInt32()==5 &&
                final.GetProperty("terminal_reason").GetString()=="OPERATION_LIMIT" && final.GetProperty("service_code").GetString()=="CALL_INTERRUPTED" &&
                final.GetProperty("limit").GetProperty("operation_id").GetGuid()==budget.OperationId);
        });
        Check("framing captures a measured byte cap only on actual overflow", () => {
            int max=MutationPipeProtocol.MaxFrameBytes;
            foreach(int length in new[]{0,max+1})
            {
                var header=new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(header,length);
                using var input=new MemoryStream(header);
                try { MutationPipeProtocol.Read(input,CancellationToken.None).GetAwaiter().GetResult(); throw new Exception("Expected frame refusal."); }
                catch(LedgerException error)
                {
                    Assert(error.Code=="RESOURCE_LIMIT" && error.ExitCode==5);
                    if(length==0)Assert(error.DiagnosticLimit is null);
                    else Assert(error.DiagnosticLimit is {Scope:"RESOURCE",Unit:"BYTES",Name:null} actual &&
                        actual.Budget==max.ToString() && actual.Observed==length.ToString());
                }
            }
        });
        Check("native primary and success take precedence over secondary evidence", () => {
            foreach(var pair in new[]{("FAILURE","NATIVE_FAILURE"),("SUCCESS","COMPLETED")})
            {
                var c=new EventCallCorrelation(Guid.NewGuid(),Guid.NewGuid(),null);
                var target=new MutationDatabaseTarget("db","root",Guid.NewGuid(),"s","l","g");
                Guid request=Guid.NewGuid();
                NativeCommitEventLog.Bind(c,target,request,1);
                NativeCommitEventLog.Terminated(c,target,request,"CALL_INTERRUPTED",new("CANCELLATION"));
                var details=JsonSerializer.SerializeToElement(new {result=pair.Item1,terminal_reason=pair.Item2});
                var final=NativeCommitEventLog.Finish(details,new(ConnectionId:c.Connection,AttemptId:c.Attempt),target,out _);
                Assert(final.GetProperty("terminal_reason").GetString()==pair.Item2);
            }
        });
        if(OperatingSystem.IsLinux())
            Check("fork completion persists once at the original destination and a later override is linked",
                CheckForkOriginRecords);

        Check("service validation reports real bound in the existing correlated record", () => {
            var root=LogRoot();
            using var writer=new EventLogWriter("LEDGER_SERVICE","c1",_=>{});
            var c=new EventLogSchema.Correlation(ConnectionId:Guid.NewGuid(),AttemptId:Guid.NewGuid(),RequestId:Guid.NewGuid());
            var diagnostic=new EventDiagnosticContext(writer,root,"SERVICE",c);
            using var scope=EventDiagnostics.Enter(diagnostic);
            using var op=EventOperation.Service("PUBLICATION_CALL");
            try { new ResourceLimits(MaxRawBlockBytes:4).CheckRaw(5); throw new Exception("Expected refusal."); }
            catch(LedgerException e)
            {
                Assert(e.Code=="RESOURCE_LIMIT" && e.ExitCode==5);
                op!.Fail(e,e.Code);
            }
            diagnostic.RequireHealthy();
            var start=TriggerRows(root,"OPERATION_STARTED").Single();
            var row=TriggerRows(root,"OPERATION_FINISHED").Single();
            var details=row.GetProperty("details"); var limit=details.GetProperty("limit");
            Assert(row.GetProperty("attempt_id").GetGuid()==c.AttemptId && row.GetProperty("request_id").GetGuid()==c.RequestId &&
                row.GetProperty("sink").GetString()=="SERVICE" && details.GetProperty("result").GetString()=="FAILURE" &&
                limit.GetProperty("operation_id").GetGuid()==start.GetProperty("details").GetProperty("operation_id").GetGuid() &&
                limit.GetProperty("scope").GetString()=="RESOURCE" && limit.GetProperty("name").GetString()=="max_raw_block_bytes" &&
                limit.GetProperty("budget").GetString()=="4" && limit.GetProperty("observed").GetString()=="5" &&
                limit.GetProperty("unit").GetString()=="BYTES");
        });
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void CheckPreAdmission()
    {
        var call=new EventCallCorrelation(Guid.NewGuid(),Guid.NewGuid(),null);
        var request=Guid.NewGuid();
        string path=Path.Combine(Path.GetTempPath(),"c1-unused-"+Guid.NewGuid().ToString("N"));
        var target=new MutationDatabaseTarget(path+".DLDB",path,Guid.NewGuid(),new string('a',64),
            new string('b',64),new string('c',128));
        using var correlation=EventCallCorrelation.Enter(call);
        NativeCommitEventLog.Bind(call,target,request,1);
        using var outer=new OperationDeadline(CancellationToken.None,15,"OVERALL_COMMIT",true);
        using var active=outer.Enter();
        _=CanceledToken(outer.Token);
        // As in the existing inert transport test, there is no provider
        // or signing key. Correct pre-admission refusal needs neither.
        using var client=new MutationPipeClient(target,null!,(LinuxMutationEndpoint)null!);
        var reply=client.LookupRetained(request,outer.Token).WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
        Assert(!reply.Retrieved && !reply.PossibleSubmission && reply.Code=="CALL_INTERRUPTED");
        var original=JsonSerializer.SerializeToElement(new {result="FAILURE",terminal_reason="UNKNOWN"});
        var final=NativeCommitEventLog.Finish(original,new(ConnectionId:call.Connection,AttemptId:call.Attempt),target,out var bound);
        Assert(bound==request && final.GetProperty("terminal_reason").GetString()=="OVERALL_COMMIT_LIMIT" &&
            final.GetProperty("limit").GetProperty("operation_id").GetGuid()==outer.Id);
    }

    // Real private fork custody and public diagnostic sink; no transport or SQL.
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal static void CheckTerminalCapture(string mode, MutationDatabaseTarget? registered = null)
    {
        var files=new DurableFiles();
        var previous=Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        var target=registered;
        string profile;
        if(target is null)
        {
            string parent=Path.GetDirectoryName(LogRoot())!;
            profile=Path.Combine(parent,"profile");
            string support=Path.Combine(parent,"data");
            files.Directory(profile);
            files.Directory(support);
            target=new MutationDatabaseTarget(support+".DLDB",support,Guid.NewGuid(),
                new string('a',64),new string('b',64),new string('c',128));
            Environment.SetEnvironmentVariable("XDG_DATA_HOME",profile);
        }
        else profile=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        try
        {
            Assert(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)==profile);
            var notices=new System.Collections.Concurrent.ConcurrentQueue<string>();
            using var writer=new EventLogWriter("SQLITE_FORK","c1",notices.Enqueue);
            var call=new EventCallCorrelation(Guid.NewGuid(),Guid.NewGuid(),null);
            var request=Guid.NewGuid();
            var binding=MutationCallBinding.Create(target,MutationCallOperation.Lookup,request) with {Diagnostic=call};
            var sink=writer.RegisterTarget(target,call.Connection);
            using var caller=new CancellationTokenSource();
            using var ambient=new CancellationTokenSource();
            var context=new EventDiagnosticContext(writer,sink,"DATABASE",
                new(DatabaseId:target.InstanceId,ConnectionId:call.Connection,AttemptId:call.Attempt,RequestId:request)) {
                LoggingCancellation=ambient.Token,
                LoggingDeadline=mode=="context-deadline"?Stopwatch.GetTimestamp()+Stopwatch.Frequency*3:null
            };
            string custody=Path.Combine(profile,"UDDL","eventlog","custody.v3",writer.WriterId.ToString("D"));
            JsonElement Prepared()
            {
                using var state=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(custody,"state.v3.json")));
                return state.RootElement.GetProperty("Prepared").Clone();
            }
            void RequireOriginal(Guid recordId)
            {
                var ticket=Prepared().GetProperty(recordId.ToString("D"));
                Assert(ticket.GetProperty("Record").GetGuid()==recordId &&
                    ticket.GetProperty("Event").GetString()=="OPERATION_FINISHED" &&
                    ticket.GetProperty("Destination").GetString()==MutationCallBinding.TargetDigest(target));
            }
            if(mode=="exhausted")
            {
                var ticket=writer.Prepare("OPERATION_FINISHED",context.Correlation,sink,"DATABASE");
                // Model the exact boundary on the original real ticket. Only its
                // previously charged wait is synthetic; the writer handles completion.
                var spent=ticket with {WaitedMilliseconds=EventLogWriter.MaximumWaitMilliseconds};
                var owed=new EventDiagnosticObligation(context,spent);
                var details=new {operation_id=Guid.NewGuid(),operation="PUBLICATION_CALL",result="CANCELED",
                    elapsed_ms="5000",limit=new EventLogSchema.Limit("UNKNOWN"),error=new EventLogSchema.Error("CALL_INTERRUPTED")};
                try { owed.Complete(details,null,CancellationToken.None); throw new Exception("Exhausted ticket accepted."); }
                catch(EventLogFailure e) { Assert(e.Token=="EVENT_LOG_UNAVAILABLE" && context.Failure==e); }
                RequireOriginal(ticket.Record);
                Assert(TriggerRows(sink,"OPERATION_FINISHED").Length==0);
                Console.WriteLine("PASS charged 5000 ms: original reservation retained, zero finishes.");
                return;
            }
            using var active=EventDiagnostics.Enter(context);
            using var outer=new OperationDeadline(caller.Token,mode=="outer-deadline"?1500:null,
                "OVERALL_COMMIT",independentInput:true);
            using var enclosing=outer.Enter();
            int budget=mode is "enclosing" or "outer-deadline"?30000:1500;
            using var exchange=new OperationDeadline(outer.Token,budget);
            using var op=EventOperation.Client(target,binding,budget,exchange);
            var entry=Prepared().EnumerateObject().Single(p=>p.Value.GetProperty("Event").GetString()=="OPERATION_FINISHED");
            Guid record=Guid.Parse(entry.Name);
            RequireOriginal(record);
            if(mode=="enclosing")caller.Cancel();
            var cause=OperationDeadline.Interrupted(CanceledToken(exchange.Token),outer.Token,exchange);
            if(mode=="ambient-cancel")ambient.Cancel();
            if(mode=="context-deadline")
                Assert(SpinWait.SpinUntil(()=>Stopwatch.GetTimestamp()>=context.LoggingDeadline,TimeSpan.FromSeconds(5)));
            if(mode=="write-failure")
                files.Directory(Path.Combine(custody,record.ToString("D")+".record"));
            op!.Finish(false,"CALL_INTERRUPTED",canceled:true,cause:cause);
            op.Finish(false,"SECOND_ATTEMPT"); // The selected terminal outcome is final.
            var starts=TriggerRows(sink,"OPERATION_STARTED");
            var rows=TriggerRows(sink,"OPERATION_FINISHED");
            string expected=mode switch {"enclosing"=>"CANCELLATION","outer-deadline"=>"OVERALL_COMMIT",_=>"OPERATION"};
            Assert(cause.Scope==expected && starts.Length==1 &&
                starts[0].GetProperty("details").GetProperty("operation_id").GetGuid()==exchange.Id);
            if(mode=="exchange")
            {
                var row=rows.Single();
                var result=row.GetProperty("details");
                Assert(context.Failure is null && row.GetProperty("record_id").GetGuid()==record &&
                    result.GetProperty("operation_id").GetGuid()==exchange.Id &&
                    result.GetProperty("result").GetString()=="CANCELED" &&
                    result.GetProperty("error").GetProperty("code").GetString()=="CALL_INTERRUPTED" &&
                    result.GetProperty("limit").GetProperty("scope").GetString()==expected &&
                    !Prepared().TryGetProperty(entry.Name,out _));
            }
            else
            {
                Assert(rows.Length==0 && context.Failure is not null);
                RequireOriginal(record);
                if(mode=="write-failure")Assert(notices.Contains("EVENT_LOG_PERSISTENCE_FAILED"));
            }
            Console.WriteLine($"PASS {mode}: origin={cause.Scope} starts={starts.Length} finishes={rows.Length} " +
                $"secondary={context.Failure?.Message??"none"}");
        }
        finally { if(registered is null) Environment.SetEnvironmentVariable("XDG_DATA_HOME",previous); }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void CheckForkOriginRecords()
    {
        string parent=Path.GetDirectoryName(LogRoot())!;
        string profile=Path.Combine(parent,"profile"),support=Path.Combine(parent,"sample");
        var files=new DurableFiles();
        files.Directory(profile);
        files.Directory(support);
        var previous=Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        Environment.SetEnvironmentVariable("XDG_DATA_HOME",profile);
        try
        {
            Assert(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)==profile);
            var target=new MutationDatabaseTarget(support+".DLDB",support,Guid.NewGuid(),
                new string('a',64),new string('b',64),new string('c',128));
            var call=new EventCallCorrelation(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid());
            using var active=EventCallCorrelation.Enter(call);
            Guid request=Guid.NewGuid();
            void Send(string name,object details) => NativeEventLog.Receive(JsonSerializer.SerializeToUtf8Bytes(new {
                @event=name,connection_id=call.Connection,statement_id=call.Statement,attempt_id=call.Attempt,
                request_id=(Guid?)null,generation_id=(Guid?)null,details
            },EventLogSchema.Json),IntPtr.Zero,target);
            Send("COMMIT_STARTED",new {boundary="EXPLICIT_COMMIT"});
            NativeEventLog.BindCommitRequest(call.Attempt,request);
            using(var bridgeCall=EventCallCorrelation.Enter(call with {Statement=null}))
                NativeEventLog.BindActiveRequest(target,request,3);
            var events=Enumerable.Range(0,3).Select(i=>new MutationEventObservation(i,Guid.NewGuid(),
                i==1?null:new string('d',64),i!=1,i==1?"unknown":"retained")).ToArray();
            var observation=new MutationRequestObservation(request,true,true,false,"ACCEPTANCE_OBSERVED",events,
                new string('e',64)){PreparationConfirmed=true,AcceptanceConfirmed=true};
            var ack=PublicationEventLog.Observe(observation)!;
            var binding=MutationCallBinding.Create(target,MutationCallOperation.Lookup,request) with {Diagnostic=call};
            var reply=new MutationPipeReply(true,request,MutationCallOperation.Lookup,true,"OK",null,
                Observation:observation){Diagnostic=JsonSerializer.SerializeToElement(new{location_id=Guid.NewGuid(),ack_id=ack.AckId})};
            var received=NativeEventLog.ObserveReply(target,binding,reply,3);
            Assert(received is not null);
            NativeCommitEventLog.Observed(call,target,observation,received);
            using var timer=new OperationDeadline(CancellationToken.None,20);
            var cause=OperationDeadline.Interrupted(CanceledToken(timer.Token),CancellationToken.None,timer);
            NativeCommitEventLog.Terminated(call,target,request,"CALL_INTERRUPTED",cause);
            var decision=new {
                boundary="EXPLICIT_COMMIT",native_primary=1,native_extended=1,cleanup_primary=(int?)null,
                cleanup_extended=(int?)null,service_code=(string?)null,result="FAILURE",terminal_reason="UNKNOWN",
                limit=new EventLogSchema.Limit("UNKNOWN"),required_count=(string?)null,durable_count=(string?)null,
                acknowledged_count=(string?)null,last_ack_id=(Guid?)null,last_ack_coverage_first=(int?)null,
                last_ack_coverage_last=(int?)null,last_ack_elapsed_ms=(string?)null,publication_state="UNKNOWN",
                preparation_confirmed=(bool?)null,acceptance_confirmed=(bool?)null,possible_submission=(bool?)null
            };
            Send("COMMIT_FINISHED",decision);
            Send("@COMMIT_RETURN",new {native_primary=1,native_extended=1,overridden=false,
                publication_state="PARTIAL",possible_submission=(bool?)true,next_action="LOOKUP"});

            // Only a proposed normal return is replaced by a later logging fault.
            Guid failedAttempt=call.Attempt;
            call=call with {Attempt=Guid.NewGuid(),Statement=Guid.NewGuid()};
            Send("COMMIT_STARTED",new {boundary="EXPLICIT_COMMIT"});
            Send("COMMIT_FINISHED",decision with {
                native_primary=101,native_extended=101,result="SUCCESS",terminal_reason="COMPLETED",
                limit=new EventLogSchema.Limit("NONE"),required_count="0",durable_count="0",acknowledged_count="0",
                publication_state="NOT_SUBMITTED",preparation_confirmed=false,acceptance_confirmed=false,possible_submission=false
            });
            Send("@COMMIT_RETURN",new {native_primary=10,native_extended=10,overridden=true,
                publication_state="NOT_SUBMITTED",possible_submission=(bool?)false,next_action="WAIT_REPAIR"});
            // Feed the ordinary lifecycle boundaries so the process stop is
            // attributed to its last verified target by the existing fork writer.
            foreach(var (action,code) in new (string,int?)[] {
                ("CLOSE_V2_REQUESTED",null),("CLOSE_V2_RETURNED",0),("DESTROYED",null)})
                Send("CONNECTION_CLEANUP",new {action,native_primary=code,native_extended=code,error_role="NONE"});
            string sink=Path.Combine(support,"eventlog");
            var decisions=TriggerRows(sink,"COMMIT_FINISHED");
            Assert(decisions.Length==2);
            var ready=decisions.Single(r=>r.GetProperty("attempt_id").GetGuid()==failedAttempt);
            var success=decisions.Single(r=>r.GetProperty("attempt_id").GetGuid()==call.Attempt);
            var changed=TriggerRows(sink,"COMMIT_RETURN_OVERRIDDEN").Single();
            var detail=ready.GetProperty("details");
            Assert(ready.GetProperty("component").GetString()=="SQLITE_FORK" && ready.GetProperty("sink").GetString()=="DATABASE" &&
                ready.GetProperty("attempt_id").GetGuid()==failedAttempt && ready.GetProperty("request_id").GetGuid()==request &&
                ready.GetProperty("database_id").GetGuid()==target.InstanceId && detail.GetProperty("terminal_reason").GetString()=="OPERATION_LIMIT" &&
                detail.GetProperty("limit").GetProperty("operation_id").GetGuid()==timer.Id &&
                detail.GetProperty("acknowledged_count").GetString()=="2" && detail.GetProperty("last_ack_id").GetGuid()==ack.AckId &&
                detail.GetProperty("last_ack_coverage_first").ValueKind==JsonValueKind.Null &&
                detail.GetProperty("last_ack_coverage_last").ValueKind==JsonValueKind.Null);
            Assert(success.GetProperty("details").GetProperty("result").GetString()=="SUCCESS" &&
                changed.GetProperty("details").GetProperty("supersedes_record_id").GetGuid()==success.GetProperty("record_id").GetGuid() &&
                changed.GetProperty("details").GetProperty("native_primary").GetInt32()==10 &&
                changed.GetProperty("attempt_id").GetGuid()==call.Attempt && changed.GetProperty("request_id").ValueKind==JsonValueKind.Null &&
                TriggerRows(sink,"PUBLICATION_ACK_RECEIVED").Length==2);
            NativeEventLog.Shutdown();
        }
        finally { Environment.SetEnvironmentVariable("XDG_DATA_HOME",previous); }
    }

}
