using System.Text.Json;
using UserDimensions.Ledger;
using S=UserDimensions.Ledger.EventLogSchema;

internal static class PublicationLogTests
{
    private static void Assert(bool ok)
    {
        if(!ok)throw new InvalidDataException("PR60 control failed");
    }
    private sealed class Output(string mode) : MemoryStream
    {
        internal bool Flushed;
        public override Task FlushAsync(CancellationToken token)
        {
            if(mode=="FAILED")return Task.FromException(new IOException("synthetic flush"));
            if(mode=="CANCELED")return Task.FromCanceled(new CancellationToken(true));
            Flushed=true;
            return Task.CompletedTask;
        }
    }
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private sealed class AdmissionProbe :
        System.Collections.Concurrent.ConcurrentQueue<MutationHost.Context.Call>,
        System.Collections.Concurrent.IProducerConsumerCollection<MutationHost.Context.Call>
    {
        internal long? AtInsertion;
        bool System.Collections.Concurrent.IProducerConsumerCollection<MutationHost.Context.Call>.TryAdd(
            MutationHost.Context.Call item)
        {
            // The backing collection sees exactly what the caller published.
            AtInsertion=item.Admitted;
            Enqueue(item);
            return true;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void QueueAdmission()
    {
        // Deterministically interleave the two actors. The consumer already passed
        // the lifecycle check. Suspend the producer immediately after publication,
        // take the item, then resume the producer at its former timestamp site.
        var probe=new AdmissionProbe();
        using var queue = new System.Collections.Concurrent.BlockingCollection<MutationHost.Context.Call>(probe,1);
        foreach (bool drain in new[] { false, true })
        {
            long? admitted=null, removed=null;
            int calls=0;
            var item=new MutationHost.Context.Call(_=>throw new Exception("unexpected execution"),_=>{},
                (refuse,stamp)=>{
                    removed=System.Diagnostics.Stopwatch.GetTimestamp();
                    admitted=stamp;
                    Assert(refuse==drain);
                    calls++;
                });
            long before=System.Diagnostics.Stopwatch.GetTimestamp();
            probe.AtInsertion=null;
            Assert(item.TryEnqueue(queue));
            Assert(probe.AtInsertion.HasValue);
            long published=System.Diagnostics.Stopwatch.GetTimestamp();
            var rejected=new MutationHost.Context.Call(_=>{},_=>{},(_,_)=>calls++);
            Assert(!rejected.TryEnqueue(queue));
            Assert(queue.TryTake(out var selected) && ReferenceEquals(selected,item));
            if(drain)selected!.Drain(new IOException("synthetic drain"));
            else selected!.Selected();
            long formerStamp=System.Diagnostics.Stopwatch.GetTimestamp();
            Assert(calls==1 && queue.Count==0 && admitted==probe.AtInsertion && before<=admitted && admitted<=published &&
                published<=removed && removed<=formerStamp);
        }
        Console.WriteLine("PASS admission before visibility, take before producer resumes, drain and full queue");
    }

    private static JsonElement[] Rows(string root)
    {
        return Directory.GetFiles(root,"*.jsonl").SelectMany(path=>File.ReadAllLines(path))
            .Select(line=>{
                var read=S.ReadDetachedLine(System.Text.Encoding.UTF8.GetBytes(line+"\n"));
                Assert(read.Status==S.ReadStatus.ShapeOnly && read.Version==S.CurrentVersion);
                using var doc=JsonDocument.Parse(line);
                return doc.RootElement.Clone();
            }).ToArray();
    }
    private static string Text(JsonElement e,string k)=>e.GetProperty(k).GetString()!;
    private static JsonElement Details(JsonElement e)=>e.GetProperty("details");

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void Run()
    {
        QueueAdmission();
        string root=EventLogReaderTests.Fresh();
        var request=Guid.NewGuid();
        var owner=Guid.NewGuid();
        var correlation=new S.Correlation(Guid.NewGuid(),Guid.NewGuid(),AttemptId:Guid.NewGuid(),RequestId:request);
        Guid? interrupted=null;
        using(var writer=new EventLogWriter("LEDGER_SERVICE","pr60",_=>{}))
        {
            var ctx=new EventDiagnosticContext(writer,root,"SERVICE",correlation){ DispatchOwner=owner };
            using var scope=EventDiagnostics.Enter(ctx);
            Assert(PublicationExchange.For(MutationCallOperation.Discover) is null);
            foreach(bool drain in new[]{false,true})
            {
                var exchange=PublicationExchange.For(MutationCallOperation.Resume)!;
                Guid queued=ctx.EmitRecord("SERVICE_REQUEST_STATE",EventDiagnostics.StateDetails("QUEUED"))!.Value;
                var held=ctx.Prepare("PUBLICATION_DEQUEUED");
                bool refused=false;
                var item=new MutationHost.Context.Call(_=>throw new Exception("unexpected execution"),_=>refused=true,
                    (refuse,_)=>exchange.Removed(held,queued,owner,refuse,0,System.Diagnostics.Stopwatch.Frequency));
                using var callQueue=new System.Collections.Concurrent.BlockingCollection<MutationHost.Context.Call>(1);
                Assert(item.TryEnqueue(callQueue) && callQueue.TryTake(out var next) && ReferenceEquals(next,item));
                var failure=new IOException("synthetic refusal");
                if(drain)item.Drain(failure);
                else {item.Selected();item.Refuse(failure);}
                Assert(refused);
            }
            ctx.Prepare("PUBLICATION_DEQUEUED").ResolveNotOccurred();
            foreach(var result in new[]{"WRITTEN","FAILED","CANCELED"})
            {
                var exchange=PublicationExchange.For(MutationCallOperation.Lookup)!;
                var response=ctx.EmitRecord("SERVICE_REQUEST_STATE",EventDiagnostics.StateDetails("RESPONSE_ATTEMPTED"))!.Value;
                using var stream=new Output(result);
                bool returned=false;
                try
                {
                    exchange.Write(stream,new byte[]{1},default,ctx.Prepare("PUBLICATION_REPLY_FINISHED"),
                        response,null,null).GetAwaiter().GetResult();
                    returned=true;
                }
                catch(IOException) when(result=="FAILED") {}
                catch(OperationCanceledException) when(result=="CANCELED") {}
                Assert(stream.Length==5 && stream.Flushed==(result=="WRITTEN") && returned==stream.Flushed);
            }
            RecoveryWork.Run("REQUEST_ADVANCE",request,()=>{
                using var call=EventOperation.Service("PUBLICATION_CALL");
                call!.Finish(true);
                return new(request,"OK",true);
            });
            RecoveryWork.Run("RETAINED_IMPORT",null,()=>new(null,"UNRESOLVED",false));
            try { RecoveryWork.Run("REGISTRATION",null,()=>throw new IOException("synthetic")); }
            catch(IOException) {}
            try { RecoveryWork.Run("REQUEST_COMPACTION",request,()=>throw new OperationCanceledException()); }
            catch(OperationCanceledException) {}
            ctx.RequireHealthy();
            interrupted=writer.WriterId;
            _=new RecoveryWork(ctx,"HISTORY_RECONCILIATION",null);
            // Simulate loss of the terminal observation without synthesizing an exit.
        }
        var rows=Rows(root);
        JsonElement[] Of(string name)=>rows.Where(x=>Text(x,"event")==name).ToArray();
        JsonElement Link(JsonElement e,string field)=>rows.Single(x=>Text(x,"record_id")==Text(Details(e),field));
        var dispatch=Of("PUBLICATION_DEQUEUED");
        Assert(dispatch.Select(x=>Text(Details(x),"disposition")).SequenceEqual(new[]{"DISPATCH","REFUSE"}));
        foreach(var item in dispatch)
        {
            Assert(Text(Details(Link(item,"queued_record_id")),"phase")=="QUEUED");
            Assert(Details(item).GetProperty("owner_id").GetGuid()==owner && Text(Details(item),"queue_ms")=="1000");
        }
        var replies=Of("PUBLICATION_REPLY_FINISHED");
        Assert(replies.Select(x=>Text(Details(x),"result")).SequenceEqual(new[]{"WRITTEN","FAILED","CANCELED"}));
        foreach(var r in replies)Assert(Text(Details(Link(r,"response_record_id")),"phase")=="RESPONSE_ATTEMPTED");
        Assert(!rows.Any(x=>Text(x,"event").StartsWith("PUBLICATION_ACK_",StringComparison.Ordinal)));
        var exchanges=dispatch.Concat(replies).ToArray();
        Assert(exchanges.Select(x=>Text(Details(x),"service_exchange_id")).Distinct().Count()==5);
        Assert(exchanges.All(x=>Details(x).GetProperty("client_operation_id").ValueKind==JsonValueKind.Null));
        var work=Of("RECOVERY_WORK_STATE");
        var starts=work.Where(x=>Text(Details(x),"phase")=="STARTED").ToArray();
        var ends=work.Where(x=>Text(Details(x),"phase")=="FINISHED").ToArray();
        Assert(starts.Length==5 && starts.Select(x=>Text(x,"attempt_id")).Distinct().Count()==5);
        Assert(ends.Select(x=>Text(Details(x),"result")).SequenceEqual(new[]{"RETURNED","BLOCKED","FAILED","CANCELED"}));
        foreach(var end in ends)
        {
            var start=Link(end,"started_record_id");
            Assert(Text(start,"attempt_id")==Text(end,"attempt_id") && Text(Details(start),"work")==Text(Details(end),"work"));
        }
        Assert(Text(Details(ends[0]),"operation_id")==Text(Details(Of("OPERATION_STARTED").Single()),"operation_id"));
        using var reopened=new EventLogCustody(root,interrupted!.Value,recover:true);
        var pending=reopened.Pending().Single();
        Assert(!reopened.IsCaptured(pending) && pending.RecordVersion==S.CurrentVersion &&
            pending.Correlation.AttemptId==starts.Last().GetProperty("attempt_id").GetGuid());
        Console.WriteLine("PASS current dispatch/refuse, local writes, recovery pairs and unmatched entry retained");
    }
}
