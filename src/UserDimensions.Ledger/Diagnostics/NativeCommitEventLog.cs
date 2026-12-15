using System.Text.Json;
using System.Text.Json.Nodes;

namespace UserDimensions.Ledger;

internal static class NativeCommitEventLog
{
    internal sealed record ReplyReceipt(EventCallCorrelation Call,MutationDatabaseTarget Target,
        PublicationEventLog Ack,long Elapsed);

    private sealed class Facts(EventCallCorrelation call, MutationDatabaseTarget target, Guid request, int count)
    {
        internal readonly EventCallCorrelation Call = call;
        internal readonly MutationDatabaseTarget Target = target;
        internal readonly Guid Request = request;
        internal readonly int Required = count;
        internal Guid? LastAck;
        internal long? Durable,Acknowledged,LastFirst,LastLast,LastElapsed;
        internal bool? Preparation,Acceptance,Possible;internal bool Complete;
        internal string? Code,Terminal;internal EventLogSchema.Limit? Limit;
        internal readonly HashSet<int> DurablePositions=new();
        internal readonly HashSet<int> AcknowledgedPositions=new();
    }
    private static readonly object gate=new();
    private static readonly Dictionary<Guid,Facts> attempts=new();
    private static Facts? Matching(EventCallCorrelation? call, MutationDatabaseTarget target, Guid request)
    {
        return call is not null && attempts.TryGetValue(call.Attempt,out var f) &&
            f.Call.Connection == call.Connection && f.Request == request && MutationCallBinding.SameTarget(f.Target,target) ? f : null;
    }

    // Establish identity only from the locally owned frozen request. A received
    // ACK, a similarly named path, or an interrupted exchange cannot rebind it.
    internal static void Bind(EventCallCorrelation? call,MutationDatabaseTarget target,Guid request,int count)
    {
        if(call is null || request==Guid.Empty || count<1 || count>FrozenIntent.MaxEvents)return;
        lock(gate)
        {
            if(!attempts.ContainsKey(call.Attempt) && attempts.Count<64)
                attempts.Add(call.Attempt,new(call,target,request,count));
        }
    }
    internal static EventDiagnosticObligation? PrepareFrozen(MutationDatabaseTarget target,Guid request,int count)
    {
        if(EventCallCorrelation.Current is not {} c)return null;
        NativeEventLog.BindCommitRequest(c.Attempt,request);
        var context=EventDiagnostics.Current??NativeEventLog.Context(target,c)??
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var obligation=context.Prepare("MUTATION_FROZEN",request:request);
        NativeEventLog.BindActiveRequest(target,request,count);
        return obligation;
    }
    internal static void Submission(MutationDatabaseTarget target,Guid request,int? count)
    {
        if(EventCallCorrelation.Current is not {} c)return;
        lock(gate)if(Matching(c,target,request) is {} f)f.Possible=true;
        NativeEventLog.Emit("SUBMISSION_POSSIBLE",new{required_count=count is {} total?EventLogSchema.Number(total):null},target,
            new(ConnectionId:c.Connection,AttemptId:c.Attempt,StatementId:c.Statement,RequestId:request));
    }
    internal static void Observed(EventCallCorrelation? c,MutationDatabaseTarget target,
        MutationRequestObservation observation,ReplyReceipt? receipt)
    {
        lock(gate)
        {
            var f=Matching(c,target,observation.Request);
            if(f is null || f.Required!=observation.Events.Count)return;
            foreach(var item in observation.Events)
                if(item.RecordedDurable && item.RetainedStatus=="retained" && item.Hash is not null)
                    f.DurablePositions.Add(item.Position+1); // wire position is zero based
            f.Durable=f.DurablePositions.Count;
            if(observation.PreparationConfirmed)f.Preparation=true;
            if(observation.AcceptanceConfirmed)f.Acceptance=true;
            f.Complete|=observation.PublicationComplete;
            if(f.Terminal is null)f.Code=observation.Code;
            if(receipt is not null && receipt.Call.Connection==c!.Connection && receipt.Call.Attempt==c.Attempt &&
                MutationCallBinding.SameTarget(receipt.Target,target))
                RecordAck(f,receipt.Ack,receipt.Elapsed);
        }
    }

    private static void RecordAck(Facts f,PublicationEventLog ack,long elapsed)
    {
        if(ack.Required!=f.Required || ack.Ranges.Count==0 ||
            ack.Ranges.Any(r=>r.First<1 || r.Last<r.First || r.Last>f.Required))return;
        foreach(var range in ack.Ranges)
            for(int p=range.First;p<=range.Last;p++)
            {
                if(f.AcknowledgedPositions.Add(p))f.DurablePositions.Add(p);
            }
        f.Acknowledged=f.AcknowledgedPositions.Count;
        f.Durable=f.DurablePositions.Count;
        // Latest validated receipt and distinct progress are different facts.
        f.LastAck=ack.AckId;f.LastElapsed=elapsed;
        f.LastFirst=ack.Ranges.Count==1?ack.Ranges[0].First:null;
        f.LastLast=ack.Ranges.Count==1?ack.Ranges[0].Last:null;
    }
    internal static void Acknowledged(EventCallCorrelation? call,MutationDatabaseTarget target,Guid request,
        PublicationEventLog ack,long elapsed)
    {
        lock(gate)if(Matching(call,target,request) is {} f)RecordAck(f,ack,elapsed);
    }
    // A remote error code does not carry the service timer's clock, budget or
    // ID. Preserve the authentic code; the service records its own measurements.
    internal static void Returned(EventCallCorrelation? call,MutationDatabaseTarget target,Guid request,string code)
    {
        var (reason,scope)=code switch
        {
            "EVENT_LOG_PERSISTENCE_FAILED" => ("EVENT_LOG_FAILURE","UNKNOWN"),
            "DATABASE_PROOF_INVALID" or "DATABASE_PROOF_REQUIRED" or "DATABASE_PROOF_MISMATCH" or
                "NOT_AUTHORIZED" or "UNAUTHORIZED_AT_POSITION" => ("AUTHORITY_FAILURE","AUTHORITY"),
            "CLIENT_RECONCILIATION_REQUIRED" or "REQUEST_RECOVERY_REQUIRED" or
                "SIGNED_ORIGINAL_REQUIRES_RECOVERY" => ("RECOVERY_REQUIRED","RECOVERY"),
            "PUBLICATION_UNCERTAIN" or "DURABILITY_UNCERTAIN" => ("PUBLICATION_UNCERTAIN","UNKNOWN"),
            "IO_ERROR" => ("STORAGE_FAILURE","UNKNOWN"),
            _ => ("UNKNOWN","UNKNOWN")
        };
        Terminated(call,target,request,code,new(scope),reason);
    }
    internal static void Terminated(EventCallCorrelation? call,MutationDatabaseTarget target,Guid request,
        string code,EventLogSchema.Limit limit,string? reason=null)
    {
        lock(gate)if(Matching(call,target,request) is {} f && f.Terminal is null)
        {
            f.Code=code; f.Limit=limit; f.Terminal=reason??OperationDeadline.Reason(limit);
        }
    }
    internal static JsonElement Finish(JsonElement details,EventLogSchema.Correlation correlation,MutationDatabaseTarget? target,out Guid? request)
    {
        request=null;
        if(correlation.AttemptId is not {} attempt || target is null)return details;
        Facts? f;
        lock(gate)
        {
            if(!attempts.TryGetValue(attempt,out f) || f.Call.Connection!=correlation.ConnectionId ||
                !MutationCallBinding.SameTarget(f.Target,target) ||
                (correlation.RequestId is {} existing && existing!=f.Request))return details;
            attempts.Remove(attempt);
        }
        request=f.Request;
        var d=JsonNode.Parse(details.GetRawText())!.AsObject();
        static string? Count(long? n)=>n is {} x?EventLogSchema.Number(x):null;
        d["required_count"]=Count(f.Required);d["durable_count"]=Count(f.Durable);
        d["acknowledged_count"]=Count(f.Acknowledged);d["last_ack_id"]=f.LastAck?.ToString("D");
        d["last_ack_coverage_first"]=f.LastFirst;d["last_ack_coverage_last"]=f.LastLast;
        d["last_ack_elapsed_ms"]=Count(f.LastElapsed);
        d["preparation_confirmed"]=f.Preparation;d["acceptance_confirmed"]=f.Acceptance;
        d["possible_submission"]=f.Possible;
        d["publication_state"]=f.Complete?"COMPLETE":f.Durable>0?"PARTIAL":f.Acceptance==true?"ACCEPTED_PENDING":
            f.Preparation==true?"PREPARED":f.Possible==true?"POSSIBLE_SUBMISSION":"UNKNOWN";
        if(f.Code is not null)d["service_code"]=f.Code;
        if(d["result"]?.GetValue<string>()=="FAILURE" &&
           d["terminal_reason"]?.GetValue<string>()!="NATIVE_FAILURE" && f.Terminal is not null)
        {
            d["terminal_reason"]=f.Terminal;
            d["limit"]=JsonSerializer.SerializeToNode(f.Limit,EventLogSchema.Json);
        }
        return JsonSerializer.SerializeToElement(d);
    }
}
