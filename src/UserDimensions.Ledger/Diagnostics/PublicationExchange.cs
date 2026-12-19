using System.Diagnostics;

namespace UserDimensions.Ledger;

// Constructed only after proof consumption. No fork operation UUID is authenticated
// by this protocol, so the service never infers one from the attempt or ACK.
internal sealed record PublicationExchange(Guid Id,string Call)
{
    internal static PublicationExchange? For(MutationCallOperation operation) => operation switch {
        MutationCallOperation.Prepare => new(Guid.NewGuid(),"PREPARE"),
        MutationCallOperation.PreparePublication => new(Guid.NewGuid(),"PREPARE_PUBLICATION"),
        MutationCallOperation.Resume => new(Guid.NewGuid(),"RESUME"),
        MutationCallOperation.Lookup => new(Guid.NewGuid(),"LOOKUP"),
        _ => null
    };

    internal void Removed(EventDiagnosticObligation obligation,Guid queued,Guid owner,
        bool refuse,long inserted,long removed)
    {
        long elapsed=Math.Max(0,Stopwatch.GetElapsedTime(inserted,removed).Ticks/TimeSpan.TicksPerMillisecond);
        obligation.Complete(new {
            service_exchange_id=Id,client_operation_id=(Guid?)null,call=Call,owner_id=owner,
            queued_record_id=queued,disposition=refuse?"REFUSE":"DISPATCH",queue_ms=EventLogSchema.Number(elapsed)
        });
    }

    // Observe at the transport boundary, before durable logging can consume time
    // or an independent cancellation can change the reported cause.
    internal long? WriteEnded { get; private set; }
    internal EventLogSchema.Limit? WriteCause { get; private set; }

    // Only a completed local write and flush establishes WRITTEN. A logging failure
    // must not turn a completed transport into a fictitious failed send.
    internal async Task Write(Stream stream,byte[] reply,CancellationToken token,
        EventDiagnosticObligation terminal,Guid response,Guid? operation,Guid? ack,OperationDeadline? deadline=null,
        SemaphoreSlim? writes=null)
    {
        void Finish(string result,Exception? error)
        {
            terminal.Complete(new {
                service_exchange_id=Id,client_operation_id=(Guid?)null,call=Call,
                response_record_id=response,operation_id=operation,ack_id=ack,result,
                error=error is null ? new EventLogSchema.Error(null) : EventDiagnostics.Error(error)
            });
        }
        try { await MutationPipeProtocol.WriteSerialized(stream,reply,token,writes).ConfigureAwait(false); }
        catch(Exception error)
        {
            WriteEnded=Stopwatch.GetTimestamp();
            if(error is OperationCanceledException interrupted && deadline is not null)
                WriteCause=OperationDeadline.Interrupted(interrupted,deadline.Input,deadline);
            try { Finish(error is OperationCanceledException?"CANCELED":"FAILED",error); }
            catch(EventLogFailure) { /* original transport failure remains primary */ }
            throw;
        }
        WriteEnded=Stopwatch.GetTimestamp();
        try { Finish("WRITTEN",null); }
        catch(EventLogFailure) { /* obligation has marked the context failed */ }
    }
}

internal sealed class RecoveryWork
{
    internal Guid? OperationId { get; set; }
    private readonly EventDiagnosticContext context;
    private readonly EventDiagnosticObligation finish;
    private readonly Guid started;
    private readonly string work;

    internal RecoveryWork(EventDiagnosticContext parent,string work,Guid? request)
    {
        this.work=work;
        context=parent with {
            Correlation=parent.Correlation with { AttemptId=Guid.NewGuid(),RequestId=request },
            Recovery=this
        };
        finish=context.Prepare("RECOVERY_WORK_STATE");
        Guid? id=context.EmitRecord("RECOVERY_WORK_STATE",Details("STARTED",null,null,new(null)));
        context.RequireHealthy();
        started=id ?? throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    private object Details(string phase,Guid? start,string? result,EventLogSchema.Error error) => new {
        phase,owner_id=context.DispatchOwner,work,started_record_id=start,operation_id=OperationId,result,error
    };

    internal static MutationRecoveryObservation Run(string work,Guid? request,Func<MutationRecoveryObservation> action)
    {
        if (EventDiagnostics.Current is not {} parent) return action();
        var unit=new RecoveryWork(parent,work,request);
        using var scope=EventDiagnostics.Enter(unit.context);
        MutationRecoveryObservation observed;
        try { observed=action(); }
        catch(Exception error)
        {
            try
            {
                unit.finish.Complete(unit.Details("FINISHED",unit.started,error is OperationCanceledException?"CANCELED":"FAILED",
                    EventDiagnostics.Error(error)));
            }
            catch(EventLogFailure) { /* retain original error and secondary logging fault */ }
            throw;
        }
        bool blocked=!observed.Progressed && work is ("REQUEST_ADVANCE" or "RETAINED_IMPORT");
        unit.finish.Complete(unit.Details("FINISHED",unit.started,blocked?"BLOCKED":"RETURNED",new(blocked?observed.Code:null)));
        unit.context.RequireHealthy();
        return observed;
    }
}
