using System.Diagnostics;

namespace UserDimensions.Ledger;

// Reserve the completion's private identity before work starts. Public sequence
// and observation time belong to the actual terminal observation, after nested
// operations. Disposal cannot invent an outcome for an interrupted operation.
internal sealed class EventOperation : IDisposable
{
    private readonly Guid id;
    internal Guid Id => id;
    private readonly long start;
    private readonly EventDiagnosticContext context;
    private readonly EventDiagnosticObligation completion;
    private readonly string operation;
    private readonly EventDiagnosticContext enclosingContext;
    private readonly OperationDeadline? clientExchange;
    private readonly Stopwatch? measured;
    private bool ended;
    private readonly IDisposable scope;
    private EventOperation(EventDiagnosticContext context,string operation,long? budget,
        Stopwatch? measured=null,OperationDeadline? owner=null,bool individualExchange=false)
    {
        enclosingContext=context;
        clientExchange=individualExchange?owner:null;
        id=owner?.Id??Guid.NewGuid();
        start=owner?.Start??Stopwatch.GetTimestamp();
        long? deadline=context.LoggingDeadline;
        if(budget is {} milliseconds)
        {
            long own=start+(long)(Stopwatch.Frequency*(milliseconds/1000.0));
            deadline=deadline is {} inherited?Math.Min(inherited,own):own;
        }
        context=context with {LoggingDeadline=deadline,
            LoggingCancellation=clientExchange?.Token??context.LoggingCancellation};
        this.context=context;this.operation=operation;
        this.measured=measured;
        completion=context.Prepare("OPERATION_FINISHED",validationCompletion:operation=="VALIDATE");
        context.Emit("OPERATION_STARTED",new{operation_id=id,operation,budget_ms=Count(budget)});
        context.RequireHealthy();
        if(operation=="PUBLICATION_CALL" && context.Recovery is {} work) work.OperationId=id;
        scope=EventDiagnostics.Enter(context);
    }
    private static string? Count(long? n)=>n is {} x?EventLogSchema.Number(x):null;
    internal static EventOperation? Client(MutationDatabaseTarget target,MutationCallBinding call,long budget,OperationDeadline owner)
    {
        if(call.Diagnostic is not {} c || call.Operation is not (MutationCallOperation.Prepare or
            MutationCallOperation.PreparePublication or MutationCallOperation.Resume or MutationCallOperation.Lookup or
            MutationCallOperation.ReadEvent or MutationCallOperation.Cancel))return null;
        var context=EventDiagnostics.Current??NativeEventLog.Context(target,c)??throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        return new(context with {Correlation=context.Correlation with {RequestId=call.Request}},
            "PUBLICATION_CALL",budget,owner:owner,individualExchange:true);
    }
    internal static EventOperation? Service(string operation,long? budget=null,OperationDeadline? owner=null) =>
        EventDiagnostics.Current is {} context?new(context,operation,budget,owner:owner):null;
    internal static EventOperation? BlockValidation(long seconds,Stopwatch measured) =>
        EventDiagnostics.Current is {} context?
            new(context,"VALIDATE",checked(seconds*1000),measured):null;
    internal void Fail(Exception error,string? code)
    {
        var cause=(error as LedgerException)?.DiagnosticLimit;
        if(cause is { OperationId:null })
        {
            cause=cause with { OperationId=id };
            ((LedgerException)error).DiagnosticLimit=cause;
        }
        Finish(false,code,cause:cause);
    }

    internal void Finish(bool success,string? code=null,bool canceled=false,EventLogSchema.Limit? cause=null,long? observedEnd=null)
    {
        if(ended)return;
        ended=true; // A failed delivery must not rewrite the selected outcome.
        long elapsed=Math.Max(0,(long)(measured?.Elapsed??Stopwatch.GetElapsedTime(start,observedEnd??Stopwatch.GetTimestamp())).TotalMilliseconds);
        var limit=cause??new EventLogSchema.Limit(success?"NONE":"UNKNOWN");
        try
        {
            var details=new {operation_id=id,operation,result=success?"SUCCESS":canceled?"CANCELED":"FAILURE",
                elapsed_ms=Count(elapsed),limit,error=new EventLogSchema.Error(code)};
            if(clientExchange is null)completion.Complete(details);
            else
            {
                // The exchange has ended. Its reserved ticket keeps its cumulative
                // logging budget, the caller's cancellation and all enclosing bounds.
                using var stop=CancellationTokenSource.CreateLinkedTokenSource(
                    clientExchange.Input,enclosingContext.LoggingCancellation);
                long deadline=Math.Min(clientExchange.EnclosingDeadline,
                    enclosingContext.LoggingDeadline??long.MaxValue);
                completion.Complete(details,deadline==long.MaxValue?null:deadline,stop.Token);
            }
            if(success)context.RequireHealthy();
        }
        catch(Exception error)
        {
            context.Failed(error);
            // An earlier product error remains primary. The boundary carries the
            // context's secondary logging failure; never replace it here.
            if(success)throw;
        }
    }
    public void Dispose()=>scope.Dispose();
}
