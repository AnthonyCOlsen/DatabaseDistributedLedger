using System.Diagnostics;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Immutable diagnostic context travels with an already authenticated operation.
// It has no signing material and is never used for an authorization decision.
internal sealed record EventDiagnosticContext(EventLogWriter Writer,string Root,string Sink,
    EventLogSchema.Correlation Correlation,string? FallbackRoot=null)
{
    // Only verified checkpoints witnessed by this authenticated operation.
    // A concurrent execution has a different context, even for the same target.
    private sealed record ProjectionPosition(Guid Checkpoint, Guid Generation);
    private ProjectionPosition? lastProjectionPosition;

    internal void ObserveCheckpoint(Guid checkpoint, Guid generation)
        => Volatile.Write(ref lastProjectionPosition, new ProjectionPosition(checkpoint, generation));

    internal void ProjectionFailed(Exception error, Guid replay)
    {
        var position = Volatile.Read(ref lastProjectionPosition);
        Emit("PROJECTION_FAILED", new {
            error = EventDiagnostics.Error(error), checkpoint_id = position?.Checkpoint.ToString("D")
        }, replay: replay, generation: position?.Generation);
    }

    internal PublicationExchange? Exchange {get;init;}
    internal Guid? DispatchOwner {get;init;}
    internal RecoveryWork? Recovery {get;init;}
    internal long? LoggingDeadline {get;init;}
    internal CancellationToken LoggingCancellation {get;init;}
    private readonly FaultState fault=new();
    private sealed class FaultState { internal EventLogFailure? Failure; }
    internal EventLogFailure? Failure=>fault.Failure;
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    internal PilotCheckpoint.Permit? Pilot { get; set; }
#endif
#if UDDL_WAL_TARGET_READER
    internal PilotCheckpoint.Permit? SettlementRefusal { get; set; }
#endif
    internal void Check()
    {
        RequireHealthy();
        try{
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            if (Pilot is {} p) Writer.PilotDiagnostic(p,"COMPONENT_READY",null,this,Correlation);
            else
#endif
            Writer.Check(Correlation,Root,Sink,FallbackRoot);
        }
        catch(Exception error){Failed(error);throw;}
    }
    internal void RequireHealthy()
    {
        if(fault.Failure is {} failure)throw failure;
    }
    internal void Failed(Exception error)
    {
        var failure=error as EventLogFailure??new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        failure.Correlation??=Correlation;
        Interlocked.CompareExchange(ref fault.Failure,failure,null);
    }
    internal void Emit(string name,object details,Guid? request=null,Guid? replay=null,Guid? generation=null)
        => EmitRecord(name,details,request,replay,generation);
    internal Guid? EmitRecord(string name,object details,Guid? request=null,Guid? replay=null,Guid? generation=null)
    {
        var c=Correlation with {
            RequestId=request??Correlation.RequestId,ReplayId=replay??Correlation.ReplayId,
            GenerationId=generation??Correlation.GenerationId
        };
        try {
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            if (Pilot is {} p) return Writer.PilotDiagnostic(p,name,details,this,c);
#endif
#if UDDL_WAL_TARGET_READER
            if (name == "REQUEST_REJECTED" && SettlementRefusal is {} refusal)
                return Writer.PilotDiagnostic(refusal,name,details,this,c);
#endif
            return Writer.Emit(name,details,c,Root,Sink,FallbackRoot,LoggingDeadline,LoggingCancellation);
        }
        catch(Exception error) { Failed(error); return null; }
    }
    internal EventDiagnosticObligation Prepare(string name,Guid? request=null,Guid? replay=null,Guid? generation=null,ServiceRecoveryProof? recovery=null,bool validationCompletion=false)
    {
        RequireHealthy();
        var c=Correlation with {
            RequestId=request??Correlation.RequestId,ReplayId=replay??Correlation.ReplayId,
            GenerationId=generation??Correlation.GenerationId
        };
        try { return new(this,Writer.Prepare(name,c,Root,Sink,FallbackRoot,LoggingDeadline,LoggingCancellation,recovery,validationCompletion)); }
        catch(Exception error){Failed(error);throw;}
    }

}

// Dispose never invents an outcome. An interrupted or uncertain effect retains
// its original prepared obligation for authoritative recovery.
internal sealed class EventDiagnosticObligation(EventDiagnosticContext context,EventLogCustody.Ticket ticket)
{
    private bool completed;
    internal Guid RecordId=>ticket.Record;
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    internal EventLogCustody.Ticket WalTestTicket => ticket;
#endif
    internal void ResolveNotOccurred()
    {
        if(completed)throw new InvalidOperationException("Logging obligation already completed.");
        context.RequireHealthy();
        try
        {
            context.Writer.ResolveUnobserved(ticket,context.Root,context.Sink,context.FallbackRoot);
            completed=true;
        }
        catch(Exception error){context.Failed(error);throw;}
    }
    internal void Complete(object details) =>
        Complete(details,context.LoggingDeadline,context.LoggingCancellation);

    internal void Complete(object details,long? deadline,CancellationToken cancellation)
    {
        if(completed)throw new InvalidOperationException("Logging obligation already completed.");
        try
        {
            context.Writer.Finish(ticket,details,context.Root,context.Sink,context.FallbackRoot,deadline,cancellation);
            completed=true;
        }
        catch(Exception error){context.Failed(error);throw;}
    }
}

internal static class EventDiagnostics
{
    private static readonly AsyncLocal<EventDiagnosticContext?> current=new();
    internal static EventDiagnosticContext? Current=>current.Value;
    internal static void RequireHealthy()=>Current?.RequireHealthy();
    internal static EventDiagnosticObligation? Prepare(string name,Guid? request=null,Guid? replay=null,Guid? generation=null)
        =>Current?.Prepare(name,request,replay,generation);
    internal static IDisposable Enter(EventDiagnosticContext? value)
    {
        var prior=current.Value;current.Value=value;return new Scope(prior);
    }
    private sealed class Scope(EventDiagnosticContext? prior):IDisposable
    { public void Dispose()=>current.Value=prior; }
    internal static void Emit(string name,object details,Guid? request=null,Guid? replay=null,Guid? generation=null)
        =>Current?.Emit(name,details,request,replay,generation);
    internal static EventLogSchema.Error Error(Exception error)=>new(error is EventLogFailure?"EVENT_LOG_PERSISTENCE_FAILED":error is LedgerException le?le.Code:error is UnauthorizedAccessException?"ACCESS_DENIED":error is IOException?"IO_ERROR":"UNEXPECTED_EXCEPTION");
    internal static void Checkpoint(ProjectionStagingWriter.VerifiedProgress progress,Guid? replay=null)
    {
        if(OperatingSystem.IsLinux()||OperatingSystem.IsWindows())
        {
            Current?.ObserveCheckpoint(progress.Checkpoint, progress.Generation);
            Emit("PROJECTION_CHECKPOINT_COMMITTED",CheckpointDetails(progress),replay:replay,generation:progress.Generation);
        }
    }
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static object CheckpointDetails(ProjectionStagingWriter.VerifiedProgress progress)=>new{
        checkpoint_id=progress.Checkpoint.ToString("D"),history_revision=progress.HistoryDigest,
        applied_event_count=EventLogSchema.Number(progress.MaterializedCount)
    };
    internal static object PhaseDetails(string phase,string? history=null,long? processed=null,long? total=null)=>new{
        phase,history_revision=history,
        processed_event_count=processed is {} p?Count(p):null,total_event_count=total is {} n?Count(n):null
    };
    internal static void Phase(string phase,Guid replay,Guid? generation=null,string? history=null,long? processed=null,long? total=null)
        =>Emit("REPLAY_PHASE_CHANGED",PhaseDetails(phase,history,processed,total),replay:replay,generation:generation);
    internal static string ReplayReason(string? reason)=>reason switch {
        "manual"=>"MANUAL","missing_database"=>"MISSING_DATABASE","history_change"=>"HISTORY_CHANGE",_=>"RECOVERY"
    };
    internal static string RejectionReason(Exception error)=>error switch {
        JsonException or FormatException or ArgumentException=>"INVALID_ARGUMENT",
        LedgerException {Code:"INVALID_ARGUMENT" or "BAD_EVENT" or "BAD_FRAME"}=>"INVALID_ARGUMENT",
        LedgerException {Code:"DATABASE_PROOF_REQUIRED" or "DATABASE_PROOF_INVALID" or "DATABASE_PROOF_MISMATCH"}=>"AUTHENTICATION",
        LedgerException {Code:"SERVICE_BINDING_MISMATCH" or "LOCATION_IDENTITY_UNAVAILABLE"}=>"BINDING",
        LedgerException {Code:"RESOURCE_LIMIT"}=>"RESOURCE",
        LedgerException {Code:"UNSUPPORTED_PLATFORM"}=>"UNSUPPORTED",
        OperationCanceledException=>"TIMEOUT",
        _=>"STATE"
    };
    internal static object ObservationDetails(string phase,MutationRequestObservation observed)
    {
        long durable=observed.Events.Count(e=>e.RecordedDurable && e.RetainedStatus=="retained" && e.Hash is not null);
        string outcome=observed.PublicationComplete?"COMPLETE":durable>0?"PARTIAL":
            observed.CancellationConfirmed?"TERMINAL_ZERO":observed.ExecutionFenced?"BLOCKED":"PENDING";
        return StateDetails(phase,outcome,observed.Events.Count,durable,observed.Code,
            observed.PublicationComplete||observed.CancellationConfirmed?"NONE":observed.ExecutionFenced?"WAIT_REPAIR":"LOOKUP");
    }
    internal static void Observation(string phase,MutationRequestObservation observed)
        =>Emit("SERVICE_REQUEST_STATE",ObservationDetails(phase,observed),observed.Request);
    // An owner error crosses readiness and queued completions before reaching the
    // response writer. Retain just the secondary indication for that exception's
    // lifetime; do not carry a target's writer, correlation or payload to callers.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Exception, object> coldOpenFailures = new();
    private static readonly object secondaryLoggingFailure = new();

    internal static Exception ColdOpenFailure(Exception primary, EventDiagnosticContext? owner)
    {
        if (owner?.Failure is null || primary is EventLogFailure) return primary;
        var result = WithLoggingFailure(primary, owner);
        coldOpenFailures.GetValue(result, static _ => secondaryLoggingFailure);
        return result;
    }

    internal static bool HasLoggingFailure(Exception error, EventDiagnosticContext? request = null)
        => error is EventLogFailure || request?.Failure is not null || coldOpenFailures.TryGetValue(error, out _);

    internal static Exception WithLoggingFailure(Exception original,EventDiagnosticContext? context)
    {
        if(context?.Failure is null || HasLoggingFailure(original))return original;
        if(original is LedgerException le)
            return new LedgerException(le.Code,le.ExitCode,
                le.Message.Contains("EVENT_LOG_PERSISTENCE_FAILED",StringComparison.Ordinal)?le.Message:
                le.Message+" EVENT_LOG_PERSISTENCE_FAILED",le.Details);
        // Preserve the original type/outcome; private boundary state carries
        // secondary logging failure, not an invented replacement product error.
        return original;
    }
    internal static object StateDetails(string phase,string outcome="PENDING",
        long? required=null,long? durable=null,string? code=null,string next="NONE") =>
        new {phase,outcome,required_count=required is null?null:Count(required),
            durable_count=durable is null?null:Count(durable),error=new EventLogSchema.Error(code),next_action=next};
    internal static string Count(long? value)=>EventLogSchema.Number(value!.Value);
    internal static void State(string phase,string outcome="PENDING",Guid? request=null,
        long? required=null,long? durable=null,string? code=null,string next="NONE")
    {
        if(request is null && Current?.Correlation.RequestId is null)return;
        Emit("SERVICE_REQUEST_STATE",StateDetails(phase,outcome,required,durable,code,next),request);
    }
}
