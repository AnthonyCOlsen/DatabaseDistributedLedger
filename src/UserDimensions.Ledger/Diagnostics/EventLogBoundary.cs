namespace UserDimensions.Ledger;

internal static class EventLogBoundary
{
    private sealed class State { internal EventLogFailure? Failure; }
    private static readonly AsyncLocal<State?> current=new();
    internal static EventLogFailure? Failure=>current.Value?.Failure;
    internal static object ManagementTarget(MutationDatabaseTarget target)=>new {
        database_path=target.DatabasePath,instance_root=target.InstanceRoot,
        instance_guid=target.InstanceId,public_key_hex=target.Signer,
        ledger_id_hex=target.LedgerId,genesis_sha512=target.GenesisHash
    };
    internal static IDisposable Enter()
    {
        var prior=current.Value;current.Value=new();
        return new Scope(prior);
    }
    private sealed class Scope(State? prior):IDisposable
    { public void Dispose()=>current.Value=prior; }
    internal static void Observe(MutationCallBinding call,MutationPipeReply reply)
    {
        if(!reply.LoggingFailure && reply.Code!="EVENT_LOG_PERSISTENCE_FAILED")return;
        var failure=new EventLogFailure("EVENT_LOG_UNAVAILABLE",reply.PossibleSubmission) {
            Correlation=new(AttemptId:call.Request,RequestId:
                call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or
                MutationCallOperation.Resume or MutationCallOperation.Lookup or MutationCallOperation.ReadEvent or
                MutationCallOperation.Cancel ? call.Request:null),
            Target=call.Target,PossibleEffect=reply.PossibleSubmission?(bool?)null:false
        };
        if(current.Value is {} state)Interlocked.CompareExchange(ref state.Failure,failure,null);
        EventDiagnostics.Current?.Failed(failure);
    }
}
