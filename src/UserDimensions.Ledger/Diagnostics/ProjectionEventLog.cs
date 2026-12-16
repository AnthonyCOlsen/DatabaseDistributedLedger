namespace UserDimensions.Ledger;

// Owner-thread diagnostic deduplication; no extra inventory or authority pass.
internal sealed class ProjectionEventLog
{
    private string? previousRevision,previousResult,lastBlocked;
    private long? previousDelay;
    private ProjectionApplicationContext? previousContext;
    private string trigger="STARTUP";
    internal void Begin(long delay,ProjectionApplicationContext context)
    {
        trigger=previousDelay is null?"STARTUP":previousDelay!=delay?"CONFIG_CHANGED":previousContext!=context?"RECONNECT":"PERIODIC";
        if(trigger is "STARTUP" or "CONFIG_CHANGED" or "RECONNECT")
            EventDiagnostics.Emit("ELIGIBILITY_SCAN_STATE",new{trigger,state="STARTED",error=new EventLogSchema.Error()});
        EventDiagnostics.RequireHealthy();
        previousDelay=delay;previousContext=context;
    }
    internal void Evaluated(IReadOnlyList<SignedBlock> history,ProjectionStagingWriter.VerifiedProgress? previous,long now,long delay)
    {
        try
        {
            if(!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())return;
            var cutoff=checked(now-delay*1000);
            string revision=ProjectionReplayPlan.HistoryFingerprint(history);
            if(previousRevision is not null && previousRevision!=revision && trigger=="PERIODIC")trigger="HISTORY_CHANGED";
            int eligible=0,pending=0;
            foreach(var b in history)
            {
                if(b.Event is not {Kind:<0x20})continue;
                if(b.Timestamp<=cutoff||previous?.Applied.GetValueOrDefault(b.Id)==b.Hash)eligible++;else pending++;
            }
            string result=revision+":"+delay+":"+eligible+":"+pending;
            bool changed=result!=previousResult||lastBlocked is not null;
            if(changed || trigger is "STARTUP" or "CONFIG_CHANGED" or "RECONNECT")
            {
                EventDiagnostics.Emit("PROJECTION_ELIGIBILITY_EVALUATED",new{
                    trigger,history_revision=revision,cutoff_utc_ms=EventLogSchema.Number(cutoff),delay_seconds=delay,
                    eligible_count=EventLogSchema.Number(eligible),pending_age=EventLogSchema.Number(pending),
                    pending_authorization=(string?)null,pending_dependencies=(string?)null
                });
                EventDiagnostics.Emit("ELIGIBILITY_SCAN_STATE",new{trigger,state="COMPLETED",error=new EventLogSchema.Error()});
            }
            EventDiagnostics.RequireHealthy();
            previousResult=result;previousRevision=revision;previousDelay=delay;lastBlocked=null;
        }
        catch(Exception error)
        {
            EventDiagnostics.Current?.Failed(error);
            EventDiagnostics.RequireHealthy();
            throw;
        }
    }
    internal void Blocked(Exception error)
    {
        try
        {
            string code=EventDiagnostics.Error(error).Code??"UNEXPECTED_EXCEPTION";
            if(lastBlocked==code && trigger=="PERIODIC")return;
            EventDiagnostics.Emit("ELIGIBILITY_SCAN_STATE",new{trigger,state="BLOCKED",error=new EventLogSchema.Error(code)});
            if(EventDiagnostics.Current?.Failure is null)lastBlocked=code;
        }
        catch(Exception logging){EventDiagnostics.Current?.Failed(logging);}
    }
}
