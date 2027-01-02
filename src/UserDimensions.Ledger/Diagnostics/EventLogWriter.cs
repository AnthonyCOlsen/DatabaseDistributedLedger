using System.Diagnostics;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Each caller owns its append through public completion. Never hold
// the correlation gate or a product lifecycle lock during a storage wait.
internal sealed partial class EventLogWriter : IDisposable
{
    internal const int MaximumParticipants = 256;
    internal const int MaximumWaitMilliseconds = 5000;
    private readonly object gate = new();
    private readonly SemaphoreSlim append = new(1,1);
    private readonly SemaphoreSlim capacity = new(MaximumParticipants, MaximumParticipants);
    [ThreadStatic] private static bool insideWriter;
    private readonly Dictionary<Guid,int> waited=new();
    private readonly string component;
    private readonly bool unavailableAtStart;
    private readonly string? build;
    private readonly Action<string> fallback, backgroundFallback;
    private readonly Func<DateTimeOffset> utc;
    private readonly Func<long> monotonic;
    private readonly long started = Stopwatch.GetTimestamp();
    private Guid writer = Guid.NewGuid();
    private long elapsedOrigin;
    private readonly Dictionary<string, EventLogDirectory> sinks = new(Paths.Comparer);
    private readonly List<EventLogSchema.Correlation> unresolved = new();
    private readonly HashSet<(Guid?,Guid?)> failedTargets=new();
    private readonly HashSet<(Guid?,Guid?)> unclassifiedFailures=new();
    private readonly Dictionary<(Guid?,Guid?),HashSet<Guid>> recoverableFailures=new();
    private readonly Dictionary<Guid,EventLogCustody.Ticket> historical=new();
    private EventLogCustody? custody;
    private long lastElapsed;
    private volatile bool closed;
    private bool stopped;
    private volatile bool disposed;
    private Task? deferredClose;
    private readonly object shutdownGate = new();
    private readonly TaskCompletionSource<EventLogFailure?> retired =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? cleanup;
    private volatile bool closeRefused, closedReceipt;
    internal Task ShutdownCompletion
    {
        get { lock(shutdownGate) return cleanup ?? deferredClose ?? Task.CompletedTask; }
    }
    // The cleanup task may still be unwinding after releasing custody.
    // Publish the actual disposition, not the task scheduler's timing.
    internal bool CleanShutdown => disposed && closedReceipt && !closeRefused && !Flush.Failed;
    internal readonly OptionalLogFlush Flush;
    private string? selectedRoot;
    private long recoveredCount;
    private bool resumePending;
    private sealed record Job(string Name, JsonElement Details, EventLogSchema.Correlation Correlation,
        string Root, string Sink, string? FallbackRoot, long Timestamp, long Elapsed, EventLogCustody.CapacityWait Wait,
        bool ReserveOnly = false, EventLogCustody.Ticket? Prepared = null, bool BindRequestOnly = false, bool ResolveUnusedOverride = false, bool Probe = false, ServiceRecoveryProof? Recovery=null, EventLogCustody.Ticket? Historical=null,bool ValidationCompletion=false
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        ,PilotCheckpoint.Permit? Pilot=null
#endif
        )
    {
        internal long Deadline => Wait.Deadline;
    }
    internal Guid WriterId {get{lock(gate)return writer;}}
    private long RawElapsed
    {
        get { lock (gate) return lastElapsed = Math.Max(lastElapsed, Math.Max(0, monotonic())); }
    }
    internal long ElapsedMilliseconds=>Math.Max(0,RawElapsed-elapsedOrigin);
    internal EventLogWriter(string component, string? build, Action<string> fallback,
        Func<DateTimeOffset>? utc = null, Func<long>? monotonic = null, bool unavailableAtStart = false,
        bool periodicFlush = true, TimeProvider? flushClock = null,
        Action<Microsoft.Win32.SafeHandles.SafeFileHandle>? synchronize = null, Action<FileStream>? close = null,
        Action<string>? backgroundFallback = null)
    {
        this.component = component; this.build = build; this.fallback = fallback;
        this.backgroundFallback = backgroundFallback ?? fallback;
        this.unavailableAtStart = unavailableAtStart;
        Flush = new OptionalLogFlush(periodicFlush && !unavailableAtStart, LateFailure, flushClock, synchronize, close);
        this.utc = utc ?? (() => DateTimeOffset.UtcNow);
        this.monotonic = monotonic ?? (() => Math.Max(0, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds));
    }
    internal Guid Emit(string name, object details, EventLogSchema.Correlation correlation,
        string root, string sink, string? fallbackRoot = null,long? deadline=null,CancellationToken cancellation=default) =>
        Submit(name,details,correlation,root,sink,fallbackRoot,deadline:deadline,cancellation:cancellation).Record;
    internal EventLogCustody.Ticket Prepare(string name, EventLogSchema.Correlation correlation,
        string root,string sink,string? fallbackRoot=null,long? deadline=null,CancellationToken cancellation=default,ServiceRecoveryProof? recovery=null,bool validationCompletion=false) =>
        Submit(name,null,correlation,root,sink,fallbackRoot,reserveOnly:true,deadline:deadline,cancellation:cancellation,recovery:recovery,validationCompletion:validationCompletion);
    internal EventLogCustody.Ticket BindRequest(EventLogCustody.Ticket ticket,Guid request,string root,string sink,string? fallbackRoot=null) =>
        Submit(ticket.Event,null,ticket.Correlation with {RequestId=request},root,sink,fallbackRoot,
            prepared:ticket,bindRequestOnly:true);
    internal void ResolveUnobserved(EventLogCustody.Ticket ticket,string root,string sink,string? fallbackRoot=null) =>
        Submit(ticket.Event,null,ticket.Correlation,root,sink,fallbackRoot,
            prepared:ticket,resolveUnusedOverride:true);
    internal void Check(EventLogSchema.Correlation correlation,string root,string sink,string? fallbackRoot=null) =>
        Submit("COMPONENT_READY",null,correlation,root,sink,fallbackRoot,probe:true);
    internal void Finish(EventLogCustody.Ticket ticket,object details,string root,string sink,string? fallbackRoot=null,
        long? deadline=null,CancellationToken cancellation=default) =>
        Submit(ticket.Event,details,ticket.Correlation,root,sink,fallbackRoot,prepared:ticket,deadline:deadline,cancellation:cancellation);
    private EventLogCustody.Ticket Submit(string name,object? details,EventLogSchema.Correlation correlation,
        string root,string sink,string? fallbackRoot,bool reserveOnly=false,EventLogCustody.Ticket? prepared=null,bool bindRequestOnly=false,bool resolveUnusedOverride=false,bool probe=false,long? deadline=null,CancellationToken cancellation=default,ServiceRecoveryProof? recovery=null,EventLogCustody.Ticket? historicalTicket=null,bool validationCompletion=false
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        ,PilotCheckpoint.Permit? pilot=null
#endif
        )
    {
        // Diagnostic-only startup never probes or creates an unqualified sink.
        if(unavailableAtStart || insideWriter || closed)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        long begin=Stopwatch.GetTimestamp();
        int spent=prepared?.WaitedMilliseconds??0;
        if(prepared is not null)lock(gate)spent=Math.Max(spent,waited.GetValueOrDefault(prepared.Record));
        int budget=MaximumWaitMilliseconds-spent;
        if(deadline is {} limit)budget=Math.Min(budget,
            (int)Math.Clamp((limit-begin)*1000.0/Stopwatch.Frequency,0,MaximumWaitMilliseconds));
        if(cancellation.IsCancellationRequested)budget=0;
        if(budget<=0)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",prepared is not null);
        long expires=begin+(long)(Stopwatch.Frequency*(budget/1000.0));
        if(deadline is {} cutoff)expires=Math.Min(expires,cutoff);
        if(!capacity.Wait(0))throw new EventLogFailure("EVENT_LOG_CAPACITY");
        bool acquired=false,succeeded=false;
        try
        {
            insideWriter=true;
            using var scope=EventDiagnostics.Enter(null);
            JsonElement captured=default;
            try
            {
                if(details is not null)captured=EventLogSchema.Capture(name,details,correlation);
                else if(!EventLogSchema.ReadableEvent(EventLogSchema.CurrentVersion,name))throw new InvalidDataException();
            }
            catch { Report();throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED"); }
            int remaining=(int)Math.Clamp((expires-Stopwatch.GetTimestamp())*1000.0/Stopwatch.Frequency,0,budget);
            try { acquired=append.Wait(remaining,cancellation); }
            catch(OperationCanceledException) { throw new EventLogFailure("EVENT_LOG_UNAVAILABLE"); }
            if(!acquired || closed || stopped || cancellation.IsCancellationRequested || Stopwatch.GetTimestamp()>=expires)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            var job=new Job(name,captured,correlation,root,sink,fallbackRoot,
                utc().ToUnixTimeMilliseconds(),RawElapsed,new(expires,cancellation),reserveOnly,prepared,
                bindRequestOnly,resolveUnusedOverride,probe,recovery,historicalTicket,validationCompletion);
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            if (pilot is not null) job=job with {Pilot=pilot};
#endif
            var result=Execute(job);
            succeeded=true;
            return result with {WaitedMilliseconds=checked(spent+
                (int)Math.Ceiling(Stopwatch.GetElapsedTime(begin).TotalMilliseconds))};
        }
        finally
        {
            insideWriter=false;
            if(acquired)append.Release();
            capacity.Release();
            if(prepared is not null)lock(gate)
            {
                if(succeeded)waited.Remove(prepared.Record);
                else waited[prepared.Record]=Math.Min(MaximumWaitMilliseconds,
                    spent+(int)Math.Min(MaximumWaitMilliseconds,Math.Ceiling(Stopwatch.GetElapsedTime(begin).TotalMilliseconds)));
            }
        }
    }
    internal void Omitted(string token)
    {
        // Kept as a fail-closed adapter for pre-v2 encoding call sites. It must
        // never increment an omission counter or allow ordinary success.
        Report();
        throw new EventLogFailure(token);
    }
    private void Report(bool background=false)
    {
        try { (background ? backgroundFallback : fallback)("EVENT_LOG_PERSISTENCE_FAILED"); } catch { }
    }
    private (string Root, EventLogDirectory Directory) Sink(string root)
    {
        if (root == NativeEventLog.UserSink) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        if (!sinks.TryGetValue(root, out var directory))
        {
            if (sinks.Count >= 65) throw new EventLogFailure("EVENT_LOG_CAPACITY");
            directory = new(root, writer, Flush);
            directory.EnsureRoot();
            sinks.Add(root, directory);
        }
        return (root, directory);
    }
    private void Initialize(string root)
    {
        if (custody is not null) return;
        if (component == "SQLITE_FORK")
        {
            custody = new(ForkStagingRoot(), writer,eventVersion:EventLogSchema.CurrentVersion);
            return;
        }
        var capture = Sink(root);
        Recover(capture.Root);
        custody = new(capture.Root, writer,eventVersion:EventLogSchema.CurrentVersion);
    }
    private void Recover(string root)
    {
        string parent = Path.Combine(root, "custody.v3");
        if (!Directory.Exists(parent)) return;
        MutationPrivateStorage.ValidatePrivateRoot(parent);
        foreach (string path in Directory.GetDirectories(parent))
        {
            if (!Guid.TryParseExact(Path.GetFileName(path), "D", out var old) || old == Guid.Empty)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            EventLogCustody previous;
            try { previous = new(root, old, recover: true); }
            catch (IOException e) when ((e.HResult & 0xffff) is 11 or 32 or 33) { continue; }
            using (previous)
            using (var output = new EventLogDirectory(root, old))
            {
                output.EnsureRoot();output.BindCustody(root);
                previous.ReconcilePruning();
                if (previous.HasSettledReceipt()) continue;
                previous.PublishHealth(root, "RECOVERING");
                previous.RetireReadable();
                foreach (var pending in previous.Pending())
                {
                    var ticket=previous.ReconcileCapturedPayload(pending);
                    if (!previous.IsCaptured(ticket)) { unresolved.Add(ticket.Correlation);
                        if(ticket.Recovery is not null)lock(gate)historical.Add(ticket.Record,ticket);
                        resumePending=true;continue; }
                    byte[] line = previous.Read(ticket);
                    using var saved = JsonDocument.Parse(line);
                    if (saved.RootElement.GetProperty("sink").GetString() != "SERVICE" ||
                        saved.RootElement.GetProperty("component").GetString() != component)
                    {
                        unresolved.Add(ticket.Correlation);
                        resumePending = true;
                        continue;
                    }
                    // Re-emission preserves every original field, including record ID,
                    // writer clock and selected sink. Duplicate complete copies are
                    // identical; no SQL or publication is submitted by this recovery.
                    output.Append(line, utc().ToUnixTimeMilliseconds(),ticket.RecordVersion);
                    previous.MarkReadable(ticket,output.CurrentSegment);
                    recoveredCount++;resumePending=true;
                }
                previous.PublishHealth(root, "RECOVERING", previous.Pending().Any(t => !previous.IsCaptured(t)));
                previous.RetireReadable();
            }
        }
    }
    internal EventLogCustody.Ticket[] Outstanding(MutationDatabaseTarget target)
    {
        string digest=MutationCallBinding.TargetDigest(target);
        lock(gate)return historical.Values.Where(t=>t.Correlation.DatabaseId==target.InstanceId &&
            t.Recovery?.TargetDigest==digest).ToArray();
    }
    internal void Establish(EventLogCustody.Ticket ticket,object detail,string root)=>
        Submit(ticket.Event,detail,ticket.Correlation,root,"SERVICE",null,historicalTicket:ticket);

#if UDDL_WAL_TARGET_READER
    internal void ResolveAbandonedWal(PilotCheckpoint owner, string root)
    {
        var ticket = owner.Ticket;
        PilotCheckpoint.Require(owner.Abandoned && Replacement(ticket.Correlation) == owner);
        Submit(ticket.Event, null, ticket.Correlation, root, "SERVICE", null,
            resolveUnusedOverride:true, historicalTicket:ticket);
    }
#endif
    internal void ResolveConfirmedUnsigned(EventLogCustody.Ticket ticket, MutationRequestObservation facts, string root)
    {
        if (ticket.Event != "PUBLICATION_DURABLE" || ticket.Correlation.RequestId != facts.Request ||
            ticket.Recovery is not ServiceLogRecovery proof || !proof.ConfirmsUnsigned(facts))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        Submit(ticket.Event, null, ticket.Correlation, root, "SERVICE", null,
            resolveUnusedOverride: true, historicalTicket: ticket);
    }

    private EventLogCustody.Ticket RecoverEstablished(Job job,EventLogCustody.Ticket ticket)
    {
        lock(gate)if(!historical.TryGetValue(ticket.Record,out var known) || known!=ticket)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        if(component!="LEDGER_SERVICE" || job.Sink!="SERVICE" || ticket.Recovery is null)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        string root=custody!.Root;
        using var old=new EventLogCustody(root,ticket.Writer,recover:true);
        var pending=old.Pending().Single(t=>t.Record==ticket.Record);
        if(pending.RecordVersion!=ticket.RecordVersion || pending.Correlation!=ticket.Correlation || pending.Event!=ticket.Event ||
            (pending.Sequence==0 && pending.Recovery!=ticket.Recovery))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        pending=old.ReconcileCapturedPayload(pending);
#if UDDL_WAL_TARGET_READER
        if (job.ResolveUnusedOverride && Replacement(ticket.Correlation) is { Abandoned:true } owner)
            old.ResolveAbandonedWal(pending, owner);
        else
#endif
        if (job.ResolveUnusedOverride)
        {
            if (pending.Event != "PUBLICATION_DURABLE" || old.IsCaptured(pending))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            old.ResolveUnobserved(pending);
        }
        else
        {
            if(!old.IsCaptured(pending))
                pending=old.Capture(pending,assigned=>EventLogSchema.Encode(
                    new(job.Name,EventLogSchema.Severity(job.Name,job.Details),null,null,
                        assigned.Sequence,assigned.Correlation,job.Details,assigned.Record,"RECOVERED"),
                    component,null,ticket.Writer,"SERVICE",assigned.RecordVersion));
            using var output=new EventLogDirectory(root,ticket.Writer);
            output.EnsureRoot();output.BindCustody(root);
            output.Append(old.Read(pending),utc().ToUnixTimeMilliseconds(),pending.RecordVersion);
            old.MarkReadable(pending,output.CurrentSegment);
            recoveredCount++;
        }
        old.PublishHealth(root,"RECOVERING",unknown:old.Pending().Any(t=>!old.IsReadable(t)));
        old.RetireReadable(job.Wait);
        lock(gate)historical.Remove(ticket.Record);
        unresolved.Remove(ticket.Correlation);
#if UDDL_WAL_TARGET_READER
        replacements.TryRemove((ticket.Correlation.DatabaseId, ticket.Correlation.LocationId), out _);
#endif
        resumePending=true;
        return pending;
    }
    private static bool SameTarget(EventLogSchema.Correlation a, EventLogSchema.Correlation b) =>
        a.DatabaseId == b.DatabaseId && a.LocationId == b.LocationId;
    private void RecoverCapturedCurrent(Job job)
    {
        var key=(job.Correlation.DatabaseId,job.Correlation.LocationId);
        if(unclassifiedFailures.Contains(key) || !recoverableFailures.TryGetValue(key,out var required) ||
            custody is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        // Keep exclusive incarnation ownership throughout reconciliation. This
        // observes the outbox only; it never invokes Ledger or retries a mutation.
        custody.ReloadForRecovery();
        var pending=custody.Pending();
        var known=new HashSet<Guid>(pending.Where(custody.IsReadable).Select(t=>t.Record));
        required.ExceptWith(known);
        custody.RetireReadable(job.Wait);
        foreach(var sink in sinks.Values)sink.Dispose();
        sinks.Clear();
        var output=Sink(job.Root);output.Directory.BindCustody(custody.Root);
        long recovered=0;
        foreach(var original in custody.Pending())
        {
            if(Stopwatch.GetTimestamp()>=job.Deadline)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if (component == "SQLITE_FORK" && custody.Destination(original) != ForkBinding(job.Root)) continue;
            var ticket=custody.ReconcileCapturedPayload(original);
            if(!custody.IsCaptured(ticket))continue;
            byte[] line=custody.Read(ticket);
            output.Directory.Append(line,utc().ToUnixTimeMilliseconds(),ticket.RecordVersion);
            custody.MarkReadable(ticket,output.Directory.CurrentSegment);
            required.Remove(ticket.Record);recovered++;
        }
        var remaining=custody.Pending().Where(t=>!custody.IsReadable(t)).ToArray();
        // Missing or merely prepared observations do not prove the original
        // outcome. Leave that target fenced even if other bytes were delivered.
        if(required.Count!=0 || remaining.Any(t=>SameTarget(t.Correlation,job.Correlation)))
        {
            custody.PublishHealth(output.Root,"RECOVERING",unknown:true);
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        custody.PublishHealth(output.Root,"RECOVERING",unknown:remaining.Length!=0 || unresolved.Count!=0);
        custody.RetireReadable(job.Wait);
        bool otherFailures=failedTargets.Any(target=>target!=key) || priorUnbound.Count!=0;
        var details=EventLogSchema.Capture("EVENT_LOG_RESUMED",new {
            recovered_count=EventLogSchema.Number(recovered),
            unresolved_count=otherFailures?null:EventLogSchema.Number(remaining.Length+unresolved.Count),
            completeness=remaining.Length==0 && unresolved.Count==0 && !otherFailures?"COMPLETE":"UNKNOWN"
        },new());
        Deliver(job with {Name="EVENT_LOG_RESUMED",Details=details,Correlation=new(),
            Probe=false,ReserveOnly=false,Prepared=null});
        recoverableFailures.Remove(key);failedTargets.Remove(key);
        custody.PublishHealth(selectedRoot??output.Root,!Flush.Failed && failedTargets.Count==0?"HEALTHY":"RECOVERING",
            unknown:unclassifiedFailures.Count!=0 || unresolved.Count!=0);
    }
    private static bool IsValidationObservation(Job job)
    {
        if (job.ReserveOnly)
            return job.Name == "OPERATION_FINISHED" && job.ValidationCompletion;
        return job.Name is "OPERATION_STARTED" or "OPERATION_FINISHED" &&
            job.Details.ValueKind == JsonValueKind.Object &&
            job.Details.GetProperty("operation").GetString() == "VALIDATE";
    }

    private EventLogCustody.Ticket Deliver(Job job)
    {
        if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        bool fork = component == "SQLITE_FORK";
        if (job.FallbackRoot is not null || job.Sink != (fork ? "DATABASE" : "SERVICE"))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        Initialize(job.Root);
        if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        string? destination = null;
        if (fork)
        {
            if (job.Root == NativeEventLog.UserSink)
            {
                if (ConnectionRoot(job.Correlation.ConnectionId) is not {} bound) return StageUnbound(job);
                job = job with { Root = bound };
            }
            destination = ForkBinding(job.Root, job.Correlation.DatabaseId);
            Flush.RequireAvailable(job.Root);
            ReconcileFork(job, destination);
            if (job.Prepared is {} owed && custody!.Destination(owed) != destination)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        else if (!Paths.Comparer.Equals(custody!.Root, job.Root))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        Flush.RequireAvailable(job.Root);
        if(job.Prepared is null && custody!.Allocated==long.MaxValue)
        {
            if(custody.Pending().Count!=0)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            string captureRoot=custody.Root;
            CloseSegments();
            if (!Flush.CurrentJob.IsCompletedSuccessfully || Flush.Failed)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            custody.PublishHealth(selectedRoot ?? job.Root,"CLOSED");
            custody.Dispose();
            lock(gate){writer=Guid.NewGuid();elapsedOrigin=job.Elapsed;}
            custody=new(captureRoot,writer,eventVersion:EventLogSchema.CurrentVersion);stopped=false;
            var start=EventLogSchema.Capture("COMPONENT_STARTED",new {
                reason=component=="SQLITE_FORK"?"MODULE_INITIALIZED":"PROCESS_START"
            },new());
            Deliver(job with {Name="COMPONENT_STARTED",Details=start,Correlation=new(),ReserveOnly=false,Prepared=null,
                Probe=false,BindRequestOnly=false,ResolveUnusedOverride=false,Historical=null,Recovery=null});
        }
        if(resumePending)
        {
            resumePending=false;
            var details=EventLogSchema.Capture("EVENT_LOG_RESUMED",new {
                recovered_count=EventLogSchema.Number(recoveredCount),
                unresolved_count=(string?)null,
                completeness="UNKNOWN"
            },new());
            Deliver(job with {Name="EVENT_LOG_RESUMED",Details=details,Correlation=new(),ReserveOnly=false,Prepared=null,
                Probe=false,BindRequestOnly=false,ResolveUnusedOverride=false,Historical=null,Recovery=null});
        }
        if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
#if UDDL_WAL_PILOT
        if(job.Historical is {} retained && PilotPending is {} pendingPilot)
            PilotCheckpoint.Require(retained == pendingPilot.Ticket && PilotExact(pendingPilot) &&
                pendingPilot.SettlementStarted);
#elif UDDL_WAL_TARGET_READER
        if (job.Historical is {} retained && Replacement(retained.Correlation) is {} replacement)
            PilotCheckpoint.Require(retained == replacement.Ticket && PilotExact(replacement) &&
                replacement.SettlementStarted);
#endif
        if(job.Historical is {} originalTicket)return RecoverEstablished(job,originalTicket);
        // Recovery has to authenticate the original block bytes. Its read-only
        // validation records still require full custody, deadlines and readability.
        // This exception grants no admission or publication capability.
        if ((unresolved.Any(c => SameTarget(c, job.Correlation)) || MatchesPriorUnbound(job.Correlation))
            && !IsValidationObservation(job)
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            && !PilotAllows(job)
#endif
            )
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE") { HistoricalFence = true };
        if(job.ResolveUnusedOverride)
        {
            var original=job.Prepared??throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            custody!.ResolveUnobserved(original);
            custody.PublishHealth(job.Root,Flush.Failed?"RECOVERING":"HEALTHY");
            return original;
        }
        if(job.BindRequestOnly)return custody!.BindRequest(job.Prepared ??
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE"),job.Correlation.RequestId ??
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE"));
        if(job.Probe && failedTargets.Contains((job.Correlation.DatabaseId,job.Correlation.LocationId)))
            RecoverCapturedCurrent(job);
        if(failedTargets.Contains((job.Correlation.DatabaseId,job.Correlation.LocationId)) &&
            (job.ReserveOnly || job.Name=="COMPONENT_READY" || job.Name=="SQL_ADMISSION_DECIDED" &&
                job.Details.GetProperty("disposition").GetString()=="ADMIT"))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        bool closing = job.Name == "COMPONENT_STOPPED";
        if (closing)
        {
            if (Flush.FirstFailure is {} fault) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,fault.NativeCode);
            if (failedTargets.Count != 0 || unresolved.Count != 0)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            custody!.RequireCleanStop(job.Prepared);
        }
        if(job.Probe)
        {
            var observed=Sink(job.Root);
            custody!.PublishHealth(observed.Root,!Flush.Failed && failedTargets.Count==0?"HEALTHY":"RECOVERING",
                unknown:unclassifiedFailures.Count!=0 || unresolved.Count!=0);
            return new(writer,0,Guid.Empty,job.Name,job.Correlation);
        }
        if(job.ReserveOnly)
            return custody!.Reserve(job.Name,job.Correlation,job.Recovery,destination,
                EventLogSchema.CurrentVersion,durableReservation:true,wait:job.Wait);
        byte[] line=Array.Empty<byte>();
        byte[] Encode(EventLogCustody.Ticket assigned)
        {
            var observation = new EventLogSchema.Observation(job.Name,
                EventLogSchema.Severity(job.Name, job.Details), job.Timestamp, Math.Max(0,job.Elapsed-elapsedOrigin),
                assigned.Sequence, job.Correlation, job.Details, assigned.Record);
            return line=EventLogSchema.Encode(observation,component,build,writer,job.Sink,assigned.RecordVersion);
        }
        var ticket=job.Prepared is {} prepared ? custody!.Capture(prepared,Encode)
            : custody!.CaptureImmediate(job.Name,job.Correlation,destination,Encode,job.Wait);
        try
        {
            if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
            var output = Sink(job.Root);
            output.Directory.BindCustody(custody.Root);
            output.Directory.Append(line,utc().ToUnixTimeMilliseconds(),ticket.RecordVersion);
            selectedRoot = output.Root;
            Flush.RequireAvailable(output.Root);
            if (closing)
            {
                custody.MarkReadable(ticket,output.Directory.CurrentSegment);
                stopped=true;
                Task running=Flush.Stop();
                CloseSegments();
                custody.RetireReadable(job.Wait);
                if(Flush.FirstFailure is {} failure)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,failure.NativeCode);
                if(running.IsCompletedSuccessfully)PublishClosed(output.Root);
                else
                {
                    custody.PublishHealth(output.Root,"HEALTHY");
                    deferredClose=AfterFlush(running,output.Root);
                }
            }
            else custody.CompleteAppend(ticket,output.Directory.CurrentSegment,output.Root,
                Flush.Failed || failedTargets.Count!=0 || unresolved.Count!=0 ? "RECOVERING" : "HEALTHY",
                unclassifiedFailures.Count!=0 || unresolved.Count!=0,job.Wait);
            return ticket;
        }
        catch(EventLogFailure failure){failure.CapturedRecord=ticket.Record;throw;}
        catch(Exception error) {throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,
            EventLogFailure.StorageCode(error)){CapturedRecord=ticket.Record};}
    }
    private EventLogCustody.Ticket Execute(Job job)
    {
        try
        {
            var ticket=Deliver(job);
            string? root=job.Root==NativeEventLog.UserSink ? ConnectionRoot(job.Correlation.ConnectionId) : job.Root;
            if(root is not null)Flush.RequireAvailable(root);
            if(job.Wait.Expired)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
            return ticket;
        }
        catch(EventLogFailure error) when (error.HistoricalFence)
        {
            Report();
            throw;
        }
        catch(Exception error)
        {
            // A refused stop before capture created no new obligation. Custody can still
            // count the original debt under its state lock. Preserve any earlier uncertainty.
            bool knownDebt = job.Name == "COMPONENT_STOPPED" && error is EventLogFailure { KnownUndrained: true }
                && !Flush.Failed && failedTargets.Count == 0 && unclassifiedFailures.Count == 0 && unresolved.Count == 0;
            var target=(job.Correlation.DatabaseId,job.Correlation.LocationId);
            if(!job.Probe || !failedTargets.Contains(target))
            {
                var record=(error as EventLogFailure)?.CapturedRecord??job.Prepared?.Record;
                if(record is {} id)
                {
                    if(!recoverableFailures.TryGetValue(target,out var records))
                        recoverableFailures.Add(target,records=new());
                    records.Add(id);
                }
                else unclassifiedFailures.Add(target);
            }
            failedTargets.Add(target);
            Report();
            Unavailable(job.Root==NativeEventLog.UserSink ? ConnectionRoot(job.Correlation.ConnectionId) : job.Root,
                unknown: !knownDebt);
            throw EventLogFailure.Storage(error,true);
        }
    }

    private void Unavailable(string? root,bool owned=false,bool unknown=true)
    {
        try
        {
            if(custody is null || root is null || root==NativeEventLog.UserSink)return;
            if(component=="SQLITE_FORK") _=ForkBinding(root);
            else if(!Paths.Comparer.Equals(custody.Root,root))return;
            if(owned || sinks.ContainsKey(root) || Paths.Comparer.Equals(selectedRoot,root))
                custody.PublishHealth(root,"UNAVAILABLE",unknown);
        }
        catch { } // The synchronous failure remains authoritative.
    }

    // The failure is latched before the callback. Never hold the flush
    // gate while publishing health or calling the process emergency channel.
    private async Task LateFailure(OptionalLogFlush.Fault fault)
    {
        insideWriter=true;
        try { Report(background:true); }
        finally { insideWriter=false; }
        await append.WaitAsync().ConfigureAwait(false);
        try
        {
            insideWriter=true;
            using var scope=EventDiagnostics.Enter(null);
            if(fault.Writer==writer)Unavailable(fault.Root,owned:true);
        }
        finally { insideWriter=false; append.Release(); }
    }

    private void PublishClosed(string root)
    {
        if (closeRefused) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        custody!.PublishHealth(root,"CLOSED");
        closedReceipt=true;
    }

    // No timeout cancels an OS flush. Keep the original custody lease and
    // withhold CLOSED until that job has checked its retired handle's close.
    private async Task AfterFlush(Task running,string? stopRoot)
    {
        await running.ConfigureAwait(false);
        await append.WaitAsync().ConfigureAwait(false);
        try
        {
            insideWriter=true;
            using var scope=EventDiagnostics.Enter(null);
            if(stopRoot is not null && !Flush.Failed && failedTargets.Count==0)
                PublishClosed(stopRoot);
        }
        catch { closeRefused=true;Report(background:true);Unavailable(stopRoot,owned:true); }
        finally
        {
            try { custody?.Dispose(); }
            catch { closeRefused=true;Report(background:true); }
            finally { disposed=true;insideWriter=false;append.Release(); }
        }
    }

    private void CloseSegments()
    {
        Exception? first=null;
        foreach(var (root,sink) in sinks)
        {
            try { sink.Dispose(); }
            catch(Exception error)
            {
                first??=error;
                Unavailable(root,owned:true);
            }
        }
        if(first is not null)throw EventLogFailure.Storage(first,true);
        sinks.Clear();
    }

    // This owner outlives a caller's wait. Never abandon the semaphore
    // waiter or release a segment still claimed by the optional sync job.
    private async Task ReleaseWhenAvailable(Task running)
    {
        await append.WaitAsync().ConfigureAwait(false);
        EventLogFailure? failure=null;
        try
        {
            insideWriter=true;
            using var scope=EventDiagnostics.Enter(null);
            if(!disposed && deferredClose is null)
            {
                try { CloseSegments(); }
                catch(Exception error) { failure=EventLogFailure.Storage(error,true); }
                if(!running.IsCompletedSuccessfully)deferredClose=AfterFlush(running,null);
                else
                {
                    try { custody?.Dispose(); }
                    catch(Exception error) { failure??=EventLogFailure.Storage(error,true); }
                    if(failure is not null)closeRefused=true;
                    disposed=true;
                }
            }
            if(failure is not null){closeRefused=true; Report(background:true);}
        }
        finally
        {
            insideWriter=false;
            append.Release();
            retired.TrySetResult(failure);
        }
        if(deferredClose is not null)await deferredClose.ConfigureAwait(false);
    }

    internal void Complete()
    {
        lock(shutdownGate)
        {
            closed=true;
            if(cleanup is null)
            {
                var running=Flush.Stop();
                cleanup=Task.Run(()=>ReleaseWhenAvailable(running));
            }
        }
        // A reentrant caller cannot wait on its own append. Cleanup is
        // already independently owned and will run once the owner leaves.
        if(insideWriter || !retired.Task.Wait(MaximumWaitMilliseconds))
        {
            closeRefused=true;
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        }
        if(retired.Task.Result is {} error)throw error;
    }
    public void Dispose()=>Complete();
}
