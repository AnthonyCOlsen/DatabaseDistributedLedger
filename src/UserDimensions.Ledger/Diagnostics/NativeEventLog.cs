using System.Runtime.InteropServices;
using System.Text.Json;
using System.Runtime.CompilerServices;

namespace UserDimensions.Ledger;

// Private native diagnostic bridge; not a new SQLite function or SQL control.
// Framing contains only closed diagnostic types and local opaque correlations.
internal static class NativeEventLog
{
    [ThreadStatic] private static EventCallCorrelation? pendingCall;
    internal static void SetCallContext(IntPtr pointer,int length,IntPtr warningAddress)
    {
        pendingCall=null;
        EnsureWriter(warningAddress);
        if(pointer==IntPtr.Zero||length!=48)return;
        var bytes=new byte[48];Marshal.Copy(pointer,bytes,0,48);
        var connection=new Guid(bytes.AsSpan(0,16),bigEndian:true);
        var attempt=new Guid(bytes.AsSpan(16,16),bigEndian:true);
        var statement=new Guid(bytes.AsSpan(32,16),bigEndian:true);
        if(connection!=Guid.Empty&&attempt!=Guid.Empty)
            pendingCall=new(connection,attempt,statement==Guid.Empty?null:statement);
    }
    internal static EventCallCorrelation? TakeCallContext()
    {var result=pendingCall;pendingCall=null;return result;}
    private static readonly object gate=new();
    private static volatile EventLogWriter? writer;
    private static WarningRoute? warnings;
    // Only a synchronous call in the live SQLite lifetime can rely on
    // sqlite3_log. A background failure can straddle shutdown and a new
    // SQLITE_CONFIG_LOG, even if the old native module is still loaded.
    private sealed class WarningRoute
    {
        private static readonly Stream standardError=Console.OpenStandardError();
        private Warning? active;
        internal WarningRoute() { _=standardError; }
        internal void Bind(IntPtr address)
        {
            if(address!=IntPtr.Zero && active is null)
                active=Marshal.GetDelegateForFunctionPointer<Warning>(address);
        }
        internal void Retire()=>Volatile.Write(ref active,null);
        internal void Foreground(string token)
        {
            if(Volatile.Read(ref active) is {} current)current(1);
            else Emergency(token);
        }
        internal static void Emergency(string _) =>
            standardError.Write("EVENT_LOG_PERSISTENCE_FAILED\n"u8);
    }
    private static MutationDatabaseTarget? lastClosedTarget;
    private static readonly Dictionary<Guid,MutationDatabaseTarget> connectionTargets = new();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Warning(int token);
    private static readonly Dictionary<Guid,Guid> locationIds=new();
    private static readonly HashSet<Guid> readyConnections=new();
    private sealed record CommitObligation(EventLogWriter Writer,EventLogCustody.Ticket Ticket,
        string Root,string Sink,string? Fallback,EventLogCustody.Ticket? Override=null,Guid? CapturedDecision=null);
    private static readonly Dictionary<Guid,CommitObligation> completions=new();
    private sealed record CleanupObligation(EventLogWriter Writer,EventLogCustody.Ticket Returned,
        EventLogCustody.Ticket Destroyed,string Root,string Sink,string? Fallback,string ReturnAction,bool ReturnCaptured=false);
    private static readonly Dictionary<Guid,CleanupObligation> cleanups=new();

    private static void Cleanup(EventLogWriter output,EventLogSchema.Correlation c,JsonElement details,
        string root,string sink,string? fallback)
    {
        string action=details.GetProperty("action").GetString()??throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED");
        if(c.ConnectionId is not {} connection)throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED");
        if(action is "CLOSE_REQUESTED" or "CLOSE_V2_REQUESTED")
        {
            lock(gate)if(cleanups.ContainsKey(connection)||cleanups.Count>=64)
                throw new EventLogFailure("EVENT_LOG_CAPACITY");
            // Both return and eventual destruction have custody before SQLite
            // can accept close/deferred destruction. They remain distinct facts.
            var returned=output.Prepare("CONNECTION_CLEANUP",c,root,sink,fallback);
            var destroyed=output.Prepare("CONNECTION_CLEANUP",c,root,sink,fallback);
            var pending=new CleanupObligation(output,returned,destroyed,root,sink,fallback,
                action=="CLOSE_REQUESTED"?"CLOSE_RETURNED":"CLOSE_V2_RETURNED");
            lock(gate)if(!cleanups.TryAdd(connection,pending))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            output.Emit("CONNECTION_CLEANUP",details,c,root,sink,fallback);
            return;
        }
        CleanupObligation? owned;lock(gate)cleanups.TryGetValue(connection,out owned);
        if(action is "CLOSE_RETURNED" or "CLOSE_V2_RETURNED")
        {
            int native=details.GetProperty("native_extended").GetInt32();
            if(owned is null)
            {
                // Operation-entry refusal occurred before the close preflight.
                // It cannot establish successful close or future destruction.
                if(native==0)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                output.Emit("CONNECTION_CLEANUP",details,c,root,sink,fallback);
                return;
            }
            if(action!=owned.ReturnAction||owned.ReturnCaptured)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            owned.Writer.Finish(owned.Returned,details,owned.Root,owned.Sink,owned.Fallback);
            if(native!=0)
            {
                // Native close refused and the handle is still live. This live
                // result retires only its unused destruction obligation.
                owned.Writer.ResolveUnobserved(owned.Destroyed,owned.Root,owned.Sink,owned.Fallback);
                lock(gate)cleanups.Remove(connection);
            }
            else lock(gate)cleanups[connection]=owned with {ReturnCaptured=true};
            return;
        }
        if(action=="DESTROYED")
        {
            if(owned is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            owned.Writer.Finish(owned.Destroyed,details,owned.Root,owned.Sink,owned.Fallback);
            // A failed return capture must retain its separate uncertainty.
            if(owned.ReturnCaptured)lock(gate)cleanups.Remove(connection);
            return;
        }
        output.Emit("CONNECTION_CLEANUP",details,c,root,sink,fallback);
    }

    internal static void BindActiveRequest(MutationDatabaseTarget target,Guid request,int count)
    {
        if(EventCallCorrelation.Current is not {} call)return;
        lock(gate)
        {
            if(!completions.TryGetValue(call.Attempt,out var active))return;
            var original=active.Ticket.Correlation;
            if(original.ConnectionId!=call.Connection ||
                (original.RequestId is {} known && known!=request) ||
                !connectionTargets.TryGetValue(call.Connection,out var destination) ||
                !MutationCallBinding.SameTarget(target,destination))return;
            NativeCommitEventLog.Bind(call,target,request,count);
        }
    }

    internal static void BindCommitRequest(Guid attempt,Guid request)
    {
        CommitObligation? owned;
        lock(gate)completions.TryGetValue(attempt,out owned);
        if(owned is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var bound=owned.Writer.BindRequest(owned.Ticket,request,owned.Root,owned.Sink,owned.Fallback);
        var alternate=owned.Override is {} future?
            owned.Writer.BindRequest(future,request,owned.Root,owned.Sink,owned.Fallback):null;
        lock(gate)
        {
            if(!completions.TryGetValue(attempt,out var current)||current!=owned)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            completions[attempt]=owned with {Ticket=bound,Override=alternate};
        }
    }

    internal static NativeCommitEventLog.ReplyReceipt? ObserveReply(MutationDatabaseTarget target,MutationCallBinding call,MutationPipeReply reply,int? expectedCount=null)
    {
        try
        {
            if(reply.Diagnostic is not {} d || d.ValueKind==JsonValueKind.Null)return null;
            StrictJson.Fields(d,"location_id","ack_id");
            Guid? location=d.GetProperty("location_id").ValueKind==JsonValueKind.Null?null:
                StrictJson.Uuid(StrictJson.Text(d,"location_id"));
            if(location==Guid.Empty)throw new InvalidDataException();
            if(call.Diagnostic is {} correlation && location is {} id)
                lock(gate){if(locationIds.Count<64 || locationIds.ContainsKey(correlation.Connection))locationIds[correlation.Connection]=id;}
            if(d.GetProperty("ack_id").ValueKind==JsonValueKind.Null)return null;
            var observed=reply.Observation??reply.RetainedObservation;
            var ack=observed is not null?PublicationEventLog.Observe(observed):
                reply.PublishedEvent is {} published?PublicationEventLog.ObserveEvent(published,expectedCount):null;
            if(ack is null||ack.AckId!=StrictJson.Uuid(StrictJson.Text(d,"ack_id")))throw new InvalidDataException();
            long? elapsed=writer?.ElapsedMilliseconds;
            ack.Received(target,call.Diagnostic,reply.Request,location);
            if(call.Diagnostic is not {} owner || elapsed is not {} received)return null;
            if(observed is null)
                NativeCommitEventLog.Acknowledged(owner,target,reply.Request,ack,received);
            // Full-manifest observations additionally pass the native request
            // owner's historical continuity checks before they count at COMMIT.
            return new(owner,target,ack,received);
        }
        catch(EventLogFailure){throw;}
        catch { throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED"); }
    }
    // Lazy publication is per SQLite incarnation. The gate protects only
    // the generation and correlation maps, never an append or OS wait.
    private static Lazy<EventLogWriter>? initialized;
    private static EventLogWriter? retiring;
    private static bool stopping;
    private static EventLogFailure? shutdownFailure;

    private static EventLogWriter Start(WarningRoute route,
        Func<Action<string>,Action<string>,EventLogWriter>? factory)
    {
        var value=factory?.Invoke(route.Foreground,WarningRoute.Emergency) ??
            new EventLogWriter("SQLITE_FORK",null,route.Foreground,backgroundFallback:WarningRoute.Emergency);
        try
        {
            value.Emit("COMPONENT_STARTED",new{reason="MODULE_INITIALIZED"},new(),UserSink,"DATABASE");
            return value;
        }
        catch
        {
            try { value.Complete(); } catch { } // Preserve the startup failure.
            throw;
        }
    }

    internal static EventLogWriter EnsureWriter(IntPtr address,
        Func<Action<string>,Action<string>,EventLogWriter>? factory=null)
    {
        Lazy<EventLogWriter> generation;
        lock(gate)
        {
            if(stopping)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if(shutdownFailure is {} error)throw error;
            if(retiring is {} old)
            {
                if(!old.CleanShutdown)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,
                    old.Flush.FirstFailure?.NativeCode ?? 10);
                retiring=null;
            }
            var route=warnings??=new WarningRoute();
            route.Bind(address);
            generation=initialized??=new Lazy<EventLogWriter>(()=>Start(route,factory));
        }
        var value=generation.Value;
        lock(gate)
        {
            if(stopping || !ReferenceEquals(initialized,generation))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            return writer=value;
        }
    }
    internal static EventDiagnosticContext? Context(MutationDatabaseTarget? target,EventCallCorrelation? call)
    {
        lock (gate)
        {
            if (writer is null) return null;
            target = KnownTarget(target, call?.Connection);
            Guid? location = call is {} c && locationIds.TryGetValue(c.Connection, out var id) ? id : null;
            return new(writer, target is null ? UserSink : writer.RegisterTarget(target, call?.Connection), "DATABASE",
                new(DatabaseId:target?.InstanceId,LocationId:location,ConnectionId:call?.Connection,
                    StatementId:call?.Statement,AttemptId:call?.Attempt));
        }
    }

    // Protected by gate. A final native close callback may arrive after its managed
    // handle has been retired. Use only that connection's earlier verified binding.
    private static MutationDatabaseTarget? KnownTarget(MutationDatabaseTarget? target, Guid? connection)
    {
        if (connection is not {} id) return target;
        if (connectionTargets.TryGetValue(id, out var prior))
        {
            if (target is not null && !MutationCallBinding.SameTarget(prior, target))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            return prior;
        }
        if (target is not null)
        {
            if (connectionTargets.Count >= 64) throw new EventLogFailure("EVENT_LOG_CAPACITY");
            connectionTargets.Add(id, target);
        }
        return target;
    }
    internal static void Shutdown()
    {
        Lazy<EventLogWriter> generation;
        MutationDatabaseTarget? target;
        bool outstanding;
        lock(gate)
        {
            if(stopping)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if(shutdownFailure is {} prior)throw prior;
            if(initialized is null)return;
            stopping=true;
            warnings?.Retire();warnings=null;
            generation=initialized;initialized=null;writer=null;
            target=lastClosedTarget;
            outstanding=cleanups.Count!=0 || completions.Count!=0 || connectionTargets.Count!=0;
        }
        pendingCall=null;
        EventLogWriter? current=null;
        EventLogFailure? failure=null;
        try
        {
            current=generation.Value;
            if(outstanding)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
            current.Emit("COMPONENT_STOPPED",new{reason="CLEAN_SHUTDOWN"},new(),
                target is null ? UserSink : current.RegisterTarget(target),"DATABASE");
        }
        catch(Exception error) { failure=EventLogFailure.Storage(error,true); }
        finally
        {
            try { current?.Complete(); }
            catch(Exception error) { failure??=EventLogFailure.Storage(error,true); }
            lock(gate)
            {
                retiring=current;
                shutdownFailure=failure;
                if(failure is null)
                {
                    locationIds.Clear();readyConnections.Clear();connectionTargets.Clear();
                    lastClosedTarget=null;
                }
                stopping=false;
            }
        }
        if(failure is not null)throw failure;
    }
    internal static string UserSink => "@UDDL_USER_EVENTLOG";
    internal static void Receive(ReadOnlySpan<byte> bytes,IntPtr warningAddress,MutationDatabaseTarget? target)
    {
        try
        {
            using var doc=JsonDocument.Parse(bytes.ToArray());
            var v=doc.RootElement;
            StrictJson.Fields(v,"event","connection_id","statement_id","attempt_id","request_id","generation_id","details");
            Guid? Id(string field)
            {
                var item=v.GetProperty(field);
                if(item.ValueKind==JsonValueKind.Null)return null;
                var id=StrictJson.Uuid(item.GetString()!);
                return id==Guid.Empty?null:id;
            }
            var connection=Id("connection_id");
            var output=EnsureWriter(warningAddress);
            Guid? location=null;
            lock(gate)
            {
                if(!ReferenceEquals(writer,output))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                target = KnownTarget(target, connection);
                if(connection is {} id && locationIds.TryGetValue(id,out var mapped))location=mapped;
            }
            var c=new EventLogSchema.Correlation(DatabaseId:target?.InstanceId,LocationId:location,ConnectionId:connection,
                StatementId:Id("statement_id"),AttemptId:Id("attempt_id"),RequestId:Id("request_id"),GenerationId:Id("generation_id"));
            string name=StrictJson.Text(v,"event");
            var details=v.GetProperty("details");
            if(name=="@COMMIT_RETURN")
            {
                FinalizeCommit(c,details);
                return;
            }
            if(name=="COMMIT_FINISHED")
            {
                details=NativeCommitEventLog.Finish(details,c,target,out var request);
                c=c with {RequestId=request??c.RequestId};
            }
            string root=target is null ? UserSink : output.RegisterTarget(target, connection);
            const string sink="DATABASE";
            const string? fallback=null;
            if(name=="COMMIT_STARTED")
            {
                if(c.AttemptId is not {} attempt)throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED");
                lock(gate)if(completions.ContainsKey(attempt)||completions.Count>=64)
                    throw new EventLogFailure("EVENT_LOG_CAPACITY");
                var ticket=output.Prepare("COMMIT_FINISHED",c,root,sink,fallback);
                var alternate=output.Prepare("COMMIT_RETURN_OVERRIDDEN",c,root,sink,fallback);
                lock(gate)if(!completions.TryAdd(attempt,new(output,ticket,root,sink,fallback,alternate)))
                    throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                output.Emit(name,details,c,root,sink,fallback);
            }
            else if(name=="COMMIT_FINISHED")
            {
                CommitObligation? owned;
                lock(gate)completions.TryGetValue(c.AttemptId??Guid.Empty,out owned);
                if(owned is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                if(c.RequestId is {} request && owned.Ticket.Correlation.RequestId is null)
                {
                    BindCommitRequest(c.AttemptId!.Value,request);
                    lock(gate)owned=completions[c.AttemptId.Value];
                }
                if(owned.Ticket.Correlation.RequestId!=c.RequestId)
                    throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                try
                {
                    output.Finish(owned.Ticket,details,owned.Root,owned.Sink,owned.Fallback);
                    lock(gate)completions[c.AttemptId!.Value]=owned with {CapturedDecision=owned.Ticket.Record};
                }
                catch(EventLogFailure failure)
                {
                    // Link only a positively captured immutable decision, never
                    // just the private reserved identity of an absent record.
                    lock(gate)completions[c.AttemptId!.Value]=owned with {CapturedDecision=failure.CapturedRecord};
                    throw;
                }
            }
            else if(name=="CONNECTION_CLEANUP")Cleanup(output,c,details,root,sink,fallback);
            else output.Emit(name,details,c,root,sink,fallback);
            if(name=="SQL_ADMISSION_DECIDED" && target is not null && c.LocationId is not null &&
                c.GenerationId is not null && c.ConnectionId is {} ready &&
                details.GetProperty("disposition").GetString()=="ADMIT")
            {
                bool first;lock(gate)first=readyConnections.Count<64 && readyConnections.Add(ready);
                if(first)output.Emit("COMPONENT_READY",new{ready_scope="DATABASE"},c,root,"DATABASE");
            }
            if(name=="CONNECTION_CLEANUP" && details.GetProperty("action").GetString()=="DESTROYED" &&
                c.ConnectionId is {} destroyed)
                lock(gate)
                {
                    output.ForgetConnection(destroyed);
                    locationIds.Remove(destroyed);readyConnections.Remove(destroyed);
                    if (connectionTargets.Remove(destroyed, out var closed)) lastClosedTarget = closed;
                }
        }
        catch(EventLogFailure){throw;}
        catch { throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED"); }
    }
    private static void FinalizeCommit(EventLogSchema.Correlation correlation,JsonElement details)
    {
        StrictJson.Fields(details,"native_primary","native_extended","overridden",
            "publication_state","possible_submission","next_action");
        CommitObligation? owned;
        lock(gate)completions.TryGetValue(correlation.AttemptId??Guid.Empty,out owned);
        if(owned?.Override is not {} alternate)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        int selected=details.GetProperty("native_extended").GetInt32();
        bool overridden=details.GetProperty("overridden").GetBoolean();
        EventLogFailure? failure=null;
        if(!overridden)
        {
            try {owned.Writer.ResolveUnobserved(alternate,owned.Root,owned.Sink,owned.Fallback);}
            catch(EventLogFailure error)
            {
                failure=error;
                // Preserve an earlier selected native error. Only a normal
                // proposed return is replaced by this final custody failure.
                overridden=selected is 0 or 100 or 101;
                if(overridden)selected=error.NativeCode;
            }
        }
        if(overridden)
        {
            var observation=new {
                supersedes_record_id=owned.CapturedDecision?.ToString("D"),
                native_primary=selected&255,native_extended=selected,
                terminal_reason="EVENT_LOG_FAILURE",
                publication_state=details.GetProperty("publication_state").GetString(),
                possible_submission=details.GetProperty("possible_submission").ValueKind==JsonValueKind.Null?
                    (bool?)null:details.GetProperty("possible_submission").GetBoolean(),
                next_action=details.GetProperty("next_action").GetString()
            };
            // The single pre-reserved alternate keeps its ID on every failure.
            // A failed override never recursively generates another override.
            owned.Writer.Finish(alternate,observation,owned.Root,owned.Sink,owned.Fallback);
        }
        if(failure is not null)throw failure;
        lock(gate)completions.Remove(correlation.AttemptId!.Value);
    }
    internal static void Emit(string name,object details,MutationDatabaseTarget target,EventLogSchema.Correlation correlation)
    {
        try
        {
            Guid? location=correlation.LocationId;
            lock(gate)if(location is null && correlation.ConnectionId is {} connection &&
                locationIds.TryGetValue(connection,out var mapped))location=mapped;
            var output=writer??throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            output.Emit(name,details,correlation with {DatabaseId=target.InstanceId,LocationId=location},
                output.RegisterTarget(target),"DATABASE");
        }
        catch(EventLogFailure){throw;}
        catch { throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true); }
    }
}
