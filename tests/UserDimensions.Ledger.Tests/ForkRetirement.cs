#if UDDL_WIN_REGISTERED_WAL
using System.Reflection;
using System.Text.Json;
using UserDimensions.Ledger;
using Correlation = UserDimensions.Ledger.EventLogSchema.Correlation;

internal static partial class Tests
{
    internal static int ForkRetirement()
    {
        var root = Directory.CreateTempSubdirectory("uddl-retirement-").FullName;
        var start = new { reason = "MODULE_INITIALIZED" };
        var stop = new { reason = "CLEAN_SHUTDOWN" };
        var ready = new { ready_scope = "DATABASE" };
        var origin = new Correlation(ConnectionId: Guid.NewGuid(), AttemptId: Guid.NewGuid());
        var cleanup = new { action = "CLOSE_REQUESTED", native_primary = (int?)null,
            native_extended = (int?)null, error_role = "NONE" };
        byte[] Encode(EventLogCustody.Ticket ticket, object details)
        {
            var d = EventLogSchema.Capture(ticket.Event, details, ticket.Correlation);
            return EventLogSchema.Encode(new(ticket.Event, EventLogSchema.Severity(ticket.Event,d),
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 0, ticket.Sequence, ticket.Correlation,
                d, ticket.Record), "SQLITE_FORK", "fixture", ticket.Writer, "DATABASE", 4);
        }
        Guid Seed(string staging, Correlation? rejection, bool prepared = false)
        {
            var id = Guid.NewGuid();
            using var old = new EventLogCustody(staging, id, eventVersion: 4);
            void Stage(string name, Correlation c, object? details)
            {
                var t = old.ReserveUnboundFork(name, c, null, false);
                if (details != null) old.Capture(t, assigned => Encode(assigned, details));
            }
            Stage("COMPONENT_STARTED", new(), start);
            if (rejection is not null)
                Stage("REQUEST_REJECTED", rejection, prepared ? null : new {
                    reason = "STATE", error = new EventLogSchema.Error("NATIVE_ADAPTER_FAILURE"),
                    limit = new EventLogSchema.Limit("UNKNOWN") });
            Stage("SQL_ADMISSION_DECIDED", origin, new { operation = "OPEN", disposition = "REFUSE_OTHER",
                gate_state = "UNKNOWN", generation_available = false, native_primary = 14,
                native_extended = 14, diagnostic = (string?)null });
            Stage("CONNECTION_CLEANUP", origin, cleanup);
            Stage("CONNECTION_CLEANUP", origin, null);
            Stage("CONNECTION_CLEANUP", origin, null);
            return id;
        }
        static EventLogCustody.State Read(string file) =>
            JsonSerializer.Deserialize<EventLogCustody.State>(File.ReadAllBytes(file))!;
        // Neither a name alone nor one matching ID proves a rejection belongs to this OPEN.
        foreach (var rejection in new[] {
            origin with { ConnectionId = Guid.NewGuid() }, origin with { AttemptId = Guid.NewGuid() },
            origin with { ConnectionId = null }, origin with { AttemptId = null },
            origin with { RequestId = Guid.NewGuid() }, origin with { DatabaseId = Guid.NewGuid() },
            origin with { LocationId = Guid.NewGuid() }, origin with { StatementId = Guid.NewGuid() },
            origin with { ReplayId = Guid.NewGuid() }, origin with { GenerationId = Guid.NewGuid() }, origin })
        {
            var staging = Directory.CreateDirectory(Path.Combine(root, Guid.NewGuid().ToString("N"))).FullName;
            var prior = Seed(staging, rejection, prepared: rejection == origin);
            using var old = new EventLogCustody(staging, prior, recover: true);
            Assert(!old.UnboundForkStartup(), "unrelated, bound or prepared rejection");
        }
        Console.WriteLine("PASS 11 mismatched, incomplete, bound or prepared rejection controls");

        foreach (string mode in new[] { "unrelated", "connection", "attempt", "target", "pending",
                                       "prepared", "close", "bound", "rejected", "same-connection", "same-attempt" })
        {
            string dir = Path.Combine(root, mode);
            string staging = Directory.CreateDirectory(Path.Combine(dir, "private")).FullName;
            string instance = Directory.CreateDirectory(Path.Combine(dir, "instance")).FullName;
            var target = new MutationDatabaseTarget(instance + ".DLDB", instance, Guid.NewGuid(),
                new string('0',64), new string('a',64), new string('b',128));
            var c = new Correlation(DatabaseId: target.InstanceId, LocationId: Guid.NewGuid(),
                ConnectionId: mode is "connection" or "same-connection" ? origin.ConnectionId : Guid.NewGuid(),
                AttemptId: mode is "attempt" or "same-attempt" ? origin.AttemptId : Guid.NewGuid(), GenerationId: Guid.NewGuid());
            string binding = MutationCallBinding.TargetDigest(target);
            string Private(Guid id) => Path.Combine(staging, "custody.v3", id.ToString("D"));
            string State(Guid id) => Path.Combine(Private(id), "state.v3.json");
            bool rejected = mode is "rejected" or "same-connection" or "same-attempt";
            int captured = rejected ? 4 : 3;
            var prior = Seed(staging, rejected ? origin : null);
            var saved = Directory.GetFiles(Private(prior)).ToDictionary(p=>p,File.ReadAllBytes);
            var other = Guid.NewGuid();
            byte[]? payload = null;
            if (mode is "bound" or "target")
            {
                using var old = new EventLogCustody(staging,other,eventVersion:4);
                if (mode=="bound")
                {
                    var ticket = old.CaptureImmediate("COMPONENT_READY",c,binding,t=>Encode(t,ready));
                    payload=old.Read(ticket);
                }
                else old.ReserveUnboundFork("COMPONENT_READY",c,null,false);
            }

            // Same isolated staging seam as EventLogTimerTests.CheckDestinations.
            bool closeInjected = false;
            var writer = new EventLogWriter("SQLITE_FORK","fixture",_=>{}, periodicFlush:false,
                close:file=>{ EventLogFile.Close(file); if(mode=="close"){closeInjected=true;throw new IOException();} });
            var store = new EventLogCustody(staging,writer.WriterId,eventVersion:4);
            typeof(EventLogWriter).GetField("custody", BindingFlags.NonPublic|BindingFlags.Instance)!
                .SetValue(writer,store);
            string sink = writer.RegisterTarget(target,c.ConnectionId);
            bool refused=false, historical=false;
            try
            {
                writer.Emit("COMPONENT_STARTED",start,new(),NativeEventLog.UserSink,"DATABASE");
                writer.Check(c,sink,"DATABASE");
                writer.Emit("COMPONENT_READY",ready,c,sink,"DATABASE");
                if (mode=="prepared")
                    writer.Prepare("CONNECTION_CLEANUP",c,sink,"DATABASE");
                if (mode=="pending")
                    store.CaptureImmediate("CONNECTION_CLEANUP",c,binding,t=>Encode(t,cleanup));
                writer.Emit("COMPONENT_STOPPED",stop,new(),sink,"DATABASE");
            }
            catch(EventLogFailure failure)
            {
                refused=true;
                historical=failure.HistoricalFence;
            }
            finally
            {
                writer.Complete();
                writer.ShutdownCompletion.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            }

            var current=Read(State(writer.WriterId));
            var previous=Read(State(prior));
            Assert(previous.Health=="RECOVERING" && previous.HealthRoot==null && previous.Pending.Count==captured &&
                   previous.Prepared.Count==2 && saved.Keys.Count(k=>k.EndsWith(".record",StringComparison.Ordinal))==captured &&
                   saved.Count==Directory.GetFiles(Private(prior)).Length &&
                   saved.All(item=>item.Value.SequenceEqual(File.ReadAllBytes(item.Key))),"original outbox changed");
            bool success = mode is "unrelated" or "bound" or "rejected";
            Assert(refused!=success && writer.CleanShutdown==success && (current.Health=="CLOSED")==success,mode);
            Assert(historical==(mode is "target" or "connection" or "attempt" or "same-connection" or "same-attempt"),mode+" fence");
            Assert(closeInjected==(mode=="close"),mode+" close");
            if(mode=="prepared") Assert(current.Prepared.Count==1);
            if(mode=="pending") Assert(current.Pending.Count==1);
            if(mode=="target") Assert(Read(State(other)).Prepared.Count==1);
            if (success)
            {
                var receipt=Path.Combine(sink,"health",writer.WriterId.ToString("D")+".json");
                using var doc=JsonDocument.Parse(File.ReadAllBytes(receipt));
                Assert(doc.RootElement.GetProperty("state").GetString()=="CLOSED");
                var lines=Directory.GetFiles(sink,"*.jsonl").SelectMany(file=>File.ReadAllLines(file)).ToArray();
                Assert(lines.Any(line=>line.Contains("\"COMPONENT_STOPPED\"")) &&
                       !lines.Any(line=>line.Contains(prior.ToString("D")) || line.Contains("\"COMPLETE\"")));
                if (rejected)
                    Assert(current.Pending.Count == 0 && current.Prepared.Count == 0 &&
                        !lines.Any(line => line.Contains("\"EVENT_LOG_RESUMED\"") || line.Contains("\"REQUEST_REJECTED\"")));
                if(mode=="bound")
                {
                    var bytes=System.Text.Encoding.UTF8.GetString(payload!);
                    Assert(lines.Count(line=>line+"\n"==bytes)==1 && Read(State(other)).Pending.Count==0 &&
                        lines.Any(line=>line.Contains("\"EVENT_LOG_RESUMED\"") && line.Contains("\"UNKNOWN\"")));
                }
            }
            Console.WriteLine($"PASS {mode} clean={writer.CleanShutdown} health={current.Health} historicalFence={historical} prior={captured}+2 unchanged");
        }
        return 0;
    }
}
#endif
