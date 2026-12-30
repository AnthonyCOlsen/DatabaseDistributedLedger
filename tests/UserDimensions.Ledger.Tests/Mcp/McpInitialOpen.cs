#if UDDL_WIN_REGISTERED_WAL
using System.Reflection;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal static class McpInitialOpen
{
    private static void Need(bool ok, string where)
    {
        if (!ok) throw new InvalidDataException(where);
    }

    private static (int Rc, int Log, byte[] Reply) Call(McpNativeRead session, Guid connection, int op, string body)
    {
        byte[] data = Encoding.UTF8.GetBytes(body), frame = new byte[32 + data.Length], correlation = new byte[48];
        "UDDLNA01"u8.CopyTo(frame);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(8), op);
        BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(12), op == 1 ? 0 : 1);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(28), data.Length);
        data.CopyTo(frame, 32);
        Binary.GuidBytes(connection).CopyTo(correlation, 0);
        Binary.GuidBytes(Guid.NewGuid()).CopyTo(correlation, 16);
        byte[] reply = new byte[292];
        var input = GCHandle.Alloc(frame, GCHandleType.Pinned);
        var output = GCHandle.Alloc(reply, GCHandleType.Pinned);
        var log = GCHandle.Alloc(correlation, GCHandleType.Pinned);
        try
        {
            NativeEventLog.SetCallContext(log.AddrOfPinnedObject(), 48, IntPtr.Zero);
            int logging = 0;
            int rc = McpNativeRead.Exchange(input.AddrOfPinnedObject(), frame.Length,
                output.AddrOfPinnedObject(), reply.Length, ref logging, session);
            Need(reply.AsSpan(0, 8).SequenceEqual("UDDLNR01"u8) &&
                BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(8)) == rc, "reply");
            return (rc, logging, reply);
        }
        finally { log.Free(); output.Free(); input.Free(); }
    }

    // One fresh process and private directory per case, like a one-connection helper.
    internal static int Run(string mode)
    {
        if (mode is not ("healthy" or "blocked" or "fault")) return 2;
        var root = Directory.CreateTempSubdirectory("uddl-mcp-open-").FullName;
        string stage = Directory.CreateDirectory(Path.Combine(root, "outbox")).FullName;
        string instance = Directory.CreateDirectory(Path.Combine(root, "instance")).FullName;
        string sink = Path.Combine(instance, "eventlog");
        if (mode == "blocked") File.WriteAllBytes(sink, []);
        // As in ForkRetirement, inject private custody before the writer starts.
        // There must be no fallback to the user's persistent fork outbox.
        EventLogCustody? isolated = null;
        using var writer = NativeEventLog.EnsureWriter(IntPtr.Zero, (warn, fallback) =>
        {
            var log = new EventLogWriter("SQLITE_FORK", null, warn, backgroundFallback: fallback);
            isolated = new EventLogCustody(stage, log.WriterId, eventVersion: EventLogSchema.CurrentVersion);
            typeof(EventLogWriter).GetField("custody", BindingFlags.NonPublic | BindingFlags.Instance)!
                .SetValue(log, isolated);
            return log;
        });
        var store = isolated ?? throw new InvalidOperationException("Run each case in its own process.");
        bool StartupStaged()
        {
            var start = store.Pending().Single();
            return start.Event == "COMPONENT_STARTED" && store.IsCaptured(start) && store.Destination(start) is null;
        }
        Need(StartupStaged(), "startup");
        var connection = Guid.NewGuid();
        var target = new MutationDatabaseTarget(Path.Combine(instance, "fixture.db"), instance,
            Guid.NewGuid(), new string('1', 64), new string('2', 64), new string('3', 128));
        bool identified = false, verified = false, retired = false;
        var session = new McpNativeRead(path =>
        {
            var ctx = EventDiagnostics.Current ?? throw new InvalidDataException("missing context");
            Need(ctx.Root == NativeEventLog.UserSink && ctx.Correlation.ConnectionId == connection &&
                StartupStaged() && path == target.DatabasePath, "initial context");
            identified = true;
            if (mode == "fault") ctx.Failed(new EventLogFailure("EVENT_LOG_UNAVAILABLE"));
            return new(target, Guid.NewGuid(), () => verified = true,
                _ => throw new InvalidOperationException("unexpected projection"), () => retired = true);
        }, Stream.Null);
        var open = Call(session, connection, 1, target.DatabasePath);
        Need(identified, "identity callback");
        if (mode == "healthy")
        {
            Need(open.Rc == 0 && open.Log == 0 && !retired && session.Target(1) == target &&
                open.Reply.AsSpan(56).StartsWith("CONNECTION_BOUND"u8), "bound OPEN");
            string file = Path.Combine(sink, "health", writer.WriterId.ToString("D") + ".json");
            using var health = JsonDocument.Parse(File.ReadAllBytes(file));
            var status = health.RootElement;
            Need(status.GetProperty("state").GetString() == "HEALTHY" &&
                status.GetProperty("readable_through").GetString() == "1" &&
                status.GetProperty("pending_count").GetString() == "0", "startup delivery");
            var next = Call(session, connection, 11, "");
            Need(next.Rc == 0 && next.Log == 0 && verified &&
                next.Reply.AsSpan(56).StartsWith("ORIGINAL_IDENTITY_BOUND"u8), "operation 11");
            Console.WriteLine("healthy staged=1 OPEN=0 delivered=1 pending=0 operation11=0 verified=1");
        }
        else
        {
            Need(open.Rc == 10 && open.Log == 10 && retired && session.Target(1) == null &&
                open.Reply.AsSpan(56).StartsWith("EVENT_LOG_PERSISTENCE_FAILED"u8), "refusal");
            Console.WriteLine($"{mode} staged=1 identified=1 refused=10 logging=10 retired=1");
        }
        return 0;
    }
}
#endif
