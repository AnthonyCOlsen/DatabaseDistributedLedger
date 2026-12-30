#if UDDL_WIN_REGISTERED_WAL
using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int RetiredForkSink()
    {
        var root = Directory.CreateTempSubdirectory("uddl-custody-").FullName;
        var capture = Directory.CreateDirectory(Path.Combine(root, "private")).FullName;
        var sink = Directory.CreateDirectory(Path.Combine(root, "old", "eventlog")).FullName;
        var current = Directory.CreateDirectory(Path.Combine(root, "new", "eventlog")).FullName;
        var id = Guid.NewGuid();
        var route = new string('a', 64);
        byte[] Encode(EventLogCustody.Ticket t) => EventLogSchema.Encode(
            new("COMPONENT_STARTED", "INFO", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 0,
                t.Sequence, t.Correlation, EventLogSchema.Capture(t.Event, new { reason = "MODULE_INITIALIZED" }, t.Correlation), t.Record),
            "SQLITE_FORK", "fixture", t.Writer, "DATABASE", 4);
        using (var old = new EventLogCustody(capture, id, eventVersion: 4))
        {
            var t = old.CaptureImmediate("COMPONENT_STARTED", new(), route, Encode);
            var segment = Path.Combine(sink, "2026-12-30 001.jsonl");
            File.WriteAllBytes(segment, old.Read(t));
            old.CompleteAppend(t, segment, sink, "HEALTHY", false);
            Assert(old.HasSettledReceipt());
        }
        Directory.Move(sink, Path.Combine(root, "retired"));
        using var fresh = new EventLogCustody(capture, Guid.NewGuid(), eventVersion: 4);
        var staged = fresh.ReserveUnboundFork("COMPONENT_STARTED", new(), null, false);
        Assert(fresh.Capture(staged, Encode).Sequence == 1);
        fresh.Reserve("COMPONENT_STARTED", new(), destination: new string('b', 64), recordVersion: 4);
        Assert(fresh.CaptureImmediate("COMPONENT_STARTED", new(), new string('b', 64), Encode).Sequence == 2);
        using (var scan = new EventLogCustody(capture, id, recover: true, forkScanRoot: current))
            Assert(scan.SkipForkRecovery);
        Console.WriteLine("PASS settled retired sink, unbound + bound capacity and unrelated scan");

        var due = Guid.NewGuid();
        var pending = Directory.CreateDirectory(Path.Combine(root, "due", "eventlog")).FullName;
        EventLogCustody.Ticket ticket;
        using (var old = new EventLogCustody(capture, due, eventVersion: 4))
        {
            ticket = old.CaptureImmediate("COMPONENT_STARTED", new(), route, Encode);
            old.PublishHealth(pending, "RECOVERING");
        }
        var held = Path.Combine(root, "offline");
        Directory.Move(pending, held);
        try
        {
            using var refused = new EventLogCustody(capture, due, recover: true, forkScanRoot: current);
            throw new InvalidOperationException("Missing recovery destination accepted");
        }
        catch (DirectoryNotFoundException) { }
        Directory.Move(held, pending);
        using var restored = new EventLogCustody(capture, due, recover: true, forkScanRoot: pending);
        var original = restored.Pending().Single();
        Assert(!restored.SkipForkRecovery && original.Record == ticket.Record &&
               restored.Destination(original) == route && restored.Read(original).Length > 0);
        Console.WriteLine("PASS missing pending destination refused, original debt and payload recoverable");
        return 0;
    }
}
#endif
