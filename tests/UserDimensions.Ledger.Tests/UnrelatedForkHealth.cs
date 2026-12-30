#if UDDL_WIN_REGISTERED_WAL
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int UnrelatedForkHealth()
    {
        var root = Directory.CreateTempSubdirectory("uddl-fork-health-").FullName;
        var current = Directory.CreateDirectory(Path.Combine(root, "new", "eventlog")).FullName;
        var route = new string('a', 64);
        byte[] Encode(EventLogCustody.Ticket t) => EventLogSchema.Encode(
            new("COMPONENT_STARTED", "INFO", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 0,
                t.Sequence, t.Correlation, EventLogSchema.Capture(t.Event, new { reason = "MODULE_INITIALIZED" }, t.Correlation), t.Record),
            "SQLITE_FORK", "fixture", t.Writer, "DATABASE", 4);
        int failures = 0;
        foreach (var mode in new[] { "RECOVERING", "UNAVAILABLE", "pending", "prepared", "pruning", "distinct-routes", "incomplete" })
        {
            string dir = Path.Combine(root, mode);
            string capture = Directory.CreateDirectory(Path.Combine(dir, "private")).FullName;
            string sink = Directory.CreateDirectory(Path.Combine(dir, "eventlog")).FullName;
            string held = Path.Combine(dir, "retired");
            string segment = Path.Combine(sink, "2026-12-30 001.jsonl");
            var id = Guid.NewGuid();
            string path = Path.Combine(capture, "custody.v3", id.ToString("D"), "state.v3.json");
            string health = mode == "RECOVERING" ? mode : "UNAVAILABLE";
            int count = mode == "RECOVERING" ? 58 : 1;
            EventLogCustody.Ticket? debt = null;
            byte[]? payload = null;
            using (var old = new EventLogCustody(capture, id, eventVersion: 4))
            {
                for (int n = 0; n < count; n++)
                {
                    var t = old.CaptureImmediate("COMPONENT_STARTED", new(), route, Encode);
                    using (var file = new FileStream(segment, FileMode.Append, FileAccess.Write))
                        file.Write(old.Read(t));
                    old.CompleteAppend(t, segment, sink, health, true);
                }
                if (mode == "distinct-routes") old.PublishHealth(current, health, true);
                if (mode == "pending")
                {
                    debt = old.CaptureImmediate("COMPONENT_STARTED", new(), route, Encode);
                    payload = old.Read(debt);
                }
                if (mode == "prepared")
                    debt = old.Reserve("COMPONENT_STARTED", new(), destination: route, recordVersion: 4);
            }
            if (mode == "pruning") Assert(EventLogCustody.BeforePrune(capture, id, segment, count));
            var state = JsonSerializer.Deserialize<EventLogCustody.State>(File.ReadAllBytes(path))!;
            Assert(state.Health == health && state.Readable == count && state.Captured == count &&
                   state.Allocated == count + state.Pending.Count && state.Retained.Count == 1);
            if (mode == "incomplete")
            {
                state.Readable--; // No entry explains this gap. Validation must refuse it.
                File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(state));
            }
            var before = File.ReadAllBytes(path);
            Directory.Move(sink, held);
            var receipt = Path.Combine(held, "health", id.ToString("D") + ".json");
            var published = File.ReadAllBytes(receipt);
            void RefuseMissing(string destination)
            {
                try
                {
                    using var scan = new EventLogCustody(capture, id, recover: true, forkScanRoot: destination);
                    throw new InvalidOperationException("Missing required destination bypassed: " + mode);
                }
                catch (DirectoryNotFoundException) { }
            }
            if (mode is "RECOVERING" or "UNAVAILABLE")
            {
                try
                {
                    using var scan = new EventLogCustody(capture, id, recover: true, forkScanRoot: current);
                    Assert(scan.SkipForkRecovery);
                    Console.WriteLine($"PASS unrelated {mode} {count}/{count}/{count}");
                }
                catch (DirectoryNotFoundException)
                {
                    failures++;
                    Console.WriteLine($"FAIL unrelated {mode} DirectoryNotFoundException");
                }
                RefuseMissing(sink);
                Console.WriteLine($"PASS matching {mode} refused");
            }
            else if (mode == "incomplete")
            {
                try
                {
                    using var scan = new EventLogCustody(capture, id, recover: true, forkScanRoot: current);
                    throw new InvalidOperationException("Unexplained watermark accepted");
                }
                catch (EventLogFailure e) when (e.Token == "EVENT_LOG_UNAVAILABLE") { }
                Console.WriteLine("PASS incomplete watermark refused");
            }
            else
            {
                RefuseMissing(current);
                if (mode == "distinct-routes") RefuseMissing(sink);
                Directory.Move(held, sink);
                receipt = Path.Combine(sink, "health", id.ToString("D") + ".json");
                using var restored = new EventLogCustody(capture, id, recover: true, forkScanRoot: current);
                Assert(!restored.SkipForkRecovery);
                if (debt != null)
                {
                    var t = restored.Pending().Single();
                    Assert(t.Writer == id && t.Record == debt.Record && t.Sequence == debt.Sequence &&
                           restored.Destination(t) == route && (payload == null || restored.Read(t).SequenceEqual(payload)));
                }
                else if (mode == "pruning") Assert(state.Deleting.Contains(segment));
                Console.WriteLine($"PASS {mode} refused then original obligation preserved");
            }
            Assert(before.SequenceEqual(File.ReadAllBytes(path)) && published.SequenceEqual(File.ReadAllBytes(receipt)));
        }
        var unbound = Directory.CreateDirectory(Path.Combine(root, "unbound")).FullName;
        var helper = Guid.NewGuid();
        using (var writer = new EventLogCustody(unbound, helper, eventVersion: 4))
            for (int n = 0; n < 5; n++)
            {
                var t = writer.ReserveUnboundFork("COMPONENT_STARTED", new(), null, false);
                if (n < 3) writer.Capture(t, Encode);
            }
        using var open = new EventLogCustody(unbound, helper, recover: true, forkScanRoot: current);
        Assert(!open.SkipForkRecovery && open.Pending().Count(t => t.Sequence > 0) == 3 &&
               open.Pending().Count(t => t.Sequence == 0) == 2 && open.Pending().All(t => open.Destination(t) == null));
        Console.WriteLine("PASS unbound 3 pending + 2 prepared retained; all retired state and receipt bytes unchanged");
        return failures == 0 ? 0 : 1;
    }
}
#endif
