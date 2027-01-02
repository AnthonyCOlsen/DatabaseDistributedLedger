using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    public static void RunCapacityWait()
    {
        foreach (var mode in new[] { "serial", "release", "deadline", "cancel" })
            Check("Linux event log capacity: " + mode, () => CapacityFinish(mode));
        Check("Linux event log capacity: unrelated EAGAIN is not retried", OtherCapacityIo);
    }

    // ReserveCore owns capacity.lock at this checkpoint. This owner initiates
    // no close operation, so the unused cleanup ticket can be released.
    public static int HoldCapacity(string root)
    {
        bool armed = false;
        var files = new DurableFiles(point =>
        {
            if (!armed || point != "after-flush:state.v3.json") return;
            armed = false;
            Console.WriteLine("held");
            Assert(Console.ReadLine() == "release");
        });
        using var store = new EventLogCustody(root, Guid.NewGuid(), durable: files, eventVersion: 4);
        armed = true;
        var ticket = store.Reserve("CONNECTION_CLEANUP", new(ConnectionId: Guid.NewGuid(),
            AttemptId: Guid.NewGuid()), recordVersion: 4, durableReservation: true);
        Assert(!armed);
        store.ResolveUnobserved(ticket);
        store.RequireCleanStop(null);
        return 0;
    }

    private static void OtherCapacityIo()
    {
        int writes = 0;
        bool armed = false;
        var injected = new IOException("ordinary state write", 11);
        var files = new DurableFiles(point =>
        {
            if (armed && point == "before-write:state.v3.json") { writes++; throw injected; }
        });
        var root = LogRoot();
        new DurableFiles().Directory(root);
        using var store = new EventLogCustody(root, Guid.NewGuid(), durable: files, eventVersion: 4);
        armed = true;
        try
        {
            store.Reserve("CONNECTION_CLEANUP", new(ConnectionId: Guid.NewGuid(), AttemptId: Guid.NewGuid()),
                recordVersion: 4, durableReservation: true,
                wait: new EventLogCustody.CapacityWait(Stopwatch.GetTimestamp() + Stopwatch.Frequency, default));
            throw new Exception("Expected storage failure");
        }
        catch (IOException e) when (ReferenceEquals(e, injected)) { Assert(writes == 1); }
    }

    private static void CapacityFinish(string mode)
    {
        var root = LogRoot();
        var writer = new EventLogWriter("LEDGER_SERVICE", "capacity-test", _ => { });
        string custody = Path.Combine(root, "custody.v3");
        string folder = Path.Combine(custody, writer.WriterId.ToString("D"));
        EventLogCustody.State State() => JsonSerializer.Deserialize<EventLogCustody.State>(
            File.ReadAllBytes(Path.Combine(folder, "state.v3.json")))!;
        var correlation = new EventLogSchema.Correlation(RequestId: Guid.NewGuid(), AttemptId: Guid.NewGuid());
        var operation = Guid.NewGuid();
        bool success = mode is "serial" or "release";
        Guid record;
        using (writer)
        {
            writer.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), root, "SERVICE");
            var ticket = writer.Prepare("OPERATION_FINISHED", correlation, root, "SERVICE");
            record = ticket.Record;
            writer.Emit("OPERATION_STARTED", new { operation_id = operation, operation = "PUBLICATION_CALL",
                budget_ms = "30000" }, correlation, root, "SERVICE");
            Assert(State().Prepared.ContainsKey(record));

            var start = new ProcessStartInfo("dotnet") { UseShellExecute = false,
                RedirectStandardInput = true, RedirectStandardOutput = true };
            foreach (var arg in new[] { typeof(Tests).Assembly.Location, "--event-log-capacity-child", root })
                start.ArgumentList.Add(arg);
            using var child = Process.Start(start)!;
            using var cancel = new CancellationTokenSource();
            using var contended = new ManualResetEventSlim();
            Task<EventLogFailure?>? finish = null;
            long requestedDeadline = 0, returned = 0;
            void Release()
            {
                child.StandardInput.WriteLine("release");
                child.StandardInput.Close();
                Assert(child.WaitForExit(5000) && child.ExitCode == 0, "reservation did not settle");
            }
            try
            {
                Assert(child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult() == "held");
                if (mode == "serial") Release();
                finish = Task.Run<EventLogFailure?>(() =>
                {
                    // Signal the controller only after this synchronous Finish hit a busy open.
                    int thread = Environment.CurrentManagedThreadId;
                    void Observe(object? sender, FirstChanceExceptionEventArgs e)
                    {
                        if (Environment.CurrentManagedThreadId == thread && e.Exception is IOException { HResult: 11 })
                            contended.Set();
                    }
                    AppDomain.CurrentDomain.FirstChanceException += Observe;
                    try
                    {
                        long? deadline = mode == "deadline" ? Stopwatch.GetTimestamp() + Stopwatch.Frequency / 2 : null;
                        requestedDeadline = deadline ?? 0;
                        writer.Finish(ticket, new { operation_id = operation, operation = "PUBLICATION_CALL",
                            result = "SUCCESS", elapsed_ms = "1", limit = new EventLogSchema.Limit(),
                            error = new EventLogSchema.Error() }, root, "SERVICE", deadline: deadline, cancellation: cancel.Token);
                        return null;
                    }
                    catch (EventLogFailure failure) { return failure; }
                    finally
                    {
                        returned = Stopwatch.GetTimestamp();
                        AppDomain.CurrentDomain.FirstChanceException -= Observe;
                    }
                });
                if (mode != "serial")
                {
                    Assert(contended.Wait(5000), "no observed contention");
                    if (mode == "release")
                    {
                        Assert(!finish.IsCompleted && State().Pending[3].Record == record);
                        Release();
                    }
                    if (mode == "cancel") cancel.Cancel();
                }
                // While the child still holds the lock, both cancellation and the
                // shorter deadline must terminate before the normal five seconds.
                var error = finish.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
                if (mode == "deadline")
                    Assert(returned + Stopwatch.Frequency / 1000 >= requestedDeadline, "refused before the rounded cutoff");
                if (!success) Release();
                Assert(contended.IsSet == (mode != "serial"));
                if (success)
                {
                    Assert(error is null && State() is { Allocated: 3, Captured: 3, Readable: 3, Pending.Count: 0 });
                    writer.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), root, "SERVICE");
                }
                else
                {
                    Assert(error is { Token: "EVENT_LOG_UNAVAILABLE", NativeCode: 10, PossibleWrite: true }
                        && error.CapturedRecord == record);
                    try
                    {
                        writer.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), root, "SERVICE");
                        throw new Exception("Should refuse clean closure with pending debt");
                    }
                    catch (EventLogFailure) { }
                }
            }
            finally
            {
                cancel.Cancel();
                if (!child.HasExited) { child.Kill(); child.WaitForExit(); }
                if (finish != null) Assert(finish.Wait(TimeSpan.FromSeconds(6)), "writer did not settle");
            }
        }

        var state = State();
        Assert(writer.CleanShutdown == success && state.Prepared.Count == 0);
        using var receipt = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root, "health", writer.WriterId + ".json")));
        var health = receipt.RootElement;
        Assert(health.GetProperty("state").GetString() == (success ? "CLOSED" : "UNAVAILABLE"));
        Assert(health.GetProperty("readable_through").GetString() == (success ? "4" : "2"));
        var lines = Directory.GetFiles(root, "*.jsonl").SelectMany(LiveLogLines).ToArray();
        Assert(lines.Length == (success ? 4 : 3));
        var original = lines.Single(line =>
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.GetProperty("record_id").GetGuid() == record;
        });
        var file = Path.Combine(folder, record + ".record");
        if (success)
            Assert(state is { Allocated: 4, Captured: 4, Readable: 4, Pending.Count: 0 } && !File.Exists(file));
        else
        {
            Assert(state is { Allocated: 3, Captured: 2, Readable: 2, Pending.Count: 1 });
            var entry = state.Pending[3];
            byte[] bytes = File.ReadAllBytes(file);
            Assert(entry.Record == record && !entry.Readable && entry.Digest == Convert.ToHexStringLower(SHA256.HashData(bytes)));
            Assert(bytes.SequenceEqual(System.Text.Encoding.UTF8.GetBytes(original + "\n")));
        }
        foreach (var path in Directory.GetDirectories(custody).Select(d => Path.Combine(d, "owner.lock"))
            .Append(Path.Combine(custody, "capacity.lock")))
            using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
    }
}
