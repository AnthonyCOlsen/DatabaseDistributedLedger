using UserDimensions.Ledger;

// Exercise the real writer's disposal, with an in-memory host claim. No
// endpoint, service, database, or application log directory is opened.
internal static class LinuxHostLifetimeTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(12);
    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException(label);
        Console.WriteLine("PASS " + label);
    }

    private sealed class Claim : IDisposable
    {
        private readonly TaskCompletionSource released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int count;
        internal bool Held => Volatile.Read(ref count) == 0;
        internal void Verify(string label)
        {
            released.Task.WaitAsync(Limit).GetAwaiter().GetResult();
            Check(Volatile.Read(ref count) == 1, label);
        }
        public void Dispose()
        {
            Interlocked.Increment(ref count);
            released.TrySetResult();
        }
    }

    internal static void Run()
    {
        if (OperatingSystem.IsLinux()) BindingEvidence();
        var early = new Claim();
        using (new ServiceLogLifetime(early)) { }
        early.Verify("startup refusal releases without a writer");

        var degraded = new Claim();
        var life = new ServiceLogLifetime(degraded);
        var placeholder = new EventLogWriter("LEDGER_SERVICE", null, _ => { }, unavailableAtStart: true);
        life.Complete(placeholder);
        Check(degraded.Held && !placeholder.CleanShutdown, "writer disposal alone grants no release or clean receipt");
        life.Dispose();
        life.Dispose();
        degraded.Verify("degraded unwind releases once");

        DelayedFlush(false);
        DelayedFlush(true);
        RefusedClose();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void BindingEvidence()
    {
        static LinuxServicePaths.Node Node(ushort mode, ulong mount = 4, ulong inode = 8, uint links = 1) =>
            new() { Mode = mode, MountId = mount, Inode = inode, Links = links };

        var socket = Node(0xc1b6);
        var parent = Node(0x41ed, links: 2);
        Check(LinuxServicePaths.MatchesBinding(socket, Node(0xc180), false) &&
              LinuxServicePaths.MatchesBinding(parent, parent, true), "same directory and socket across mode change");
        Check(!LinuxServicePaths.MatchesBinding(parent, Node(0x41ed, inode: 9), true) &&
              !LinuxServicePaths.MatchesBinding(parent, Node(0x41ed, mount: 5), true), "replaced parent");
        foreach (var other in new[] { Node(0xc1b6, inode: 9), Node(0xc1b6, mount: 5),
            Node(0x8180), Node(0xa1ff), Node(0xc1b6, links: 0), Node(0xc1b6, links: 2) })
            Check(!LinuxServicePaths.MatchesBinding(socket, other, false) &&
                  !LinuxServicePaths.MatchesBinding(other, socket, false), "changed or ambiguous listener entry");
    }

    private sealed class Minute : TimeProvider, ITimer
    {
        private TimerCallback tick = null!;
        private long seconds;
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => seconds;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan due, TimeSpan period)
        {
            tick = callback;
            return this;
        }
        public bool Change(TimeSpan due, TimeSpan period) => true;
        internal void Fire() { seconds = 60; tick(null); }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static void DelayedFlush(bool fail)
    {
        var name = fail ? "failed flush" : "successful flush";
        var claim = new Claim();
        using var life = new ServiceLogLifetime(claim);
        using var started = new ManualResetEventSlim();
        using var resume = new ManualResetEventSlim();
        var clock = new Minute();
        int closed = 0, faults = 0;
        var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => Interlocked.Increment(ref faults),
            flushClock: clock, synchronize: _ =>
            {
                started.Set();
                if (!resume.Wait(Limit)) throw new TimeoutException();
                if (fail) throw new IOException("synthetic");
            }, close: f => { f.Dispose(); Interlocked.Increment(ref closed); });
        // A read-only descriptor stands in for a segment. No data or flush syscall.
        using var segment = File.OpenRead(typeof(LinuxHostLifetimeTests).Assembly.Location);
        writer.Flush.NoteWrite(writer.WriterId, "synthetic", segment);
        try
        {
            clock.Fire();
            if (!started.Wait(Limit)) throw new TimeoutException();
            writer.Flush.Retire(writer.WriterId, "synthetic", segment);
            life.Complete(writer);
            Check(!writer.ShutdownCompletion.IsCompleted && closed == 0, name + " retained segment after Complete");
            // A failed opening writer can be followed by an unavailable placeholder.
            life.Complete(new EventLogWriter("LEDGER_SERVICE", null, _ => { }, unavailableAtStart: true));
            life.Dispose();
            Check(claim.Held, name + " replacement cannot release original writer claim");
        }
        finally { resume.Set(); }
        claim.Verify(name + " final release");
        Check(writer.ShutdownCompletion.IsCompletedSuccessfully && closed == 1 && faults == (fail ? 1 : 0)
            && writer.Flush.Failed == fail && !writer.CleanShutdown, name + " actual close and fault disposition retained");
    }

    private static void RefusedClose()
    {
        var claim = new Claim();
        using var life = new ServiceLogLifetime(claim);
        using var entered = new ManualResetEventSlim();
        using var resume = new ManualResetEventSlim();
        var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => { }, utc: () =>
        {
            entered.Set();
            if (!resume.Wait(TimeSpan.FromSeconds(20))) throw new TimeoutException();
            throw new IOException("synthetic before storage");
        }, periodicFlush: false);
        var busy = Task.Run(() =>
        {
            try { writer.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), "unused", "SERVICE"); }
            catch (IOException) { return true; }
            return false;
        });
        try
        {
            if (!entered.Wait(Limit)) throw new TimeoutException();
            bool refused = false;
            try { life.Complete(writer); }
            catch (EventLogFailure) { refused = true; }
            life.Dispose();
            Check(refused && claim.Held && !writer.ShutdownCompletion.IsCompleted,
                "bounded disposal failure retains ownership during outstanding append");
        }
        finally { resume.Set(); }
        Check(busy.WaitAsync(Limit).GetAwaiter().GetResult(), "original pre-storage failure retained");
        claim.Verify("eventual cleanup releases after bounded refusal");
        Check(writer.ShutdownCompletion.IsCompletedSuccessfully && !writer.CleanShutdown,
            "cleanup after refusal cannot certify clean shutdown");
    }
}
