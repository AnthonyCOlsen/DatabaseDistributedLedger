#if UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Reflection;
using UserDimensions.Ledger;

internal static partial class McpFunctional
{
    // Observe occupancy without blocking the callback or making monitor contention a refusal.
    private static int? Slots(MutationHost host)
    {
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Instance;
        object? gate = typeof(MutationHost).GetField("gate", flags)?.GetValue(host);
        if (gate == null || !Monitor.TryEnter(gate)) return null;
        try
        {
            return (typeof(MutationHost).GetField("helperSlots", flags)?.GetValue(host) as HashSet<string>)?.Count;
        }
        finally { Monitor.Exit(gate); }
    }

    private static byte[] Query()
    {
        ReadOnlySpan<byte> sql = "SELECT i,t,v FROM samples WHERE i=?"u8;
        using var memory = new MemoryStream();
        using var writer = new BinaryWriter(memory);
        writer.Write(sql.Length);
        writer.Write(sql);
        writer.Write(1); // parameter count
        writer.Write(1); // integer
        writer.Write(2L);
        return memory.ToArray();
    }

    // Same wire oracle as the independent typed-read fixture. It covers declared types,
    // row 2, "green", the embedded zero in 02 00 03 and the final row terminator.
    private static readonly byte[] Answer = Convert.FromHexString(
        "03000000" +
        "010000006907000000494E5445474552" +
        "01000000740400000054455854" +
        "010000007604000000424C4F42" +
        "01000000010000000200000000000000" +
        "0300000005000000677265656E" +
        "0400000003000000020003" +
        "00000000");

    private static async Task<(int, int?, int?)> ReadAsync(MutationHost host, MutationDatabaseTarget target,
        Func<Process> openOwnedHelper, CancellationToken stop)
    {
        using var lease = host.TryAttachMcp() ?? throw new InvalidOperationException("Missing observation lease.");
        var key = new McpObservationKey(lease.Activation, lease.Capture()!.Registrations.Single());
        using var original = MutationHost.McpReadExpectation.BoundOpen.Begin(host, lease, key, stop)
            ?? throw new InvalidOperationException("No bound owner.");
        Require(original.CurrentOwner && MutationCallBinding.SameTarget(original.OriginalTarget, target), "target");
        int calls = 0;
        int? occupied = null;
        Process? helper = null;
        byte[] request = Query(), before = request.ToArray(), buffered = [];
        long started = Stopwatch.GetTimestamp();
        try
        {
            var reply = await McpWindowsLauncher.Run(host, lease, key, request, bytes =>
            {
                if (Interlocked.Increment(ref calls) != 1 || !lease.IsMember(key) ||
                    stop.IsCancellationRequested || !bytes.Span.SequenceEqual(Answer)) return false;
                occupied = Slots(host);
                helper = openOwnedHelper();
                McpWindowsLauncher.VerifyStartedImage(helper,
                    Path.Combine(AppContext.BaseDirectory, "embedded", McpWindowsLauncher.Helper));
                buffered = bytes.ToArray();
                return lease.IsMember(key) && !stop.IsCancellationRequested;
            }, stop);

            // Run returns data only after the native close report and child retirement.
            var child = helper ?? throw new InvalidDataException("Helper not observed.");
            Require(child.HasExited && child.ExitCode == 0, "helper retirement");
            int? released = Slots(host);
            Require(calls == 1 && reply != null && reply.AsSpan().SequenceEqual(buffered) &&
                buffered.AsSpan().SequenceEqual(Answer) && request.AsSpan().SequenceEqual(before), "typed response");
            Require(original.CurrentOwner && McpWindowsLauncher.CanReturn(true, lease, key, started, stop), "owner continuity");

            lease.Dispose();
            using var next = host.TryAttachMcp() ?? throw new InvalidOperationException("Missing replacement lease.");
            var fresh = new McpObservationKey(next.Activation, next.Capture()!.Registrations.Single());
            using var selected = MutationHost.McpReadExpectation.BoundOpen.Begin(host, next, fresh, stop);
            Require(selected != null && selected.CurrentOwner && MutationCallBinding.SameTarget(selected.OriginalTarget, target)
                && next.Activation != key.Activation && !lease.IsMember(key) && !next.IsMember(key) && next.IsMember(fresh),
                "replacement binding");
            Require(!McpWindowsLauncher.CanReturn(true, lease, key, started, stop) &&
                !McpWindowsLauncher.CanReturn(true, next, key, started, stop) &&
                McpWindowsLauncher.CanReturn(true, next, fresh, started, stop), "stale refusal with fresh positive control");
            // A missed private observation is unknown. Never report it as zero.
            released ??= Slots(host);
            Require(released is null or 0, "helper capacity release");
            return (child.Id, occupied, released);
        }
        finally { helper?.Dispose(); }
    }
}
#endif
