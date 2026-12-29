using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal static class TypedRead
{
    // The independent parent verifies the successful Qualification03
    // receipt, exact environment, input pins, launcher containment and new scope.
    private static string ApprovedResultSha256 => Stage02.Active.Qualification;
    private static int spent;
    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("HOLD typed read");
    }

    private static object Inspect(object value, string name) =>
        value.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(value) ?? throw new InvalidDataException();

    // Inspect only the pending Run task of this exact call. A different compiler,
    // box, closure, launch failure or already retired helper is a missed capture.
    static async Task OfferOriginal(Task<byte[]?> run, DOffer channel,
        Func<ReadOnlyMemory<byte>,bool> validator, CancellationToken stop,long originalEnd)
    {
        const BindingFlags fields=BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic;
        object Get(object x,string field)=>x.GetType().GetField(field,fields)?.GetValue(x)
            ?? throw new InvalidDataException();
        Require(!run.IsCompleted);
        var machine=Get(run,"StateMachine");
        var closure=Get(machine,"<>8__1");
        Require(machine.GetType().DeclaringType==typeof(McpWindowsLauncher) &&
            machine.GetType().Name=="<Run>d__20" &&
            closure.GetType().DeclaringType==typeof(McpWindowsLauncher) &&
            closure.GetType().Name=="<>c__DisplayClass20_0" &&
            ReferenceEquals(Get(closure,"validate"),validator));
        var launcher=(McpWindowsLauncher)Get(closure,"owner");
        var process=(Process)Get(launcher,"child");
        var handle=process.SafeHandle;
        bool held=false;
        try
        {
            handle.DangerousAddRef(ref held);
            Require(held && !handle.IsInvalid && !process.HasExited && !run.IsCompleted);
            Creator02.Publish(4,handle,Stopwatch.GetTimestamp(),stop,originalEnd);
            await channel.Send(BitConverter.GetBytes(handle.DangerousGetHandle().ToInt64()),2,stop)
                .ConfigureAwait(false);
        }
        finally { if(held)handle.DangerousRelease(); }
    }

    private static byte[] Request()
    {
        ReadOnlySpan<byte> sql = "SELECT i,t,v FROM samples WHERE i=?"u8;
        using var memory = new MemoryStream();
        using var w = new BinaryWriter(memory);
        w.Write(sql.Length);
        w.Write(sql);
        w.Write(1); w.Write(1); w.Write(2L);
        return memory.ToArray();
    }

    // Independent fixed little-endian wire oracle, including exact declared types,
    // embedded NUL in the blob, complete row terminator and no trailing bytes.
    private static readonly byte[] Answer = Convert.FromHexString(
        "03000000" +
        "010000006907000000494E5445474552" +
        "01000000740400000054455854" +
        "010000007604000000424C4F42" +
        "01000000010000000200000000000000" +
        "0300000005000000677265656E" +
        "0400000003000000020003" +
        "00000000");

    // Only the separately reviewed isolated owner can supply the actual host
    // and the original target anchored in its verified provisioning receipt.
    internal static async Task<object> Check(MutationHost host, MutationDatabaseTarget north,
        ReadOnlyMemory<byte> qualifiedResult, CancellationToken supervisor)
    {
        Require(ApprovedResultSha256.Length == 64 && qualifiedResult.Length is > 0 and <= 8192 &&
            Convert.ToHexString(SHA256.HashData(qualifiedResult.Span)) == ApprovedResultSha256);
        Require(Interlocked.Exchange(ref spent, 1) == 0 && supervisor.CanBeCanceled);
        supervisor.ThrowIfCancellationRequested();
        Require(host.RegisteredContextCount == 1 && north.DatabasePath.EndsWith(
            @"\North\ABC.DLDB", StringComparison.Ordinal) && north.InstanceRoot + ".DLDB" == north.DatabasePath);
        using var lease = host.TryAttachMcp() ?? throw new InvalidOperationException();
        var row = lease.Capture()!.Registrations.Single();
        var key = new McpObservationKey(lease.Activation, row);
        MutationDatabaseRegistration Selected() => (MutationDatabaseRegistration)Inspect(
            MutationHost.McpReadExpectation.Capture(host, lease, key, supervisor)
                ?? throw new InvalidOperationException(), "original");
        var original = Selected();
        Require(MutationCallBinding.SameTarget(original.Target, north));
        int calls = 0;
        var gate = Inspect(host, "gate");
        int Slots(int expected)
        {
            // Do not wait inside the validator or retain the lock across an await.
            Require(Monitor.TryEnter(gate));
            try
            {
                var slots = (HashSet<string>)Inspect(host, "helperSlots");
                Require(slots.Count == expected && (expected == 0 ||
                    StringComparer.Ordinal.Equals(slots.Single(), north.DatabasePath)));
                return slots.Count;
            }
            finally { Monitor.Exit(gate); }
        }
        long start = Stopwatch.GetTimestamp();
        byte[] request = Request(), atCallback = [];
        Require(request.Length == 55);
        var input = Convert.ToHexString(request);
        int occupied = -1;
        long callback = 0;
        // Snapshot the original selection on the retained owner channel before launch.
        using var witness = new DOffer();
        byte[] selection = [.. Convert.FromHexString(MutationCallBinding.TargetDigest(original.Target)),
            .. key.Activation.ToByteArray(), .. row.HostRun.ToByteArray(), .. row.Feed.ToByteArray(),
            .. BitConverter.GetBytes(row.Ordinal)];
        Require(selection.Length==88);
        await witness.Send(selection,1,supervisor).ConfigureAwait(false);
        Func<ReadOnlyMemory<byte>,bool> validator = bytes =>
        {
            if (Interlocked.Increment(ref calls) != 1 || bytes.Length != Answer.Length ||
                !bytes.Span.SequenceEqual(Answer) || !lease.IsMember(key) ||
                supervisor.IsCancellationRequested) return false;
            atCallback = bytes.ToArray();
            occupied = Slots(1);
            callback = Stopwatch.GetTimestamp();
            return !supervisor.IsCancellationRequested && lease.IsMember(key);
        };
        async Task<(byte[]?,long,int,long)> Observe(Task<byte[]?> pending)
        {
            var value=await pending.ConfigureAwait(false);
            long continued=Stopwatch.GetTimestamp();
            int zero=Slots(0);
            return (value,continued,zero,Stopwatch.GetTimestamp());
        }
        long call = Stopwatch.GetTimestamp();
        var run=McpWindowsLauncher.Run(host,lease,key,request,validator,supervisor);
        // Subscribe before offering. Never defer the continuation tick to await the observer.
        var observed=Observe(run);
        var offer=OfferOriginal(run,witness,validator,supervisor,checked(start+15L*Stopwatch.Frequency));
        await Task.WhenAll(observed,offer).ConfigureAwait(false);
        var (result,awaited,released,retirement)=await observed.ConfigureAwait(false);
        Require(calls == 1 && occupied == 1 && call < callback && callback < awaited &&
            awaited < retirement && start <= call && result != null &&
            atCallback.AsSpan().SequenceEqual(Answer) && result.AsSpan().SequenceEqual(Answer) &&
            Convert.ToHexString(request) == input);
        string returnedBytes = Convert.ToHexString(result!);
        long returned = Stopwatch.GetTimestamp();
        // The independent observer must have retired its duplicate. Do not
        // wait on this receipt before measuring actual continuation or zero.
        await witness.Send(Array.Empty<byte>(),5,supervisor).ConfigureAwait(false);
        Require(ReferenceEquals(Selected(), original) && MutationCallBinding.SameTarget(original.Target, north) &&
            McpWindowsLauncher.CanReturn(true, lease, key, start, supervisor));
        Require(result!.AsSpan().SequenceEqual(atCallback)); // one local consumption
        long delivery = Stopwatch.GetTimestamp();
        lease.Dispose();
        using var replacement = host.TryAttachMcp() ?? throw new InvalidOperationException();
        var replacementRow = replacement.Capture()!.Registrations.Single();
        var fresh = new McpObservationKey(replacement.Activation, replacementRow);
        var selectedAgain = MutationHost.McpReadExpectation.Capture(host, replacement, fresh, supervisor);
        Require(replacement.Activation != key.Activation && !lease.IsMember(key) &&
            !replacement.IsMember(key) && replacement.IsMember(fresh) && selectedAgain != null &&
            ReferenceEquals(Inspect(selectedAgain, "original"), original) &&
            MutationCallBinding.SameTarget(original.Target, north) && host.RegisteredContextCount == 1);
        Require(!McpWindowsLauncher.CanReturn(true, lease, key, start, supervisor) &&
            !McpWindowsLauncher.CanReturn(true, replacement, key, start, supervisor) &&
            McpWindowsLauncher.CanReturn(true, replacement, fresh, start, supervisor));
        int finalSlots = Slots(0);
        long stale = Stopwatch.GetTimestamp();
        Require(retirement < returned && returned < delivery && delivery < stale && calls == 1 &&
            !supervisor.IsCancellationRequested && Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(15));
        return new {
            profile="D_BEHAVIORAL_V2", target=MutationCallBinding.TargetDigest(original.Target),
            activation=key.Activation, replacement=replacement.Activation,
            hostRun=row.HostRun, feed=row.Feed, ordinal=row.Ordinal,
            input, callbackBytes=Convert.ToHexString(atCallback), returnedBytes,
            calls, occupied, released, finalSlots, call, callback, awaited, retirement, returned, delivery, stale,
            guards="CURRENT|UNCANCELLED|CONSUMED|OLD_DENIED_BOTH|FRESH_ORIGINAL"
        };
    }
}
