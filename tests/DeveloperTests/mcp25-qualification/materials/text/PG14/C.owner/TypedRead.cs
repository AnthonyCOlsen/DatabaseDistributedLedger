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
    internal static async Task Check(MutationHost host, MutationDatabaseTarget north,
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
        var start = Stopwatch.GetTimestamp();
        var result = await McpWindowsLauncher.Run(host, lease, key, Request(), bytes =>
        {
            return Interlocked.Increment(ref calls) == 1 && bytes.Span.SequenceEqual(Answer) &&
                lease.IsMember(key) && !supervisor.IsCancellationRequested;
        }, supervisor).ConfigureAwait(false);
        Require(calls == 1 && result != null && result.AsSpan().SequenceEqual(Answer));
        Require(((HashSet<string>)Inspect(host, "helperSlots")).Count == 0);
        Require(ReferenceEquals(Selected(), original) &&
            McpWindowsLauncher.CanReturn(true, lease, key, start, supervisor));
        // The positive result is consumed only here. Re-evaluate the same
        // delivery guard after detaching. No second launch or database operation.
        lease.Dispose();
        using var replacement = host.TryAttachMcp() ?? throw new InvalidOperationException();
        Require(replacement.Activation != key.Activation && !lease.IsMember(key) &&
            !replacement.IsMember(key) && replacement.Capture()!.Registrations.Length == 1);
        Require(!McpWindowsLauncher.CanReturn(true, lease, key, start, supervisor) &&
            !McpWindowsLauncher.CanReturn(true, replacement, key, start, supervisor));
        Require(!supervisor.IsCancellationRequested && Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(15));
    }
}
