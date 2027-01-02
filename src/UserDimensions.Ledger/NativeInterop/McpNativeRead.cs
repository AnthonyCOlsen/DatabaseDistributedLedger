#if UDDL_WAL_TARGET_READER
#if !UDDL_WIN_REGISTERED_WAL
using McpDuplex = System.Net.Sockets.NetworkStream;
#endif
using System.Buffers.Binary;
using System.Text;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Dedicated helper only. One bootstrap, one connection, one original grant.
// A refresh is a short-lived probe of that same grant, never a second open.
#if UDDL_WIN_REGISTERED_WAL
[SupportedOSPlatform("windows")]
#else
[SupportedOSPlatform("linux")]
#endif
internal sealed class McpNativeRead(Func<string, McpNativeRead.Binding> identify, Stream reports)
{
    internal sealed record Binding(MutationDatabaseTarget Target, Guid Request, Action VerifyIdentity,
        Func<long, Pin> Acquire, Action Dispose);
    internal sealed record Pin(Func<MutationRoutedProjectionRead?> Snapshot, McpFenceClose Receipt);
#if UDDL_WIN_REGISTERED_WAL
    private const int LeaseSize = 292;
#else
    private const int LeaseSize = 232;
#endif
    private const long Connection = 1; // One process per invocation.
    private enum Phase { Empty, Bound, Identified, Reading, Released, Closed, Failed }
    private Phase phase;
    private Binding? binding;
    private Pin? pin;
    private MutationRoutedProjectionRead? original;
    private Guid probe;
    private bool confirmed;
    private readonly object gate = new();

    internal MutationDatabaseTarget? Target(long handle) =>
        handle == Connection ? Volatile.Read(ref binding)?.Target : null;

    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException("Embedded read binding refused.");
    }

    private void Retire()
    {
        var owned = Interlocked.Exchange(ref binding, null);
        pin = null;
        original = null;
        owned?.Dispose();
    }

    // Shared managed body of the dedicated ABI. Only the pinned managed
    // tests supply a synthetic session. No native entry or helper in tests.
    internal static int Exchange(IntPtr input, int length, IntPtr output, int capacity, ref int logging
#if !UDDL_MCP_BOUND_BRIDGE
        , McpNativeRead synthetic, Action<byte[], IntPtr>? copy = null, Action? refusalFault = null
#endif
        )
    {
        McpNativeRead? session = null;
        long owner = 0;
        try
        {
#if UDDL_MCP_BOUND_BRIDGE
            session = Dedicated;
#else
            session = synthetic;
#endif
            lock (session.gate)
            {
                try
                {
                    byte[] reply;
                    McpFenceClose? terminal;
                    using (EventCallCorrelation.Enter(NativeEventLog.TakeCallContext()))
                    {
                        Require(input != IntPtr.Zero && output != IntPtr.Zero &&
                            length is >= 32 and <= 128032 && capacity >= 136);
                        var frame = new byte[length];
                        Marshal.Copy(input, frame, 0, length);
                        owner = BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(12));
                        var context = NativeEventLog.Context(session.Target(owner), EventCallCorrelation.Current);
                        using var diagnostics = EventDiagnostics.Enter(context);
                        // OPEN has no public log destination until identification succeeds.
                        bool opening = session.phase == Phase.Empty && owner == 0 &&
                            BinaryPrimitives.ReadInt32LittleEndian(frame.AsSpan(8)) == 1;
                        if (opening) context?.RequireHealthy();
                        else context?.Check();
                        reply = session.Process(frame, capacity, out terminal);
                        if (opening)
                        {
                            context?.RequireHealthy();
                            NativeEventLog.Context(session.Target(Connection), EventCallCorrelation.Current)?.Check();
                        }
                        else context?.Check();
                    }
                    if (logging != 0) throw new InvalidDataException();
#if !UDDL_MCP_BOUND_BRIDGE
                    if (copy != null) copy(reply, output);
                    else
#endif
                    Marshal.Copy(reply, 0, output, reply.Length);
                    // No diagnostic scope or reply copy may follow publication.
                    if (terminal != null) session.Publish(terminal, reply);
                    return 0;
                }
                catch
                {
                    session.phase = Phase.Failed;
                    try { session.Retire(); } catch { }
                    throw;
                }
            }
        }
        catch (Exception error)
        {
            if (error is EventLogFailure failure) logging = failure.NativeCode;
            int rc = logging != 0 ? logging : error is OutOfMemoryException ? 7 : 14;
            if (output != IntPtr.Zero && capacity >= 136)
            {
                try
                {
                    // A success may already have been copied. Invalidate magic
                    // first so even failure of the refusal path means unframed
                    // SQLITE_NOMEM (main.c), never stale success plus rc 7.
                    Marshal.WriteByte(output, 0);
#if !UDDL_MCP_BOUND_BRIDGE
                    refusalFault?.Invoke();
#endif
                    WriteRefusal(output, capacity, owner, rc, logging);
                }
                catch { return 7; }
            }
            return rc;
        }
    }

    private static void WriteRefusal(IntPtr output, int capacity, long owner, int rc, int logging)
    {
        // No heap allocation in the fallback. Publish magic only after all
        // fields and the cleared payload have reached the caller's buffer.
        Span<byte> refused = stackalloc byte[Math.Max(280, LeaseSize)];
        refused.Clear();
        "UDDLNR01"u8.CopyTo(refused);
        BinaryPrimitives.WriteInt32LittleEndian(refused[8..], rc);
        if (owner == Connection)
            BinaryPrimitives.WriteInt64LittleEndian(refused[20..], owner);
        (logging != 0 ? "EVENT_LOG_PERSISTENCE_FAILED"u8 :
            rc == 7 ? "CLIENT_ALLOCATION_FAILED"u8 : "EMBEDDED_READ_REFUSED"u8).CopyTo(refused[56..]);
        for (int i = Math.Min(capacity, refused.Length) - 1; i >= 0; --i)
            Marshal.WriteByte(output, i, refused[i]);
    }

    private void Publish(McpFenceClose terminal, byte[] reply)
    {
        Require(phase == Phase.Closed && binding == null &&
            terminal.Seal(reply, Task.CompletedTask, reports));
    }

    private byte[] Process(ReadOnlySpan<byte> call, int capacity, out McpFenceClose? terminal)
    {
        terminal = null;
        Require(call.Length is >= 32 and <= 128032 && call[..8].SequenceEqual("UDDLNA01"u8) &&
            BinaryPrimitives.ReadInt64LittleEndian(call[20..]) == 0 &&
            BinaryPrimitives.ReadInt32LittleEndian(call[28..]) == call.Length - 32);
        var op = BinaryPrimitives.ReadInt32LittleEndian(call[8..]);
        var owner = BinaryPrimitives.ReadInt64LittleEndian(call[12..]);
        var body = call[32..];
        Require(owner == (op == 1 ? 0 : Connection));
        int length = op switch { 11 => 280, 17 or 18 or 19 => LeaseSize, _ => 136 };
        Require(capacity >= length);
        var reply = new byte[length];
        "UDDLNR01"u8.CopyTo(reply);
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(20), Connection);
        var code = reply.AsSpan(56, 80);
        var extra = reply.AsSpan(136);
        if (op == 1)
        {
            Require(phase == Phase.Empty && body.Length >= 6 && !body.Contains((byte)0));
            string path = new UTF8Encoding(false, true).GetString(body);
            binding = identify(path);
            Require(binding.Target.DatabasePath == path && binding.Request != Guid.Empty);
            phase = Phase.Bound;
            "CONNECTION_BOUND"u8.CopyTo(code);
            return reply;
        }
        var bound = binding ?? throw new InvalidDataException();
        if (op == 11)
        {
            Require(phase == Phase.Bound && body.IsEmpty);
            bound.VerifyIdentity();
            var t = bound.Target;
            Binary.GuidBytes(t.InstanceId).CopyTo(extra);
            StrictJson.Hex(t.Signer, 32).CopyTo(extra[16..]);
            StrictJson.Hex(t.LedgerId, 32).CopyTo(extra[48..]);
            StrictJson.Hex(t.GenesisHash, 64).CopyTo(extra[80..]);
            "ORIGINAL_IDENTITY_BOUND"u8.CopyTo(code);
            phase = Phase.Identified;
            return reply;
        }
        if (op == 10)
        {
            // Consume terminal evidence before dismantling this connection.
            var receipt = pin?.Receipt;
            bool valid = receipt != null && receipt.Terminal(call) && phase == Phase.Released && confirmed;
            phase = Phase.Closed;
            Retire(); // synchronous, under the same gate. Any throw prevents Seal.
            "CONNECTION_CLOSED"u8.CopyTo(code);
            Require(valid);
            terminal = receipt;
            return reply;
        }
        Require(body.Length == 32);
        var id = new Guid(body[..16], true);
        var generation = new Guid(body[16..], true);
        if (op == 19)
        {
            Require(phase == Phase.Identified && id == Guid.Empty && generation == Guid.Empty);
            pin = bound.Acquire(Connection);
            original = pin.Snapshot() ?? throw new InvalidDataException();
            Require(original.Correlation == bound.Request && !original.Released &&
                original.Generation != Guid.Empty && MutationCallBinding.SameTarget(original.Target, bound.Target));
            phase = Phase.Reading;
        }
        Require(phase == Phase.Reading);
        var grant = original!;
        if (op == 18)
        {
            Require(generation == grant.Generation && id != Guid.Empty);
            if (probe != Guid.Empty)
            {
                Require(id == probe && ReferenceEquals(grant, pin!.Snapshot()));
                probe = Guid.Empty;
                confirmed = true;
            }
            else
            {
                Require(id == grant.Correlation);
                original = null;
                Require(pin!.Receipt.Release(call));
                phase = Phase.Released;
            }
            body.CopyTo(extra);
            "PROJECTION_LEASE_RELEASED"u8.CopyTo(code);
            return reply;
        }
        Require(grant.ValidBeforeUtcMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        if (op == 17)
        {
            Require(id == Guid.Empty && probe == Guid.Empty && generation == grant.Generation &&
                ReferenceEquals(grant, pin!.Snapshot()));
            probe = Guid.NewGuid();
            Require(probe != Guid.Empty && probe != grant.Correlation);
        }
        else Require(op == 19);
        "WAL_SNAPSHOT_ACQUIRED"u8.CopyTo(code);
        Binary.GuidBytes(op == 19 ? grant.Correlation : probe).CopyTo(extra);
        Binary.GuidBytes(grant.Generation).CopyTo(extra[16..]);
        StrictJson.Hex(grant.ImageHash!, 64).CopyTo(extra[32..]);
#if UDDL_WIN_REGISTERED_WAL
        StrictJson.Hex(grant.WalObjects!, 60).CopyTo(extra[96..]);
#endif
        return reply;
    }

#if UDDL_MCP_BOUND_BRIDGE
    // Process-owned transfer handles outlive logical connection disposal.
    // C consumes both control bytes from this same identity read handle.
    private static (McpDuplex Identity, McpDuplex Projection)? channels;
    internal static readonly McpNativeRead Dedicated = new(Attach, Console.OpenStandardError());

    private static Binding Attach(string path)
    {
        var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            var opened = McpLaunchFrame.Identify(path, deadline.Token).GetAwaiter().GetResult();
            channels = (opened.Identity, opened.Projection);
            var session = opened.Session;
            return new(session.Original, session.Request,
                () => MutationOriginalIdentity.VerifyTargetIdentity(session.Original),
                connection =>
                {
                    var grant = session.AcquirePinned(opened.Projection, opened.Measured).GetAwaiter().GetResult();
                    return new(() => grant.Snapshot(opened.Measured), grant.BindClose(connection, opened.Measured));
                },
                () =>
                {
                    try { session.Dispose(); }
                    finally
                    {
                        try { opened.Key.Dispose(); }
                        finally { deadline.Dispose(); }
                    }
                    GC.KeepAlive(channels);
                });
        }
        catch { deadline.Dispose(); throw; }
    }
#endif
}
#endif
