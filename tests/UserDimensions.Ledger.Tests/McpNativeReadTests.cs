#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using UserDimensions.Ledger;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Expected = UserDimensions.Ledger.MutationHost.McpReadExpectation;

internal static partial class Tests
{
    // Use the same signed gate and retained service subscription as LifetimeChecks.
    // Physical observations, native frames, control writes and process exit are synthetic.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task IntegratedClose(string mode, MutationHost.HelperLifetime lifetime,
        Gate.PinnedRead retained, McpModulePins pins, McpObservationLease lease, McpObservationKey key)
    {
        void Check(bool ok, string what)
        {
            if (!ok) throw new InvalidOperationException(mode + " " + what);
            Console.WriteLine("PASS integrated " + mode + " " + what);
        }

        var grant = retained.Grant;
        var target = grant.Target;
        var generation = Binary.GuidBytes(grant.Generation);
        byte[] pair = [.. Binary.GuidBytes(grant.Correlation), .. generation];
        static byte[] Frame(int op, byte[] body, long connection = 1)
        {
            var frame = new byte[32 + body.Length];
            "UDDLNA01"u8.CopyTo(frame);
            BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(8), op);
            BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(12), connection);
            BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(28), body.Length);
            body.CopyTo(frame, 32);
            return frame;
        }

        using var reports = new ObservedReport();
        int logging = 0;
        int acquired = 0, disposed = 0, verified = 0;
        bool stale = false;
        var dispatcher = new McpNativeRead(path => new(target, grant.Correlation, () => verified++,
            owner =>
            {
                acquired++;
                return new(() => stale ? null : grant, new McpFenceClose(owner, grant));
            }, () =>
            {
                disposed++;
                if (mode == "late-log") logging = 13;
                if (mode == "dispose") throw new IOException();
            }), reports);
        int refusal = 0, copies = 0;
        byte[] Dispatch(byte[] frame, int capacity, bool retry = false)
        {
            byte[] reply = Enumerable.Repeat((byte)0xcc, capacity + 1).ToArray();
            var input = GCHandle.Alloc(frame, GCHandleType.Pinned);
            var output = GCHandle.Alloc(reply, GCHandleType.Pinned);
            int rc;
            bool terminal = frame[8] == 10;
            void FailCopy(byte[] bytes, IntPtr destination)
            {
                copies++;
                Marshal.Copy(bytes, 0, destination, bytes.Length);
                if (mode is "late-oom" or "late-double-oom") throw new OutOfMemoryException();
                throw new IOException();
            }
            bool doubleFault = terminal && !retry && mode == "late-double-oom";
            bool invalidated = false;
            void FailRefusal()
            {
                invalidated = copies == 1 && reply[0] == 0 && reply.AsSpan(1,7).SequenceEqual("DDLNR01"u8)
                    && reply[8] == 0 && reply.AsSpan(56).StartsWith("CONNECTION_CLOSED"u8);
                throw new OutOfMemoryException();
            }
            try
            {
                if (terminal) reports.Reply = reply;
                rc = McpNativeRead.Exchange(input.AddrOfPinnedObject(), frame.Length,
                    output.AddrOfPinnedObject(), capacity, ref logging, dispatcher,
                    terminal && mode is ("late-copy" or "late-oom" or "late-double-oom") ? FailCopy : null,
                    doubleFault ? FailRefusal : null);
            }
            finally { output.Free(); input.Free(); }
            if (doubleFault)
            {
                // Same unframed NOMEM branch as uddlBridgeInvokeContext.
                Check(invalidated && rc == 7 && !reply.AsSpan(0,8).SequenceEqual("UDDLNR01"u8) &&
                    reply[capacity] == 0xcc && reports.Length == 0, "native-equivalent unframed NOMEM");
                refusal = rc;
                throw new InvalidDataException();
            }
            if (!reply.AsSpan(0,8).SequenceEqual("UDDLNR01"u8) ||
                BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(8)) != rc || reply[capacity] != 0xcc)
                throw new InvalidOperationException("Malformed outer result");
            if (rc != 0)
            {
                refusal = rc;
                byte[] expected = new byte[capacity];
                "UDDLNR01"u8.CopyTo(expected);
                int wanted = !retry && mode == "late-oom" ? 7 : logging == 0 ? 14 : 13;
                expected[8] = (byte)wanted;
                if (frame[12] == 1) expected[20] = 1;
                (wanted == 7 ? "CLIENT_ALLOCATION_FAILED"u8 : wanted == 13 ?
                    "EVENT_LOG_PERSISTENCE_FAILED"u8 : "EMBEDDED_READ_REFUSED"u8).CopyTo(expected.AsSpan(56));
                if (!reply.AsSpan(0,capacity).SequenceEqual(expected))
                    throw new InvalidOperationException("Incorrect refusal frame");
                throw new InvalidDataException();
            }
            if (terminal && (!reports.Copied || reports.Length != 40))
                throw new InvalidOperationException("Receipt preceded output copy");
            return reply[..capacity];
        }

        var bound = Dispatch(Frame(1, System.Text.Encoding.UTF8.GetBytes(target.DatabasePath), 0), 280);
        var tuple = Dispatch(Frame(11, []), 280);
        var held = Dispatch(Frame(19, new byte[32]), 292);
        Check(verified == 1 && acquired == 1 && bound[20] == 1 && tuple.Length == 280 &&
            tuple.AsSpan(136, 16).SequenceEqual(Binary.GuidBytes(target.InstanceId)) &&
            held.AsSpan(136, 32).SequenceEqual(pair) && held.AsSpan(168, 64).SequenceEqual(StrictJson.Hex(grant.ImageHash!, 64)) &&
            held.AsSpan(232).SequenceEqual(StrictJson.Hex(grant.WalObjects!, 60)), "authenticated original");
        byte[] probe = Dispatch(Frame(17, [.. new byte[16], .. generation]), 292)[136..168];
        Check(!probe.SequenceEqual(pair) && Dispatch(Frame(18, probe), 292).AsSpan(136,32).SequenceEqual(probe)
            && disposed == 0 && reports.Length == 0, "refresh distinct");
        byte[] close = Frame(10, [.. "UDDLCLS1"u8, .. pair, 7, .. new byte[15]]);
        bool failed = false;
        void Finish()
        {
            try
            {
                if (mode == "stale")
                {
                    stale = true;
                    Dispatch(Frame(17, [.. new byte[16], .. generation]), 292);
                }
                if (mode == "mutation") Dispatch(Frame(3, new byte[32]), 292);
                if (mode == "wrong-owner") close[12]++;
                if (mode == "fence") close[76]++;
                if (mode == "release") close[80]++;
                if (mode == "probe") close[84]++;
                if (mode != "missing-release")
                    Dispatch(Frame(18, mode == "foreign" ? probe : pair), 292);
                Dispatch(close, 136);
            }
            catch (Exception e) when (e is InvalidDataException or IOException) { failed = true; }
        }
        var supervisor = new McpFenceClose.Supervisor(reports, grant);
        using var identity = new MemoryStream();
        bool committed = false;
        try
        {
            committed = await Expected.CompletePinned(lifetime, retained, pins, async stop =>
            {
                // MemoryStream writes synchronously. Use a controlled stream
                // to advance the child only when the 0x50 byte is emitted.
                using var ack = new CloseAck(identity, () =>
                {
                    Check(disposed == 0 && reports.Length == 0 && retained.Current(pins), "ack before release");
                    Finish();
                    if (mode.StartsWith("late-", StringComparison.Ordinal))
                    {
                        Check(failed && disposed == 1 && refusal != 0 && reports.Length == 0 &&
                            copies == (mode == "late-log" ? 0 : 1), mode == "late-double-oom" ? "late failure retained" : "framed late failure");
                        try { Dispatch(close, 136, true); throw new InvalidOperationException("close retry"); }
                        catch (InvalidDataException) { }
                        Check(disposed == 1 && reports.Length == 0, "no second close");
                    }
                    if (mode == "good") Check(reports.Copied && !failed, "copied before report");
                    if (mode == "missing") reports.SetLength(0);
                    if (mode == "duplicate") reports.Write(reports.ToArray());
                    if (mode == "conflict") { reports.Position = 8; reports.WriteByte((byte)(pair[0] ^ 1)); }
                    reports.Position = 0;
                });
                await supervisor.AcknowledgeAsync(ack, stop);
            });
        }
        catch (Exception e) when (e is InvalidDataException or EndOfStreamException) { }
        Check(identity.ToArray().SequenceEqual(new byte[] { 0x50 }) && disposed == 1 &&
            dispatcher.Target(1) == null && acquired == 1, "same connection retired");
        // Transfer this exact supervisor into the real slot-retirement path.
        // Use a deliberately refused launch proof so no service is activated.
        string root = Path.GetDirectoryName(target.InstanceRoot)!;
        using var host = new MutationHost([new MutationDatabaseRegistration(target,
            Path.Combine(root, "service"), Path.Combine(root, "checkpoints"))]);
        using var observer = host.TryAttachMcp()!;
        var selected = new McpObservationKey(observer.Activation, observer.Capture()!.Registrations.Single());
        int attempts = 0;
        Task<bool> Attempt() => Expected.RunHelperAsync(host, observer, selected, pins.Helper, lifetime.Token,
            (_, _) =>
            {
                if (++attempts > 1) return Task.FromResult<Expected.Child?>(null);
                var endpoint = new MemoryStream();
                return Task.FromResult<Expected.Child?>(new(endpoint, new MemoryStream(), pins with { Reader = pins.Bridge },
                    async () =>
                    {
                        endpoint.Dispose();
                        await supervisor.AfterExitAsync();
                        return Expected.Retirement.Clean;
                    }));
            }, (_, _) => throw new InvalidOperationException());
        bool cleaned = false;
        try { cleaned = !await Attempt(); }
        catch (McpCleanupFailure) { }
        bool fenced = false;
        try { if (await Attempt()) throw new InvalidOperationException(); }
        catch (LedgerException e) when (e.Code == "BUSY") { fenced = true; }
        Check(fenced == (mode != "good") && attempts == (fenced ? 1 : 2), "actual slot after receipt");
        bool good = mode == "good";
        Check(failed == (mode is not ("good" or "missing" or "duplicate" or "conflict")) &&
            committed == (good || mode == "duplicate") && cleaned == good, "terminal custody");
        bool delivered = cleaned && McpWindowsLauncher.CanReturn(Expected.Eligible(committed, Expected.Retirement.Clean),
            lease, key, System.Diagnostics.Stopwatch.GetTimestamp(), default);
        Check(delivered == good, "post-exit eligibility");
    }

    private sealed class ObservedReport : MemoryStream
    {
        internal byte[]? Reply;
        internal bool Copied;
        public override void Write(byte[] bytes, int offset, int count)
        {
            Copied = Reply is { Length: 137 } reply && reply.AsSpan(0,8).SequenceEqual("UDDLNR01"u8)
                && reply[8] == 0 && reply[20] == 1 && reply.AsSpan(56).StartsWith("CONNECTION_CLOSED"u8)
                && reply[135] == 0 && reply[136] == 0xcc;
            base.Write(bytes, offset, count);
        }
    }


    private sealed class CloseAck(Stream capture, Action after) : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken stop = default)
        {
            stop.ThrowIfCancellationRequested();
            capture.Write(bytes.Span);
            after();
            return ValueTask.CompletedTask;
        }
    }
}
#endif
