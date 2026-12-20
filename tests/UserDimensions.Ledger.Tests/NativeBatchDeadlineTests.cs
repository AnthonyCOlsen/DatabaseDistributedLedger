using System.Buffers.Binary;
using System.Collections;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using UserDimensions.Ledger;

// Synthetic adapter controls, not signed publication or live SQL qualification.
// Inject only the owned request into the private connection table; invoke the
// real unmanaged ABI. Use a disposable local identity and spool, with no live service.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class NativeBatchDeadlineTests
{
    internal static unsafe int Run(string mode)
    {
        if (mode == "stalled-exchange")
            return OperatingSystem.IsLinux() ? StalledExchange() : 2;
        int operation = mode == "slow-resume" ? 5 : 3;
        bool slow = mode is "slow-submit" or "slow-resume";
        if (!slow && mode is not ("cancel" or "incomplete" or "native-error")) return 2;
        var request = new BatchRequest(slow || mode == "cancel", mode);
        var bridge = typeof(MutationNativeBridge);
        const BindingFlags fields = BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Public;
        var type = bridge.GetNestedType("Connection", BindingFlags.NonPublic)!;
        // Connection owns a projection session bound to the client's actual diagnostic target.
        var files = new DurableFiles();
        var root = Tests.Scratch;
        Directory.CreateDirectory(root);
        var support = Path.Combine(root, "db");
        LedgerInstance.Initialize(support);
        using (var ledger = LedgerInstance.Open(support)) ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(support + ".DLDB");
        var spool = Path.Combine(root, "spool");
        files.Directory(spool);
        var route = OperatingSystem.IsLinux()
            ? new MutationClientRoute(Unix: new LinuxMutationEndpoint(Path.Combine(root, "s"),
                LinuxServicePaths.EffectiveUid(), Path.Combine(root, "owner.lock")))
            : new MutationClientRoute();
        MutationClientSpool.ProvisionEmpty(spool, target, files, route);
        using var client = MutationClientConnection.Open(target, spool, route);
        var connection = Activator.CreateInstance(type, fields, null, new object?[] { client }, null)!;
        var requests = (IDictionary)type.GetField("Requests", fields)!.GetValue(connection)!;
        var stop = (CancellationTokenSource)type.GetField("Stop", fields)!.GetValue(connection)!;
        var connections = (IDictionary)bridge.GetField("connections", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        const long connectionId = 900001, requestId = 900002;
        requests.Add(requestId, request);
        connections.Add(connectionId, connection);
        if (mode == "cancel") stop.CancelAfter(150);
        byte[] input = new byte[32], output = new byte[136];
        "UDDLNA01"u8.CopyTo(input);
        BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(8), operation);
        BinaryPrimitives.WriteInt64LittleEndian(input.AsSpan(12), connectionId);
        BinaryPrimitives.WriteInt64LittleEndian(input.AsSpan(20), requestId);
        var watch = Stopwatch.StartNew();
        int rc;
        try
        {
            delegate* unmanaged[Cdecl]<IntPtr, int, IntPtr, int, int> call = &MutationNativeBridge.Invoke;
            fixed (byte* src = input)
            fixed (byte* dst = output)
                rc = call((IntPtr)src, input.Length, (IntPtr)dst, output.Length);
        }
        finally
        {
            connections.Remove(connectionId);
            requests.Remove(requestId);
            type.GetMethod("Dispose", fields)!.Invoke(connection, null);
            request.Dispose();
        }
        string code = Encoding.ASCII.GetString(output, 56, 80).TrimEnd('\0');
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(16));
        bool pass = request.Calls == 1 && (slow
            ? rc == 0 && request.Progress == 128 && watch.Elapsed.TotalSeconds > 30
            : mode == "cancel"
                ? rc != 0 && code == "CALL_INTERRUPTED" && request.Progress < 128 && (flags & 2) == 0
                : mode == "native-error"
                    ? rc == 19
                    : rc != 0 && code == "COMPLETION_PENDING" && (flags & 2) == 0);
        Console.WriteLine($"{(pass ? "PASS" : "FAIL")} {mode} rc={rc} code={code} progress={request.Progress}/128 calls={request.Calls} seconds={watch.Elapsed.TotalSeconds:F3} flags={flags}");
        return pass ? 0 : 1;
    }

    private sealed class BatchRequest(bool paced, string mode) : MutationNativeRequest
    {
        internal int Calls, Progress;
        internal override Guid Request { get; } = Guid.NewGuid();
        internal override MutationClientCompletion Snapshot => new(Request, mode == "native-error" ? 19 : 0,
            false, false, false, "FROZEN_NOT_SUBMITTED", MutationClientNext.Submit, null);
        internal override MutationClientNativeDiagnostics Diagnostics => new(0, 0, 0, true);
        internal override MutationClientCompletion PreserveNativeError(int error, bool cleanup) => throw new NotSupportedException();
        internal override Task<MutationClientCompletion> Submit(CancellationToken stop) => Complete(stop);
        internal override Task<MutationClientCompletion> Resume(CancellationToken stop) => Complete(stop);
        internal override Task<MutationClientCompletion> Cancel(CancellationToken stop) => throw new NotSupportedException();
        internal override Task<MutationClientCompletion> Lookup(CancellationToken stop) => throw new NotSupportedException();
        private async Task<MutationClientCompletion> Complete(CancellationToken stop)
        {
            Calls++;
            try
            {
                if (paced)
                    for (int i = 0; i < 128; i++)
                    {
                        await Task.Delay(255, stop);
                        Progress++;
                    }
                bool complete = mode != "incomplete";
                return new(Request, mode == "native-error" ? 19 : 0, true, complete, true,
                    complete ? "PUBLISHED" : "COMPLETION_PENDING",
                    complete ? MutationClientNext.None : MutationClientNext.Lookup, null);
            }
            catch (OperationCanceledException)
            {
                return new(Request, 0, true, false, false, "CALL_INTERRUPTED", MutationClientNext.Lookup, null);
            }
        }
        public override void Dispose() { }
    }

    [SupportedOSPlatform("linux")]
    private static int StalledExchange()
    {
        var target = new MutationDatabaseTarget("/tmp/batch-deadline.DLDB", "/tmp/batch-deadline",
            Guid.NewGuid(), new string('1', 64), new string('2', 64), new string('3', 128));
        using var stream = new SilentStream();
        // The test supplies a connected byte stream only. No challenge is
        // returned, no proof is signed and no invocation can be submitted.
        using var client = new MutationPipeClient(target, null!, (LinuxMutationEndpoint)null!);
        const BindingFlags fields = BindingFlags.NonPublic | BindingFlags.Instance;
        typeof(MutationPipeClient).GetField("transport", fields)!.SetValue(client, stream);
        typeof(MutationPipeClient).GetField("connected", fields)!.SetValue(client, 1);
        var watch = Stopwatch.StartNew();
        var reply = client.Identity(Guid.NewGuid(), CancellationToken.None).GetAwaiter().GetResult();
        bool pass = !reply.Retrieved && !reply.PossibleSubmission &&
            reply.Code == "CALL_INTERRUPTED" && stream.Writes == 2 &&
            watch.Elapsed.TotalSeconds >= 29 && watch.Elapsed.TotalSeconds < 40;
        Console.WriteLine($"{(pass ? "PASS" : "FAIL")} stalled-exchange code={reply.Code} retrieved={reply.Retrieved} possible={reply.PossibleSubmission} writes={stream.Writes} seconds={watch.Elapsed.TotalSeconds:F3}");
        return pass ? 0 : 1;
    }

    private sealed class SilentStream : Stream
    {
        internal int Writes;
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Writes++;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Writes++;
            return ValueTask.CompletedTask;
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("A stalled stream must only finish by cancellation.");
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
