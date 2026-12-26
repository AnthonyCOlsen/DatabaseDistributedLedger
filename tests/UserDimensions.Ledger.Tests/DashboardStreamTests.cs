using System.Buffers.Binary;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    private sealed class ControlClock : TimeProvider
    {
        internal long Seconds;
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => Interlocked.Read(ref Seconds);
        internal TaskCompletionSource<Action> Alarm = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan due, TimeSpan period)
        {
            Alarm.TrySetResult(() =>
            {
                Interlocked.Add(ref Seconds, (long)due.TotalSeconds);
                callback(state);
            });
            return new ManualTimer();
        }

        private sealed class ManualTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => false;
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class ControlWire(byte[] input) : Stream
    {
        internal int Reads, Writes;
        internal byte[]? Output;
        internal Func<byte[], byte[]>? Respond;
        internal Func<CancellationToken, Task>? Stall;
        internal Func<Task>? WriteGate;
        internal Action<int>? Tick;
        private int offset;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            Reads++;
            Tick?.Invoke(Reads);
            if (Stall != null) await Stall(token);
            if (offset == input.Length) return 0;
            buffer.Span[0] = input[offset++];
            return 1;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            Writes++;
            Output = buffer.ToArray();
            if (Respond != null) input = Respond(Output);
            return WriteGate == null ? ValueTask.CompletedTask : new ValueTask(WriteGate());
        }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken token) => Task.CompletedTask;
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] b, int o, int n) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    }

    internal static int DashboardStream()
    {
        try { CheckStream().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult(); }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
        Console.WriteLine("PASS finite Dashboard stream, fragmentation, correlation, deadlines and drain");
        return 0;
    }

    private static async Task CheckStream()
    {
        static void Check(bool pass, string label)
        {
            if (!pass) throw new InvalidOperationException(label);
        }
        var request = new Request(Guid.Parse("12345678-abcd-4321-aaaa-0123456789ab"), Verb.Stop);
        byte[] query = EncodeRequest(request);
        var stopped = new Success(new(DashboardState.Stopped));
        int calls = 0;
        Task<Reply> Dispatch(Verb command, CancellationToken token)
        {
            calls++;
            Check(command == Verb.Stop && !token.IsCancellationRequested, "unexpected command");
            return Task.FromResult<Reply>(stopped);
        }
        using var server = new ControlWire([.. query, .. query]);
        var channel = new DashboardControlStream(server);
        bool sent = await channel.ServeAsync(Dispatch, default);
        Console.WriteLine($"sent={sent} calls={calls} reads={server.Reads} size={query.Length} writes={server.Writes}");
        Check(sent && calls == 1 && server.Reads == query.Length &&
            server.Writes == 1 && DecodeReply(request, server.Output) == stopped, "single dispatch");
        try { await channel.ServeAsync(Dispatch, default); throw new Exception("reused"); }
        catch (InvalidOperationException) { }

        byte[] large = new byte[5];
        BinaryPrimitives.WriteInt32LittleEndian(large, RequestLimit + 1);
        foreach (var bad in new[] { query[..2], query[..^1], new byte[4], large, new byte[] { 2,0,0,0,123,125 } })
        {
            using var wire = new ControlWire(bad);
            Check(!await new DashboardControlStream(wire).ServeAsync(Dispatch, default) &&
                calls == 1 && wire.Writes == 0 && wire.Reads <= (bad == large ? 4 : bad.Length + 1), "invalid request");
        }
        var clock = new ControlClock();
        using var slow = new ControlWire(query) { Tick = n => { if (n == query.Length) clock.Seconds = 1; } };
        Check(!await new DashboardControlStream(slow, clock).ServeAsync(Dispatch, default) &&
            calls == 1 && slow.Writes == 0, "fragment renewed deadline");

        var ids = new HashSet<Guid>();
        foreach (var mode in new[] { "ok", "lost", "corrupt", "foreign", "late", "busy", "disconnect" })
        {
            var timer = new ControlClock();
            using var client = new ControlWire([]);
            client.Respond = bytes =>
            {
                var original = DecodeRequest(bytes)!.Value;
                ids.Add(original.Id);
                return mode switch
                {
                    "lost" => [],
                    "corrupt" => [1,0,0,0,0],
                    "foreign" => EncodeReply(request, stopped),
                    "busy" => EncodeReply(original, new Refusal(Error.Busy, DashboardState.Starting)),
                    "disconnect" => throw new IOException(),
                    _ => EncodeReply(original, stopped)
                };
            };
            client.Tick = n => { if (mode == "late" && n == 5) timer.Seconds = 12; };
            var outcome = await new DashboardControlStream(client, timer).CallAsync(Verb.Stop, default);
            Check(client.Writes == 1 && (mode switch
            {
                "ok" => outcome.ExitCode == 0 && outcome.Reply == stopped,
                "busy" => outcome.ExitCode == 5 && outcome.Reply is Refusal,
                _ => outcome.ExitCode != 0 && outcome.Reply == null && outcome.TimedOut == (mode == "late")
            }), mode);
        }
        Check(ids.Count == 7 && !ids.Contains(Guid.Empty), "fresh request IDs");

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var manual = new ControlClock();
        using var blocked = new ControlWire(query) { Stall = async token =>
        {
            entered.TrySetResult();
            await release.Task;
            token.ThrowIfCancellationRequested();
        }};
        var reader = new DashboardControlStream(blocked, manual);
        var serving = reader.ServeAsync(Dispatch, default);
        await entered.Task;
        (await manual.Alarm.Task)();
        Check(!await serving && !reader.Drain.IsCompleted && calls == 1, "blocked read escaped");
        release.SetResult();
        await reader.Drain;

        var writing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finishWrite = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var writeClock = new ControlClock();
        using var blockedWrite = new ControlWire([]) { WriteGate = () =>
        {
            writing.SetResult();
            return finishWrite.Task;
        }};
        var writer = new DashboardControlStream(blockedWrite, writeClock);
        var sending = writer.CallAsync(Verb.Restart, default);
        await writing.Task;
        (await writeClock.Alarm.Task)();
        Check(await sending is { TimedOut: true, Reply: null, ExitCode: 5 } && !writer.Drain.IsCompleted,
            "blocked write escaped");
        finishWrite.SetResult();
        await writer.Drain;
        Check(blockedWrite.Writes == 1 && blockedWrite.Reads == 0, "write retry or late read");

        using var cancellation = new CancellationTokenSource();
        using var running = new ControlWire(query);
        var pending = new TaskCompletionSource<Reply>(TaskCreationOptions.RunContinuationsAsynchronously);
        var exchange = new DashboardControlStream(running);
        Check(!await exchange.ServeAsync((_, _) =>
        {
            calls++;
            cancellation.Cancel();
            return pending.Task;
        }, cancellation.Token) && !exchange.Drain.IsCompleted, "lost dispatch ownership");
        pending.SetResult(stopped);
        await exchange.Drain;
        Check(calls == 2 && running.Writes == 0, "late acknowledgement or retry");
    }
}
