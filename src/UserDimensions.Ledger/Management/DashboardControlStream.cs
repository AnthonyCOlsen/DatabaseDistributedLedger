using static UserDimensions.Ledger.DashboardControlCodec;

namespace UserDimensions.Ledger;

// Exactly one exchange on a dedicated, already connected stream. The transport
// owner retires the connection and retains its capacity slot until Drain settles.
internal sealed class DashboardControlStream(Stream stream, TimeProvider? clock = null)
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private int used;
    // A callback can fail while the canceled operation remains outstanding.
    // Owners observe this task independently. Drain still joins both lifetimes.
    internal Task CallbackCompletion { get; private set; } = Task.CompletedTask;
    internal Task Drain { get; private set; } = Task.CompletedTask;

    // Null reply means unknown, even when the command may have taken effect.
    internal readonly record struct Outcome(Reply? Reply, bool TimedOut = false)
    {
        internal int ExitCode => Reply switch
        {
            Success => 0,
            Refusal { Code: Error.Busy or Error.Timeout } => 5,
            Refusal => 4,
            _ => TimedOut ? 5 : 6
        };
    }

    internal async Task<Outcome> CallAsync(Verb command, CancellationToken stop, Component target = Component.Dashboard)
    {
        Begin();
        var request = new Request(Guid.NewGuid(), command, target);
        var frame = EncodeRequest(request);
        try
        {
            await Stage(1, stop, token => Write(frame, token)).ConfigureAwait(false);
            // Include the server's two lifecycle stages in the reply allowance.
            return await Stage(12, stop, async token =>
            {
                var response = await Read(true, token).ConfigureAwait(false);
                return new Outcome(DecodeReply(request, response));
            }).ConfigureAwait(false);
        }
        catch (TimeoutException) { return new(null, true); }
        catch (Exception) { return new(null); }
    }

    internal async Task<bool> ServeAsync(Func<Verb, CancellationToken, Task<Reply>> dispatch,
        CancellationToken stop, OptionalDispatch? optional = null)
    {
        Begin();
        try
        {
            var parsed = await Stage(1, stop, async token =>
                DecodeRequest(await Read(false, token).ConfigureAwait(false))).ConfigureAwait(false);
            if (parsed is not { } request) return false;
            var result = await Stage(10, stop, token => request.Target == Component.Dashboard
                ? dispatch(request.Command, token)
                : (optional ?? throw new InvalidOperationException())(request.Target, request.Command, token)).ConfigureAwait(false);
            var response = EncodeReply(request, result);
            return await Stage(1, stop, token => Write(response, token)).ConfigureAwait(false);
        }
        catch (Exception) { return false; } // Never retry or synthesize an acknowledgement.
    }

    private void Begin()
    {
        if (Interlocked.Exchange(ref used, 1) != 0) throw new InvalidOperationException();
    }

    private async Task<byte[]> Read(bool reply, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
        int size = BodyLength(header, reply);
        if (size == 0) throw new InvalidDataException();
        var frame = new byte[4 + size];
        header.CopyTo(frame, 0);
        token.ThrowIfCancellationRequested();
        await stream.ReadExactlyAsync(frame.AsMemory(4), token).ConfigureAwait(false);
        return frame;
    }

    private async Task<bool> Write(byte[] frame, CancellationToken token)
    {
        await stream.WriteAsync(frame, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        await stream.FlushAsync(token).ConfigureAwait(false);
        return true;
    }

    // One monotonic budget covers all fragments of a stage. Neither a blocked
    // synchronous stream nor module cancellation callbacks run on the timer.
    private async Task<T> Stage<T>(int seconds, CancellationToken stop, Func<CancellationToken, Task<T>> work)
    {
        var start = time.GetTimestamp();
        var budget = TimeSpan.FromSeconds(seconds);
        void Check()
        {
            stop.ThrowIfCancellationRequested();
            if (time.GetElapsedTime(start) >= budget) throw new TimeoutException();
        }
        Check();
        var source = new CancellationTokenSource();
        var task = Task.Run(() =>
        {
            Check();
            source.Token.ThrowIfCancellationRequested();
            return work(source.Token);
        });
        try
        {
            var remaining = budget - time.GetElapsedTime(start);
            if (remaining <= TimeSpan.Zero) throw new TimeoutException();
            var value = await task.WaitAsync(remaining, time, stop).ConfigureAwait(false);
            Check();
            source.Dispose();
            return value;
        }
        catch
        {
            CallbackCompletion = source.CancelAsync();
            Drain = Finish(task, source, CallbackCompletion);
            throw;
        }
    }

    private static async Task Finish(Task task, CancellationTokenSource source, Task cancellation)
    {
        using (source)
        {
            try { await task.ConfigureAwait(false); }
            catch (Exception) { /* Already reported as an unsuccessful exchange. */ }
            await cancellation.ConfigureAwait(false); // Callback faults remain visible to the owner.
        }
    }
}
