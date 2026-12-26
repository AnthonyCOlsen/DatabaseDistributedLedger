using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    private sealed class AcceptedWire(byte[] bytes) : MemoryStream(bytes)
    {
        internal readonly TaskCompletionSource Retiring = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Release = Task.CompletedTask;
        internal Func<CancellationToken, ValueTask<int>>? PendingRead;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            PendingRead is null ? base.ReadAsync(buffer, token) : PendingRead(token);
        internal int Retirements;
        internal byte[]? Response;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            Response = buffer.ToArray();
            return ValueTask.CompletedTask;
        }
        public override async ValueTask DisposeAsync()
        {
            Retirements++;
            Retiring.TrySetResult();
            await Release;
            await base.DisposeAsync();
        }
    }

    internal static int DashboardConnectionChecks()
    {
        CheckConnections().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        Console.WriteLine("PASS synthetic Dashboard connection limit, ownership, cancellation and cleanup");
        return 0;
    }

    private static async Task CheckConnections()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException(reason);
        }
        var request = new Request(Guid.Parse("34345678-abcd-4321-aaaa-0123456789ab"), Verb.Status);
        var frame = EncodeRequest(request);
        var success = new Success(new(DashboardState.Disabled));
        int calls = 0;
        var owner = new DashboardConnections((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult<Reply>(success);
        });
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var batch = Enumerable.Range(0, DashboardConnections.Limit)
            .Select(_ => new AcceptedWire(frame) { Release = release.Task }).ToArray();
        foreach (var item in batch) Check(owner.TryAdmit(item), "capacity");
        await Task.WhenAll(batch.Select(item => item.Retiring.Task));
        Check(calls == batch.Length && batch.All(w => DecodeReply(request, w.Response) == success),
            "status reply");
        using var extra = new AcceptedWire(frame);
        Check(!owner.TryAdmit(extra) && extra.Retirements == 0, "unsettled capacity reused");
        var drain = owner.StopAsync();
        Check(drain == owner.StopAsync() && !drain.IsCompleted && !owner.TryAdmit(extra), "early stop");
        release.SetResult();
        Check(await drain && batch.All(w => w.Retirements == 1) && !owner.TryAdmit(extra), "late admission");

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = new TaskCompletionSource<Reply>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stalled = new DashboardConnections((_, _) =>
        {
            entered.SetResult();
            return pending.Task;
        });
        var busy = new AcceptedWire(frame);
        Check(stalled.TryAdmit(busy), "dispatch admission");
        await entered.Task;
        var join = stalled.StopAsync();
        await busy.Retiring.Task;
        Check(!join.IsCompleted && busy.Response == null, "unjoined dispatch");
        pending.SetResult(success);
        Check(await join && busy.Response == null && busy.Retirements == 1, "late reply");

        var registered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var callback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var callbackOwner = new DashboardConnections((_, token) =>
        {
            var never = new TaskCompletionSource<Reply>(TaskCreationOptions.RunContinuationsAsynchronously);
            token.Register(() =>
            {
                callback.SetResult();
                never.SetCanceled();
                throw new InvalidOperationException("synthetic callback failure");
            });
            registered.SetResult();
            return never.Task;
        });
        var callbackWire = new AcceptedWire(frame);
        Check(callbackOwner.TryAdmit(callbackWire), "callback admission");
        await registered.Task;
        var callbackDrain = callbackOwner.StopAsync();
        await callback.Task;
        Check(!await callbackDrain && callbackWire.Retirements == 1 && callbackWire.Response == null,
            "callback fault hidden");

        // QA B: first read ignores its deadline and disposal fails before shutdown.
        var firstRead = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = new AcceptedWire(frame)
        {
            PendingRead = _ => { reading.TrySetResult(); return new(firstRead.Task); },
            Release = Task.FromException(new IOException("failed disposal"))
        };
        var readOwner = new DashboardConnections((_, _) => Task.FromResult<Reply>(success));
        Check(readOwner.TryAdmit(first), "first admission");
        await reading.Task;
        Task<bool> readJoin;
        try
        {
            await readOwner.CleanupFailed.WaitAsync(TimeSpan.FromSeconds(5));
            Check(!firstRead.Task.IsCompleted && !readOwner.TryAdmit(extra) &&
                extra.Response == null && extra.Retirements == 0, "second status accepted after disposal fault");
            readJoin = readOwner.StopAsync();
            Check(!readJoin.IsCompleted, "first read escaped drain");
        }
        finally { firstRead.SetResult(0); }
        Check(!await readJoin && first.Retirements == 1, "read cleanup reported success");

        // The callback fails at the read deadline, but the read ignores
        // cancellation and successful disposal. Stop has not been requested.
        var pendingRead = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var callbackRan = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stubborn = new AcceptedWire(frame)
        {
            PendingRead = token =>
            {
                token.Register(() =>
                {
                    callbackRan.SetResult();
                    throw new IOException("read cancellation callback failed");
                });
                return new(pendingRead.Task);
            }
        };
        var faultedRead = new DashboardConnections((_, _) => Task.FromResult<Reply>(success));
        Check(faultedRead.TryAdmit(stubborn), "stubborn read admission");
        Task<bool> finish;
        try
        {
            await callbackRan.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await stubborn.Retiring.Task;
            await faultedRead.CleanupFailed.WaitAsync(TimeSpan.FromSeconds(5));
            Check(!pendingRead.Task.IsCompleted && !faultedRead.TryAdmit(extra) &&
                extra.Retirements == 0 && extra.Response == null, "callback fault admitted second request");
            finish = faultedRead.StopAsync();
            Check(!finish.IsCompleted, "callback fault released pending read");
        }
        finally { pendingRead.SetResult(0); }
        Check(!await finish && stubborn.Retirements == 1 && stubborn.Response == null,
            "callback failure lost after read settled");

        foreach (bool disposalFails in new[] { true, false })
        {
            // Fault dispatch to request stage cancellation without stopping the owner.
            using var unblock = new ManualResetEventSlim();
            var draining = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var retirement = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var one = new AcceptedWire(frame) { Release = retirement.Task };
            var paired = new DashboardConnections((_, token) =>
            {
                token.Register(() =>
                {
                    draining.SetResult();
                    if (!disposalFails) throw new IOException("synthetic drain fault");
                    if (!unblock.Wait(TimeSpan.FromSeconds(15))) throw new TimeoutException();
                });
                return Task.FromException<Reply>(new IOException("trigger stage cancellation"));
            });
            Check(paired.TryAdmit(one), "paired admission");
            Task<bool> settlement;
            try
            {
                await draining.Task;
                await one.Retiring.Task;
                if (disposalFails) retirement.SetException(new IOException("synthetic disposal fault"));
                await paired.CleanupFailed.WaitAsync(TimeSpan.FromSeconds(5));
                Check(!paired.TryAdmit(extra) && extra.Retirements == 0, "fault left admission open");
                settlement = paired.StopAsync();
                Check(!settlement.IsCompleted, "other cleanup was not retained");
            }
            finally
            {
                unblock.Set();
                retirement.TrySetResult();
            }
            Check(!await settlement && one.Retirements == 1 && one.Response == null,
                "paired failure not preserved");
        }

        var broken = new DashboardConnections((_, _) => throw new InvalidOperationException());
        var invalid = new AcceptedWire([]) { Release = Task.FromException(new IOException()) };
        Check(broken.TryAdmit(invalid), "invalid admission");
        await invalid.Retiring.Task;
        Check(!await broken.StopAsync() && invalid.Retirements == 1 && invalid.Response == null,
            "failed retirement hidden");
    }
}
