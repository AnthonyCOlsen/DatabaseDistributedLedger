#if UDDL_WAL_TARGET_READER
using UserDimensions.Ledger;

// In-memory production codecs and delivery paths. No host, credentials or SQLite.
internal static class WalSubscriptionTests
{
    internal static async Task Run()
    {
        using var bound = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = bound.Token;
        var id = Guid.NewGuid();
        var epoch = Guid.NewGuid();
        var first = new PilotPosition(Guid.NewGuid(), Guid.NewGuid());
        var append = first with { Checkpoint = Guid.NewGuid() };
        var replay = new PilotPosition(Guid.NewGuid(), Guid.NewGuid());
        var board = new PilotBoard();
        using var reader = new PilotSender(id, epoch);
        using var worker = new PilotSender(id, Guid.NewGuid());
        reader.Attach(board);
        worker.Attach(board);
        board.Change(first);
        board.Change(first);
        worker.BeforeDiscovery();
        var scheduler = new ProjectionAdvisory { Notify = board.WakeWorkers };
        scheduler.Schedule(100);
        scheduler.Schedule(300);
        scheduler.Tick(99);
        Check(worker.TakeInterest());
        worker.BeforeDiscovery();
        scheduler.Tick(100);
        Check(!worker.TakeInterest());
        scheduler.Tick(101);
        board.Change(append);
        board.Change(default);
        board.Change(replay);
        reader.Dispose();
        worker.Dispose();
        using var writes = new SemaphoreSlim(1, 1);
        using var sql = new MemoryStream();
        using var work = new MemoryStream();
        await reader.Send(sql, writes, token);
        await worker.Send(work, writes, token);
        var receive = new PilotReceiver(id, epoch);
        sql.Position = 0;
        foreach (var expected in new PilotPosition[] { default, first, append, default, replay })
        {
            var seq = receive.Sequence;
            var frame = await MutationPipeProtocol.Read(sql, token);
            Check(frame.Length == 73);
            receive.Accept(frame);
            Check(receive.Sequence == seq + 1 && receive.Current == expected);
            Check(await receive.After(seq, token) == expected);
        }
        Check(sql.Position == sql.Length && work.Length == sql.Length + 77);
        Console.WriteLine("PASS registered initial state, ordered append, withdrawal and fresh generation");
        Console.WriteLine("PASS age wake at equality, no idle or per-work frame on SQL stream");

        var idle = receive.After(receive.Sequence, token);
        Check(!idle.IsCompleted);
        receive.Invalidate();
        try { await idle; throw new Exception("Lost subscription granted readiness"); }
        catch (IOException) { Check(!receive.Current.Ready); }
        Console.WriteLine("PASS disconnect wakes blocked consumer and clears cached position");

        void Reject(string name, byte[] broken)
        {
            var r = new PilotReceiver(id, epoch);
            r.Accept(PilotWire.Frame(id, epoch, 1, first));
            try { r.Accept(broken); throw new Exception("Accepted " + name); }
            catch (IOException) { Check(!r.Current.Ready); }
            try { r.Accept(PilotWire.Frame(id, epoch, 2, append)); throw new Exception("Revived invalid feed"); }
            catch (IOException) { Check(!r.Current.Ready); }
            Console.WriteLine("PASS terminal refusal " + name);
        }
        Reject("epoch", PilotWire.Frame(id, Guid.NewGuid(), 2, append));
        Reject("target", PilotWire.Frame(Guid.NewGuid(), epoch, 2, append));
        Reject("gap", PilotWire.Frame(id, epoch, 3, append));
        Reject("duplicate", PilotWire.Frame(id, epoch, 1, append));
        Reject("missing checkpoint", PilotWire.Frame(id, epoch, 2, new(first.Generation, Guid.Empty)));
        Reject("missing generation", PilotWire.Frame(id, epoch, 2, new(Guid.Empty, append.Checkpoint)));
        Reject("truncation", PilotWire.Frame(id, epoch, 2, append)[..72]);

        using var mixed = new MemoryStream();
        await MutationPipeProtocol.Write(mixed, PilotWire.Frame(id, epoch, 1, first), token);
        byte[] reply = "{}"u8.ToArray();
        await MutationPipeProtocol.Write(mixed, reply, token);
        mixed.Position = 0;
        var mux = new PilotReceiver(id, epoch);
        mux.Expect();
        await mux.Read(mixed);
        Check((await mux.Reply(token)).SequenceEqual(reply) && mux.Sequence == 1 && !mux.Current.Ready);
        Console.WriteLine("PASS interleaved reply remains distinct and EOF withdraws readiness");

        using var delayed = new MemoryStream();
        using (var canceled = new CancellationTokenSource())
        {
            await writes.WaitAsync(token);
            var waiting = MutationPipeProtocol.WriteSerialized(delayed, reply, canceled.Token, writes);
            Check(!waiting.IsCompleted);
            canceled.Cancel();
            try { await waiting; throw new Exception("Canceled reply sent"); }
            catch (OperationCanceledException) { Check(delayed.Length == 0 && writes.CurrentCount == 0); }
            writes.Release();
        }
        await MutationPipeProtocol.WriteSerialized(delayed, reply, token, writes);
        Check(delayed.Length == 6 && writes.CurrentCount == 1);
        Console.WriteLine("PASS canceled reply before frame ownership sends nothing and preserves lock");

        using var congested = new PilotSender(id, epoch);
        congested.Attach(board);
        for (int i = 0; i < 10; ++i) board.Change(new(first.Generation, Guid.NewGuid()));
        using var overflow = new MemoryStream();
        await congested.Send(overflow, writes, token);
        Check(!overflow.CanRead);
        Console.WriteLine("PASS queue overflow closes stream without stale grant");
    }

    private static void Check(bool value)
    {
        if (!value) throw new InvalidDataException("WAL subscription invariant failed.");
    }
}
#endif
