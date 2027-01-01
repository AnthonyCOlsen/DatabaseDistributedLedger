#if UDDL_WAL_TARGET_READER
using UserDimensions.Ledger;
#if UDDL_WIN_REGISTERED_WAL
using System.IO.Pipes;
#endif

// Production codecs and delivery paths. No host, credentials or SQLite.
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
#if UDDL_WIN_REGISTERED_WAL
        if (OperatingSystem.IsWindows())
        {
            await Tests.RetainedWalReader();
            await WindowsPipes();
        }
#endif
    }

#if UDDL_WIN_REGISTERED_WAL
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task WindowsPipes()
    {
        // Exercise the real 30-second deadline concurrently, with no service or SQLite.
        using var bound = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var stop = bound.Token;
        await Task.WhenAll(Pair(Idle), Pair(Disconnect), Pair(Shutdown),
            Pair((s, c) => Deadline(s, c, 0)), Pair((s, c) => Deadline(s, c, 1)),
            Pair((s, c) => Deadline(s, c, 5)));

        async Task Pair(Func<NamedPipeServerStream, NamedPipeClientStream, Task> test)
        {
            string name = "uddl-subscription-" + Guid.NewGuid().ToString("N");
            using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            await Task.WhenAll(server.WaitForConnectionAsync(stop), client.ConnectAsync(stop));
            await test(server, client);
        }

        async Task Idle(NamedPipeServerStream server, NamedPipeClientStream client)
        {
            var id = Guid.NewGuid();
            var epoch = Guid.NewGuid();
            var board = new PilotBoard();
            var first = new PilotPosition(Guid.NewGuid(), Guid.NewGuid());
            board.Change(first);
            using var writes = new SemaphoreSlim(1, 1);
            using var sender = new PilotSender(id, epoch);
            var receiver = new PilotReceiver(id, epoch);
            sender.Attach(board);
            var send = sender.Send(server, writes, stop);
            var receive = receiver.Read(client);
            Check(await receiver.After(0, stop) == first);
            var request = MutationStreamServer.ReadRequest(server, true, stop);
            await Task.Delay(TimeSpan.FromSeconds(32), stop);
            Check(!request.IsCompleted && receiver.Current == first);

            var append = first with { Checkpoint = Guid.NewGuid() };
            board.Change(append);
            Check(await receiver.After(1, stop) == append);
            board.Change(default);
            Check(await receiver.After(2, stop) == default && !receiver.Current.Ready);
            var replay = new PilotPosition(Guid.NewGuid(), Guid.NewGuid());
            board.Change(replay);
            Check(await receiver.After(3, stop) == replay && !request.IsCompleted);

            // A split nonzero prefix and a second frame detect lost, duplicated or over-read bytes.
            await client.WriteAsync(new byte[] { 2 }, stop);
            await client.WriteAsync(new byte[] { 0, 0, 0, 42, 43 }, stop);
            Check(await request is [42, 43]);
            var next = MutationStreamServer.ReadRequest(server, true, stop);
            await MutationPipeProtocol.Write(client, new byte[256], stop);
            Check(await next is { Length: 256 });
            sender.Dispose();
            await send.WaitAsync(stop);
            server.Dispose();
            await receive.WaitAsync(stop);
            Check(!receiver.Current.Ready);
            Console.WriteLine("PASS duplex idle >30s, append, withdrawal, replacement, framed reads and EOF");
        }

        async Task Disconnect(NamedPipeServerStream server, NamedPipeClientStream client)
        {
            var read = MutationStreamServer.ReadRequest(server, true, stop);
            Check(!read.IsCompleted);
            client.Dispose();
            Check(await read.WaitAsync(TimeSpan.FromSeconds(5)) is null);
            Console.WriteLine("PASS idle subscriber disconnect");
        }

        async Task Shutdown(NamedPipeServerStream server, NamedPipeClientStream client)
        {
            using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stop);
            var read = MutationStreamServer.ReadRequest(server, true, shutdown.Token);
            Check(!read.IsCompleted);
            shutdown.Cancel();
            try { await read.WaitAsync(TimeSpan.FromSeconds(5)); throw new Exception("Shutdown ignored"); }
            catch (OperationCanceledException) { Check(read.IsCanceled && !stop.IsCancellationRequested); }
            Console.WriteLine("PASS shutdown cancels idle read");
        }

        async Task Deadline(NamedPipeServerStream server, NamedPipeClientStream client, int sent)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var read = MutationStreamServer.ReadRequest(server, sent != 0, stop);
            if (sent != 0) await client.WriteAsync(new byte[] { 2, 0, 0, 0, 42 }.AsMemory(0, sent), stop);
            try { await read; throw new Exception("Incomplete frame accepted"); }
            catch (OperationCanceledException)
            {
                Check(!stop.IsCancellationRequested && clock.Elapsed.TotalSeconds is >= 29 and < 45);
            }
            Console.WriteLine("PASS request deadline " + (sent == 0 ? "unsubscribed" :
                sent == 1 ? "partial header" : "partial body"));
        }
    }
#endif

    internal static void CheckpointReplies()
    {
        var target = new MutationDatabaseTarget("/fixture/S.DLDB", "/fixture/S", Guid.NewGuid(),
            new('a',64), new('b',64), new('c',128));
        var baseline = new MutationRoutedProjectionRead(target, Guid.NewGuid(), Guid.NewGuid(), false, new('d',128))
        {
#if UDDL_WIN_REGISTERED_WAL
            WalObjects = new('e',120),
#endif
            ValidBeforeUtcMs = long.MaxValue
        };
        var bound = baseline with { Checkpoint = Guid.NewGuid() };
        string encoded = System.Text.Json.JsonSerializer.Serialize(bound);
        string legacy = System.Text.Json.JsonSerializer.Serialize(baseline);
        MutationRoutedProjectionRead Decode(string json, int position)
        {
            using var doc = StrictJson.Parse(Binary.Utf8.GetBytes(json), MutationPipeProtocol.MaxFrameBytes);
            return MutationPipeResults.ProjectionRead(doc.RootElement, target, baseline.Correlation,
                baseline.Generation, false, MutationCallBinding.IsSubscription(position),
                MutationCallBinding.IsCheckpointSubscription(position));
        }
        void Reject(string json, int position)
        {
            try { _ = Decode(json, position); }
            catch (LedgerException) { return; }
            throw new InvalidDataException("Unexpected WAL subscription reply accepted");
        }
        Check(MutationCallBinding.ReaderSubscription == 4 && MutationCallBinding.SubscribePinned == 3);
        Check(Decode(encoded,4) == bound && Decode(legacy,3) == baseline);
        Reject(encoded,3);
        Reject(legacy,4);
        foreach (string value in new[] { "null", "5", "\"bad\"", "\"" + Guid.Empty + "\"" })
            Reject(encoded.Replace("\"" + bound.Checkpoint + "\"", value),4);
        Reject(encoded[..^1] + ",\"Unknown\":0}",4);
        Reject(encoded[..^1] + ",\"Checkpoint\":null}",4);
        Console.WriteLine("PASS strict registered WAL subscription formats 3 and 4");
    }

    private static void Check(bool value)
    {
        if (!value) throw new InvalidDataException("WAL subscription invariant failed.");
    }
}
#endif
