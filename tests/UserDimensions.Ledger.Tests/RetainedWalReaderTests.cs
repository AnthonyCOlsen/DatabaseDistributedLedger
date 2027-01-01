#if UDDL_WIN_REGISTERED_WAL
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Real signed challenges, subscription parser, fence, file identities and
    // ProjectionSession. The synthetic peer supplies grants, not SQL rows.
    [SupportedOSPlatform("windows")]
    internal static async Task RetainedWalReader()
    {
        var id = Guid.NewGuid();
        var target = PushTarget(id);
        var paths = RegisteredImagePaths.Live(target);
        Directory.CreateDirectory(paths.SupportRoot);
        foreach (var path in new[] { paths.Main, paths.Wal, paths.Shm })
            using (File.Open(path, FileMode.CreateNew)) { }
        string fence = Path.Combine(paths.SupportRoot, ProjectionReadFence.Leaf);
        using (var file = File.Open(fence, FileMode.CreateNew))
            file.Write(ProjectionReadFence.Identity(target));
        using var pin = File.Open(fence, FileMode.Open, FileAccess.Read, FileShare.Read);
        var objects = ProjectionStagingWriter.WindowsSet.Observe(paths).Objects;
        using var key = new SigningIdentity(id, new byte[32]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        var generation = Guid.NewGuid();
        var feed = new PilotReceiver(id, Guid.NewGuid());
        using var session = new ProjectionSession(target) { Feed = feed };
        Guid? restore = null;
        var listeners = new List<NamedPipeServerStream>();
        var exchanges = new List<Task>();
        int verified = 0;
        void Advance() => feed.Accept(PilotWire.Frame(id, feed.Epoch, feed.Sequence + 1,
            new(generation, Guid.NewGuid())));

        MutationPipeClient Connect(Guid? previous, char hash, bool race = false, bool drop = false)
        {
            string name = "uddl-test-" + Guid.NewGuid().ToString("N");
            var listener = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 16384, 16384);
            listeners.Add(listener);
            exchanges.Add(Reply(listener, previous, hash, race, drop));
            return new(target, new(key, target), name);
        }

        async Task Reply(NamedPipeServerStream pipe, Guid? previous, char hash, bool race, bool drop)
        {
            await pipe.WaitForConnectionAsync(token);
            using var challenges = new MutationAuthenticatedCall.Challenges();
            for (int i = 0; i < 2; i++)
            {
                var call = MutationPipeProtocol.Decode(await MutationPipeProtocol.Read(pipe, token));
                Assert(call.Challenge == (i == 0) && call.Operation == MutationCallOperation.AcquireProjectionRead &&
                    call.Target == target && call.Position == MutationCallBinding.ReaderSubscription &&
                    call.ProjectionGeneration == previous);
                var binding = MutationCallBinding.Create(target, call.Operation, call.Request,
                    position:call.Position, projectionGeneration:previous) with { Diagnostic = call.Diagnostic };
                object data;
                if (i == 0) data = challenges.Issue(binding);
                else
                {
                    _ = challenges.Consume(binding, call.Proof!);
                    if (drop) { pipe.Dispose(); return; }
                    if (restore is { } same)
                    {
                        feed.Accept(PilotWire.Frame(id, feed.Epoch, feed.Sequence + 1, new(generation, same)));
                        restore = null;
                    }
                    var checkpoint = feed.Current.Checkpoint;
                    if (race) Advance();
                    data = new MutationRoutedProjectionRead(target, call.Request, generation, false, new string(hash, 128))
                        { Checkpoint = checkpoint, ValidBeforeUtcMs = long.MaxValue, WalObjects = objects };
                }
                await MutationPipeProtocol.Write(pipe, JsonSerializer.SerializeToUtf8Bytes(new {
                    version=1, request_id=call.Request, operation=(int)call.Operation,
                    binding=MutationPipeProtocol.ReplyBinding(call), ok=true, data, error=(object?)null
                }), token);
            }
        }

        string? Read(bool held = false, char? refresh = null, bool race = false)
        {
            int count = listeners.Count;
            var request = Guid.NewGuid();
            var read = session.Acquire(request, generation, () => verified++,
                () => Connect(generation, refresh ?? throw new Exception("Unexpected refresh"), race),
                token, snapshotPinned:held);
            Assert(listeners.Count == count + (refresh.HasValue ? 1 : 0), "Unexpected registration count");
            if (read is null) return null;
            Assert(read.Correlation == request && read.Generation == generation && read.WalObjects == objects);
            return read.ImageHash;
        }

        try
        {
            Advance();
            var open = await session.Open(Connect(null, 'a'), Guid.NewGuid(), token);
            Assert(open.Retrieved && Read() == new string('a', 128), open.Code);
            Console.WriteLine("Retained WAL fixture authenticated opening grant");
            restore = feed.Current.Checkpoint;
            feed.Accept(PilotWire.Frame(id, feed.Epoch, feed.Sequence + 1, default));
            Assert(Read(refresh:'a') == new string('a',128));
            Console.WriteLine("PASS revoked subscription obtains fresh exact-checkpoint grant");
            Advance();
            Assert(Read(held:true) == new string('a', 128));
            Advance(); // multiple ordinary commits while the original lease remains active
            Assert(Read(held:true) == new string('a', 128));
            Assert(Read(refresh:'b') == new string('b', 128));
            Assert(Read() == new string('b', 128));
            Console.WriteLine("Retained WAL fixture confirmed coalesced refresh");
            Advance();
            Assert(Read(refresh:'c', race:true) is null && !session.Retired);
            Assert(Read(refresh:'d') == new string('d', 128));
            await Task.WhenAll(exchanges).WaitAsync(token);
            Console.WriteLine("Retained WAL fixture rejected a raced grant");
            Assert(verified == 8 && listeners.Count == 5);
            // A confirmed replay beats both the earlier grant and a held lease.
            Advance();
            await listeners[^1].WriteAsync(new byte[] { (byte)ProjectionReadiness.State.Replay }, token);
            Assert(Read(held:true) is null && session.Retired);
            Assert(Read() is null && verified == 8);
            Console.WriteLine("PASS retained WAL grant, coalesced advance, raced reply and replay retirement");

            using var dropped = new ProjectionSession(target) { Feed = feed };
            Assert((await dropped.Open(Connect(null, 'e'), Guid.NewGuid(), token)).Retrieved);
            Advance();
            // Proof accepted but no answer. Do not reuse the old grant or reconnect on the next call.
            Assert(dropped.Acquire(Guid.NewGuid(), generation, () => { },
                () => Connect(generation, 'f', drop:true), token) is null);
            Assert(dropped.Acquire(Guid.NewGuid(), generation, () => { },
                () => throw new Exception("Ambiguous exchange retried"), token) is null);
            Assert(listeners.Count == 7 && !dropped.Retired);

            using var changed = new ProjectionSession(target) { Feed = feed };
            Assert((await changed.Open(Connect(null, 'a'), Guid.NewGuid(), token)).Retrieved);
            restore = feed.Current.Checkpoint;
            feed.Accept(PilotWire.Frame(id, feed.Epoch, feed.Sequence + 1, default));
            Assert(changed.Acquire(Guid.NewGuid(), generation, () => { },
                () => Connect(generation, 'b'), token) is null);
            Console.WriteLine("PASS restored checkpoint with changed image withheld");

            using var lost = new ProjectionSession(target) { Feed = feed };
            Assert((await lost.Open(Connect(null, 'a'), Guid.NewGuid(), token)).Retrieved);
            feed.Invalidate();
            Assert(lost.Acquire(Guid.NewGuid(), generation, () => { },
                () => throw new Exception("Lost subscription renewed"), token, snapshotPinned:true) is null);
            Assert(lost.Acquire(Guid.NewGuid(), generation, () => { },
                () => throw new Exception("Lost subscription renewed"), token) is null);
            await Task.WhenAll(exchanges).WaitAsync(token);
            Assert(listeners.Count == 10);
            Console.WriteLine("PASS ambiguous signed refresh and lost subscription refuse stale grants");
        }
        finally
        {
            deadline.Cancel();
            foreach (var listener in listeners) listener.Dispose();
        }
    }
}
#endif
