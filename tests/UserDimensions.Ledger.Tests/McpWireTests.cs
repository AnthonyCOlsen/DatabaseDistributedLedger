using UserDimensions.Ledger;
using System.Threading.Channels;
using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;
using Op = UserDimensions.Ledger.MutationCallOperation;

internal static partial class Tests
{
    private sealed class Fragmented(Channel<byte> input, Channel<byte> output) : MemoryStream
    {
        internal int Received, Sent;
        internal static (Fragmented, Fragmented) Pair()
        {
            var a = Channel.CreateBounded<byte>(512);
            var b = Channel.CreateBounded<byte>(512);
            return (new(a,b), new(b,a));
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (!await input.Reader.WaitToReadAsync(token)) return 0;
            if (!input.Reader.TryRead(out var one)) throw new InvalidOperationException();
            buffer.Span[0] = one;
            Received++;
            return 1;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            foreach (var value in buffer.Span)
            {
                if (!output.Writer.TryWrite(value)) throw new IOException();
                Sent++;
            }
            return ValueTask.CompletedTask;
        }
        protected override void Dispose(bool disposing)
        {
            output.Writer.TryComplete();
            base.Dispose(disposing);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static async Task WireChecks(SigningIdentity identity, MutationHost host, McpObservationLease lease,
        McpObservationKey key, MutationDatabaseTarget target, MutationDatabaseTarget foreign, McpModulePins pins)
    {
        static void Check(bool ok, string name)
        {
            if (!ok) throw new InvalidOperationException(name);
            Console.WriteLine("PASS wire " + name);
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        var (server, client) = Fragmented.Pair();
        using var readiness = new MemoryStream();
        using var lifetime = new MutationHost.HelperLifetime(token);
        var owner = McpOpenWire.Serve(host, lease, key, pins.Helper, pins, target, server, readiness, lifetime);
        var helper = McpOpenWire.Helper.Identify(client, target, key, pins, identity, token);
        try
        {
            await owner;
            throw new InvalidOperationException("admitted missing worker");
        }
        catch (LedgerException error) when (error.Code == "CONTEXT_RETIRED")
        {
            Check(server.Received == 160 && server.Sent == 416 && !readiness.CanRead,
                "two genuine signed replies consumed without setup");
        }
        finally { server.Dispose(); }
        try
        {
            using var opened = await helper;
            throw new InvalidOperationException("missing acknowledgment");
        }
        catch (EndOfStreamException) { Check(client.Received == 416, "no identity acknowledgment"); }
        client.Dispose();
        await lifetime.StopAsync().WaitAsync(token);
        using var same = new MemoryStream();
        Check(await McpOpenWire.Serve(host, lease, key, pins.Helper, pins, target, same, same, lifetime) == null &&
            !same.CanRead, "same endpoint rejected");

        foreach (var mode in new[] { "good", "foreign", "digest", "truncated", "ack", "cancel" })
        {
            var (a,b) = Fragmented.Pair();
            using var gate = Gate.Create(host, lease, key, pins, token)!;
            var frame = gate.Bootstrap(pins)!;
            var pair = MutationHost.McpReadExpectation.BoundDispatch.Decode(frame, pins, target)!;
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(token);
            var run = McpOpenWire.Helper.Identify(b, mode == "foreign" ? foreign : target, key, pins, identity, abort.Token);
            try
            {
                await a.WriteAsync(frame, token);
                if (mode == "cancel") abort.Cancel();
                else if (mode != "foreign")
                {
                    var challenge = gate.Challenge(frame, pins, target, Op.Identity)!;
                    for (int i = 0; i < 2; i++)
                    {
                        byte[] bytes = [.. Binary.GuidBytes(challenge.Connection), .. Binary.GuidBytes(challenge.Id),
                            .. Convert.FromHexString(challenge.Nonce), .. Convert.FromHexString(challenge.Call.ContentHash)];
                        if (mode == "digest") bytes[95] ^= 1;
                        if (mode == "truncated") Array.Resize(ref bytes, 95);
                        await a.WriteAsync(bytes, token);
                        if (mode is "digest" or "truncated") break;
                        var response = new byte[80];
                        await a.ReadExactlyAsync(response, token);
                        var proof = new MutationDatabaseProof(new Guid(response.AsSpan(0, 16), true),
                            Convert.ToHexStringLower(response[16..]));
                        if (i == 0) challenge = gate.Canonical(proof, pins)!;
                        else Check(gate.Accept(proof, pins), "canonical signature " + mode);
                    }
                    if (mode is "good" or "ack")
                        await a.WriteAsync(Binary.GuidBytes(mode == "good" ? pair.Identity : pair.Projection), token);
                }
                a.Dispose();
                using var session = await run;
                Check(mode == "good" && b.Sent == 160 && b.Received == 432, "identity handoff");
            }
            catch (InvalidDataException) when (mode is "foreign" or "digest" or "ack")
            { Check(b.Sent == (mode == "ack" ? 160 : 0), "rejected " + mode); }
            catch (EndOfStreamException) when (mode == "truncated")
            { Check(b.Sent == 0, "short challenge"); }
            catch (OperationCanceledException) when (mode == "cancel" && !timeout.IsCancellationRequested)
            { Check(b.Sent == 0, "cancel before signature"); }
            finally { a.Dispose(); b.Dispose(); }
        }
#if UDDL_WIN_REGISTERED_WAL
        var request = Guid.NewGuid();
        var generation = Guid.NewGuid();
        var data = new byte[164];
        Binary.GuidBytes(request).CopyTo(data, 0);
        Binary.GuidBytes(generation).CopyTo(data, 16);
        data[32] = 3;
        data[^1] = 5;
        data[96] = 10;
        var grant = McpOpenWire.Helper.DecodeGrant(data, target, request, 9);
        Check(grant.Generation == generation && grant.ImageHash!.StartsWith("03") &&
            grant.WalObjects!.EndsWith("05") && grant.ValidBeforeUtcMs == 10, "grant layout");
        foreach (var mode in new[] { "short", "long", "wrong request", "empty generation", "expired" })
        {
            var bad = data.ToArray();
            if (mode == "short") Array.Resize(ref bad, 163);
            if (mode == "long") Array.Resize(ref bad, 165);
            if (mode == "empty generation") Array.Clear(bad, 16, 16);
            try
            {
                _ = McpOpenWire.Helper.DecodeGrant(bad, target, mode == "wrong request" ? generation : request,
                    mode == "expired" ? 10 : 9);
                throw new InvalidOperationException(mode);
            }
            catch (InvalidDataException) { Check(true, "grant " + mode); }
        }
#endif
    }
}
