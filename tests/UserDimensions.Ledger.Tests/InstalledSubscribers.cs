#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Only advisory subscriptions. Never claim projection work, submit a
    // request or substitute a notice for the native read admission proof.
    [SupportedOSPlatform("linux")]
    internal static async Task InstalledSubscribers()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        var stop = deadline.Token;
        using var north = MutationInstalledClient.Open("/data/db/North.DLDB");
        using var south = MutationInstalledClient.Open("/data/db/South.DLDB");
        using var second = MutationInstalledClient.Open("/data/db/South.DLDB");
        var epochs = new HashSet<Guid>();

        async Task<PilotReceiver> Attach(MutationClientConnection client)
        {
            var reply = await client.SubscribeIdentity(Guid.NewGuid(), stop);
            if (!reply.Retrieved || reply.LoggingFailure || reply.Registration is null ||
                !MutationCallBinding.SameTarget(reply.Registration.Target, client.DiagnosticTarget) ||
                client.Feed is not { } feed || feed.Epoch == Guid.Empty || !epochs.Add(feed.Epoch))
                throw new IOException("Missing independent authenticated subscription.");
            return feed;
        }

        async Task Position(string name, MutationClientConnection client, PilotReceiver feed)
        {
            var fields = (await Console.In.ReadLineAsync(stop))?.Split(' ');
            if (fields is not [var label, var id, var generation, var checkpoint] ||
                label != name || Guid.ParseExact(id, "D") != client.DiagnosticTarget.InstanceId ||
                !ReferenceEquals(client.Feed, feed)) throw new IOException("Wrong subscriber.");
            var expected = new PilotPosition(Guid.ParseExact(generation, "D"), Guid.ParseExact(checkpoint, "D"));
            long sequence;
            do
            {
                sequence = feed.Sequence;
                if (sequence > 0 && await feed.After(sequence - 1, stop) == expected &&
                    sequence == feed.Sequence) break;
                await feed.After(sequence, stop);
            } while (true);
            Console.WriteLine($"{name} {feed.Epoch:D} {sequence}");
        }

        var n = await Attach(north);
        var a = await Attach(south);
        var b = await Attach(second);
        await Position("north", north, n);
        await Position("south", south, a);
        await Position("second", second, b);
        await Position("first-batch", south, a);
        await Position("same-batch", second, b);
        await Position("blocked", north, n);
        if (await Console.In.ReadLineAsync(stop) != "disconnect") throw new IOException();
        second.Reconnect();
        try
        {
            _ = await b.After(0, stop);
            throw new InvalidOperationException("Prior epoch still usable.");
        }
        catch (IOException) { }
        if (second.Feed is not null) throw new IOException("Still subscribed.");
        Console.WriteLine("offline");
        await Position("advanced", south, a);
        await Position("still-blocked", north, n);
        if (await Console.In.ReadLineAsync(stop) != "rejoin") throw new IOException();
        var fresh = await Attach(second);
        await Position("caught-up", second, fresh);
        await Position("replaced", north, n);
        await Position("unchanged", south, a);
        await Position("retained", second, fresh);
    }
}
#endif
