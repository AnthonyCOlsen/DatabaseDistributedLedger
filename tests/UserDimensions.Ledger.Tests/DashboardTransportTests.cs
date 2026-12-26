using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    private sealed class SyntheticListener(Stream first) : DashboardTransport.IListener
    {
        internal int Accepts;
        internal int Closed;
        internal TaskCompletionSource Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<Stream> AcceptAsync(CancellationToken token)
        {
            if (++Accepts == 1) return first;
            Waiting.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException();
        }

        public void Dispose() => Closed++;
    }

    internal static int DashboardTransportChecks()
    {
        CheckTransport().WaitAsync(TimeSpan.FromSeconds(15)).GetAwaiter().GetResult();
        Console.WriteLine("PASS synthetic transport pairing, one attempt, unknown, ownership and shutdown");
        return 0;
    }

    private static async Task CheckTransport()
    {
        static void Need(bool ok)
        {
            if (!ok) throw new InvalidOperationException("Dashboard transport assertion failed.");
        }
        var id = Guid.Parse("ec54f46d-b315-4ab8-99cd-ecd03e74e581");
        var endpoint = DashboardEndpoint.WindowsDisposable(id, id, id);
        int attempts = 0;
        var lost = new AcceptedWire([]);
        Task<Stream> Open(DashboardEndpoint route, CancellationToken token)
        {
            Need(route == endpoint);
            attempts++;
            return Task.FromResult<Stream>(lost);
        }
        var invalid = DashboardEndpoint.WindowsDisposable(id, Guid.Empty, id);
        var absent = await DashboardTransport.CallAsync(invalid, Verb.Start, default, Open);
        Need(absent.ExitCode != 0 && attempts == 0);
        var cancelled = await DashboardTransport.CallAsync(endpoint, Verb.Start, new CancellationToken(true), Open);
        Need(cancelled.ExitCode != 0 && attempts == 0);
        var unknown = await DashboardTransport.CallAsync(endpoint, Verb.Start, default, Open);
        Need(attempts == 1 && lost.Retirements == 1 && lost.Response != null &&
            unknown.Reply == null && unknown.ExitCode != 0);

        var request = new Request(id, Verb.Status);
        var wire = new AcceptedWire(EncodeRequest(request));
        var fake = new SyntheticListener(wire);
        using var stop = new CancellationTokenSource();
        int calls = 0;
        var run = DashboardTransport.RunAsync(fake, (verb, _) =>
        {
            Need(verb == Verb.Status);
            calls++;
            return Task.FromResult<Reply>(new Success(new(DashboardState.Disabled)));
        }, stop.Token);
        await fake.Waiting.Task;
        await wire.Retiring.Task;
        await stop.CancelAsync();
        Need(await run && calls == 1 && wire.Retirements == 1 && fake.Closed == 1 &&
            fake.Accepts == 2 && DecodeReply(request, wire.Response!) is Success);

        var rejected = new AcceptedWire([]) { Release = Task.FromException(new IOException()) };
        var failure = new SyntheticListener(rejected);
        Need(!await DashboardTransport.RunAsync(failure, (_, _) => throw new InvalidOperationException(), default));
        Need(failure.Closed == 1 && rejected.Retirements == 1);
    }
}
