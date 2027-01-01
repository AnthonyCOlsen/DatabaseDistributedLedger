using System.Threading.Channels;

namespace UserDimensions.Ledger.Telemetry;

internal sealed class TelemetryWriter : ITelemetrySink
{
    internal const int Capacity = 1024, BatchSize = 100, MaxRows = 100_000;
    internal const long RetentionMs = 24 * 60 * 60 * 1000;
    private readonly Channel<Observation> queue = Channel.CreateBounded<Observation>(
        new BoundedChannelOptions(Capacity) { SingleReader = true, AllowSynchronousContinuations = false });
    private readonly ITelemetryStore store;
    private readonly TimeProvider clock;
    private readonly CancellationTokenSource stopping = new();
    private readonly Task worker;
    private volatile bool incompleteDrain;
    internal Task Completion => worker;
    internal bool IncompleteDrain => incompleteDrain;
    private long queryDrops, agentDrops, failedBatches;
    private long queryOffers, agentOffers, queryCommits, agentCommits;
    internal (long Query, long Agent) Committed =>
        (Interlocked.Read(ref queryCommits), Interlocked.Read(ref agentCommits));
    internal (long Query, long Agent) Offered =>
        (Interlocked.Read(ref queryOffers), Interlocked.Read(ref agentOffers));

    internal TelemetryWriter(ITelemetryStore store, TimeProvider? clock = null)
    {
        this.store = store;
        this.clock = clock ?? TimeProvider.System;
        worker = Task.Run(WriteAsync);
    }

    internal long QueryDrops => Interlocked.Read(ref queryDrops);
    internal long AgentDrops => Interlocked.Read(ref agentDrops);
    internal long FailedBatches => Interlocked.Read(ref failedBatches);

    public bool TryOffer(QueryObservation query) => Offer(query);
    public bool TryOffer(AgentObservation agent) => Offer(agent);

    private bool Offer(Observation item)
    {
        // Reserve before publication so even a fast consumer cannot overtake admission.
        ref long offers = ref (item is QueryObservation ? ref queryOffers : ref agentOffers);
        Interlocked.Increment(ref offers);
        if (queue.Writer.TryWrite(item)) return true;
        if (item is QueryObservation) Interlocked.Increment(ref queryDrops);
        else Interlocked.Increment(ref agentDrops);
        Interlocked.Decrement(ref offers);
        return false;
    }

    private async Task WriteAsync()
    {
        var batch = new List<Observation>(BatchSize);
        var reader = queue.Reader;
        var token = stopping.Token;
        while (true)
        {
            long now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            long due = store.NextExpiryUtcMs ?? long.MaxValue;
            using var wake = CancellationTokenSource.CreateLinkedTokenSource(token);
            if (due != long.MaxValue)
                wake.CancelAfter(TimeSpan.FromMilliseconds(Math.Clamp(due - now, 1, RetentionMs)));
            bool expired = false;
            try
            {
                if (!await reader.WaitToReadAsync(wake.Token).ConfigureAwait(false)) break;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { expired = true; }
            if (!expired)
            {
                using var flush = CancellationTokenSource.CreateLinkedTokenSource(token);
                var remaining = due - clock.GetUtcNow().ToUnixTimeMilliseconds();
                flush.CancelAfter(TimeSpan.FromMilliseconds(Math.Clamp(remaining, 1, 1000)));
                try
                {
                    do
                    {
                        while (batch.Count < BatchSize && reader.TryRead(out var item)) batch.Add(item);
                    } while (batch.Count < BatchSize && await reader.WaitToReadAsync(flush.Token).ConfigureAwait(false));
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            }

            try
            {
                await store.CommitAsync(batch, clock.GetUtcNow().ToUnixTimeMilliseconds() - RetentionMs,
                    MaxRows, token).ConfigureAwait(false);
                // Count acknowledged inputs, including duplicates, only after commit succeeds.
                int queries = batch.Count(item => item is QueryObservation);
                Interlocked.Add(ref queryCommits, queries);
                Interlocked.Add(ref agentCommits, batch.Count - queries);
            }
            catch (Exception) when (!token.IsCancellationRequested)
            {
                // Commit status may be unknown. Report uncertainty, never resend or
                // invent an exact drop count for an ambiguous storage failure.
                Interlocked.Increment(ref failedBatches);
                if (expired) await Task.Delay(1000, token).ConfigureAwait(false);
            }
            batch.Clear();
        }
    }

    // Component shutdown already has a deadline. Retain the real worker after
    // expiry without starting another grace period or discarding its pending data.
    internal Task CompleteAsync()
    {
        queue.Writer.TryComplete();
        return worker;
    }

    internal async Task<bool> DrainAsync()
    {
        try
        {
            await CompleteAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException) { _ = stopping.CancelAsync(); }
        catch (Exception) { /* The worker did not confirm completion. */ }
        incompleteDrain = true;
        return false;
    }
}
