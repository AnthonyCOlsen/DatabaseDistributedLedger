namespace UserDimensions.Ledger.Telemetry;

// Narrow capability supplied only to the enabled local trace listener.
// No ASP.NET dependency in Ledger and no access to query or reporting operations.
public sealed class TraceReceiver
{
    private readonly TraceIngest ingest;
    private readonly Func<bool> available;
    private long refused;

    internal TraceReceiver(TraceIngest ingest, Func<bool> available)
    {
        this.ingest = ingest;
        this.available = available;
    }

    internal long RejectedBatches => Interlocked.Read(ref refused) + ingest.RejectedBatches;

    // The host includes this in the agent coverage supplied to the store.
    // TelemetryReader already accounts for parser and queue losses separately.
    internal SourceCoverage Coverage(SourceCoverage source) => source with {
        Partial = source.Partial || Interlocked.Read(ref refused) != 0
    };

    public async ValueTask<(int StatusCode, int Dropped)> ReceiveAsync(Stream body, long? contentLength,
        bool identityJson, CancellationToken cancellation)
    {
        if (!identityJson || contentLength > TraceIngest.MaxBytes || !available())
        {
            Interlocked.Increment(ref refused);
            return (!identityJson ? 415 : contentLength > TraceIngest.MaxBytes ? 413 : 503, 0);
        }
        // The incremental reader enforces the same limit for unknown-length bodies.
        var receipt = await ingest.AcceptTracesAsync(body, cancellation).ConfigureAwait(false);
        return receipt.Status switch
        {
            TraceStatus.Accepted => (200, receipt.Dropped),
            TraceStatus.Busy => (429, 0),
            TraceStatus.TooLarge => (413, 0),
            TraceStatus.Invalid => (400, 0),
            _ => (503, 0)
        };
    }
}
