namespace UserDimensions.Ledger.Telemetry;

// One owner per optional host. The caller supplies the installation's stable
// opaque source identity. A configured exporter is not evidence of an agent.
internal sealed class TelemetryRuntime(string hostRoot, string stateRoot, Guid sourceId)
    : ITelemetrySink, ITelemetryReader
{
    private sealed record Session(SqliteTelemetryStore Store, TelemetryWriter Writer,
        TraceReceiver Receiver, TelemetryReader Reader, CancellationTokenSource Retired);

    private readonly object gate = new();
    private Task<Session?>? opening;
    private Task closing = Task.CompletedTask;
    private long querySince, traceSince, missed;
    private bool receiving, traceUnavailable;

    internal void IngressUnavailable(bool unavailable)
    {
        lock (gate) traceUnavailable = unavailable;
    }

    internal void ConfirmIngress()
    {
        lock (gate)
        {
            traceSince = Now;
            traceUnavailable = false;
            Volatile.Write(ref receiving, true);
        }
    }

    private SourceCoverage TraceCoverage() => traceUnavailable || (traceSince != 0 && !receiving)
        ? new(Availability.Unavailable, Partial: true)
        : Coverage(traceSince, receiving);
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    private SourceCoverage Coverage(long since, bool available, long lost = 0) =>
        since == 0 ? new(Availability.Disabled, Partial: true) :
        available ? new(Availability.Available, since, Now, lost, lost != 0) :
        new(Availability.Unavailable, KnownDrops: lost == 0 ? null : lost, Partial: true);

    private Session? Open()
    {
        try
        {
            TraceReceiver? receiver = null;
            (SourceCoverage, SourceCoverage) Observe()
            {
                lock (gate)
                    return (Coverage(querySince, true, Interlocked.Read(ref missed)),
                        receiver!.Coverage(TraceCoverage()));
            }

            var data = Directory.CreateDirectory(Path.Combine(stateRoot, "telemetry"));
            var store = new SqliteTelemetryStore(Path.Combine(hostRoot, "telemetry"), data.FullName, Observe);
            var writer = new TelemetryWriter(store);
            var ingest = new TraceIngest(writer, sourceId);
            receiver = new(ingest, () => Volatile.Read(ref receiving));
            return new(store, writer, receiver, new(store, writer, ingest), new());
        }
        catch (Exception) { return null; } // Optional storage cannot take Ledger down.
    }

    private Task<Session?> Acquire()
    {
        if (opening == null || opening.IsCompletedSuccessfully && opening.Result == null)
        {
            var prior = closing;
            opening = Task.Run(async () =>
            {
                await prior.ConfigureAwait(false);
                return Open();
            });
        }
        return opening;
    }

    // Call alongside MCP attachment. No storage I/O or await on ordinary calls.
    internal void StartQueries()
    {
        lock (gate)
        {
            if (querySince != 0) return;
            querySince = Now;
            _ = Acquire();
        }
    }

    internal async Task<TraceReceiver> StartIngressAsync(CancellationToken cancellation)
    {
        Task<Session?> task;
        lock (gate)
        {
            traceSince = Now;
            task = Acquire();
        }
        var receiver = (await task.WaitAsync(cancellation).ConfigureAwait(false))?.Receiver;
        if (receiver == null) throw new IOException("Telemetry store unavailable");
        return receiver;
    }

    internal void CloseAdmission() => Volatile.Write(ref receiving, false);

    // Owner calls after the corresponding producer has retired. Both producers
    // share a writer. Only the last release retires it, even after a timeout.
    internal Task StopQueriesAsync() => Release(true);
    internal Task StopIngressAsync() => Release(false);

    private Task Release(bool query)
    {
        lock (gate)
        {
            if (query) querySince = 0;
            else { traceSince = 0; CloseAdmission(); }
            if (querySince != 0 || traceSince != 0) return Task.CompletedTask;
            if (opening is not { } pending) return closing;
            opening = null;
            Interlocked.Exchange(ref missed, 0);
            return closing = Task.Run(async () =>
            {
                if (await pending.ConfigureAwait(false) is not { } session) return;
                await session.Retired.CancelAsync().ConfigureAwait(false);
                await session.Writer.CompleteAsync().ConfigureAwait(false);
                session.Store.Dispose();
                session.Retired.Dispose();
            });
        }
    }

    private Session? Ready => opening is { IsCompletedSuccessfully: true } ? opening.Result : null;

    public bool TryOffer(QueryObservation query)
    {
        lock (gate)
        {
            if (querySince == 0) return false;
            if (Ready is { } s) return s.Writer.TryOffer(query);
            Interlocked.Increment(ref missed);
            return false;
        }
    }

    public bool TryOffer(AgentObservation agent)
    {
        lock (gate) return receiving && Ready is { } s && s.Writer.TryOffer(agent);
    }

    public ValueTask<TelemetrySummary> ReadAsync(TelemetryFilter filter, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (filter.WindowMinutes is < 1 or > 60) throw new ArgumentOutOfRangeException(nameof(filter));
        lock (gate)
        {
            if (Ready is { } s)
            {
                var retired = s.Retired.Token;
                return new(Task.Run(async () =>
                {
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(retired, cancellation);
                    var summary = await s.Reader.ReadAsync(filter, stop.Token).ConfigureAwait(false);
                    stop.Token.ThrowIfCancellationRequested();
                    return summary;
                }, cancellation));
            }
            return ValueTask.FromResult(TelemetryReader.Summarize(new(Now,
                Coverage(querySince, false, missed), TraceCoverage(), []), filter));
        }
    }
}
