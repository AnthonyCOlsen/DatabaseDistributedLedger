using System.Text.Json;

namespace UserDimensions.Ledger.Telemetry;

// The host owns the two directories and supplies source coverage independently.
// One writer and snapshot reads share this connection, never a Ledger lock.
internal sealed class SqliteTelemetryStore : ITelemetryStore, IDisposable
{
    private readonly TelemetrySqlite db;
    private readonly SemaphoreSlim gate = new(1);
    private readonly TimeProvider clock;
    private readonly Func<(SourceCoverage Query, SourceCoverage Agent)> coverage;
    private long nextExpiry = long.MaxValue;
    public long? NextExpiryUtcMs
    {
        get
        {
            long due = Interlocked.Read(ref nextExpiry);
            return due == long.MaxValue ? null : due;
        }
    }
    internal string? SourceId => db.SourceId;

    internal SqliteTelemetryStore(string packageDirectory, string dataDirectory,
        Func<(SourceCoverage Query, SourceCoverage Agent)> coverage, TimeProvider? clock = null)
    {
        this.clock = clock ?? TimeProvider.System;
        this.coverage = coverage;
        db = new(packageDirectory, dataDirectory);
        try
        {
            db.Execute("""
                CREATE TABLE IF NOT EXISTS observations(
                  source INTEGER NOT NULL, completed INTEGER NOT NULL,
                  observation BLOB NOT NULL UNIQUE, identity BLOB NOT NULL UNIQUE,
                  compact BLOB NOT NULL)
                """);
            db.Execute("CREATE INDEX IF NOT EXISTS completion ON observations(completed)");
            db.Execute("""
                CREATE INDEX IF NOT EXISTS correlation_time ON observations(completed)
                WHERE json_extract(CAST(compact AS TEXT), '$.CorrelationId') IS NOT NULL
                """);
            db.Execute("CREATE TABLE IF NOT EXISTS displaced(source INTEGER PRIMARY KEY, through_ms INTEGER NOT NULL)");
            Commit([], Now - TelemetryWriter.RetentionMs, TelemetryWriter.MaxRows, default);
        }
        catch { db.Dispose(); throw; }
    }

    private long Now => clock.GetUtcNow().ToUnixTimeMilliseconds();

    public async ValueTask CommitAsync(IReadOnlyList<Observation> batch, long cutoffUtcMs, int maxRows,
        CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation).ConfigureAwait(false);
        try { Commit(batch, cutoffUtcMs, maxRows, cancellation); }
        finally { gate.Release(); }
    }

    private void Commit(IReadOnlyList<Observation> batch, long cutoff, int limit, CancellationToken cancellation)
    {
        db.Execute("BEGIN IMMEDIATE");
        try
        {
            if (batch.Count != 0)
            {
                using var put = db.Prepare("""
                    INSERT INTO observations(source,completed,observation,identity,compact)
                    VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING
                    """);
                foreach (var item in batch)
                {
                    cancellation.ThrowIfCancellationRequested();
                    // Only these compact value records cross the storage boundary.
                    put.Bind(2, item.CompletedUtcMs);
                    switch (item)
                    {
                        case QueryObservation q:
                            put.Bind(1, 0);
                            put.Bind(3, q.CallId.ToByteArray());
                            put.Bind(4, q.CallId.ToByteArray());
                            put.Bind(5, JsonSerializer.SerializeToUtf8Bytes(q));
                            break;
                        case AgentObservation a:
                            put.Bind(1, 1);
                            var span = JsonSerializer.SerializeToUtf8Bytes(new { a.SourceId, a.ObservationId });
                            var id = a.Kind == AgentKind.Response ? a.ResponseId : a.TurnId;
                            put.Bind(3, span);
                            put.Bind(4, id == null ? span :
                                JsonSerializer.SerializeToUtf8Bytes(new { a.SourceId, a.Kind, id }));
                            put.Bind(5, JsonSerializer.SerializeToUtf8Bytes(a));
                            break;
                        default: throw new InvalidDataException();
                    }
                    put.Execute();
                }
            }
            using (var old = db.Prepare("DELETE FROM observations WHERE completed<=?"))
            {
                old.Bind(1, cutoff);
                old.Execute();
            }
            // Retain the last incomplete millisecond per source, including ties
            // spanning a count cut. The partial window survives a restart.
            using (var trim = db.Prepare("""
                DELETE FROM observations WHERE rowid IN
                  (SELECT rowid FROM observations ORDER BY completed DESC,rowid DESC LIMIT -1 OFFSET ?)
                RETURNING source,completed
                """))
            {
                trim.Bind(1, limit);
                long?[] through = new long?[2];
                while (trim.Read())
                {
                    int source = checked((int)trim.Number(0));
                    through[source] = Math.Max(through[source] ?? long.MinValue, trim.Number(1));
                }
                for (int i = 0; i < through.Length; i++)
                {
                    if (through[i] is not long last) continue;
                    using var record = db.Prepare("""
                        INSERT INTO displaced(source,through_ms) VALUES(?,?) ON CONFLICT(source)
                        DO UPDATE SET through_ms=max(through_ms,excluded.through_ms)
                        """);
                    record.Bind(1, i);
                    record.Bind(2, last);
                    record.Execute();
                }
            }
            using (var forget = db.Prepare("DELETE FROM displaced WHERE through_ms<=?"))
            {
                forget.Bind(1, cutoff);
                forget.Execute();
            }
            long expiry;
            using (var min = db.Prepare("SELECT completed FROM observations ORDER BY completed LIMIT 1"))
                expiry = min.Read() ? checked(min.Number(0) + TelemetryWriter.RetentionMs) : long.MaxValue;
            cancellation.ThrowIfCancellationRequested();
            db.Execute("COMMIT");
            Interlocked.Exchange(ref nextExpiry, expiry);
        }
        catch
        {
            db.Execute("ROLLBACK");
            throw;
        }
    }

    public ValueTask<TelemetrySlice> SnapshotAsync(CancellationToken cancellation) =>
        ReadWindowAsync(null, (header, rows, _) => header with { Rows = rows.ToArray() }, cancellation);

    // Both enumerations belong to the same read transaction. The aggregate consumes
    // the time index in one pass, consulting the sparse link index only for filters.
    internal async ValueTask<T> ReadWindowAsync<T>(int? minutes,
        Func<TelemetrySlice, IEnumerable<Observation>, IEnumerable<Observation>, T> reduce,
        CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            long now = Now;
            var (queries, agents) = coverage();
            db.Execute("BEGIN");
            try
            {
                static SourceCoverage Shorten(SourceCoverage c, long floor) =>
                    c.CoveredFromUtcMs is long start ? c with { CoveredFromUtcMs = Math.Max(start, floor) } : c;
                using (var cut = db.Prepare("SELECT source,through_ms FROM displaced"))
                {
                    while (cut.Read())
                    {
                        long floor = checked(cut.Number(1) + 1);
                        if (cut.Number(0) == 0) queries = Shorten(queries, floor);
                        else agents = Shorten(agents, floor);
                    }
                }
                IEnumerable<Observation> Stream(bool links)
                {
                    using var read = db.Prepare(links ? """
                        SELECT source,compact FROM observations INDEXED BY correlation_time
                        WHERE completed>? AND json_extract(CAST(compact AS TEXT), '$.CorrelationId') IS NOT NULL
                        """ : minutes == null ? "SELECT source,compact FROM observations WHERE completed>?" : """
                        SELECT source,compact FROM observations INDEXED BY completion
                        WHERE completed>=? AND completed<?
                        """);
                    read.Bind(1, now - (links || minutes == null ? TelemetryWriter.RetentionMs : minutes.Value * 60_000L));
                    if (!links && minutes != null) read.Bind(2, now);
                    while (read.Read())
                    {
                        cancellation.ThrowIfCancellationRequested();
                        Observation? item = read.Number(0) == 0 ?
                            JsonSerializer.Deserialize<QueryObservation>(read.Bytes(1)) :
                            JsonSerializer.Deserialize<AgentObservation>(read.Bytes(1));
                        yield return item ?? throw new InvalidDataException();
                    }
                }
                var result = reduce(new(now, queries, agents, []), Stream(false), Stream(true));
                db.Execute("COMMIT");
                return result;
            }
            catch { db.Execute("ROLLBACK"); throw; }
        }
        finally { gate.Release(); }
    }

    public void Dispose()
    {
        gate.Wait();
        try { db.Dispose(); }
        finally { gate.Release(); }
    }
}
