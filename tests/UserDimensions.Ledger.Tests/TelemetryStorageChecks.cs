using UserDimensions.Ledger;
using UserDimensions.Ledger.Telemetry;

internal static class TelemetryStorageChecks
{
    private const long Now = 1_800_000_000_000;
    private static readonly RegistrationSelection North = new(Guid.NewGuid(), Guid.NewGuid(), 1);
    private sealed class Clock : TimeProvider
    {
        internal long Milliseconds = Now;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(Milliseconds);
    }

    private static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidOperationException(name);
    }

    internal static async Task<int> Run(string package)
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var token = budget.Token;
        var data = Directory.CreateTempSubdirectory("uddl-telemetry-").FullName;
        var clock = new Clock();
        (SourceCoverage, SourceCoverage) Coverage()
        {
            var recent = new SourceCoverage(Availability.Available, Now - 3_600_000, clock.Milliseconds, 0);
            return (recent, recent);
        }
        SqliteTelemetryStore Open() => new(package, data, Coverage, clock);
        var call = new QueryObservation(Guid.NewGuid(), Now - 100, 3.5, North, Outcome.Success, Guid.NewGuid());
        var response = new AgentObservation(Guid.NewGuid(), new(Guid.NewGuid(), 2), AgentKind.Response,
            Now - 90, new(10, 4, 2, 12), 4, Outcome.Success, Guid.NewGuid(), ResponseId: Guid.NewGuid(),
            CorrelationId: call.CorrelationId);
        var turn = response with { Kind = AgentKind.Turn, TurnId = Guid.NewGuid(),
            ResponseId = null, ObservationId = new(response.ObservationId.Trace, 3), CorrelationId = null };
        using (var db = Open())
        {
            Check(db.SourceId == "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76",
                "pristine source");
            var writer = new TelemetryWriter(db, clock);
            Check(writer.TryOffer(call) && writer.TryOffer(response) && writer.TryOffer(turn), "queue");
            Check(await writer.DrainAsync() && writer.FailedBatches == 0, "flush");
        }
        using (var db = Open())
        {
            var writer = new TelemetryWriter(db, clock);
            Check(writer.TryOffer(call) && writer.TryOffer(response) &&
                writer.TryOffer(response with { ObservationId = new(response.ObservationId.Trace, 4) }), "duplicates");
            Check(await writer.DrainAsync() && writer.FailedBatches == 0, "reopen");
            var slice = await db.SnapshotAsync(token);
            Check(slice.Rows.Count == 3 && slice.Rows.Contains(call) && slice.Rows.Contains(response)
                && slice.Rows.Contains(turn), "round trip and durable unique IDs");
            var reader = new TelemetryReader(db, writer);
            var report = await reader.ReadAsync(new(1, North, response.AgentId), token);
            Check(report.QueryDurationMs == 3.5 && report.ResponseCount == 1 &&
                report.ResponseUsage == new Usage(10, 4, 2, 12) && report.TurnCount == null,
                "explicit attribution, unknown retries and turn exclusion");
            Check((await reader.ReadAsync(new(), token)).TurnCount == 1, "turn");
            Console.WriteLine("PASS SQLite 3.54.1 source, restart, dedup, explicit filter, independent turn, unknown retries");

            // Populate the real limit, in transactions no larger than the approved writer batch.
            for (int first = 0; first < 100_000; first += 100)
            {
                token.ThrowIfCancellationRequested();
                var batch = Enumerable.Range(first, 100).Select(i => call with {
                    CallId = new Guid(i, 0, 0, new byte[8]), CompletedUtcMs = Now - 1, CorrelationId = null
                }).ToArray();
                await db.CommitAsync(batch, Now - 86_400_000, 100_000, token);
            }
        }
        using (var db = Open())
        {
            var slice = await db.SnapshotAsync(token);
            var report = TelemetryReader.Summarize(slice, new());
            Check(slice.Rows.Count == 100_000 && report.Query.Partial && report.Agent.Partial &&
                report.QueryOutcomes![Outcome.Success] == 100_000 && report.ResponseCount == null,
                "durable cap and displaced coverage");
            clock.Milliseconds += 86_400_000;
        }
        using (var db = Open())
        {
            Check((await db.SnapshotAsync(token)).Rows.Count == 0 && db.NextExpiryUtcMs == null, "expired on reopen");
            Console.WriteLine("PASS 100000-row cap, shortened coverage on restart and 24-hour expiry");
        }
        using (var db = Open())
        {
            var writer = new TelemetryWriter(db, clock);
            Check(writer.TryOffer(call with { CompletedUtcMs = clock.Milliseconds - 1, DurationMs = double.NaN }),
                "invalid synthetic item admitted to queue");
            Check(await writer.DrainAsync() && writer.FailedBatches == 1 &&
                (await db.SnapshotAsync(token)).Rows.Count == 0, "atomic rollback");
            var unavailable = new TelemetryReader(db, writer);
            db.Dispose();
            Check((await unavailable.ReadAsync(new(), token)).Query.State == Availability.Unavailable,
                "provider outage");
        }
        File.Delete(Path.Combine(data, "telemetry.sqlite3"));
        Directory.Delete(data);
        Console.WriteLine("PASS failed transaction, unavailable snapshot, drain and owned storage cleanup");
        return 0;
    }
}
