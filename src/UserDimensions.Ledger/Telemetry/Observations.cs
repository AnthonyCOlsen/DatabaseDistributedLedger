using System.Collections.Immutable;

namespace UserDimensions.Ledger.Telemetry;

// Correlation is an explicit call-level link supplied by both sides. A shared trace,
// timestamp or turn alone is not such a link. No display labels or request bodies.
internal enum Outcome { Success, InvalidRequest, Busy, Unavailable, Interrupted, Limit, Failed }
internal enum Availability { Available, Disabled, Unsupported, Unavailable, Stale }
internal readonly record struct SpanId(Guid Trace, ulong Span);
internal abstract record Observation(long CompletedUtcMs);
internal sealed record QueryObservation(Guid CallId, long CompletedUtcMs, double DurationMs,
    RegistrationSelection? Registration, Outcome Outcome, Guid? CorrelationId = null)
    : Observation(CompletedUtcMs);
internal sealed record Usage(long? Input = null, long? CachedInput = null, long? Output = null,
    long? Total = null, long? Retries = null);
internal enum AgentKind { Response, Turn }
internal sealed record AgentObservation(Guid SourceId, SpanId ObservationId, AgentKind Kind,
    long CompletedUtcMs, Usage Usage, double? DurationMs = null, Outcome? Outcome = null,
    Guid? AgentId = null, Guid? TurnId = null, ulong? ParentSpan = null,
    Guid? ResponseId = null, Guid? CorrelationId = null) : Observation(CompletedUtcMs)
{
    // A re-export of the same span is a duplicate. Use a genuine response or
    // turn ID instead when the client supplies one across distinct spans.
    internal (Guid, AgentKind, Guid?, SpanId) Identity
    {
        get
        {
            var id = Kind == AgentKind.Response ? ResponseId : TurnId;
            return (SourceId, Kind, id, id == null ? ObservationId : default);
        }
    }
}

internal sealed record TelemetryFilter(int WindowMinutes = 60,
    RegistrationSelection? Registration = null, Guid? Agent = null);
internal sealed record SourceCoverage(Availability State, long? CoveredFromUtcMs = null,
    long? CoveredToUtcMs = null, long? KnownDrops = null, bool Partial = false);
internal sealed record TelemetrySummary(long FromUtcMs, long ToUtcMs, long AsOfUtcMs,
    SourceCoverage Query, SourceCoverage Agent, ImmutableDictionary<Outcome, int>? QueryOutcomes,
    double? QueryDurationMs, int? ResponseCount, Usage ResponseUsage, int? TurnCount, Usage TurnUsage);

internal interface ITelemetrySink
{
    // One server-generated CallId per observed uddl_query, including refusals.
    bool TryOffer(QueryObservation query);
    bool TryOffer(AgentObservation agent);
}

internal interface ITelemetryReader
{
    ValueTask<TelemetrySummary> ReadAsync(TelemetryFilter filter, CancellationToken cancellation);
}

// A provider returns a consistent, bounded snapshot and its actual coverage.
// Commits deduplicate by stable identity, atomically age out old records, and
// report the shortened interval if the row limit displaced recent records.
internal sealed record TelemetrySlice(long AsOfUtcMs, SourceCoverage Query, SourceCoverage Agent,
    IReadOnlyList<Observation> Rows);
internal interface ITelemetryStore
{
    // An idle writer wakes to expire retained rows even without new calls.
    long? NextExpiryUtcMs => null;
    ValueTask CommitAsync(IReadOnlyList<Observation> batch, long cutoffUtcMs, int maxRows,
        CancellationToken cancellation);
    ValueTask<TelemetrySlice> SnapshotAsync(CancellationToken cancellation);
}
