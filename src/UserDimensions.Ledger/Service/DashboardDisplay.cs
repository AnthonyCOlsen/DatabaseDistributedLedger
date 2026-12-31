using System.Collections.Immutable;
using System.Globalization;

namespace UserDimensions.Ledger;

// Per activation. Ledger owns the attachment and lends only a display reader.
// Stop must also tolerate a partial start and drain readers before returning.
public interface IDashboardModule : IAsyncDisposable
{
    Task StartAsync(IDashboardReader reader, CancellationToken cancellation);
    Task StopAsync(CancellationToken cancellation);
}

public interface IDashboardReader
{
    // Null requires refresh. An observed empty catalog has zero rows.
    DashboardDisplay? Capture();
}

// Membership and sample revisions are not delivery cursors.
public sealed record DashboardDisplay(Guid HostRun, Guid Feed, string MembershipRevision,
    DateTimeOffset MembershipObservedAt, ImmutableArray<DashboardDisplayRow> Rows);
public sealed record DashboardDisplayRow(string Key, string Label, DashboardHistory? History)
{
    public DashboardBlockWindow? Activity { get; init; }

    // Only the selected subscription may carry this value, never the row list.
    [System.Text.Json.Serialization.JsonIgnore]
    public string? RegisteredPath { get; init; }
}

// Observation position is unique within a selection and worker. Never join on the shortened digest.
public sealed record DashboardBlock(string Position, string Reference, byte Kind, int Bytes,
    string SignedUtcMs, string ValidatedUtcMs, string DurableUtcMs)
{
    public string? Detail { get; init; }
    public string? Effect { get; init; }
}
public sealed record DashboardBlockWindow(string Worker, bool Gap, string CapturedUtcMs, string Evicted,
    ImmutableArray<DashboardBlock> Recent, ImmutableArray<string> Seconds);
public sealed record DashboardHistory(string Worker, string Revision, string ObservedUtcMs,
    DashboardFreshness Freshness, string? AppliedEventCount)
{
    public DashboardProjection? Projection { get; init; }
}

// Fields belong to the same historical observation. Never a read grant.
public sealed record DashboardProjection(string State, string? GateReason, string Availability,
    Guid? Generation, Guid? Checkpoint, int? PendingAge, int? PendingAuthority, int? PendingDependency);
public enum DashboardFreshness { Unknown, Historical, Invalidated }

// One reader per attachment. Never retarget a previously borrowed reader.
internal sealed class DashboardReader(IDashboardObservations source) : IDashboardReader
{
    private IDashboardObservations? current = source;

    internal void Revoke() => Interlocked.Exchange(ref current, null);

    public DashboardDisplay? Capture()
    {
        var provider = Volatile.Read(ref current);
        if (provider?.Capture() is not { } snapshot) return null;
        var rows = ImmutableArray.CreateBuilder<DashboardDisplayRow>(snapshot.Rows.Length);
        foreach (var row in snapshot.Rows)
        {
            var id = row.Selection;
            if (id.HostRun != snapshot.HostRun || id.Feed != snapshot.Feed) return null;
            DashboardHistory? history = null;
            if (row.LastObservation is { } reading)
            {
                var sample = reading.Historical;
                if (sample.Selection != id) return null;
                var freshness = reading.Freshness switch
                {
                    ProjectionFreshness.ObservedOnly => DashboardFreshness.Historical,
                    ProjectionFreshness.Invalidated => DashboardFreshness.Invalidated,
                    _ => DashboardFreshness.Unknown
                };
                var count = freshness != DashboardFreshness.Unknown &&
                    sample is { State: "ready", ReadGateReason: null, Checkpoint.AppliedEventCount: >= 0 }
                    ? Number(sample.Checkpoint.AppliedEventCount) : null;
                history = new(Number(sample.Worker), Number(sample.Revision),
                    Number(sample.ObservedUtcMs), freshness, count);
                if (freshness != DashboardFreshness.Unknown)
                {
                    var checkpoint = count is null ? null : sample.Checkpoint;
                    history = history with { Projection = new(sample.State, sample.ReadGateReason,
                        sample.Availability, checkpoint?.Generation, checkpoint?.Id,
                        sample.PendingByAge, sample.PendingAuthorization, sample.PendingDependencies) };
                }
            }
            DashboardBlockWindow? activity = null;
            if (row.Activity is { } window)
            {
                if (window.Selection != id || (history is not null && Number(window.Worker) != history.Worker))
                    return null;
                var effects = row.LastObservation?.Historical.Effects;
                if (history is not { Freshness: DashboardFreshness.Historical, Projection: { } projection } ||
                    effects is null || effects.Selection != id || effects.Worker != window.Worker ||
                    effects.Generation != projection.Generation || effects.Checkpoint != projection.Checkpoint)
                    effects = null;
                activity = new(Number(window.Worker), window.Restarted, Number(window.CapturedUtcMs),
                    Number(window.Evicted), window.Recent.Select(b => new DashboardBlock(
                        Number(b.Position), b.Digest[..8] + ".." + b.Digest[^8..], b.Kind, b.Bytes,
                        Number(b.SignedUtcMs), Number(b.ValidatedUtcMs), Number(b.DurableUtcMs))
                        { Detail = b.Detail?.Describe(), Effect = effects?.Values.GetValueOrDefault((b.Id, b.Digest)) }).ToImmutableArray(),
                    window.Seconds.Select(Number).ToImmutableArray());
            }
            var ordinal = Number(id.Ordinal);
            rows.Add(new DashboardDisplayRow($"{id.HostRun:N}/{id.Feed:N}/{ordinal}", row.Label ?? $"Registration {ordinal}", history)
                { Activity = activity, RegisteredPath = row.RegisteredPath });
        }
        var result = new DashboardDisplay(snapshot.HostRun, snapshot.Feed,
            Number(snapshot.MembershipRevision), snapshot.MembershipObservedAt, rows.MoveToImmutable());
        return ReferenceEquals(provider, Volatile.Read(ref current)) ? result : null;
    }

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
