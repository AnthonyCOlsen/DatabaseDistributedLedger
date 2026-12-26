using System.Globalization;
using System.Text.Json;
using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// Encodes one complete capture into private memory before any delivery.
// The caller owns ordering, freshness of the capture and activation checks.
internal static class DashboardJson
{
    internal static ReadOnlyMemory<byte>? Snapshot(DashboardDisplay? display, Guid activation,
        ulong sequence, bool historyGap, int rowLimit, int byteLimit, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        if (display is null || display.Rows.IsDefault || display.Rows.Length > rowLimit ||
            activation == Guid.Empty || display.HostRun == Guid.Empty || display.Feed == Guid.Empty ||
            !Unsigned(display.MembershipRevision) || sequence == 0 || byteLimit <= 0) return null;

        var keys = new HashSet<string>(StringComparer.Ordinal);
        var bytes = new byte[byteLimit];
        using var output = new MemoryStream(bytes, writable: true);
        try
        {
            using var json = new Utf8JsonWriter(output);
            json.WriteStartObject();
            json.WriteString("activation", activation);
            json.WriteString("hostRun", display.HostRun);
            json.WriteString("feed", display.Feed);
            json.WriteString("sequence", sequence.ToString(CultureInfo.InvariantCulture));
            json.WriteBoolean("historyGap", historyGap);
            json.WriteString("membershipRevision", display.MembershipRevision);
            json.WriteString("membershipObservedAt", display.MembershipObservedAt);
            json.WriteStartArray("rows");
            foreach (var row in display.Rows)
            {
                stop.ThrowIfCancellationRequested();
                if (row.Key is not { Length: > 0 and <= 128 } ||
                    row.Label is not { Length: > 0 and <= 128 } || !keys.Add(row.Key)) return null;
                var sample = row.History;
                string freshness = sample?.Freshness switch
                {
                    DashboardFreshness.Historical => "historical",
                    DashboardFreshness.Invalidated => "invalidated",
                    _ => "unknown"
                };
                string? count = freshness == "unknown" ? null : sample?.AppliedEventCount;
                if (count is not null && !Unsigned(count)) return null;
                if (sample is not null && (!Unsigned(sample.Revision) ||
                    sample.ObservedUtcMs is not { Length: > 0 and <= 20 } ||
                    !long.TryParse(sample.ObservedUtcMs, NumberStyles.AllowLeadingSign,
                        CultureInfo.InvariantCulture, out long time) ||
                    time.ToString(CultureInfo.InvariantCulture) != sample.ObservedUtcMs)) return null;
                json.WriteStartObject();
                json.WriteString("key", row.Key);
                json.WriteString("label", row.Label);
                json.WriteString("freshness", freshness);
                json.WriteString("sampleRevision", sample?.Revision);
                json.WriteString("observedUtcMs", sample?.ObservedUtcMs);
                json.WriteString("historicalApplied", count);
                json.WriteEndObject();
                json.Flush();
            }
            json.WriteEndArray();
            json.WriteEndObject();
            json.Flush();
        }
        catch (NotSupportedException) when (output.Length == byteLimit)
        {
            // A fixed, non-expandable stream cannot publish a truncated catalog.
            return null;
        }
        stop.ThrowIfCancellationRequested();
        return bytes.AsMemory(0, checked((int)output.Position));
    }

    private static bool Unsigned(string value) => value is { Length: > 0 and <= 19 } &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number) &&
        number.ToString(CultureInfo.InvariantCulture) == value;
}
