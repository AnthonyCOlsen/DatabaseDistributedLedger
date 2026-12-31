using System.Globalization;
using System.Text.Json;
using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// Encodes one complete capture into private memory before any delivery.
// The caller owns ordering, freshness of the capture and activation checks.
internal static class DashboardJson
{
    internal const int MaximumRegistrations = 64;

    internal static ReadOnlyMemory<byte>? Snapshot(DashboardDisplay? display, Guid activation,
        ulong sequence, bool historyGap, int rowLimit, int byteLimit, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        if (display is null || display.Rows.IsDefault || display.Rows.Length > Math.Min(rowLimit, MaximumRegistrations) ||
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
                if (freshness != "unknown" && sample?.Projection is { } p)
                {
                    json.WriteStartObject("projection");
                    json.WriteString("state", p.State);
                    json.WriteString("reason", p.GateReason);
                    json.WriteString("availability", p.Availability);
                    json.WriteString("generation", p.Generation?.ToString("D"));
                    json.WriteString("checkpoint", p.Checkpoint?.ToString("D"));
                    json.WriteString("age", p.PendingAge?.ToString(CultureInfo.InvariantCulture));
                    json.WriteString("authority", p.PendingAuthority?.ToString(CultureInfo.InvariantCulture));
                    json.WriteString("dependency", p.PendingDependency?.ToString(CultureInfo.InvariantCulture));
                    json.WriteEndObject();
                }
                if (!WriteActivity(json, row.Activity)) return null;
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

    private static bool WriteActivity(Utf8JsonWriter json, DashboardBlockWindow? activity)
    {
        if (activity is null) { json.WriteNull("activity"); return true; }
        if (!Unsigned(activity.Worker) || activity.Worker == "0" || !Signed(activity.CapturedUtcMs) ||
            !Unsigned(activity.Evicted) || activity.Seconds.IsDefault || activity.Seconds.Length > 60 ||
            activity.Recent.IsDefault || activity.Recent.Length > 16 ||
            (activity.Evicted != "0" && activity.Recent.Length != 16)) return false;
        // Completed seconds cannot contain more than this worker ever published.
        // Subtract from the lifetime total so malformed buckets cannot wrap a sum.
        long last = long.Parse(activity.Evicted, CultureInfo.InvariantCulture);
        if (last > long.MaxValue - activity.Recent.Length) return false;
        long remaining = last + activity.Recent.Length;
        json.WriteStartObject("activity");
        json.WriteString("worker", activity.Worker);
        json.WriteBoolean("gap", activity.Gap);
        json.WriteString("capturedUtcMs", activity.CapturedUtcMs);
        json.WriteString("evicted", activity.Evicted);
        json.WriteStartArray("seconds");
        foreach (var count in activity.Seconds)
        {
            if (!Unsigned(count)) return false;
            long value = long.Parse(count, CultureInfo.InvariantCulture);
            if (value > remaining) return false;
            remaining -= value;
            json.WriteStringValue(count);
        }
        json.WriteEndArray();
        json.WriteStartArray("recent");
        foreach (var b in activity.Recent)
        {
            if (last == long.MaxValue || b.Position != (++last).ToString(CultureInfo.InvariantCulture) ||
                b.Reference is not { Length: 18 } || b.Reference[8..10] != ".." ||
                !(b.Reference[..8] + b.Reference[10..]).All(char.IsAsciiHexDigitLower) ||
                b.Kind is not (1 or 2 or 3 or >= 0x10 and <= 0x16 or 0x20 or 0x21) || b.Bytes <= 227 ||
                !Signed(b.SignedUtcMs) || !Signed(b.ValidatedUtcMs) || !Signed(b.DurableUtcMs)) return false;
            json.WriteStartObject();
            json.WriteString("position", b.Position);
            json.WriteString("reference", b.Reference);
            json.WriteNumber("kind", b.Kind);
            json.WriteNumber("bytes", b.Bytes);
            json.WriteString("signedUtcMs", b.SignedUtcMs);
            json.WriteString("validatedUtcMs", b.ValidatedUtcMs);
            json.WriteString("durableUtcMs", b.DurableUtcMs);
            if (b.Effect is not null) json.WriteString("effect", b.Effect);
            json.WriteEndObject();
        }
        json.WriteEndArray();
        json.WriteEndObject();
        return true;
    }

    private static bool Signed(string value) => value is { Length: > 0 and <= 20 } &&
        long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long number) &&
        number.ToString(CultureInfo.InvariantCulture) == value;

    private static bool Unsigned(string value) => value is { Length: > 0 and <= 19 } &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number) &&
        number.ToString(CultureInfo.InvariantCulture) == value;
}
