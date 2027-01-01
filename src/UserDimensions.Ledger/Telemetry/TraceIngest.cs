using System.Buffers;
using System.Globalization;
using System.Text.Json;

namespace UserDimensions.Ledger.Telemetry;

internal enum TraceStatus { Accepted, Busy, Invalid, TooLarge, Interrupted }
internal readonly record struct TraceReceipt(TraceStatus Status, int Offered = 0, int Dropped = 0);

// The HTTP owner supplies the installation's stable opaque source ID. Supply
// an agent ID only if independently known. Do not infer one from a thread.
internal sealed class TraceIngest(ITelemetrySink sink, Guid sourceId, Guid? agentId = null)
{
    internal const int MaxBytes = 4 * 1024 * 1024;
    private int busy;
    private long rejected, overflow, unidentified;
    internal long Unidentified => Interlocked.Read(ref unidentified);
    internal long RejectedBatches => Interlocked.Read(ref rejected);
    internal long ExcessRecords => Interlocked.Read(ref overflow);

    private TraceReceipt Reject(TraceStatus reason)
    {
        Interlocked.Increment(ref rejected);
        return new(reason);
    }

    internal async ValueTask<TraceReceipt> AcceptTracesAsync(Stream body, CancellationToken stop)
    {
        if (Interlocked.Exchange(ref busy, 1) != 0) return Reject(TraceStatus.Busy);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16384);
        try
        {
            var parser = new Parser(sourceId, agentId);
            int carry = 0, total = 0;
            while (true)
            {
                if (carry == buffer.Length)
                {
                    var larger = ArrayPool<byte>.Shared.Rent(Math.Min(MaxBytes * 2, carry * 2));
                    buffer.CopyTo(larger, 0);
                    ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                    buffer = larger;
                }
                var next = buffer.AsMemory(carry, Math.Min(buffer.Length - carry, MaxBytes + 1 - total));
                int n = await body.ReadAsync(next, stop).ConfigureAwait(false);
                total += n;
                if (total > MaxBytes) return Reject(TraceStatus.TooLarge);
                int used = parser.Consume(buffer.AsSpan(0, carry + n), n == 0);
                carry += n - used;
                if (n == 0) break;
                buffer.AsSpan(used, carry).CopyTo(buffer);
            }
            // Do not publish a prefix of a malformed or oversized document.
            int offered = 0;
            foreach (var item in parser.Items)
                if (sink.TryOffer(item)) offered++;
            Interlocked.Add(ref overflow, parser.Excess);
            Interlocked.Add(ref unidentified, parser.Unidentified);
            return new(TraceStatus.Accepted, offered, parser.Items.Count - offered + parser.Excess);
        }
        catch (JsonException) { return Reject(TraceStatus.Invalid); }
        catch (InvalidOperationException) { return Reject(TraceStatus.Invalid); }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        { return Reject(TraceStatus.Interrupted); }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            Volatile.Write(ref busy, 0);
        }
    }

    private enum Node { Other, Root, Resources, Resource, Scopes, Scope, Spans, Span, Attributes, Attribute, Value, Status }

    private sealed class Parser(Guid source, Guid? agent)
    {
        private readonly Node[] stack = new Node[65];
        private JsonReaderState state;
        private string? field, key, text;
        private long? number;
        private bool found;
        private SpanData span = new();
        internal readonly List<AgentObservation> Items = [];
        internal int Excess, Unidentified;

        internal int Consume(ReadOnlySpan<byte> data, bool final)
        {
            var r = new Utf8JsonReader(data, final, state);
            while (r.Read())
            {
                int depth = r.CurrentDepth;
                var parent = depth == 0 ? Node.Other : stack[depth - 1];
                switch (r.TokenType)
                {
                    case JsonTokenType.PropertyName:
                        field = Short(ref r);
                        break;
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        bool array = r.TokenType == JsonTokenType.StartArray;
                        var node = (parent, field, array) switch {
                            _ when depth == 0 && !array => Node.Root,
                            (Node.Root, "resourceSpans", true) => Node.Resources,
                            (Node.Resources, _, false) => Node.Resource,
                            (Node.Resource, "scopeSpans", true) => Node.Scopes,
                            (Node.Scopes, _, false) => Node.Scope,
                            (Node.Scope, "spans", true) => Node.Spans,
                            (Node.Spans, _, false) => Node.Span,
                            (Node.Span, "attributes", true) => Node.Attributes,
                            (Node.Span, "status", false) => Node.Status,
                            (Node.Attributes, _, false) => Node.Attribute,
                            (Node.Attribute, "value", false) => Node.Value,
                            _ => Node.Other
                        };
                        stack[depth] = node;
                        if (node == Node.Resources) found = true;
                        if (node == Node.Span) span = new();
                        if (node == Node.Attribute) { key = text = null; number = null; }
                        field = null;
                        break;
                    case JsonTokenType.EndObject:
                        if (stack[depth] == Node.Attribute) span.Attribute(key, number, text);
                        if (stack[depth] == Node.Span && span.Finish(source, agent, ref Unidentified) is { } sample)
                        {
                            if (Items.Count < TelemetryWriter.Capacity) Items.Add(sample);
                            else Excess++;
                        }
                        break;
                    case JsonTokenType.EndArray: break;
                    default:
                        if (parent == Node.Span) span.Field(field, ref r);
                        if (parent == Node.Attribute && field == "key") key = Short(ref r);
                        if (parent == Node.Value && field == "intValue") number = Integer(ref r);
                        if (parent == Node.Value && field == "stringValue") text = Short(ref r);
                        if (parent == Node.Status && field == "code")
                            span.Status = Integer(ref r) switch { 1 => Outcome.Success, 2 => Outcome.Failed, _ => null };
                        break;
                }
            }
            if (final && !found) throw new JsonException();
            state = r.CurrentState;
            return (int)r.BytesConsumed;
        }
    }

    private static string? Short(ref Utf8JsonReader r) =>
        (r.TokenType is JsonTokenType.PropertyName or JsonTokenType.String) && r.ValueSpan.Length <= 128
            ? r.GetString() : null;

    private static long? Integer(ref Utf8JsonReader r)
    {
        if (r.TokenType == JsonTokenType.Number) return r.TryGetInt64(out long n) && n >= 0 ? n : null;
        return long.TryParse(Short(ref r), NumberStyles.None, CultureInfo.InvariantCulture, out long i) ? i : null;
    }

    private sealed class SpanData
    {
        private Guid trace;
        private ulong id;
        private ulong? parent;
        private long? start, end;
        private string? name;
        private Guid? turn;
        private Usage response = new(), summary = new();
        internal Outcome? Status;

        private static ulong Hex(string? s) => s?.Length == 16 &&
            ulong.TryParse(s, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value) ? value : 0;

        internal void Field(string? field, ref Utf8JsonReader r)
        {
            switch (field)
            {
                case "traceId": Guid.TryParseExact(Short(ref r), "N", out trace); break;
                case "spanId": id = Hex(Short(ref r)); break;
                case "parentSpanId": parent = Hex(Short(ref r)); break;
                case "startTimeUnixNano": start = Integer(ref r); break;
                case "endTimeUnixNano": end = Integer(ref r); break;
                case "name": name = Short(ref r); break;
            }
        }

        internal void Attribute(string? key, long? value, string? token)
        {
            if (key == "turn.id" && Guid.TryParse(token, out var t) && t != Guid.Empty) turn = t;
            if (value == null) return;
            switch (key)
            {
                case "gen_ai.usage.input_tokens": response = response with { Input = value }; break;
                case "gen_ai.usage.cache_read.input_tokens": response = response with { CachedInput = value }; break;
                case "gen_ai.usage.output_tokens": response = response with { Output = value }; break;
                case "codex.usage.total_tokens": response = response with { Total = value }; break;
                case "codex.turn.token_usage.input_tokens": summary = summary with { Input = value }; break;
                case "codex.turn.token_usage.cached_input_tokens": summary = summary with { CachedInput = value }; break;
                case "codex.turn.token_usage.output_tokens": summary = summary with { Output = value }; break;
                case "codex.turn.token_usage.total_tokens": summary = summary with { Total = value }; break;
            }
        }

        internal AgentObservation? Finish(Guid source, Guid? agent, ref int unidentified)
        {
            bool isTurn = name is "session_task.turn" or "turn";
            // A completed span confirms a response even without usage. Generic
            // handle_responses also handles non-completion events in Codex.
            if (!isTurn && name != "completed" && !(name == "handle_responses" && response != new Usage()))
                return null;
            if (trace == Guid.Empty || id == 0 || end is not > 0)
            {
                unidentified++;
                return null;
            }
            var usage = isTurn ? summary : response;
            return new(source, new(trace, id), isTurn ? AgentKind.Turn : AgentKind.Response,
                end.Value / 1_000_000, usage, start > 0 && end >= start ? (end - start) / 1_000_000d : null,
                Status, agent, turn, parent > 0 ? parent : null);
        }
    }
}
