using System.Text;
using System.Text.Json;

namespace UDDL.DashboardHost;

// One lifetime per module. The shared gate is a plain object, never the module.
// Pass only Access to the request application, never the owner or its callbacks.
internal sealed class DashboardRoutes
{
    internal sealed record Route(string MediaType, string? Resource, DashboardQueue.Selection? Selected = null);
    private readonly object gate;
    private readonly DashboardQueue queue;
    private readonly int payloadBytes;
    // Only the detached, per-session volatile read supplied by the owner.
    // Never cache the result or wait for commit during module startup.
    private readonly Func<bool> ready;
    private bool open;
    private CancellationToken owner;
    private bool Admitted => open && !owner.IsCancellationRequested && ready();
    internal Access Requests { get; }

    internal DashboardRoutes(object gate, DashboardQueue queue, int payloadBytes, Func<bool> ready)
    {
        this.gate = gate;
        this.queue = queue;
        this.payloadBytes = payloadBytes;
        this.ready = ready ?? throw new ArgumentNullException(nameof(ready));
        Requests = new(this);
    }

    // Module transitions only, under the shared gate.
    internal void Admit(CancellationToken lifetime)
    {
        owner = lifetime;
        open = true;
    }

    internal void Revoke() => open = false;

    internal sealed class Access(DashboardRoutes routes)
    {
        // Exact origin-form raw target. Private query grammar uses upper-case
        // hexadecimal UTF-8 bytes so no URL normalization or double decoding.
        private static Route? Parse(string method, string target, out string? key)
        {
            key = null;
            if (method != "GET" || target.Length is 0 or > 1038) return null;
            DashboardQueue.Selection? selected = null;
            int split = target.IndexOf('?');
            var path = split < 0 ? target : target[..split];
            if (split >= 0)
            {
                if (path is not ("/snapshot" or "/events") ||
                    !target.AsSpan(split).StartsWith("?key=", StringComparison.Ordinal)) return null;
                var hex = target.AsSpan(split + 5);
                int suffix = hex.IndexOf("&block=", StringComparison.Ordinal);
                if (suffix >= 0)
                {
                    if (path != "/snapshot") return null;
                    var parts = hex[(suffix + 7)..].ToString().Split('.');
                    if (parts.Length != 2 || parts.Any(p => p.Length is 0 or > 19 ||
                        p[0] == '0' || !p.All(char.IsAsciiDigit))) return null;
                    selected = new(parts[0], parts[1]);
                    hex = hex[..suffix];
                }
                if (hex.Length is 0 or > 1024 || hex.Length % 2 != 0 ||
                    hex.ContainsAnyExcept("0123456789ABCDEF")) return null;
                try { key = new UTF8Encoding(false, true).GetString(Convert.FromHexString(hex)); }
                catch (DecoderFallbackException) { return null; }
                if (key.Length is 0 or > 128) return null;
            }
            return path switch
            {
                "/" => new("text/html; charset=utf-8", "Dashboard.index.html"),
                "/dashboard.css" => new("text/css; charset=utf-8", "Dashboard.dashboard.css"),
                "/client.mjs" => new("text/javascript; charset=utf-8", "Dashboard.client.mjs"),
                "/wire.mjs" => new("text/javascript; charset=utf-8", "Dashboard.wire.mjs"),
                "/bootstrap.mjs" => new("text/javascript; charset=utf-8", "Dashboard.bootstrap.mjs"),
                "/receiver.mjs" => new("text/javascript; charset=utf-8", "Dashboard.receiver.mjs"),
                "/snapshot" => new("application/json", null, selected),
                "/events" => new("text/event-stream", null),
                _ => null
            };
        }

        internal Route? Resolve(string method, string rawTarget)
        {
            var route = Parse(method, rawTarget, out _);
            lock (routes.gate) return routes.Admitted ? route : null;
        }

        internal Subscription? OpenSubscription(string method, string rawTarget, bool reconnect)
        {
            if (Parse(method, rawTarget, out var key) is not { Resource: null } route) return null;
            lock (routes.gate)
            {
                if (!routes.Admitted || routes.queue.Subscribe(key, reconnect, route.Selected) is not { } id) return null;
                if (!routes.Admitted)
                {
                    routes.queue.Unsubscribe(id);
                    return null;
                }
                return new(routes, id, key, route.MediaType == "text/event-stream");
            }
        }
    }

    // Emit once, with the admitted baseline. Never copy identity from a request
    // or recapture it from a later observation.
    internal sealed record ResponseIdentity(Guid Activation, Guid HostRun, Guid Feed, Guid Subscription)
    {
        internal IEnumerable<(string Name, string Value)> Headers()
        {
            yield return ("Dashboard-Activation", Activation.ToString("D"));
            yield return ("Dashboard-Host-Run", HostRun.ToString("D"));
            yield return ("Dashboard-Feed", Feed.ToString("D"));
            yield return ("Dashboard-Subscription", Subscription.ToString("D"));
        }
    }

    // The sink borrows all three segments only until its task settles.
    internal sealed record Message(ReadOnlyMemory<byte> Prefix, ReadOnlyMemory<byte> Snapshot,
        ReadOnlyMemory<byte> Suffix, ResponseIdentity? Identity);

    internal sealed class Subscription(DashboardRoutes routes, Guid id, string? key, bool events)
    {
        private static readonly byte[] JsonEnd = "}"u8.ToArray();
        private static readonly byte[] EventEnd = "}\n\n"u8.ToArray();

        private int writing;
        // A false write while active means no pending snapshot. Inactive
        // streams require a new subscription and a fresh baseline.
        internal bool Active
        {
            get { lock (routes.gate) return routes.queue.Active(id) && routes.Admitted; }
        }
        internal void Close() => routes.queue.Unsubscribe(id);

        private bool Current(DashboardQueue.Frame frame) =>
            frame.Subscription == id && frame.Key == key &&
            frame.Snapshot.Length <= routes.payloadBytes && routes.queue.IsSending(frame);

        private Message Encode(DashboardQueue.Frame frame, bool stream)
        {
            // One bounded metadata segment. Borrow the immutable queue payload.
            var buffer = new byte[4096];
            using var output = new MemoryStream(buffer, writable: true);
            if (stream) output.Write("data: "u8);
            using (var json = new Utf8JsonWriter(output))
            {
                json.WriteStartObject();
                json.WriteString("activation", frame.Activation);
                json.WriteString("subscription", frame.Subscription);
                json.WriteString("key", frame.Key);
                json.WriteString("sequence", frame.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture));
                json.WriteBoolean("baseline", frame.Baseline);
                json.WriteBoolean("historyGap", frame.HistoryGap);
                json.WritePropertyName("snapshot");
                json.Flush();
            }
            var suffix = stream ? EventEnd : JsonEnd;
            int length = checked((int)output.Position);
            if (length + suffix.Length > buffer.Length ||
                frame.Snapshot.Length > 524288 - buffer.Length) throw new InvalidOperationException();
            // Keep the shared rows untouched. Finish this viewer's snapshot in the
            // suffix so long paths don't consume the fixed envelope/header buffer.
            // Reports have their own as-of time, outside the live snapshot.
            // Use spare envelope space only. An absent report clears the panel.
            if (frame.Telemetry?.Capture() is { } reports && length + reports.Length + suffix.Length <= buffer.Length)
            {
                reports[0] = (byte)',';
                suffix = [.. reports.AsSpan(0, reports.Length - 1), .. suffix];
            }
            var snapshot = frame.Snapshot;
            if (frame.RegisteredPath is { } path)
            {
                var field = JsonSerializer.SerializeToUtf8Bytes(new { registeredPath = path });
                field[0] = (byte)','; // Replace the opening brace with a member separator.
                snapshot = snapshot[..^1]; // The field supplies the snapshot's closing brace.
                if (snapshot.Length + field.Length > routes.payloadBytes) throw new InvalidOperationException();
                suffix = [.. field, .. suffix];
            }
            return new(buffer.AsMemory(0, length), snapshot, suffix, frame.Baseline
                ? new ResponseIdentity(frame.Activation, frame.HostRun, frame.Feed, frame.Subscription)
                : null);
        }

        // A disconnect ends this exact subscription. Never reuse a failed
        // stream or try to fill a gap from a prior selection.
        internal async Task<bool> WriteAsync(CancellationToken disconnect,
            Func<Message, CancellationToken, Task> write)
        {
            if (Interlocked.Exchange(ref writing, 1) != 0) throw new InvalidOperationException();
            try
            {
                using var registration = disconnect.UnsafeRegister(static s => ((Subscription)s!).Close(), this);
                bool delivered = await routes.queue.SendAsync(id, (frame, token) =>
                {
                    var message = Encode(frame, events);
                    if (frame.Selected is { } selected)
                    {
                        // A one-shot read through the same viewer and write lifetime as a snapshot.
                        var bytes = JsonSerializer.SerializeToUtf8Bytes(new {
                            hostRun = frame.HostRun, feed = frame.Feed, worker = selected.Worker,
                            position = selected.Position, detail = frame.Detail
                        });
                        if (bytes.Length > routes.payloadBytes) throw new InvalidOperationException();
                        message = message with { Snapshot = bytes };
                    }
                    lock (routes.gate)
                    {
                        // Owner cancellation can precede module shutdown. Check it
                        // after validating the exact in-flight frame, before handoff.
                        if (!Current(frame) || disconnect.IsCancellationRequested ||
                            token.IsCancellationRequested || !routes.Admitted)
                            throw new OperationCanceledException();
                    }
                    return write(message, token);
                }).ConfigureAwait(false);
                if (delivered && !events) Close();
                return delivered;
            }
            catch { Close(); throw; }
            finally { Volatile.Write(ref writing, 0); }
        }
    }
}
