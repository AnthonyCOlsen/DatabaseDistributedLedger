using System.Buffers.Binary;
using System.Globalization;
using System.Text.Json;

namespace UserDimensions.Ledger;

// One complete frame per direction. No connection, command execution or retry here.
internal static class DashboardControlCodec
{
    internal const int RequestLimit = 256, ReplyLimit = 2048;
    internal enum Verb { Start, Stop, Restart, Status }
    internal enum Error { Busy, Failed, Timeout, CleanupIncomplete }
    internal readonly record struct Request(Guid Id, Verb Command);
    internal abstract record Reply;
    internal sealed record Success(DashboardStatus Observation) : Reply;
    internal sealed record Refusal(Error Code, DashboardState State) : Reply;

    // A transport can check the four-byte header before allocating a body.
    internal static int BodyLength(ReadOnlySpan<byte> header, bool reply)
    {
        if (header.Length != 4) return 0;
        int size = BinaryPrimitives.ReadInt32LittleEndian(header);
        return size > 0 && size <= (reply ? ReplyLimit : RequestLimit) ? size : 0;
    }

    private static byte[] Frame(JsonElement payload, int limit)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        if (bytes.Length > limit) throw new ArgumentException();
        byte[] result = new byte[4 + bytes.Length];
        BinaryPrimitives.WriteInt32LittleEndian(result, bytes.Length);
        bytes.CopyTo(result, 4);
        return result;
    }

    private static JsonDocument Parse(ReadOnlySpan<byte> frame, bool reply)
    {
        if (frame.Length <= 4 || BodyLength(frame[..4], reply) != frame.Length - 4 ||
            frame[4] != '{' || frame[^1] != '}') throw new JsonException();
        return JsonDocument.Parse(frame[4..].ToArray(), new JsonDocumentOptions
        {
            AllowDuplicateProperties = false, MaxDepth = 6
        });
    }

    private static string Name<T>(T value) where T : struct, Enum =>
        Enum.IsDefined(value) ? JsonNamingPolicy.SnakeCaseLower.ConvertName(value.ToString()) :
            throw new ArgumentException();

    private static T ReadName<T>(JsonElement value) where T : struct, Enum
    {
        foreach (var item in Enum.GetValues<T>())
            if (value.ValueEquals(Name(item))) return item;
        throw new JsonException();
    }

    private static Request ReadHeader(JsonElement root)
    {
        if (root.GetProperty("v").GetRawText() != "1") throw new JsonException();
        var id = root.GetProperty("id");
        if (!id.TryGetGuid(out Guid guid) || guid == Guid.Empty || !id.ValueEquals(guid.ToString("D")))
            throw new JsonException();
        return new(guid, ReadName<Verb>(root.GetProperty("verb")));
    }

    private static JsonElement Header(Request request)
    {
        if (request.Id == Guid.Empty) throw new ArgumentException();
        return JsonSerializer.SerializeToElement(new { v = 1, id = request.Id, verb = Name(request.Command) });
    }

    internal static byte[] EncodeRequest(Request request) => Frame(Header(request), RequestLimit);

    private static bool Invalid(Exception e) =>
        e is JsonException or InvalidOperationException or KeyNotFoundException or ArgumentException;

    internal static Request? DecodeRequest(ReadOnlySpan<byte> frame)
    {
        try
        {
            using var doc = Parse(frame, false);
            var request = ReadHeader(doc.RootElement);
            return JsonElement.DeepEquals(doc.RootElement, Header(request)) ? request : null;
        }
        catch (Exception e) when (Invalid(e)) { return null; }
    }

    private static bool Loopback(string? url)
    {
        const string prefix = "http://127.0.0.1:";
        return url is { Length: <= 32 } && url.StartsWith(prefix, StringComparison.Ordinal) &&
            ushort.TryParse(url.AsSpan(prefix.Length).TrimEnd('/'), NumberStyles.None,
                CultureInfo.InvariantCulture, out var port) && port != 0 &&
            url == FormattableString.Invariant($"{prefix}{port}/");
    }

    private static JsonElement Envelope(Request request, Reply reply)
    {
        if (request.Id == Guid.Empty) throw new ArgumentException();
        return JsonSerializer.SerializeToElement(new { v = 1, id = request.Id, verb = Name(request.Command),
            result = ResultEnvelope(request.Command, reply) });
    }

    internal static JsonElement ResultEnvelope(Verb command, Reply reply)
    {
        object? data = null, error = null;
        if (reply is Success(var status))
        {
            bool achieved = command switch
            {
                Verb.Status => true,
                Verb.Start or Verb.Restart => status.State == DashboardState.Running,
                Verb.Stop => status.State is DashboardState.Stopped or DashboardState.Disabled,
                _ => false
            };
            if (!achieved || (status.State == DashboardState.Failed) != status.Failure.HasValue ||
                (status.State == DashboardState.Running ? !Loopback(status.EffectiveUrl) : status.EffectiveUrl != null))
                throw new ArgumentException();
            data = new { state = Name(status.State), effective_url = status.EffectiveUrl,
                failure = status.Failure is { } f ? Name(f) : null };
        }
        else if (reply is Refusal(var code, var state))
        {
            string message = code switch
            {
                Error.Busy => "Dashboard control busy.",
                Error.Failed => "Dashboard command failed.",
                Error.Timeout => "Dashboard command timed out.",
                Error.CleanupIncomplete => "Dashboard cleanup incomplete.",
                _ => throw new ArgumentException()
            };
            error = new { code = Name(code), message, retryable = false, details = new { state = Name(state) } };
        }
        else throw new ArgumentException();
        return JsonSerializer.SerializeToElement(new { ok = data != null, data, error });
    }

    internal static byte[] EncodeReply(Request request, Reply reply) => Frame(Envelope(request, reply), ReplyLimit);

    // Null is an unknown outcome, never a stopped observation or permission to retry.
    internal static Reply? DecodeReply(Request expected, ReadOnlySpan<byte> frame)
    {
        try
        {
            using var doc = Parse(frame, true);
            var root = doc.RootElement;
            if (ReadHeader(root) != expected) return null;
            var result = root.GetProperty("result");
            Reply reply;
            if (result.GetProperty("ok").GetBoolean())
            {
                var data = result.GetProperty("data");
                var failure = data.GetProperty("failure");
                reply = new Success(new(ReadName<DashboardState>(data.GetProperty("state")),
                    data.GetProperty("effective_url").GetString(),
                    failure.ValueKind == JsonValueKind.Null ? null : ReadName<DashboardFailure>(failure)));
            }
            else
            {
                var error = result.GetProperty("error");
                reply = new Refusal(ReadName<Error>(error.GetProperty("code")),
                    ReadName<DashboardState>(error.GetProperty("details").GetProperty("state")));
            }
            // Require the entire closed schema, including nulls, message and retry policy.
            return JsonElement.DeepEquals(root, Envelope(expected, reply)) ? reply : null;
        }
        catch (Exception e) when (Invalid(e)) { return null; }
    }
}
