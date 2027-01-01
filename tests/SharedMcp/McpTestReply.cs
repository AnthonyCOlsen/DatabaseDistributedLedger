using System.Text.Json;

// The SDK writes a JSON-RPC result inside an SSE event. Both fixtures use
// this parser so that an in-memory protocol check exercises the wire format
// consumed by the registered Windows test client.
internal static class McpTestReply
{
    internal static JsonElement Result((int Code, string Wire) response)
    {
        if (response.Code != 200) throw new InvalidDataException("unexpected HTTP status " + response.Code);
        var data = response.Wire.Split('\n').Single(line => line.StartsWith("data:", StringComparison.Ordinal));
        var frame = JsonSerializer.Deserialize<JsonElement>(data[5..]);
        if (frame.GetProperty("jsonrpc").GetString() != "2.0" || frame.GetProperty("id").GetInt32() != 42 ||
            frame.TryGetProperty("error", out _)) throw new InvalidDataException("unexpected RPC response");
        return frame.GetProperty("result");
    }
}
