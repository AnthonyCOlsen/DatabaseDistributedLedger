using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Uddl.SharedMcp;

// Bind to the module's actual loopback origin, independently of the Dashboard.
// The host supplies the activation stop token. No session state
// or ID-indexed cancellation table is shared by different HTTP clients.
internal sealed class McpHttp(Uri origin,
    CancellationToken stopping, JsonElement querySchema,
    Func<string, IDictionary<string, JsonElement>?, CancellationToken, ValueTask<(string Text, bool Error)>> call) : IHttpApplication<DefaultHttpContext>
{
    // Core 2.5.0 keeps its HTTP header/version constants internal. These are
    // its Streamable HTTP revisions, without the pre-Streamable SSE protocol.
    private const string PerRequest = "2026-07-28";
    private static readonly string[] Versions = [PerRequest, "2025-11-25", "2025-06-18", "2025-03-26"];
    private readonly Tool[] tools = Describe(querySchema);

    private static Tool[] Describe(JsonElement schema)
    {
        var query = JsonNode.Parse(schema.GetRawText())!.AsObject();
        query["required"]!.AsArray().Add("registration");
        query["properties"]!["registration"] = new JsonObject { ["type"] = "string" };
        return [
            new() { Name = "uddl_databases", Description = "List current physical registration choices.",
                InputSchema = JsonSerializer.Deserialize<JsonElement>("""{"type":"object","properties":{},"additionalProperties":false}""") },
            new() { Name = "uddl_query", Description = "Run a read-only query for the selected registration. Bind ? in order. INTEGER uses decimal strings and BLOB uses base64. Returns ordered columns and positional typed cells.",
                InputSchema = JsonSerializer.SerializeToElement(query) },
            new() { Name = "uddl_telemetry", Description = "Read local aggregate coverage, outcomes and measured usage.",
                InputSchema = JsonSerializer.Deserialize<JsonElement>("""
                    {"type":"object","additionalProperties":false,"properties":{
                      "window_minutes":{"type":"integer","minimum":1,"maximum":60,"default":60},
                      "registration":{"type":"string"},"agent":{"type":"string"}}}
                    """) }
        ];
    }

    private readonly object gate = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int admitted;
    private bool closed;
    internal const int RequestBytes = 64 * 1024, ResponseBytes = 1024 * 1024, Concurrency = 8;
    internal static readonly TimeSpan RequestBudget = TimeSpan.FromSeconds(20);

    public DefaultHttpContext CreateContext(IFeatureCollection features) => new(features);
    public void DisposeContext(DefaultHttpContext context, Exception? error) => context.Uninitialize();
    public Task ProcessRequestAsync(DefaultHttpContext context) => HandleAsync(context);

    // The owner closes admission first, cancels the activation and joins this
    // task together with the listener and call layer within the same stop budget.
    internal Task CloseAdmission()
    {
        lock (gate)
        {
            closed = true;
            if (admitted == 0) drained.TrySetResult();
            return drained.Task;
        }
    }

    private async Task HandleAsync(HttpContext context)
    {
        var req = context.Request;
        var res = context.Response;
        if (req.Path.Value != "/mcp") { res.StatusCode = 404; return; }
        if (!HttpMethods.IsPost(req.Method)) { res.Headers.Allow = "POST"; res.StatusCode = 405; return; }
        lock (gate)
        {
            if (closed || stopping.IsCancellationRequested) { res.StatusCode = 503; return; }
            if (admitted == Concurrency) { res.StatusCode = 429; return; }
            admitted++;
        }
        try
        {
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, stopping);
            lifetime.CancelAfter(RequestBudget);
            using var abort = lifetime.Token.Register(static state => ((HttpContext)state!).Abort(), context);
            await ServeAsync(context, lifetime.Token);
        }
        finally
        {
            lock (gate) if (--admitted == 0 && closed) drained.TrySetResult();
        }
    }

    // Limit the actual serialized SSE bytes, including escaping and framing.
    // Do not count tool payload size as the wire size or buffer a second copy.
    private sealed class ReplyLimit : IOException;
    private sealed class Wire(Stream destination, CancellationToken cancel) : Stream
    {
        private int remaining = ResponseBytes;
        private void Reserve(int count)
        {
            cancel.ThrowIfCancellationRequested();
            if (count > remaining) throw new ReplyLimit();
            remaining -= count;
        }
        public override void Write(byte[] buffer, int offset, int count)
        {
            Reserve(count);
            destination.Write(buffer, offset, count);
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token) =>
            WriteAsync(buffer.AsMemory(offset, count), token).AsTask();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            Reserve(bytes.Length);
            return destination.WriteAsync(bytes, cancel);
        }
        public override void Flush() => destination.Flush();
        public override Task FlushAsync(CancellationToken token) => destination.FlushAsync(cancel);
        public override bool CanWrite => true;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] b, int i, int n) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private async Task ServeAsync(HttpContext context, CancellationToken cancel)
    {
        var req = context.Request;
        var res = context.Response;
        if (req.Headers.TryGetValue("Origin", out var source) &&
            (source.Count != 1 || !string.Equals(source[0], origin.GetLeftPart(UriPartial.Authority),
                StringComparison.OrdinalIgnoreCase))) { res.StatusCode = 403; return; }
        if (!req.HasJsonContentType()) { res.StatusCode = 415; return; }
        var accepts = req.GetTypedHeaders().Accept;
        bool Allows(string mime) => accepts.Any(x => x.Quality != 0 &&
            string.Equals(x.MediaType.Value, mime, StringComparison.OrdinalIgnoreCase));
        if (!Allows("application/json") || !Allows("text/event-stream")) { res.StatusCode = 406; return; }
        if (req.ContentLength > RequestBytes) { res.StatusCode = 413; return; }
        object? id = null;
        async Task Reject(McpErrorCode code, int status = 400, object? data = null)
        {
            res.StatusCode = status;
            await res.WriteAsJsonAsync(new { jsonrpc = "2.0", id, error = new
                { code = (int)code, message = "MCP request rejected", data } }, cancel);
        }

        try
        {
            // Bound chunked input too. The body never goes to logging or telemetry.
            var body = new byte[checked(RequestBytes + 1)];
            int size = await req.Body.ReadAtLeastAsync(body, body.Length, false, cancel);
            if (size > RequestBytes) { res.StatusCode = 413; return; }
            var message = JsonSerializer.Deserialize<JsonRpcMessage>(body.AsSpan(0, size), McpJsonUtilities.DefaultOptions);
            if (message == null) { await Reject(McpErrorCode.InvalidRequest); return; }
            id = (message as JsonRpcRequest)?.Id.Id;
            var version = req.Headers["MCP-Protocol-Version"].ToString();
            if (version.Length != 0)
            {
                if (!Versions.Contains(version))
                {
                    await Reject(McpErrorCode.UnsupportedProtocolVersion, data: new
                        { supported = Versions, requested = version });
                    return;
                }
                message.Context = new() { ProtocolVersion = version };
            }
            if (Validate(message, req.Headers, version) is { } issue)
            {
                await Reject(issue, issue == McpErrorCode.MethodNotFound ? 404 : 400);
                return;
            }

            var options = new McpServerOptions
            {
                ServerInfo = new() { Name = "uddl-shared", Version = "0.1.0" },
                ScopeRequests = false,
                Handlers = new()
                {
                    ListToolsHandler = (_, _) => ValueTask.FromResult(new ListToolsResult { Tools = tools }),
                    CallToolHandler = async (request, token) =>
                    {
                        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancel, token);
                        var result = await call(request.Params?.Name ?? "", request.Params?.Arguments, linked.Token);
                        return new CallToolResult
                        {
                            IsError = result.Error, Content = [new TextContentBlock { Text = result.Text }]
                        };
                    }
                }
            };
            await using var transport = new StreamableHttpServerTransport { Stateless = true };
            await using var server = McpServer.Create(transport, options);
            using var session = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            var run = server.RunAsync(session.Token);
            try
            {
                res.ContentType = "text/event-stream";
                res.Headers.CacheControl = "no-cache";
                context.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
                ValueTask Starting(JsonRpcMessage? first)
                {
                    if (first is JsonRpcError error && !res.HasStarted)
                        res.StatusCode = (McpErrorCode)error.Error.Code switch
                        {
                            McpErrorCode.MethodNotFound => 404,
                            McpErrorCode.UnsupportedProtocolVersion or McpErrorCode.HeaderMismatch or
                                McpErrorCode.MissingRequiredClientCapability => 400,
                            _ => 200
                        };
                    return default;
                }
                using var wire = new Wire(res.Body, cancel);
                if (!await transport.HandlePostRequestAsync(message, wire,
                    version == PerRequest ? Starting : null, cancel))
                {
                    res.ContentType = null;
                    res.StatusCode = 202;
                }
            }
            finally
            {
                await session.CancelAsync();
                try { await run; } catch (OperationCanceledException) when (session.IsCancellationRequested) { }
            }
        }
        catch (ReplyLimit)
        {
            if (!res.HasStarted) res.StatusCode = 500;
            else context.Abort();
        }
        catch (JsonException) when (!res.HasStarted && !cancel.IsCancellationRequested)
        { await Reject(McpErrorCode.InvalidRequest); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            if (!res.HasStarted) res.StatusCode = 503;
            else context.Abort();
        }
    }

    private static McpErrorCode? Validate(JsonRpcMessage message, IHeaderDictionary headers, string version)
    {
        var (method, args) = message switch
        {
            JsonRpcRequest request => (request.Method, request.Params as JsonObject),
            JsonRpcNotification notification => (notification.Method, notification.Params as JsonObject),
            _ => (null, null)
        };
        if (method == null) return null;
        static string? Text(JsonNode? value) =>
            value is JsonValue field && field.TryGetValue<string>(out var s) ? s : null;
        if (method == "initialize" && version.Length != 0 && Text(args?["protocolVersion"]) is { } offered &&
            offered != version) return McpErrorCode.HeaderMismatch;
        if (version == PerRequest)
        {
            var meta = args?["_meta"] as JsonObject;
            var v = Text(meta?[MetaKeys.ProtocolVersion]);
            if (message is JsonRpcRequest && (string.IsNullOrEmpty(v) || meta?[MetaKeys.ClientCapabilities] is not JsonObject))
                return McpErrorCode.InvalidParams;
            if (v != null && v != version) return McpErrorCode.HeaderMismatch;
            if (method is "initialize" or "ping" or "logging/setLevel" or "resources/subscribe" or "resources/unsubscribe")
                return McpErrorCode.MethodNotFound;

            if (headers["Mcp-Method"].ToString() != method) return McpErrorCode.HeaderMismatch;
            var field = method switch { "tools/call" or "prompts/get" => "name", "resources/read" => "uri", _ => null };
            if (field != null && (!headers.ContainsKey("Mcp-Name") || Text(args?[field]) is not { } name ||
                McpHeaderEncoder.DecodeValue(headers["Mcp-Name"].ToString()) != name))
                return McpErrorCode.HeaderMismatch;
        }
        return null;
    }
}
