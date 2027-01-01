using Microsoft.AspNetCore.Http;
using static McpTestReply;
using ModelContextProtocol.Protocol;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using Uddl.SharedMcp;
using UserDimensions.Ledger;
using UserDimensions.Ledger.Telemetry;

// In-memory ASP.NET requests through the actual Core transport. No listener,
// service, database, exporter, native process or authorization fixture.
int checks = 0;
void Check(bool ok, string label)
{
    if (!ok) throw new InvalidOperationException(label);
    Console.WriteLine($"ok {++checks} {label}");
}

string root = OperatingSystem.IsWindows() ? "C:/hidden/" : "/hidden/";
MutationDatabaseRegistration Row(string folder) => new(
    new(root + folder + "/ABC.DLDB", "private", Guid.Empty, "", "same", ""), "", "");
var north = Row("North");
var south = Row("South");
var catalog = new RegistrationView.Publisher(Guid.NewGuid(), Guid.NewGuid());
void Publish() => catalog.Publish([north, south], DateTimeOffset.UnixEpoch);
Publish();
var original = catalog.SelectionFor(north)!.Value;
var other = catalog.SelectionFor(south)!.Value;
bool released = false;
var lease = new McpObservationLease(catalog.View, _ => released = true);
var telemetry = new Synthetic();
var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
int launched = 0;
async Task<byte[]?> Read(McpObservationKey key, ReadOnlyMemory<byte> input,
    Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken ct)
{
    Interlocked.Increment(ref launched);
    if (!lease.IsMember(key)) throw new Exception("stale binding");
    if (key.Registration == original)
    {
        entered.TrySetResult();
        await Task.Delay(Timeout.Infinite, ct);
    }
    if (key.Registration != other) return null;
    using var request = new BinaryReader(new MemoryStream(input.ToArray()));
    string Sql() => Encoding.UTF8.GetString(request.ReadBytes(request.ReadInt32()));
    string sql = Sql();
    if (sql == "busy") throw new LedgerException("BUSY", 5, "synthetic");
    if (sql == "replay") throw new LedgerException("REPLAY_IN_PROGRESS", 4, "Projection subscription unavailable.");
    if (sql == "blocked") return null;
    if (sql != "select ?,?" || request.ReadInt32() != 2 || request.ReadInt32() != 1 ||
        request.ReadInt64() != long.MinValue || request.ReadInt32() != 4 || request.ReadInt32() != 3 ||
        !request.ReadBytes(3).SequenceEqual(new byte[] { 2, 0, 3 }) || request.BaseStream.Position != input.Length)
        throw new InvalidDataException();
    using var bytes = new MemoryStream();
    using var w = new BinaryWriter(bytes);
    w.Write(3);
    foreach (byte name in "abc"u8.ToArray()) { w.Write(1); w.Write(name); w.Write(-1); }
    w.Write(1); w.Write(1); w.Write(long.MinValue);
    w.Write(4); w.Write(3); w.Write(new byte[] { 2, 0, 3 }); w.Write(5); w.Write(0);
    var result = bytes.ToArray();
    return validate(result) ? result : null;
}

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var calls = new McpCalls(lease, Read, telemetry, telemetry);
var http = new McpHttp(new("http://127.0.0.1:45678"), deadline.Token, McpCalls.QuerySchema, calls.CallAsync);
const string legacy = "2025-11-25", modern = "2026-07-28";
async Task<(int Code, string Wire)> Post(object body, string? version = legacy,
    string? method = null, string? name = null, string? origin = null, CancellationToken cancel = default,
    McpHttp? application = null)
{
    var ctx = new DefaultHttpContext { RequestAborted = cancel };
    var req = ctx.Request;
    req.Path = "/mcp"; req.Method = "POST";
    req.ContentType = "application/json"; req.Headers.Accept = "application/json, text/event-stream";
    if (version != null) req.Headers["MCP-Protocol-Version"] = version;
    if (method != null) req.Headers["Mcp-Method"] = method;
    if (name != null) req.Headers["Mcp-Name"] = name;
    if (origin != null) req.Headers.Origin = origin;
    req.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(body));
    var stream = new MemoryStream();
    ctx.Response.Body = stream;
    await (application ?? http).ProcessRequestAsync(ctx).WaitAsync(deadline.Token);
    return (ctx.Response.StatusCode, Encoding.UTF8.GetString(stream.ToArray()));
}

object Rpc(string method, object args) => new { jsonrpc = "2.0", method, id = 42, @params = args };
async Task<string> Tool(string name, object args, bool error = false)
{
    var result = Result(await Post(Rpc("tools/call", new { name, arguments = args })));
    if ((result.TryGetProperty("isError", out var e) && e.GetBoolean()) != error)
        throw new Exception("unexpected tool disposition " + name);
    return result.GetProperty("content")[0].GetProperty("text").GetString()!;
}
object QueryArgs(string registration, string sql = "select ?,?") => new
{
    registration, sql, parameters = new[] { new { type = "INTEGER", value = "-9223372036854775808" },
        new { type = "BLOB", value = "AgAD" } }
};

var init = Result(await Post(Rpc("initialize", new { protocolVersion = legacy, capabilities = new { },
    clientInfo = new { name = "synthetic", version = "1" } }), version: null));
Check(init.GetProperty("protocolVersion").GetString() == legacy, "initialize");
Check(await Post(new { jsonrpc = "2.0", method = "notifications/initialized" }) == (202, ""), "notification");
var tools = Result(await Post(Rpc("tools/list", new { }))).GetProperty("tools");
Check(tools.EnumerateArray().Select(t => t.GetProperty("name").GetString()).SequenceEqual(
    new[] { "uddl_databases", "uddl_query", "uddl_telemetry" }) &&
    tools[1].GetProperty("inputSchema").GetProperty("required").GetArrayLength() == 3, "schemas");
var meta = new Dictionary<string, object> { [MetaKeys.ProtocolVersion] = modern, [MetaKeys.ClientCapabilities] = new { } };
var capabilities = Result(await Post(Rpc("server/discover", new { _meta = meta }), modern, "server/discover"));
Check(capabilities.GetProperty("capabilities").TryGetProperty("tools", out _), "stateless server discovery");
var list = Rpc("tools/list", new { _meta = meta });
Check((await Post(Rpc("tools/list", new { }), modern, "tools/list")).Code == 400, "required metadata");
Check((await Post(list, "invalid")).Code == 400, "unsupported version");
Check((await Post(Rpc("initialize", new { }), version: null)).Code == 400, "invalid initialize");
Check((await Post(new string('x', 65536))).Code == 413, "bounded input");
Check(Result(await Post(list, modern, "tools/list")).GetProperty("tools").GetArrayLength() == 3, "per-request listing");
Check((await Post(list, modern, "tools/call")).Code == 400, "method mismatch");
Check((await Post(list, modern, "tools/list", origin: "https://example.invalid")).Code == 403, "foreign origin");
var discover = Rpc("tools/call", new { _meta = meta, name = "uddl_databases", arguments = new { } });
Check((await Post(discover, modern, "tools/call", "uddl_query")).Code == 400, "name mismatch");
var choices = Result(await Post(discover, modern, "tools/call", "uddl_databases"))
    .GetProperty("content")[0].GetProperty("text").GetString()!;
var dbs = JsonSerializer.Deserialize<JsonElement>(choices).GetProperty("databases");
string n = dbs[0].GetProperty("registration").GetString()!, s = dbs[1].GetProperty("registration").GetString()!;
Check(n != s && !choices.Contains("hidden") && !choices.Contains(original.HostRun.ToString("N")) &&
    choices == await Tool("uddl_databases", new { }) && telemetry.Events.IsEmpty, "stable opaque choices");
using var abort = new CancellationTokenSource();
var pending = Post(Rpc("tools/call", new { name = "uddl_query", arguments = QueryArgs(n) }), cancel: abort.Token);
await entered.Task.WaitAsync(deadline.Token);
var answer = JsonSerializer.Deserialize<JsonElement>(await Tool("uddl_query", QueryArgs(s)));
var row = answer.GetProperty("rows")[0];
Check(!pending.IsCompleted && row[0].GetProperty("value").GetString() == "-9223372036854775808" &&
    row[1].GetProperty("value").GetString() == "AgAD" && row[2].ValueKind == JsonValueKind.Null &&
    !answer.GetProperty("truncated").GetBoolean(), "independent same-ID South typed reply while North held");
abort.Cancel();
await pending;
await telemetry.Cancelled.Task.WaitAsync(deadline.Token);
Check(telemetry.Events.Single(e => e.Registration == original).Outcome == Outcome.Interrupted &&
    telemetry.Events.Single(e => e.Registration == other).Outcome == Outcome.Success, "isolated cancellation");
Check(await Tool("uddl_query", QueryArgs(s, "busy"), true) == "BUSY", "busy");
Check(await Tool("uddl_query", QueryArgs(s, "blocked"), true) == "UNAVAILABLE", "no redirect on unavailable");
Check(await Tool("uddl_query", QueryArgs(s, "replay"), true) == "UNAVAILABLE" &&
    telemetry.Events.Last() is { Outcome: Outcome.Unavailable, Registration: var replayed } && replayed == other,
    "propagated replay refusal without uncertain retirement");
var before = launched;
north = north with { };
Publish();
Check(await Tool("uddl_query", QueryArgs(n), true) == "UNAVAILABLE" && launched == before, "stale without rediscovery");
Check(await Tool("uddl_query", new { sql = "select 1", parameters = Array.Empty<int>() }, true) == "INVALID_REQUEST",
    "explicit selector required");
Check(await Tool("uddl_query", new { registration = s, sql = "select ?", parameters =
    new[] { new { type = "INTEGER", value = "01" } } }, true) == "INVALID_REQUEST" && launched == before,
    "reject noncanonical integer");
var report = JsonSerializer.Deserialize<JsonElement>(await Tool("uddl_telemetry", new { registration = s }));
Check(report.GetProperty("agent").GetProperty("state").GetString() == "unavailable" &&
    report.GetProperty("response_usage").GetProperty("input").ValueKind == JsonValueKind.Null &&
    telemetry.Filter == new TelemetryFilter(60, other), "unavailable usage unknown, exact filter");
Check(await Tool("uddl_telemetry", new { window_minutes = 61 }, true) == "INVALID_REQUEST" &&
    telemetry.Events.Count == 8, "reporting excluded");
telemetry.Throw = true;
Check((await Tool("uddl_query", QueryArgs(s))).Length != 0, "sink failure independent");
var events = telemetry.Events.ToArray();
Check(events.Length == 9 && events.Select(e => e.CallId).Distinct().Count() == 9 &&
    events.All(e => e.CorrelationId == null && e.DurationMs >= 0 && e.CompletedUtcMs > 0) &&
    events.Count(e => e.Outcome == Outcome.InvalidRequest) == 2 &&
    events.Count(e => e.Outcome == Outcome.Unavailable) == 3 && events.Count(e => e.Outcome == Outcome.Busy) == 1,
    "one completion per recognized query including refusals");
Check(await calls.StopAsync(deadline.Token) && released && !lease.IsMember(new(lease.Activation, other)), "lease drained");
var secondLease = new McpObservationLease(catalog.View, _ => { });
var closing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var draining = new McpCalls(secondLease, async (_, _, _, token) =>
{
    closing.TrySetResult();
    await Task.Delay(Timeout.Infinite, token);
    return null;
}, null, null);
var second = await draining.CallAsync("uddl_databases", null, deadline.Token);
var current = JsonSerializer.Deserialize<JsonElement>(second.Text).GetProperty("databases")[1].GetProperty("registration").GetString()!;
var inFlight = draining.CallAsync("uddl_query", JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
    JsonSerializer.Serialize(QueryArgs(current))), deadline.Token);
await closing.Task.WaitAsync(deadline.Token);
Check(current != s && await draining.StopAsync(deadline.Token) && await inFlight == ("INTERRUPTED", true) &&
    secondLease.Capture() == null, "new activation invalidates selector and drains active read");
// Exercise the actual transport's non-queuing admission and drain. No sleeps.
var full = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
int started = 0;
var bounded = new McpHttp(new("http://127.0.0.1:45678"), deadline.Token, McpCalls.QuerySchema, async (_, _, ct) =>
{
    if (Interlocked.Increment(ref started) == 8) full.TrySetResult();
    await finish.Task.WaitAsync(ct);
    return ("ok", false);
});
object listing = Rpc("tools/call", new { name = "uddl_databases", arguments = new { } });
var waiting = Enumerable.Range(0, 8).Select(_ => Post(listing, application: bounded)).ToArray();
await full.Task.WaitAsync(deadline.Token);
Check((await Post(listing, application: bounded)).Code == 429 && started == 8, "ninth HTTP request rejected before dispatch");
var drain = bounded.CloseAdmission();
Check(!drain.IsCompleted && (await Post(listing, application: bounded)).Code == 503 && started == 8, "closed admission");
finish.TrySetResult();
var replies = await Task.WhenAll(waiting);
await drain.WaitAsync(deadline.Token);
Check(replies.All(r => Result(r).GetProperty("content")[0].GetProperty("text").GetString() == "ok"), "eight HTTP requests drained");
var huge = new McpHttp(new("http://127.0.0.1:45678"), deadline.Token, McpCalls.QuerySchema,
    (_, _, _) => ValueTask.FromResult((new string('x', 1024 * 1024), false)));
var tooLarge = await Post(listing, application: huge);
Check(tooLarge.Code == 500 && Encoding.UTF8.GetByteCount(tooLarge.Wire) <= 1024 * 1024, "serialized response bound");
bool detached = false;
var unknown = new McpObservationLease(catalog.View, _ => detached = true);
var failed = new McpCalls(unknown, (_, _, _, _) => throw new McpCleanupFailure(new IOException()), null, null);
var third = await failed.CallAsync("uddl_databases", null, deadline.Token);
string stale = JsonSerializer.Deserialize<JsonElement>(third.Text).GetProperty("databases")[0].GetProperty("registration").GetString()!;
var fault = await failed.CallAsync("uddl_query", JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
    JsonSerializer.Serialize(QueryArgs(stale))), deadline.Token);
Check(fault == ("QUERY_FAILED", true) && !await failed.StopAsync(deadline.Token) && !detached &&
    unknown.Capture() != null, "uncertain retirement retains activation");
unknown.Dispose(); // Synthetic fixture teardown only.
Console.WriteLine($"PASS checks={checks} observations={events.Length} synthetic only");

sealed class Synthetic : ITelemetrySink, ITelemetryReader
{
    internal readonly ConcurrentQueue<QueryObservation> Events = new();
    internal readonly TaskCompletionSource Cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TelemetryFilter? Filter;
    internal bool Throw;
    public bool TryOffer(QueryObservation query)
    {
        Events.Enqueue(query);
        if (query.Outcome == Outcome.Interrupted) Cancelled.TrySetResult();
        if (Throw) throw new IOException();
        return true;
    }
    public bool TryOffer(AgentObservation agent) => throw new InvalidOperationException();
    public ValueTask<TelemetrySummary> ReadAsync(TelemetryFilter filter, CancellationToken cancellation)
    {
        Filter = filter;
        var missing = new SourceCoverage(Availability.Unavailable, Partial: true);
        return ValueTask.FromResult(new TelemetrySummary(0, 3600000, 3600000, missing, missing, null, null,
            null, new(), null, new()));
    }
}
