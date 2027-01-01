using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using UDDL.DashboardHost;
using UserDimensions.Ledger.Telemetry;

static void Check(bool valid, string name)
{
    if (!valid) throw new InvalidOperationException(name);
}

static object Usage(string key, int n) => new { key, value = new { intValue = n.ToString() } };
static object Completed(int id, int input, int cached, int output) => new {
    name = "completed", traceId = "00000000000000000000000000000010", spanId = id.ToString("x16"),
    endTimeUnixNano = "1799999999999000000",
    attributes = new[] {
        Usage("gen_ai.usage.input_tokens", input), Usage("gen_ai.usage.cache_read.input_tokens", cached),
        Usage("gen_ai.usage.output_tokens", output), Usage("codex.usage.total_tokens", input + output)
    }
};
static byte[] Batch(IEnumerable<object> spans, int length = 0)
{
    var json = JsonSerializer.SerializeToUtf8Bytes(new {
        resourceSpans = new[] { new { scopeSpans = new[] { new { spans } } } }
    });
    if (length == 0) return json;
    var padded = new byte[length];
    json.CopyTo(padded, 0);
    padded.AsSpan(json.Length).Fill(32);
    return padded;
}

if (args is ["--lifetime", var hostRoot])
{
    await TelemetryLifetimeChecks.RunAsync(hostRoot, () => new TraceListener());
    return;
}

using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var stop = budget.Token;
TraceReceiver? current = null;
using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
var app = new TraceApplication(() => Volatile.Read(ref current), lifetime.Token);
var options = new KestrelServerOptions { AddServerHeader = false };
options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.Protocols = HttpProtocols.Http1);
var logger = NullLoggerFactory.Instance;
var sockets = new SocketTransportFactory(Options.Create(new SocketTransportOptions()), logger);
using var server = new KestrelServer(Options.Create(options), sockets, logger);
await server.StartAsync(app, stop);
try
{
    var address = new Uri(server.Features.Get<IServerAddressesFeature>()!.Addresses.Single());
    Check(address.Host == "127.0.0.1" && address.Port > 0 && address.Port != 8787, "ephemeral loopback");
    using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
        { BaseAddress = address };
    async Task<int> Send(byte[] body, int expected, bool chunked = false, string media = "application/json")
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/traces");
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(media) { CharSet = "utf-8" };
        if (chunked) request.Headers.TransferEncodingChunked = true;
        using var response = await client.SendAsync(request, stop);
        Check((int)response.StatusCode == expected, $"expected {expected}, received {(int)response.StatusCode}");
        if (expected == 404) return 0;
        Check(response.Content.Headers.ContentType?.MediaType == "application/json", "content type");
        using var reply = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(stop));
        if (expected != 200)
        {
            Check(reply.RootElement.GetProperty("code").GetInt32() != 0, "OTLP error");
            return 0;
        }
        if (reply.RootElement.TryGetProperty("partialSuccess", out var partial))
            return int.Parse(partial.GetProperty("rejectedSpans").GetString()!);
        Check(!reply.RootElement.EnumerateObject().Any(), "empty success");
        return 0;
    }

    if (args is ["--sqlite", var package])
    {
        await TraceHttpFixture.VerifyDurableAsync(package, async receiver =>
        {
            Volatile.Write(ref current, receiver);
            try
            {
                var one = Batch([Completed(1, 10, 4, 2)]);
                await Send(one, 415, media: "application/x-protobuf");
                Check(await Send(one, 200) == 0 && await Send(one, 200) == 0, "duplicate delivery");
                var more = Batch(Enumerable.Range(2, 1025).Select(i => Completed(i, 10, 4, 2)));
                return await Send(more, 200, true);
            }
            finally { Volatile.Write(ref current, null); }
        }, stop);
        Console.WriteLine($"PASS durable loopback port={address.Port}, duplicate and partial acceptance");
        return;
    }

    var fixture = new TraceHttpFixture();
    var first = Completed(1, 7998, 6656, 47);
    var other = new { name = "other" };
    var a = Batch(new[] { first, Completed(2, 8213, 7995, 32) }.Concat(Enumerable.Repeat(other, 510)), 1_223_166);
    var b = Batch(new[] { Completed(3, 8268, 8210, 5) }.Concat(Enumerable.Repeat(other, 409)), 1_021_200);
    await Send(a, 404);
    Volatile.Write(ref current, fixture.Receiver);
    Check(await Send(a, 200) == 0 && await Send(b, 200, true) == 0 && await Send(a, 200) == 0, "delivery");

    // Hold the same application's first read in memory; the concurrent HTTP
    // request must be refused immediately. No sleeps or second listener.
    using var held = new HeldBody(Batch([]));
    var request = new DefaultHttpContext();
    request.Request.Path = "/v1/traces";
    request.Request.Method = "POST";
    request.Request.ContentType = "application/json";
    request.Request.Body = held;
    var pending = app.ProcessRequestAsync(request);
    await held.Entered.Task.WaitAsync(stop);
    try { await Send(b, 429); }
    finally { held.Release.TrySetResult(); }
    await pending.WaitAsync(stop);
    Check(request.Response.StatusCode == 200, "held batch");

    await Send("{"u8.ToArray(), 400);
    var over = Batch([first], 4 * 1024 * 1024 + 1);
    await Send(over, 413);
    await Send(over, 413, true);
    await Send(b, 415, media: "application/x-protobuf");
    int dropped = await Send(Batch(Enumerable.Repeat(first, 1025)), 200);
    Check(dropped >= 1, "OTLP partial success");

    // Interrupt a blocked body read without cancelling the client or the listener.
    using var interrupted = new HeldBody(a);
    using var reply = new MemoryStream();
    var active = new DefaultHttpContext { RequestAborted = stop };
    active.Request.Path = "/v1/traces";
    active.Request.Method = "POST";
    active.Request.ContentType = "application/json";
    active.Request.Body = interrupted;
    active.Response.Body = reply;
    var reading = app.ProcessRequestAsync(active);
    await interrupted.Entered.Task.WaitAsync(stop);
    lifetime.Cancel();
    await reading.WaitAsync(stop);
    Check(active.Response.StatusCode == 503 && !stop.IsCancellationRequested, "interrupted admission");
    using (var error = JsonDocument.Parse(reply.ToArray()))
        Check(error.RootElement.GetProperty("code").GetInt32() == 14, "interrupted OTLP error");

    fixture.Available = false;
    await Send(b, 503);
    Check(fixture.OfferIndependentQuery(), "independent query observation");
    Console.WriteLine("PASS lifetime cancellation during read, connected client 503 code=14, loopback unavailable 503");
    await fixture.VerifyAsync(dropped, stop);
    Console.WriteLine($"PASS loopback port={address.Port} 512+410 spans, duplicate, 3 responses, 24479/22861/84/24563, unknown retries");
    Console.WriteLine($"PASS disabled 404, busy 429, malformed 400, oversized 413 twice, media 415, unavailable 503, rejected=7 dropped={dropped} partial=true, independent query observation=1");
}
finally
{
    using var closing = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    await server.StopAsync(closing.Token);
}
Console.WriteLine("PASS stopped listener and drained synthetic writer");

sealed class HeldBody(byte[] bytes) : MemoryStream(bytes)
{
    internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation = default)
    {
        Entered.TrySetResult();
        await Release.Task.WaitAsync(cancellation);
        return await base.ReadAsync(buffer, cancellation);
    }
}
