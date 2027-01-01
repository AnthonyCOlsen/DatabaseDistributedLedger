using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using UserDimensions.Ledger.Telemetry;

namespace UDDL.DashboardHost;

// Dedicated loopback application. The service owner supplies the active receiver
// and owns binding and shutdown separately from the Dashboard and MCP.
internal sealed class TraceApplication(Func<TraceReceiver?> current, CancellationToken lifetime)
    : IHttpApplication<DefaultHttpContext>
{
    public DefaultHttpContext CreateContext(IFeatureCollection features) => new(features);
    public void DisposeContext(DefaultHttpContext context, Exception? exception) => context.Uninitialize();

    public async Task ProcessRequestAsync(DefaultHttpContext context)
    {
        // The ten-second request budget includes body reads and response delivery.
        // Module shutdown alone still permits a connected client to receive the result.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var abort = deadline.Token.Register(context.Abort);
        var request = context.Request;
        var response = context.Response;
        if (request.Path.Value != "/v1/traces" || current() is not { } receiver)
        {
            response.StatusCode = 404;
            return;
        }
        if (!HttpMethods.IsPost(request.Method))
        {
            response.Headers.Allow = "POST";
            response.StatusCode = 405;
            return;
        }

        var encoding = request.Headers.ContentEncoding;
        bool json = MediaTypeHeaderValue.TryParse(request.ContentType, out var type) &&
            type.MediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase) &&
            (encoding.Count == 0 || (encoding.Count == 1 &&
                string.Equals(encoding[0], "identity", StringComparison.OrdinalIgnoreCase)));
        // Shutdown interrupts admission, but a connected exporter still needs the actual result.
        var client = context.RequestAborted;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(lifetime, client);
        var (code, dropped) = await receiver.ReceiveAsync(request.Body, request.ContentLength, json, linked.Token);
        if (client.IsCancellationRequested) return;
        response.StatusCode = code;
        response.ContentType = "application/json";
        // OTLP uses decimal strings for 64-bit counters. Partial acceptance
        // acknowledges the batch so accepted observations are not resent.
        string result = code switch {
            200 when dropped == 0 => "{}",
            200 => FormattableString.Invariant(
                $"{{\"partialSuccess\":{{\"rejectedSpans\":\"{dropped}\",\"errorMessage\":\"Trace queue capacity exceeded\"}}}}"),
            429 => """{"code":8,"message":"Trace receiver busy"}""",
            503 => """{"code":14,"message":"Trace receiver unavailable"}""",
            413 => """{"code":3,"message":"Trace batch too large"}""",
            415 => """{"code":3,"message":"Expected uncompressed OTLP JSON"}""",
            _ => """{"code":3,"message":"Invalid trace batch"}"""
        };
        await response.WriteAsync(result, client);
    }
}
