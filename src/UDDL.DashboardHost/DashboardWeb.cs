using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// Only the explicitly capable launcher supplies this factory to the service.
// Validate settings inside the activation so bad values cannot stop Ledger.
internal static class DashboardWeb
{
    internal static Func<IDashboardActivation, Func<bool>, IDashboardModule> Factory(int port)
        => (activation, ready) => new DashboardModule(port,
            new(16, DashboardJson.MaximumRegistrations, 520192, 32 * 1024 * 1024, 5000),
            new KestrelBinding<DefaultHttpContext>((access, lifetime) =>
                new DashboardApplication(access, port, lifetime)),
            activation, ready, TimeSpan.FromSeconds(1));
}

// Per activation. No authority to capture observations, start modules or run commands.
internal sealed class DashboardApplication(DashboardRoutes.Access access, int port,
    CancellationToken lifetime) : IHttpApplication<DefaultHttpContext>
{
    private readonly string authority = FormattableString.Invariant($"127.0.0.1:{port}");
    public DefaultHttpContext CreateContext(IFeatureCollection features) => new(features);
    public void DisposeContext(DefaultHttpContext context, Exception? exception) => context.Uninitialize();

    public async Task ProcessRequestAsync(DefaultHttpContext context)
    {
        var request = context.Request;
        var response = context.Response;
        var target = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (lifetime.IsCancellationRequested || target is null ||
            request.Headers.Host.Count != 1 ||
            (request.Headers.Host[0] != authority && !(port == 80 && request.Headers.Host[0] == "127.0.0.1")) ||
            request.ContentLength is > 0 || request.Headers.ContainsKey("Transfer-Encoding") ||
            access.Resolve(request.Method, target) is not { } route)
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime, context.RequestAborted);
        if (route.Resource is not null)
        {
            stop.CancelAfter(TimeSpan.FromSeconds(5));
            await DashboardAssets.SendAsync(access, context, stop.Token).ConfigureAwait(false);
            return;
        }

        bool events = route.MediaType == "text/event-stream";
        var viewer = access.OpenSubscription(request.Method, target,
            request.Headers.ContainsKey("Last-Event-ID"));
        if (viewer is null)
        {
            response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        bool first = true;
        try
        {
            while (viewer.Active)
            {
                stop.Token.ThrowIfCancellationRequested();
                if (await viewer.WriteAsync(stop.Token, SendAsync).ConfigureAwait(false))
                {
                    if (!events) return;
                }
                else if (viewer.Active)
                    await Task.Delay(100, stop.Token).ConfigureAwait(false);
            }
            if (first) response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        }
        finally { viewer.Close(); }

        async Task SendAsync(DashboardRoutes.Message message, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            stop.Token.ThrowIfCancellationRequested();
            if (first != (message.Identity is not null)) throw new InvalidOperationException();
            if (message.Identity is { } id)
            {
                response.ContentType = route.MediaType;
                response.Headers.CacheControl = "no-store";
                foreach (var (name, value) in id.Headers()) response.Headers[name] = value;
                first = false;
            }
            // Admission and timeout cover the complete frame, including flush.
            await response.Body.WriteAsync(message.Prefix, cancellation).ConfigureAwait(false);
            await response.Body.WriteAsync(message.Snapshot, cancellation).ConfigureAwait(false);
            await response.Body.WriteAsync(message.Suffix, cancellation).ConfigureAwait(false);
            await response.Body.FlushAsync(cancellation).ConfigureAwait(false);
        }
    }
}
