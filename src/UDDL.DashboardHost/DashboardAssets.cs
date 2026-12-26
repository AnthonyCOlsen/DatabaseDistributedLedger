using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace UDDL.DashboardHost;

// Static branch only. The caller owns request lifetime, write deadline and drain.
// No filesystem fallback, path normalization or dynamic resource lookup by URL.
internal static class DashboardAssets
{
    internal static async Task SendAsync(DashboardRoutes.Access access, HttpContext context,
        CancellationToken lifetime)
    {
        var request = context.Request;
        var response = context.Response;
        var target = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (target is null || access.Resolve(request.Method, target) is not { Resource: { } name } route)
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        using var asset = typeof(DashboardAssets).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException("Missing embedded Dashboard asset.");
        using var write = CancellationTokenSource.CreateLinkedTokenSource(lifetime, context.RequestAborted);
        write.Token.ThrowIfCancellationRequested();
        if (access.Resolve(request.Method, target) != route)
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = route.MediaType;
        response.ContentLength = asset.Length;
        response.Headers.CacheControl = "no-store";
        await asset.CopyToAsync(response.Body, 8192, write.Token).ConfigureAwait(false);
    }
}
