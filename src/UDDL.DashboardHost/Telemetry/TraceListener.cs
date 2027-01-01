using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Uddl.SharedMcp;
using UserDimensions.Ledger;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using UserDimensions.Ledger.Telemetry;

namespace UDDL.DashboardHost;

public sealed class TraceListener : ITraceListener
{
    private readonly LoopbackBinding binding = new();

    public Task BindAsync(int port, TraceReceiver receiver, Action lost, CancellationToken lifetime) =>
        binding.BindAsync(port, new TraceApplication(() => lifetime.IsCancellationRequested ? null : receiver,
            lifetime), lost, lifetime);

    public ValueTask DisposeAsync() => binding.DisposeAsync();
}

internal sealed class McpListener : IMcpListener
{
    private readonly LoopbackBinding binding = new();
    private volatile McpHttp? application;

    public Task BindAsync(int port, JsonElement schema,
        Func<string, IDictionary<string, JsonElement>?, CancellationToken, ValueTask<(string Text, bool Error)>> call,
        Action lost, CancellationToken lifetime)
    {
        var origin = new Uri(FormattableString.Invariant($"http://127.0.0.1:{port}"));
        application = new(origin, lifetime, schema, call);
        return binding.BindAsync(port, application, lost, lifetime);
    }

    public Task CloseAdmission() => application?.CloseAdmission() ?? Task.CompletedTask;
    public ValueTask DisposeAsync() => binding.DisposeAsync();
}

internal sealed class LoopbackBinding : IAsyncDisposable
{
    private KestrelServer? server;
    private DashboardTransport? transport;

    internal async Task BindAsync(int port, IHttpApplication<DefaultHttpContext> application,
        Action lost, CancellationToken lifetime)
    {
        lifetime.ThrowIfCancellationRequested();
        var logger = NullLoggerFactory.Instance;
        var sockets = new SocketTransportFactory(Options.Create(new SocketTransportOptions()), logger);
        transport = new DashboardTransport(port, sockets, () => lost);
        var options = new KestrelServerOptions { AddServerHeader = false };
        options.Listen(IPAddress.Loopback, port, endpoint => endpoint.Protocols = HttpProtocols.Http1);
        server = new KestrelServer(Options.Create(options), transport, logger);
        await server.StartAsync(application, lifetime).ConfigureAwait(false);
        transport.Confirm(server.Features.Get<IServerAddressesFeature>()?.Addresses);
    }

    public async ValueTask DisposeAsync()
    {
        if (transport != null) await transport.Close().ConfigureAwait(false);
        if (server != null)
        {
            await server.StopAsync(CancellationToken.None).ConfigureAwait(false);
            server.Dispose();
        }
    }
}
