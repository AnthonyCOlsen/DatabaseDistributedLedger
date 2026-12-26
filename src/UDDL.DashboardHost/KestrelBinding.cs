using System.Net;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace UDDL.DashboardHost;

// Dormant transport only. DashboardModule serializes Bind -> Drain -> Dispose,
// including partial startup. No ambient web host configuration or process lifetime.
internal sealed class KestrelBinding<TContext>(
    Func<DashboardRoutes.Access, CancellationToken, IHttpApplication<TContext>> createApplication)
    : IDashboardBinding where TContext : notnull
{
    private readonly CancellationTokenSource requestsStop = new();
    private DashboardTransport? transport;
    private KestrelServer? server;

    public async Task<IReadOnlyList<string>> BindAsync(int port, DashboardRoutes.Access requests,
        Func<Action?> reserveLoss, CancellationToken cancellation)
    {
        if (transport is not null) throw new InvalidOperationException();
        cancellation.ThrowIfCancellationRequested();
        var logger = NullLoggerFactory.Instance;
        var sockets = new SocketTransportFactory(Options.Create(new SocketTransportOptions()), logger);
        transport = new DashboardTransport(port, sockets, reserveLoss);
        var options = new KestrelServerOptions { AddServerHeader = false };
        options.Limits.MaxConcurrentConnections = 32;
        options.Listen(IPAddress.Loopback, port, endpoint => endpoint.Protocols = HttpProtocols.Http1);
        server = new KestrelServer(Options.Create(options), transport, logger);
        await server.StartAsync(createApplication(requests, requestsStop.Token), cancellation).ConfigureAwait(false);
        return transport.Confirm(server.Features.Get<IServerAddressesFeature>()?.Addresses);
    }

    public async Task DrainAsync()
    {
        var callbacks = transport?.Close() ?? Task.CompletedTask;
        await Task.WhenAll(callbacks, requestsStop.CancelAsync(), StopServer()).ConfigureAwait(false);
    }

    private async Task StopServer()
    {
        if (server is not null) await server.StopAsync(CancellationToken.None).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync()
    {
        requestsStop.Dispose();
        server?.Dispose();
        return ValueTask.CompletedTask;
    }
}

// A terminal accept result is observable at the public transport boundary.
// Neither dispatcher-internal faults after a successful accept nor stalls are
// observable here. Do not treat this as an independent health probe.
internal sealed class DashboardTransport : IConnectionListenerFactory
{
    private readonly object gate = new();
    private readonly IConnectionListenerFactory inner;
    private readonly int port;
    private readonly Func<Action?> reserveLoss;
    private IConnectionListener? bound;
    private bool attempted, closing;
    private TaskCompletionSource? loss;

    internal DashboardTransport(int port, IConnectionListenerFactory inner, Func<Action?> reserveLoss)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        this.port = port;
        this.inner = inner;
        this.reserveLoss = reserveLoss;
    }

    private bool Matches(EndPoint endpoint) => endpoint is IPEndPoint ip &&
        ip.Port == port && IPAddress.Loopback.Equals(ip.Address);

    public async ValueTask<IConnectionListener> BindAsync(EndPoint endpoint,
        CancellationToken cancellationToken = default)
    {
        lock (gate)
        {
            if (attempted || closing || !Matches(endpoint)) throw new InvalidOperationException();
            attempted = true;
        }
        var listener = await inner.BindAsync(endpoint, cancellationToken).ConfigureAwait(false);
        try
        {
            if (!Matches(listener.EndPoint)) throw new InvalidOperationException();
            lock (gate)
            {
                if (closing) throw new InvalidOperationException();
                bound = listener;
                return new Observed(listener, this);
            }
        }
        catch
        {
            await listener.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal string[] Confirm(ICollection<string>? addresses)
    {
        var origin = FormattableString.Invariant($"http://127.0.0.1:{port}");
        if (addresses is null || addresses.Count != 1 || addresses.Single() != origin)
            throw new InvalidOperationException();
        lock (gate)
        {
            if (closing || loss is not null || bound is null || !Matches(bound.EndPoint))
                throw new InvalidOperationException();
            return [origin];
        }
    }

    internal Task Close()
    {
        lock (gate)
        {
            closing = true;
            return loss?.Task ?? Task.CompletedTask;
        }
    }

    private void Terminal()
    {
        TaskCompletionSource signal;
        Action? notify;
        lock (gate)
        {
            if (closing || loss is not null) return;
            // Transport -> module only. No reporting under either lock.
            notify = reserveLoss();
            signal = loss = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        try { notify?.Invoke(); signal.TrySetResult(); }
        catch (Exception error) { signal.TrySetException(error); }
    }

    private sealed class Observed(IConnectionListener listener, DashboardTransport owner) : IConnectionListener
    {
        public EndPoint EndPoint => listener.EndPoint;

        public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                var connection = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
                if (connection is null) owner.Terminal();
                return connection;
            }
            catch { owner.Terminal(); throw; }
        }

        public ValueTask UnbindAsync(CancellationToken cancellationToken = default) =>
            listener.UnbindAsync(cancellationToken);

        public ValueTask DisposeAsync() => listener.DisposeAsync();
    }
}
