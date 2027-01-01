using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using static UserDimensions.Ledger.DashboardControlCodec;

namespace UserDimensions.Ledger;

// The launcher supplies one validated route. No ambient lookup or fallback.
// The service owner must retain the run task and exclusive namespace ownership
// through drain, including when its own bounded wait expires.
internal static class DashboardTransport
{
    internal interface IListener : IDisposable
    {
        ValueTask<Stream> AcceptAsync(CancellationToken token);
    }

    internal static IListener Bind(DashboardEndpoint endpoint)
    {
        if (OperatingSystem.IsWindows() && !endpoint.Address.StartsWith('/')) return new Pipes(endpoint.Address);
        if (OperatingSystem.IsLinux() && endpoint.Address.StartsWith('/')) return new Unix(endpoint.Address);
        throw new BindNotPublished(new PlatformNotSupportedException());
    }

    internal static async Task<bool> RunAsync(IListener listener,
        Func<Verb, CancellationToken, Task<Reply>> dispatch, CancellationToken stop,
        Action? signalLoss = null, OptionalDispatch? optional = null)
    {
        // Revoke before any potentially unbounded cancellation, disposal or
        // drain. The owner signal is idempotent and never joins this loop.
        void Revoke()
        {
            if (!stop.IsCancellationRequested) signalLoss?.Invoke();
        }

        var pool = new DashboardConnections((verb, token) =>
        {
            stop.ThrowIfCancellationRequested();
            token.ThrowIfCancellationRequested();
            return dispatch(verb, token);
        }, Revoke, optional);
        bool clean = true;
        using var pending = new CancellationTokenSource();
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = stop.Register(() => stopped.TrySetResult());
        Task<bool>? drain = null;
        try
        {
            while (!stop.IsCancellationRequested && !pool.CleanupFailed.IsCompleted)
            {
                var next = listener.AcceptAsync(pending.Token).AsTask();
                if (await Task.WhenAny(next, stopped.Task, pool.CleanupFailed).ConfigureAwait(false) != next)
                {
                    Revoke();
                    drain = pool.StopAsync();
                    var cancellation = pending.CancelAsync();
                    try { await cancellation.ConfigureAwait(false); }
                    catch (Exception) { clean = false; }
                }
                Stream accepted;
                try { accepted = await next.ConfigureAwait(false); }
                catch (OperationCanceledException) when (pending.IsCancellationRequested) { break; }
                if (stop.IsCancellationRequested || !pool.TryAdmit(accepted))
                    await accepted.DisposeAsync().ConfigureAwait(false);
            }
        }
        catch (Exception) { clean = false; }
        finally
        {
            Revoke();
            drain ??= pool.StopAsync();
            try { listener.Dispose(); }
            catch (Exception) { clean = false; }
        }
        return await drain.ConfigureAwait(false) && clean;
    }

    internal static async Task<DashboardControlStream.Outcome> CallAsync(DashboardEndpoint? endpoint,
        Verb verb, CancellationToken stop, Func<DashboardEndpoint, CancellationToken, Task<Stream>>? open = null,
        Component target = Component.Dashboard)
    {
        if (endpoint == null || stop.IsCancellationRequested) return new(null);
        try
        {
            Stream connection;
            using (var deadline = new CancellationTokenSource())
            {
                var connecting = (open ?? Connect)(endpoint, deadline.Token);
                try { connection = await connecting.WaitAsync(TimeSpan.FromSeconds(2), stop).ConfigureAwait(false); }
                catch
                {
                    try { await deadline.CancelAsync().ConfigureAwait(false); }
                    finally
                    {
                        Stream? late = null;
                        try { late = await connecting.ConfigureAwait(false); }
                        catch (Exception) { /* Report original connect failure. */ }
                        if (late != null) await late.DisposeAsync().ConfigureAwait(false);
                    }
                    throw;
                }
            }
            var exchange = new DashboardControlStream(connection);
            try { return await exchange.CallAsync(verb, stop, target).ConfigureAwait(false); }
            finally
            {
                try { await connection.DisposeAsync().ConfigureAwait(false); }
                finally { await exchange.Drain.ConfigureAwait(false); }
            }
        }
        catch (OperationCanceledException) { return new(null, true); }
        catch (TimeoutException) { return new(null, true); }
        catch (Exception) { return new(null); }
    }

    private static async Task<Stream> Connect(DashboardEndpoint endpoint, CancellationToken token)
    {
        string path = endpoint.Address;
        if (OperatingSystem.IsWindows() && !path.StartsWith('/'))
        {
            var pipe = new NamedPipeClientStream(".", path,
                PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.Synchronize,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            try { await pipe.ConnectAsync(2000, token).ConfigureAwait(false); return pipe; }
            catch { pipe.Dispose(); throw; }
        }
        if (OperatingSystem.IsLinux() && path.StartsWith('/'))
        {
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), token).ConfigureAwait(false);
                return new NetworkStream(socket, true);
            }
            catch { socket.Dispose(); throw; }
        }
        throw new PlatformNotSupportedException();
    }

    [SupportedOSPlatform("windows")]
    private sealed class Pipes(string name) : IListener
    {
        private NamedPipeServerStream waiting = Create(name, true);

        public async ValueTask<Stream> AcceptAsync(CancellationToken token)
        {
            var accepted = waiting;
            await accepted.WaitForConnectionAsync(token).ConfigureAwait(false);
            waiting = Create(name, false); // retain name even at capacity
            return accepted;
        }

        public void Dispose() => waiting.Dispose();

        private static NamedPipeServerStream Create(string name, bool first)
        {
            // Duplex, overlapped, reject remote clients, default OS descriptor.
            var handle = CreateNamedPipeW(@"\\.\pipe\" + name, 3u | 0x40000000u | (first ? 0x80000u : 0u),
                8, DashboardConnections.Limit + 2, 4096, 4096, 0, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                handle.Dispose();
                // CreateNamedPipeW returned INVALID_HANDLE_VALUE, so this
                // first-instance request did not create a server instance.
                var failure = new System.ComponentModel.Win32Exception(error);
                if (first) throw new BindNotPublished(failure);
                throw new IOException("Dashboard pipe unavailable.", failure);
            }
            try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
            catch { handle.Dispose(); throw; }
        }

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafePipeHandle CreateNamedPipeW(string name, uint access, uint mode,
            uint instances, uint output, uint input, uint timeout, IntPtr attributes);
    }

    // Only the binder can attest to these outcomes. Exception type from
    // Socket.Bind itself does not prove that no pathname was published.
    internal sealed class BindNotPublished(Exception cause) :
        IOException("Dashboard bind refused before publication.", cause);
    internal sealed class BindRolledBack(Exception cause) :
        IOException("Dashboard bind rolled back.", cause);

    internal sealed class BindCleanupIncomplete(Exception cause) :
        IOException("Dashboard bind cleanup incomplete.", cause);

    // The socket does not own pathname removal. Once bound, only a
    // verified identity permits retirement. A close alone is insufficient.
    internal static void BindPath(Action bind, Action inspect, Action listen, Action close, Action retire)
    {
        bool published = false, identified = false;
        try
        {
            bind();
            published = true;
            inspect();
            identified = true;
            listen();
        }
        catch (Exception failure)
        {
            try
            {
                if (identified) retire();
                else close();
            }
            catch (Exception cleanup)
            {
                throw new BindCleanupIncomplete(new AggregateException(failure, cleanup));
            }
            if (identified) throw new BindRolledBack(failure);
            if (!published && failure is BindNotPublished) throw;
            throw new BindCleanupIncomplete(failure);
        }
    }

    [SupportedOSPlatform("linux")]
    private sealed class Unix : IListener
    {
        // As in LinuxMutationEndpoint, do not let Socket unlink the name independently.
        private sealed class Address(string path) : EndPoint
        {
            private readonly UnixDomainSocketEndPoint address = new(path);
            public override AddressFamily AddressFamily => AddressFamily.Unix;
            public override SocketAddress Serialize() => address.Serialize();
            public override EndPoint Create(SocketAddress value) => address.Create(value);
        }

        private readonly Socket socket = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        private readonly string path;
        private LinuxServicePaths.Node bound;

        internal Unix(string path)
        {
            this.path = path;
            BindPath(() => socket.Bind(new Address(path)), () =>
            {
                bound = LinuxServicePaths.Inspect(path);
                if ((bound.Mode & 0xf000) != 0xc000) throw new IOException("Unexpected socket identity.");
            }, () => socket.Listen(DashboardConnections.Limit), socket.Dispose, Dispose);
        }

        public async ValueTask<Stream> AcceptAsync(CancellationToken token)
        {
            Socket accepted = await socket.AcceptAsync(token).ConfigureAwait(false);
            try { return new NetworkStream(accepted, true); }
            catch { accepted.Dispose(); throw; }
        }

        public void Dispose()
        {
            socket.Dispose();
            var current = LinuxServicePaths.Inspect(path);
            if ((current.Mode & 0xf000) != 0xc000 || current.MountId != bound.MountId ||
                current.Inode != bound.Inode || current.Owner != bound.Owner)
                throw new IOException("Dashboard socket changed.");
            File.Delete(path);
        }
    }
}
