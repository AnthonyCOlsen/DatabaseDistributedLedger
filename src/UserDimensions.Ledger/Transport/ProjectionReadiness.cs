using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// A successful fence-first reply dedicates this authenticated stream to one
// target, generation and image. After that reply NO bytes may grant access.
// A single negative signal distinguishes a confirmed replay from a demand for revalidation.
// This is level triggered, so a suspended client need not run a listener.
internal static class ProjectionReadiness
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool PeekNamedPipe(SafePipeHandle pipe, out byte data, uint size,
        IntPtr read, out uint available, IntPtr left);

    internal enum State : byte { Unknown, Ready, Revalidate = 65, Replay = 82 }

    internal static State Observe(Stream? stream)
    {
        try
        {
            byte value;
            if (OperatingSystem.IsLinux() && stream is NetworkStream unix)
            {
                var socket = unix.Socket;
                if (socket.Poll(0, SelectMode.SelectError)) return State.Unknown;
                if (!socket.Poll(0, SelectMode.SelectRead)) return State.Ready;
                Span<byte> incoming = stackalloc byte[2];
                if (socket.Receive(incoming, SocketFlags.Peek) != 1) return State.Unknown;
                value = incoming[0];
            }
            else if (OperatingSystem.IsWindows() && stream is NamedPipeClientStream windows &&
                PeekNamedPipe(windows.SafePipeHandle, out value, 1, IntPtr.Zero, out uint available, IntPtr.Zero))
            {
                if (available == 0) return State.Ready;
                if (available != 1) return State.Unknown;
            }
            else return State.Unknown;
            return (State)value is State.Replay or State.Revalidate ? (State)value : State.Unknown;
        }
        catch (Exception error) when (error is SocketException or IOException or InvalidOperationException)
        { return State.Unknown; }
    }

    internal sealed class Subscription(Stream peer) : IDisposable
    {
        private readonly object sync = new();
        private bool closed, published;
        internal void Published() { lock (sync) published = true; }
        internal bool Closed { get { lock (sync) return closed; } }
        private Action? remove;
        internal bool Bound { get { lock (sync) return remove is not null; } }
        private CancellationTokenRegistration owner;

        internal void Bind(Action unregister, CancellationToken projector)
        {
            lock (sync)
            {
                Errors.Require(!closed && remove is null, "REPLAY_IN_PROGRESS", 4, "Projection session ended.");
                remove = unregister;
            }
            // Registration also covers a disconnect racing the readiness reply.
            owner = projector.Register(static state => ((Subscription)state!).Revoke(), this);
        }

        // Never interleave a control with the opening reply. One byte in
        // the dedicated channel's empty send buffer, no acknowledgement.
        // On any ambiguity fail closed through the original disconnect path.
        internal void Revoke(State reason = State.Unknown)
        {
            lock (sync)
            {
                if (closed) return;
                if (published && reason is State.Replay or State.Revalidate)
                {
                    try
                    {
                        peer.WriteByte((byte)reason);
                        closed = true;
                        return;
                    }
                    catch (Exception error) when (error is IOException or SocketException or InvalidOperationException) { }
                }
                try
                {
                    if (OperatingSystem.IsWindows() && peer is NamedPipeServerStream pipe) pipe.Disconnect();
                    else if (OperatingSystem.IsLinux() && peer is NetworkStream stream)
                        stream.Socket.Shutdown(SocketShutdown.Both);
                    else throw new InvalidOperationException("Unsupported projection endpoint.");
                }
                catch (Exception error) when (error is IOException or SocketException or InvalidOperationException)
                { peer.Dispose(); }
                closed = true;
            }
        }

        public void Dispose()
        {
            Revoke();
            owner.Dispose();
            Interlocked.Exchange(ref remove, null)?.Invoke();
        }
    }
}
