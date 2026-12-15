using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Windows transport only. No installation, privilege changes, registration,
// provisioning or service activation is implicit in construction. The owning
// service supplies its already validated registry/host and drains it afterwards.
[SupportedOSPlatform("windows")]
internal sealed class MutationPipeServer(MutationHost host, string pipeName = MutationPipeEndpoint.Default)
{
    // Shared exact client mask: data/attribute access and security-descriptor
    // readback, never CreateNewInstance, ChangePermissions or TakeOwnership.
    internal const PipeAccessRights ClientAccess = PipeAccessRights.ReadWrite;
    private const int MaxClients = 32, BufferBytes = 16384;
    private readonly string endpoint = MutationPipeEndpoint.Validate(pipeName);
    private int running;

    internal NamedPipeServerStream Bind() => CreateListener(first: true);

    private NamedPipeServerStream CreateListener(bool first)
    {
        var sid = WindowsIdentity.GetCurrent().User ?? throw new UnauthorizedAccessException("Missing service identity.");
        var security = new PipeSecurity();
        security.SetOwner(sid);
        security.SetAccessRuleProtection(true, false);
        // Local transport identity is an OS fact, not application/database
        // permission. The per-call database proof is still mandatory.
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            ClientAccess, AccessControlType.Allow));
        byte[] descriptor = security.GetSecurityDescriptorBinaryForm();
        var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes {
                Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pin.AddrOfPinnedObject(), Inherit = 0
            };
            // Byte stream, overlapped, reject remote clients. Keep one listener
            // alive while replacing another so FIRST_PIPE_INSTANCE owns the name
            // for the full server lifetime. Clients never get CreateNewInstance.
            var handle = CreateNamedPipeW(@"\\.\pipe\" + endpoint,
                3u | 0x40000000u | (first ? 0x00080000u : 0u), 8u,
                MaxClients + 1, BufferBytes, BufferBytes, 0, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new IOException("Local service endpoint creation failed.", new Win32Exception(error));
            }
            try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
            catch { handle.Dispose(); throw; }
        }
        finally { pin.Free(); }
    }

    internal async Task Run(NamedPipeServerStream boundListener, CancellationToken stop, Action? listening = null)
    {
        if (Interlocked.Exchange(ref running, 1) != 0) throw new InvalidOperationException("Endpoint can run only once.");
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stop);
        stop = shutdown.Token;
        using var clients = new SemaphoreSlim(MaxClients);
        var active = new List<Task>();
        NamedPipeServerStream? listener = boundListener;
        try
        {
            listening?.Invoke();
            while (!stop.IsCancellationRequested)
            {
                await clients.WaitAsync(stop).ConfigureAwait(false);
                bool transferred = false;
                try
                {
                    await listener.WaitForConnectionAsync(stop).ConfigureAwait(false);
                    // Creating the replacement before transferring/disposal avoids
                    // a name-ownership gap. No incoming payload has been read yet.
                    var next = CreateListener(first: false);
                    var connected = listener;
                    listener = next;
                    active.RemoveAll(t => t.IsCompletedSuccessfully);
                    active.Add(Serve(connected, stop).ContinueWith(t => {
                        clients.Release();
                        if (t.IsFaulted)
                            System.Diagnostics.Trace.TraceError("UDDL transport connection failed; accepted work remains owned.");
                    }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default));
                    transferred = true;
                }
                finally { if (!transferred) clients.Release(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            // Listener creation/accept failure also closes existing I/O waits.
            // Do not wait forever on otherwise healthy idle connections after an
            // endpoint failure. Queued owned operations still finish or refuse.
            shutdown.Cancel();
            listener?.Dispose();
            await Task.WhenAll(active).ConfigureAwait(false);
        }
    }

    private async Task Serve(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using (pipe)
        {
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint process) || process == 0)
                throw new IOException("Local kernel peer identity is unavailable.");
            var peer = ProjectionPeerLifetime.Capture(process);
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint currentPeer) || currentPeer != process)
                throw new IOException("The original kernel pipe peer changed before it could be pinned.");
            var originalHandle = pipe.SafePipeHandle;
            bool PipeAlive()
            {
                if (originalHandle.IsClosed) return false;
                try { return PeekNamedPipe(originalHandle, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
                catch (ObjectDisposedException) { return false; }
            }
            // Identification only; never impersonate a caller to open arbitrary
            // paths. PIPE_REJECT_REMOTE_CLIENTS and the ACL establish locality.
            await MutationStreamServer.Serve(host, pipe, stop, peer, PipeAlive).ConfigureAwait(false);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; internal int Inherit; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint mode,
        uint instances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes attributes);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint process);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PeekNamedPipe(SafePipeHandle pipe, IntPtr buffer, uint size, IntPtr read, IntPtr available, IntPtr remaining);
}
