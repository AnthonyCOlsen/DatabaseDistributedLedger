using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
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
            // Identification only; never impersonate a caller to open arbitrary
            // paths. PIPE_REJECT_REMOTE_CLIENTS and the ACL establish locality.
            MutationHost.Session? session = null;
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    using var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    readDeadline.CancelAfter(TimeSpan.FromSeconds(30));
                    var bytes = await MutationPipeProtocol.Read(pipe, readDeadline.Token).ConfigureAwait(false);
                    MutationPipeProtocol.Call? call = null;
                    bool mayHaveBeenSubmitted = false;
                    byte[] reply;
                    try
                    {
                        call = MutationPipeProtocol.Decode(bytes);
                        session ??= host.Connect(call.Target);
                        object data;
                        if (call.Challenge)
                            data = session.Challenge(call.Target, call.Operation, call.Request, call.Intent, call.Position, call.Consent, call.HistoryInput, call.Configuration);
                        else
                        {
                            // Cancellation of I/O does not cancel the owned call.
                            // Conservative transport knowledge is distinct from
                            // the eventual service publication outcome.
                            mayHaveBeenSubmitted = call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume or MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent or MutationCallOperation.HistoricalPublication or MutationCallOperation.ImportHistory or MutationCallOperation.Configure or MutationCallOperation.RecoverGenesis;
                            data = call.Operation switch {
                                MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent =>
                                    await session.CountersignConsent(call.Target, call.Proof!, call.Request, call.Consent!,
                                        call.Operation == MutationCallOperation.RecoverConsent).ConfigureAwait(false),
                                MutationCallOperation.RecoverGenesis => await session.RecoverGenesis(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                MutationCallOperation.Route => await session.Locate(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                MutationCallOperation.ReadConfiguration or MutationCallOperation.Configure =>
                                    await session.Configuration(call.Target, call.Proof!, call.Request, call.Configuration).ConfigureAwait(false),
                                MutationCallOperation.ReadHistory => await session.ReadHistory(call.Target, call.Proof!,
                                    call.Request, call.HistoryInput!).ConfigureAwait(false),
                                MutationCallOperation.ImportHistory => await session.ImportHistory(call.Target, call.Proof!,
                                    call.Request, call.HistoryInput!).ConfigureAwait(false),
                                MutationCallOperation.ClassifyHistory => await session.ClassifyHistory(call.Target, call.Proof!,
                                    call.Request, call.HistoryInput!).ConfigureAwait(false),
                                MutationCallOperation.Status => await session.Status(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                MutationCallOperation.Identity => await session.Identity(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                MutationCallOperation.Prepare => await session.Prepare(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                                MutationCallOperation.HistoricalPublication =>
                                    await session.HistoricalPublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                                MutationCallOperation.PreparePublication => await session.PreparePublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                        MutationCallOperation.Cancel => await session.Cancel(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                                MutationCallOperation.Lookup => await session.Lookup(call.Target, call.Proof!, call.Request, call.Intent).ConfigureAwait(false),
                                MutationCallOperation.Resume => call.Intent is null
                                    ? await session.ResumeRetained(call.Target, call.Proof!, call.Request).ConfigureAwait(false)
                                    : await session.Resume(call.Target, call.Proof!, call.Intent).ConfigureAwait(false),
                                MutationCallOperation.ReadEvent => await session.ReadPublishedEvent(call.Target, call.Proof!, call.Request, call.Position).ConfigureAwait(false),
                                MutationCallOperation.Reopen => await Reopen().ConfigureAwait(false),
                                MutationCallOperation.Discover => await session.Discover(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                MutationCallOperation.ReadBarrier => await session.ReadBarrier(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                                _ => throw new LedgerException("INVALID_ARGUMENT", 2, "Unsupported operation.")
                            };
                        }
                        reply = JsonSerializer.SerializeToUtf8Bytes(new {
                            version = 1, request_id = call.Request, operation = (int)call.Operation,
                            binding = MutationPipeProtocol.ReplyBinding(call), ok = true, data, error = (object?)null
                        });
                        async Task<object> Reopen()
                        {
                            var replacement = await session.Reopen(call.Target, call.Proof!, call.Request).ConfigureAwait(false);
                            session.Dispose();
                            session = replacement;
                            return new { Reopened = true, Target = replacement.Target };
                        }
                    }
                    catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
                        ArgumentException or JsonException or FormatException or InvalidOperationException)
                    {
                        // No exception text/paths/payloads or private key material
                        // are echoed across this boundary.
                        reply = JsonSerializer.SerializeToUtf8Bytes(new {
                            version = 1, request_id = call?.Request, operation = (int?)call?.Operation,
                            binding = MutationPipeProtocol.ReplyBinding(call), ok = false, data = (object?)null,
                            error = new { code = e is LedgerException le ? le.Code : "REQUEST_FAILED",
                                possible_submission = mayHaveBeenSubmitted, next = MutationPipeProtocol.DiagnosticNext(call?.Operation) }
                        });
                    }
                    using var writeDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    writeDeadline.CancelAfter(TimeSpan.FromSeconds(30));
                    await MutationPipeProtocol.Write(pipe, reply, writeDeadline.Token).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or LedgerException) { }
            finally { session?.Dispose(); }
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
}
