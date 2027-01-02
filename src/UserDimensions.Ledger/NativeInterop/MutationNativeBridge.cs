using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace UserDimensions.Ledger;

// Private hostfxr ABI for the shipped native SQLite adapter, not a public SQL or
// ledger-signing API. A dedicated authenticated stream controls local reads.
// Mutations continue on the independent original authenticated connection.
// Buffers are caller-owned and bounded. No managed exception may cross the ABI.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
public static class MutationNativeBridge
{
    internal static MutationDatabaseTarget? DiagnosticTarget(long handle)
    {
#if UDDL_MCP_BOUND_BRIDGE
#if UDDL_WIN_REGISTERED_WAL
        return OperatingSystem.IsWindows() ? McpNativeRead.Dedicated.Target(handle) : null;
#else
        return OperatingSystem.IsLinux() ? McpNativeRead.Dedicated.Target(handle) : null;
#endif
#else
        try{lock(gate)return connections.TryGetValue(handle,out var c)?c.Client?.DiagnosticTarget:null;}catch{return null;}
#endif
    }

    [ThreadStatic] private static int callLogFailure;
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int EmitDiagnostic(IntPtr input,int length,IntPtr callback,int unused)
    {
        try
        {
            if(unused==3)return callLogFailure;
            if(unused==2)
            {
                bool drained;lock(gate)drained=connections.Count==0 && opening==0;
                if(drained)NativeEventLog.Shutdown();
                return 0;
            }
            if(unused==1)
            {
                callLogFailure=0;
                NativeEventLog.SetCallContext(input,length,callback);
                return 0;
            }
            if(input==IntPtr.Zero || length<8 || length>8192)return 10;
            long handle=Marshal.ReadInt64(input);
            var bytes=new byte[length-8];Marshal.Copy(IntPtr.Add(input,8),bytes,0,bytes.Length);
            NativeEventLog.Receive(bytes,callback,DiagnosticTarget(handle));
        }
        catch (EventLogFailure failure) { return callLogFailure=failure.NativeCode; }
        catch { return callLogFailure=10; }
        return 0;
    }

    private const int Header = 32, ResultSize = 136, MaximumInput = FrozenIntent.MaxTotal + 8192;
    private const int Ok = 0, Error = 1, Abort = 4, Busy = 5, NoMemory = 7, Interrupt = 9, CantOpen = 14, Misuse = 21;
    private const int MaxConnections = 64, MaxRequests = 64;
    internal const int ProjectionLeasePayloadSize = 32;
#if UDDL_WIN_REGISTERED_WAL
    private const int ProjectionLeaseOutputSize = ProjectionLeasePayloadSize + 64 + 60;
#else
    private const int ProjectionLeaseOutputSize = ProjectionLeasePayloadSize + 64;
#endif
    private static readonly object gate = new();
    private static readonly Dictionary<long, Connection> connections = new();
    private static long nextHandle;
    private static int opening;

    private enum Operation { Open = 1, Capture, Submit, Lookup, Resume, Reconnect, CloseRequest, Recover, Snapshot, Close, OriginalIdentity, AllocateIdentities, RetainNativeError, NativeDiagnostics, Cancel, ReadBarrier, AcquireProjectionRead, ReleaseProjectionRead, AcquirePinnedProjectionRead, ProbeUnpinnedProjection }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private sealed class Connection(MutationClientConnection client)
    {
        internal readonly MutationClientConnection Client = client;
        internal readonly ProjectionSession Projection = new(client.DiagnosticTarget);
        internal readonly Dictionary<long, MutationNativeRequest> Requests = new();
        internal readonly Dictionary<Guid, Guid?> ProjectionReads = new();
        internal readonly CancellationTokenSource Stop = new();
        internal bool Active, Closing, CloseNotifying;
        internal void Dispose()
        {
            // The caller has retired this index entry after its final active call.
            // One failing local lease close must not strand the other request
            // owners or prevent transport/key/cancellation-resource cleanup.
            Exception? failure = null;
            foreach (var request in Requests.Values)
            {
                try { request.Dispose(); }
                catch (Exception e) { failure ??= e; }
            }
            Requests.Clear();
            try { Projection.Dispose(); }
            catch (Exception e) { failure ??= e; }
            try { Client.Dispose(); }
            catch (Exception e) { failure ??= e; }
            try { Stop.Dispose(); }
            catch (Exception e) { failure ??= e; }
            if (failure is not null)
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }
    }

    // Input: UDDLNA01, operation:u32, connection:u64, request-handle:u64,
    // payload-size:u32, payload. Integer fields are little-endian; GUIDs use
    // RFC network order. Output: UDDLNR01, SQLite result:i32, native result:i32,
    // flags:u32, connection:u64, request-handle:u64, request-GUID:16,
    // next-action:u32, NUL-terminated ASCII diagnostic[80].
    // OriginalIdentity appends instance GUID[16], signer[32], ledger ID[32],
    // full genesis hash[64]. These public bytes establish no current authority,
    // projection generation, request custody or publication evidence.
    // Projection acquire/release append the exact lease GUID[16] and generation
    // GUID[16]. Acquire may request a new lease with a zero ID and may omit
    // its generation only while opening a new native connection. On acquire
    // the reply concludes with the witnessed image SHA-512[64].
    // A successful Lookup/Snapshot is NOT SQL COMMIT success. Submit/Resume
    // success additionally requires all exact frozen events durably published
    // and successful native evaluation. Actual autocommit remains SQLite-owned.
#if UDDL_MCP_BOUND_BRIDGE
    // Resolve by the same hostfxr delegate and assembly path as Invoke.
    // Match both the pinned image's MVID and the actual entry address. A
    // matching build ID is not a substitute for independently pinning bytes.
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static IntPtr EmbeddedReadRoleV1(IntPtr mvid, int length)
    {
        if (mvid == IntPtr.Zero || length != 16) return IntPtr.Zero;
        try
        {
            var type = typeof(MutationNativeBridge);
            var expected = new byte[16];
            Marshal.Copy(mvid, expected, 0, expected.Length);
            if (type.Module.ModuleVersionId != new Guid(expected)) return IntPtr.Zero;
            return type.GetMethod(nameof(Invoke))!.MethodHandle.GetFunctionPointer();
        }
        catch { return IntPtr.Zero; }
    }
#endif
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    public static int Invoke(IntPtr input, int inputLength, IntPtr output, int outputCapacity)
    {
#if UDDL_MCP_BOUND_BRIDGE
#if UDDL_WIN_REGISTERED_WAL
        if (!OperatingSystem.IsWindows()) return Misuse;
#else
        if (!OperatingSystem.IsLinux()) return Misuse;
#endif
        return McpNativeRead.Exchange(input, inputLength, output, outputCapacity, ref callLogFailure);
#else
        using var diagnosticCall=EventCallCorrelation.Enter(NativeEventLog.TakeCallContext());
        if (input == IntPtr.Zero || output == IntPtr.Zero || inputLength < Header ||
            inputLength > MaximumInput || outputCapacity < ResultSize) return Misuse;
        if (inputLength == Header && outputCapacity >= ResultSize + 16 &&
            Marshal.ReadInt32(input, 8) == (int)Operation.NativeDiagnostics)
            return ReadDiagnostics(input, output);
        byte[]? result = null;
        int rc = Error;
        EventDiagnosticContext? diagnosticContext=null;
        try
        {
            // Allocate result before any potentially effect-capable operation.
            result = new byte[ResultSize];
            "UDDLNR01"u8.CopyTo(result);
            var bytes = new byte[inputLength];
            Marshal.Copy(input, bytes, 0, bytes.Length);
            if (!bytes.AsSpan(0, 8).SequenceEqual("UDDLNA01"u8) ||
                BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(28)) != bytes.Length - Header)
                throw new LedgerException("NATIVE_CALL_INVALID", 2, "Invalid native call framing.");
            if (BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8)) == (int)Operation.OriginalIdentity)
            {
                Errors.Require(outputCapacity >= ResultSize + 144, "NATIVE_CALL_INVALID", 2,
                    "Original identity output requires its complete fixed-width buffer.");
                result = new byte[ResultSize + 144];
                "UDDLNR01"u8.CopyTo(result);
            }
            if (BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8)) == (int)Operation.AllocateIdentities)
            {
                Errors.Require(bytes.Length == Header + 4, "NATIVE_CALL_INVALID", 2, "Invalid identity allocation framing.");
                int count = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(Header));
                Errors.Require(count is > 0 and <= 2 + 2 * FrozenIntent.MaxEvents && outputCapacity >= ResultSize + 16 * count,
                    "NATIVE_CALL_INVALID", 2, "Invalid identity allocation bound or output capacity.");
                result = new byte[ResultSize + 16 * count];
                "UDDLNR01"u8.CopyTo(result);
            }
            if (BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8)) is (int)Operation.RetainNativeError or (int)Operation.NativeDiagnostics)
            {
                Errors.Require(outputCapacity >= ResultSize + 16, "NATIVE_CALL_INVALID", 2,
                    "Native diagnostic output requires its complete fixed-width buffer.");
                result = new byte[ResultSize + 16];
                "UDDLNR01"u8.CopyTo(result);
            }
            if (BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8)) is (int)Operation.AcquireProjectionRead or (int)Operation.ReleaseProjectionRead or (int)Operation.AcquirePinnedProjectionRead or (int)Operation.ProbeUnpinnedProjection)
            {
                Errors.Require(bytes.Length == Header + ProjectionLeasePayloadSize &&
                    outputCapacity >= ResultSize + ProjectionLeaseOutputSize,
                    "NATIVE_CALL_INVALID", 2, "Projection lease requires its complete fixed-width buffers.");
                result = new byte[ResultSize + ProjectionLeaseOutputSize];
                "UDDLNR01"u8.CopyTo(result);
            }
            if (!MutationClientPlatform.Supported)
                throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Unsupported native adapter platform.");
            diagnosticContext=NativeEventLog.Context(
                DiagnosticTarget(BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(12))),EventCallCorrelation.Current);
            using var storageDiagnostics=EventDiagnostics.Enter(diagnosticContext);
            rc = Run(bytes, result);
        }
        catch (OutOfMemoryException) { rc = NoMemory; if (result is not null) Code(result, "CLIENT_ALLOCATION_FAILED"); }
        catch (Exception e)
        {
            // This private adapter boundary preserves its existing native result.
            // A prebinding refusal never selects an unvalidated requested path.
            try
            {
                var context=diagnosticContext??NativeEventLog.Context(null,EventCallCorrelation.Current);
                if(e is not (LedgerException or IOException or UnauthorizedAccessException or OperationCanceledException))
                    context?.Emit("UNEXPECTED_EXCEPTION",new {
                        error=new EventLogSchema.Error("UNEXPECTED_EXCEPTION"),possible_effect=(bool?)null});
                else context?.Emit("REQUEST_REJECTED",new {
                    reason=EventDiagnostics.RejectionReason(e),error=EventDiagnostics.Error(e),
                    limit=new EventLogSchema.Limit("UNKNOWN")});
                if (context?.Failure is {} unavailable) callLogFailure = unavailable.NativeCode;
            }catch{}
            if(e is EventLogFailure logging)callLogFailure=logging.NativeCode;
            rc = e is EventLogFailure failed?failed.NativeCode:
                e is LedgerException le && le.Code is "CLIENT_CONNECTION_BUSY" or "CLIENT_REQUEST_BUSY" ? Busy : Error;
            if (result is not null) Code(result, e is EventLogFailure ? "EVENT_LOG_PERSISTENCE_FAILED" : e is LedgerException failure ? failure.Code : "NATIVE_ADAPTER_FAILURE");
        }
        if(diagnosticContext?.Failure is {} loggingFailure)callLogFailure=loggingFailure.NativeCode;
        if(callLogFailure!=0 && (rc==Ok || rc==Error && result is not null &&
            result.AsSpan(56,80).StartsWith("EVENT_LOG_PERSISTENCE_FAILED\0"u8)))
        {
            rc=callLogFailure;
            if(result is not null)Code(result,"EVENT_LOG_PERSISTENCE_FAILED");
        }
        // Existing result custody fields and any earlier primary error survive.
        if (result is not null)
        {
            BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(8), rc);
            Marshal.Copy(result, 0, output, result.Length);
        }
        return rc;
#endif
    }


    // Linux projection admission hashes the original native snapshot before SQLite
    // translates its header. The packaged SHA-512 implementation needs no kernel
    // crypto socket. Keep managed memory bounded independently of the image size.
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int HashProjectionImage(IntPtr image, int length, IntPtr output, int capacity)
    {
        if (image == IntPtr.Zero || length is < 0 or > 64 * 1024 * 1024 ||
            output == IntPtr.Zero || capacity != 64) return Misuse;
        try
        {
            var hash = new Org.BouncyCastle.Crypto.Digests.Sha512Digest();
            var chunk = new byte[Math.Min(length, 65536)];
            for (int offset = 0; offset < length;)
            {
                int count = Math.Min(chunk.Length, length - offset);
                Marshal.Copy(IntPtr.Add(image, offset), chunk, 0, count);
                hash.BlockUpdate(chunk, 0, count);
                offset += count;
            }
            var digest = new byte[64];
            if (hash.DoFinal(digest, 0) != digest.Length) return Error;
            Marshal.Copy(digest, 0, output, digest.Length);
            return Ok;
        }
        catch (OutOfMemoryException) { return NoMemory; }
        catch (Exception) { return Error; }
    }

    // Local retained diagnostics must remain queryable after an allocation
    // failure. No input/output arrays, timer, task, transport or disk operation
    // is needed. Only existing immutable completion facts and the small value
    // snapshot are copied under the short native ownership index.
    private static int ReadDiagnostics(IntPtr input, IntPtr output)
    {
        Span<byte> result = stackalloc byte[ResultSize + 16];
        result.Clear();
        "UDDLNR01"u8.CopyTo(result);
        int rc = Error;
        try
        {
            long connectionId = Marshal.ReadInt64(input, 12);
            long requestId = Marshal.ReadInt64(input, 20);
            BinaryPrimitives.WriteInt64LittleEndian(result.Slice(20), connectionId);
            BinaryPrimitives.WriteInt64LittleEndian(result.Slice(28), requestId);
            bool valid = Marshal.ReadInt32(input, 28) == 0;
            for (int i = 0; i < 8; i++)
                valid &= Marshal.ReadByte(input, i) == "UDDLNA01"u8[i];
            if (!valid)
            {
                rc = Misuse;
                Code(result, "NATIVE_CALL_INVALID");
            }
            else if (!MutationClientPlatform.Supported)
                Code(result, "UNSUPPORTED_PLATFORM");
            else
            {
                lock (gate)
                {
                    if (!connections.TryGetValue(connectionId, out var connection) || connection.Closing)
                        Code(result, "CLIENT_CONNECTION_CLOSED");
                    else if (connection.Active)
                    {
                        rc = Busy;
                        Code(result, "CLIENT_CONNECTION_BUSY");
                    }
                    else if (!connection.Requests.TryGetValue(requestId, out var request))
                        Code(result, "CLIENT_REQUEST_UNKNOWN");
                    else
                    {
                        // No writer/close can enter through this bridge until
                        // both existing snapshots have been captured.
                        Completion(result, request.Snapshot);
                        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(result.Slice(16));
                        BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(16), flags & ~4u);
                        if (!request.HasNativeDiagnostics)
                            Code(result, "NATIVE_DIAGNOSTICS_UNAVAILABLE");
                        else
                        {
                            var diagnostic = request.Diagnostics;
                            // Retaining the value-type error precedes allocating
                            // a replacement completion record. If that allocation
                            // failed, its older snapshot must not erase the error.
                            BinaryPrimitives.WriteInt32LittleEndian(result.Slice(12), diagnostic.Effective);
                            BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(16), (flags & ~4u) | 8u);
                            BinaryPrimitives.WriteInt32LittleEndian(result.Slice(ResultSize), diagnostic.Original);
                            BinaryPrimitives.WriteInt32LittleEndian(result.Slice(ResultSize + 4), diagnostic.FinalError);
                            BinaryPrimitives.WriteInt32LittleEndian(result.Slice(ResultSize + 8), diagnostic.CleanupError);
                            BinaryPrimitives.WriteInt32LittleEndian(result.Slice(ResultSize + 12), diagnostic.StorageConfirmed ? 1 : 0);
                            rc = Ok; // Retrieval only; never new native/publication success.
                        }
                    }
                }
            }
        }
        catch (OutOfMemoryException) { rc = NoMemory; Code(result, "CLIENT_ALLOCATION_FAILED"); }
        catch (Exception) { rc = Error; Code(result, "NATIVE_DIAGNOSTICS_UNAVAILABLE"); }
        BinaryPrimitives.WriteInt32LittleEndian(result.Slice(8), rc);
        for (int i = 0; i < result.Length; i++) Marshal.WriteByte(output, i, result[i]);
        return rc;
    }

    private static void Code(Span<byte> result, string code)
    {
        result.Slice(56, 80).Clear();
        int n = Math.Min(code.Length, 79);
        for (int i = 0; i < n; i++)
            result[56 + i] = code[i] is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_' ? (byte)code[i] : (byte)'_';
    }
    private static long Handle()
    {
        // Called under the shared short index lock. Handles are never reused.
        if (nextHandle == long.MaxValue) throw new LedgerException("RESOURCE_LIMIT", 5, "Native handle space exhausted.");
        return ++nextHandle;
    }
    private static void RequireNoPayload(byte[] bytes)
    {
        Errors.Require(bytes.Length == Header, "NATIVE_CALL_INVALID", 2, "Unexpected native call payload.");
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static int Run(byte[] bytes, byte[] result)
    {
        var operation = (Operation)BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8));
        long connectionId = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(12));
        long requestId = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(20));
        Errors.Require(Enum.IsDefined(operation), "NATIVE_CALL_INVALID", 2, "Unknown native operation.");
        BinaryPrimitives.WriteInt64LittleEndian(result.AsSpan(20), connectionId);
        BinaryPrimitives.WriteInt64LittleEndian(result.AsSpan(28), requestId);
        if (operation == Operation.Open)
        {
            Errors.Require(connectionId == 0 && requestId == 0, "NATIVE_CALL_INVALID", 2, "Open has no existing handle.");
            return Open(bytes, result);
        }
        if (operation == Operation.Close)
        {
            RequireNoPayload(bytes);
            Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2, "Close names only its connection.");
            return Close(connectionId, result);
        }
        Connection connection;
        lock (gate)
        {
            if (!connections.TryGetValue(connectionId, out connection!) || connection.Closing)
                throw new LedgerException("CLIENT_CONNECTION_CLOSED", 4, "Native connection is unavailable.");
            Errors.Require(!connection.Active, "CLIENT_CONNECTION_BUSY", 5, "Native connection has an active call.");
            connection.Active = true;
        }
        try
        {
            // Submit/Resume may require one acknowledged exchange per frozen
            // event. Their bounded, progress-checked loop and each transport
            // exchange already impose limits. A second 30-second budget for
            // the entire batch would interrupt healthy publication mid-batch.
            // Keep connection-close cancellation and all per-exchange deadlines.
            using var deadline = new OperationDeadline(connection.Stop.Token,
                operation is Operation.Submit or Operation.Resume ? null : 30000, independentInput: true);
            using var deadlineScope = deadline.Enter();
            if (operation is Operation.AcquireProjectionRead or Operation.ReleaseProjectionRead or Operation.AcquirePinnedProjectionRead or Operation.ProbeUnpinnedProjection)
            {
                Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2, "A projection lease is independent of mutation custody.");
                return ProjectionRead(connection, bytes.AsSpan(Header), result, operation, deadline.Token);
            }
            if (operation is Operation.Capture or Operation.Recover)
            {
                Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2, "Capture/recover requires an original GUID, not another handle.");
                return Capture(connection, connectionId, bytes, result, operation == Operation.Recover);
            }
            if (operation == Operation.AllocateIdentities)
            {
                Errors.Require(requestId == 0 && bytes.Length == Header + 4, "NATIVE_CALL_INVALID", 2,
                    "Identity allocation names only its connection.");
                int count = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(Header));
                Errors.Require(count is > 0 and <= 2 + 2 * FrozenIntent.MaxEvents && result.Length == ResultSize + count * 16,
                    "NATIVE_CALL_INVALID", 2, "Invalid identity allocation framing.");
                // Local UUID allocation is not reservation, custody, authority or
                // publication. The exact owned batch must be frozen before send.
                for (int i = 0; i < count; i++)
                    Guid.NewGuid().TryWriteBytes(result.AsSpan(ResultSize + 16 * i, 16), true, out _);
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(52), count);
                Code(result, "IDENTITIES_ALLOCATED");
                return Ok;
            }
            if (operation == Operation.OriginalIdentity)
            {
                RequireNoPayload(bytes);
                Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2,
                    "Original identity names only its connection.");
                connection.Client.CaptureOriginalIdentity().CopyTo(result, ResultSize);
                Code(result, "ORIGINAL_IDENTITY_BOUND");
                return Ok;
            }
            if (operation == Operation.ReadBarrier)
            {
                RequireNoPayload(bytes);
                Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2,
                    "Read admission names its connection, never a mutation request.");
                var observed = connection.Client.ReadBarrier(Guid.NewGuid(), deadline.Token).GetAwaiter().GetResult();
                if (!observed.Retrieved || observed.PossibleSubmission || observed.ReadBarrier is null)
                {
                    Code(result, observed.Code);
                    return observed.Code == "CALL_INTERRUPTED" ? Interrupt : Error;
                }
                // Receipt retrieval is not admission. No ready token is defined
                // until Step 3 can supply qualified view/progress and invalidation
                // ownership through native evaluation and retained-effects capture.
                Code(result, observed.ReadBarrier.Code);
                return Busy;
            }
            if (operation == Operation.Reconnect)
            {
                RequireNoPayload(bytes);
                Errors.Require(requestId == 0, "NATIVE_CALL_INVALID", 2, "Reconnect names only its connection.");
                Errors.Require(connection.ProjectionReads.Count == 0, "PROJECTION_LEASE_UNRESOLVED", 4,
                    "Release the original projection leases before replacing the transport.");
                connection.Projection.Dispose();
                connection.Client.Reconnect();
                // Bind the refreshed transport through a normal per-call proof;
                // it does not change request epochs or service lifecycle fences.
#if UDDL_WAL_TARGET_READER
                var identity = connection.Client.SubscribeIdentity(Guid.NewGuid(), deadline.Token).GetAwaiter().GetResult();
#else
                var identity = connection.Client.Identity(Guid.NewGuid(), deadline.Token).GetAwaiter().GetResult();
#endif
                Code(result, identity.Code);
                return identity.Retrieved && identity.Registration is not null ? Ok : CantOpen;
            }
            if (operation == Operation.RetainNativeError)
                Errors.Require(bytes.Length == Header + 8, "NATIVE_CALL_INVALID", 2,
                    "Native error requires category and SQLite result.");
            else RequireNoPayload(bytes);
            if (!connection.Requests.TryGetValue(requestId, out var request))
                throw new LedgerException("CLIENT_REQUEST_UNKNOWN", 4, "The native request handle is unknown.");
            if (operation == Operation.CloseRequest)
            {
                request.Request.TryWriteBytes(result.AsSpan(36, 16), true, out _);
                connection.Requests.Remove(requestId);
                request.Dispose();
                Code(result, "HANDLE_CLOSED_EVIDENCE_RETAINED");
                return Ok;
            }
            request.Request.TryWriteBytes(result.AsSpan(36, 16), true, out _);
            // Seed error output before the operation: allocation/transport
            // failure cannot replace a known native error with default success.
            Completion(result, request.Snapshot);
            uint previousFlags = BinaryPrimitives.ReadUInt32LittleEndian(result.AsSpan(16));
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(16), previousFlags & ~4u);
            if (operation is Operation.RetainNativeError or Operation.NativeDiagnostics)
            {
                if (!request.HasNativeDiagnostics)
                {
                    Code(result, "NATIVE_DIAGNOSTICS_UNAVAILABLE");
                    return Error; // No successful zero-filled diagnostic trailer.
                }
                if (operation == Operation.RetainNativeError)
                {
                    int category = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(Header));
                    int native = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(Header + 4));
                    Errors.Require(category is 1 or 2, "NATIVE_CALL_INVALID", 2, "Unknown native diagnostic category.");
                    Completion(result, request.PreserveNativeError(native, category == 2));
                }
                var diagnostic = request.Diagnostics;
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(ResultSize), diagnostic.Original);
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(ResultSize + 4), diagnostic.FinalError);
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(ResultSize + 8), diagnostic.CleanupError);
                BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(ResultSize + 12), diagnostic.StorageConfirmed ? 1 : 0);
                uint diagnosticFlags = BinaryPrimitives.ReadUInt32LittleEndian(result.AsSpan(16));
                BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(16), diagnosticFlags & ~4u);
                // Retrieval/persistence success is never SQL or publication success.
                return operation == Operation.NativeDiagnostics || diagnostic.StorageConfirmed ? Ok : Error;
            }
            var completion = operation switch
            {
                Operation.Submit => request.Submit(deadline.Token).GetAwaiter().GetResult(),
                Operation.Cancel => request.Cancel(deadline.Token).GetAwaiter().GetResult(),
                Operation.Lookup => request.Lookup(deadline.Token).GetAwaiter().GetResult(),
                Operation.Resume => request.Resume(deadline.Token).GetAwaiter().GetResult(),
                Operation.Snapshot => request.Snapshot,
                _ => throw new LedgerException("NATIVE_CALL_INVALID", 2, "Invalid request operation.")
            };
            Completion(result, completion);
            if (operation == Operation.Snapshot)
            {
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(result.AsSpan(16));
                BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(16), flags & ~4u);
                return Ok;
            }
            if (operation is Operation.Lookup or Operation.Cancel) return completion.Retrieved ? Ok : Error;
            // Retained-only recovery can continue service custody, but cannot
            // establish original native completion or full client-F correspondence.
            if (!completion.NativeResultKnown || !completion.ExactFrozenContent) return Error;
            // Native errors remain primary even if their surviving effects were
            // published. A service receipt alone never becomes SQLITE_DONE.
            if (completion.NativeResult is not (0 or 101)) return completion.NativeResult;
            return completion.Retrieved && completion.PublicationComplete ? Ok : Error;
        }
        finally
        {
            bool release;
            lock (gate)
            {
                connection.Active = false;
                release = connection.Closing && !connection.CloseNotifying;
                if (release) connections.Remove(connectionId);
            }
            if (release) connection.Dispose();
        }
    }

    internal static (Guid Lease, Guid? Generation) DecodeProjectionLease(ReadOnlySpan<byte> payload, bool release)
    {
        Errors.Require(payload.Length == ProjectionLeasePayloadSize, "NATIVE_CALL_INVALID", 2,
            "Projection lease framing differs.");
        var lease = new Guid(payload[..16], true);
        var generation = new Guid(payload[16..], true);
        Errors.Require(!release || lease != Guid.Empty && generation != Guid.Empty,
            "NATIVE_CALL_INVALID", 2, "Projection lease or original generation is missing.");
        return (lease, generation == Guid.Empty ? null : generation);
    }

    private static int ProjectionRead(Connection connection, ReadOnlySpan<byte> payload, byte[] result,
        Operation operation, CancellationToken stop)
    {
        bool release = operation == Operation.ReleaseProjectionRead;
        bool diagnostic = operation == Operation.ProbeUnpinnedProjection;
        int position = operation switch
        {
            Operation.AcquirePinnedProjectionRead => MutationCallBinding.FenceFirstOpen,
            Operation.ProbeUnpinnedProjection => MutationCallBinding.UnpinnedOpenDiagnostic,
            _ => -1
        };
        var (lease, generation) = DecodeProjectionLease(payload, release);
        Errors.Require(position == -1 || generation is null, "NATIVE_CALL_INVALID", 2,
            "This operation requires a fresh projection open.");
        if (!release && lease == Guid.Empty) lease = Guid.NewGuid();
        if (release)
            Errors.Require(connection.ProjectionReads.TryGetValue(lease, out var acquired) && acquired == generation,
                "PROJECTION_LEASE_MISMATCH", 4, "No exact acquired native lease is available for release.");
        else if (!diagnostic)
        {
            Errors.Require(connection.ProjectionReads.Count < MaxRequests, "RESOURCE_LIMIT", 5,
                "Native projection lease capacity exhausted.");
            Errors.Require(connection.ProjectionReads.TryAdd(lease, null), "PROJECTION_LEASE_UNRESOLVED", 4,
                "The original lease attempt must not be repeated.");
        }
        MutationRoutedProjectionRead observed;
        if (release)
        {
            // C has already released the physical pin or retained the parent
            // operation's pin. Only the connection-local token remains.
            observed = new(connection.Client.DiagnosticTarget, lease, generation!.Value, true, null);
        }
        else if (operation == Operation.AcquireProjectionRead)
        {
            try
            {
                // Only a previously granted lease can pin a snapshot.
                // The provisional entry for this call still contains null.
                if (generation is null ||
                    connection.Client.LocalRead(connection.Projection, lease, generation.Value, stop,
                        snapshotPinned: connection.ProjectionReads.ContainsValue(generation)) is not { } local)
                {
                    return UnavailableProjection(connection.Projection, result);
                }
                observed = local;
            }
            finally
            {
                if (connection.ProjectionReads[lease] is null) connection.ProjectionReads.Remove(lease);
            }
        }
        else
        {
            var reply = diagnostic
                ? connection.Client.ProjectionRead(lease, generation, false, position, stop).GetAwaiter().GetResult()
                : connection.Client.OpenProjection(connection.Projection, lease, stop).GetAwaiter().GetResult();
            if (!reply.Retrieved || reply.ProjectionRead is null)
            {
                if (!diagnostic) connection.ProjectionReads.Remove(lease);
                int rc = ProjectionRefusal(reply.Code, generation.HasValue, reply.PossibleSubmission, reply.ReplayNativeExtendedCode);
                // Management API §12.1.4 names the public OPEN error separately from the service context reason.
                Code(result, reply.PossibleSubmission ? "PROJECTION_LEASE_UNRESOLVED" :
                    rc == CantOpen && reply.Code == "PROJECTOR_CONTEXT_UNAVAILABLE" ? "PROJECTOR_UNAVAILABLE" : reply.Code);
                return rc;
            }
            observed = reply.ProjectionRead;
        }
        Errors.Require(!diagnostic, "SERVICE_RESPONSE_INVALID", 4, "An unpinned diagnostic cannot acquire a reader lease.");
#if UDDL_WIN_REGISTERED_WAL
        if (!release)
            StrictJson.Hex(observed.WalObjects ?? "", 60, "SERVICE_RESPONSE_INVALID")
                .CopyTo(result, ResultSize + ProjectionLeasePayloadSize + 64);
#endif
        if (release) connection.ProjectionReads.Remove(lease);
        else connection.ProjectionReads[lease] = observed.Generation;
        lease.TryWriteBytes(result.AsSpan(ResultSize, 16), true, out _);
        observed.Generation.TryWriteBytes(result.AsSpan(ResultSize + 16, 16), true, out _);
        if (observed.ImageHash is { } hash) Convert.FromHexString(hash).CopyTo(result, ResultSize + ProjectionLeasePayloadSize);
#if UDDL_WAL_TARGET_READER
        Code(result, release ? "PROJECTION_LEASE_RELEASED" : "WAL_SNAPSHOT_ACQUIRED");
#else
        Code(result, release ? "PROJECTION_LEASE_RELEASED" : "PROJECTION_LEASE_ACQUIRED");
#endif
        return Ok;
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal static int UnavailableProjection(ProjectionSession session, Span<byte> result)
    {
        Code(result, session.Retired ? "REPLAY_REOPEN_REQUIRED" : "READ_BARRIER_UNAVAILABLE");
        return session.Retired ? Abort : Busy;
    }

    internal static int ProjectionRefusal(string code, bool existingGeneration, bool uncertain, int? nativeExtended = null)
    {
        if (code == "CALL_INTERRUPTED") return Interrupt;
        if (uncertain) return Busy;
        return code switch
        {
            "REPLAY_REOPEN_REQUIRED" => existingGeneration ? Abort : Busy,
            "REPLAY_FAILED" => existingGeneration ? Abort : nativeExtended ?? Error,
            "PROJECTOR_CONTEXT_UNAVAILABLE" or "PROJECTOR_NOT_INSTALLED" or "RECOVERY_REQUIRED" or
                "PROJECTION_RECOVERY_REQUIRED" or "REPLAY_RECOVERY_REQUIRED" or "HISTORY_RECONCILIATION_REQUIRED" =>
                existingGeneration ? Abort : CantOpen,
            _ => Busy
        };
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
#if UDDL_WAL_PILOT
    // A private in-process fixture supplies the provisioned endpoint. The normal
    // installed-client setup, local socket routing and every per-call proof remain.
    internal static (MutationDatabaseTarget Target, MutationClientRoute Route)? PilotBinding;
    internal static PilotReceiver? PilotLastReader { get; private set; }
#endif
    private static int Open(byte[] bytes, byte[] result)
    {
        Errors.Require(bytes.Length > Header && bytes.Length - Header <= 128000, "NATIVE_CALL_INVALID", 2,
            "Native database path is empty or exceeds its bound.");
        var path = Binary.Utf8.GetString(bytes, Header, bytes.Length - Header);
        Errors.Require(!path.Contains('\0'), "NATIVE_CALL_INVALID", 2, "Native path contains a terminator.");
        lock (gate)
        {
            Errors.Require(connections.Count + opening < MaxConnections, "RESOURCE_LIMIT", 5, "Native connection bound reached.");
            opening++;
        }
        MutationClientConnection? client = null;
        Connection? opened = null;
        try
        {
            var target = MutationInstalledClient.Target(path);
#if UDDL_WAL_PILOT
            if (PilotBinding is not { } binding || target.DatabasePath != ProjectionStagingWriter.PilotWriter.Target ||
                !MutationCallBinding.SameTarget(target, binding.Target) || binding.Route.Unix is null)
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "No matching pilot endpoint.");
            var route = binding.Route;
            MutationClientSetup.RequireOriginalRoute(target, route);
#else
            var route = MutationInstalledClient.Resolve(target);
#endif
            client = MutationInstalledClient.Open(target, route);
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
#if UDDL_WAL_TARGET_READER
            var reply = client.SubscribeIdentity(Guid.NewGuid(), stop.Token).GetAwaiter().GetResult();
#else
            var reply = client.Identity(Guid.NewGuid(), stop.Token).GetAwaiter().GetResult();
#endif
            if (!reply.Retrieved || reply.Registration is null)
            {
                Code(result, reply.Code);
                return CantOpen;
            }
#if UDDL_WAL_PILOT
            PilotLastReader = client.Feed;
#else
            ProjectionApplicationWorker.EnsureStarted(target, MutationInstalledClient.SpoolRoot(target), route);
#endif
            // Only a successful authenticated identity reply establishes the fork's sink.
            NativeEventLog.Context(target, EventCallCorrelation.Current)?.Check();
            opened = new(client);
            lock (gate)
            {
                Errors.Require(connections.Count < MaxConnections, "RESOURCE_LIMIT", 5, "Native connection bound reached.");
                long id = Handle();
                connections.Add(id, opened);
                BinaryPrimitives.WriteInt64LittleEndian(result.AsSpan(20), id);
            }
            opened = null;
            client = null; // Index owns the connection and its proof key.
            Code(result, "CONNECTION_BOUND");
            return Ok;
        }
        finally
        {
            lock (gate) opening--;
            if (opened is not null) opened.Dispose();
            else client?.Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static int Capture(Connection connection, long connectionId, byte[] bytes, byte[] result, bool recover)
    {
        Errors.Require(connection.Requests.Count < MaxRequests, "RESOURCE_LIMIT", 5, "Native request bound reached.");
        var payload = bytes.AsSpan(Header);
        Errors.Require(payload.Length >= (recover ? 16 : 40), "NATIVE_CALL_INVALID", 2, "Truncated native effect capture.");
        var original = new Guid(payload[..16], true);
        Errors.Require(original != Guid.Empty, "NATIVE_CALL_INVALID", 2, "Missing original request identity.");
        original.TryWriteBytes(result.AsSpan(36, 16), true, out _);
        Errors.Require(!connection.Requests.Values.Any(x => x.Request == original), "CLIENT_REQUEST_BUSY", 5,
            "The original request already has a live native owner.");
        MutationNativeRequest request;
        if (recover)
        {
            Errors.Require(payload.Length == 16, "NATIVE_CALL_INVALID", 2, "Invalid native recovery framing.");
            request = connection.Client.RecoverRequest(original);
        }
        else
        {
            var business = new Guid(payload.Slice(16, 16), true);
            int native = BinaryPrimitives.ReadInt32LittleEndian(payload[32..]);
            int count = BinaryPrimitives.ReadInt32LittleEndian(payload[36..]);
            Errors.Require(count is > 0 and <= FrozenIntent.MaxEvents, "NATIVE_CALL_INVALID", 2, "Invalid event count.");
            var effects = new IntentEvent[count];
            int offset = 40, total = 0;
            for (int i = 0; i < count; i++)
            {
                Errors.Require(payload.Length - offset >= 20, "NATIVE_CALL_INVALID", 2, "Truncated event framing.");
                var id = new Guid(payload.Slice(offset, 16), true);
                int length = BinaryPrimitives.ReadInt32LittleEndian(payload[(offset + 16)..]);
                offset += 20;
                Errors.Require(length is > 0 and <= FrozenIntent.MaxBody && length <= payload.Length - offset &&
                    length <= FrozenIntent.MaxTotal - total, "NATIVE_CALL_INVALID", 2, "Invalid event length.");
                effects[i] = new(id, payload.Slice(offset, length).ToArray());
                offset += length; total += length;
            }
            Errors.Require(offset == payload.Length, "NATIVE_CALL_INVALID", 2, "Trailing native effect bytes.");
            // No authority is granted by this capture. The real service validates
            // exact frozen content and canonical authority before publication.
            request = connection.Client.CaptureRequest(original, business, effects, native);
        }
        try
        {
            long id;
            lock (gate) id = Handle();
            connection.Requests.Add(id, request);
            BinaryPrimitives.WriteInt64LittleEndian(result.AsSpan(28), id);
            Completion(result, request.Snapshot);
            return Ok;
        }
        catch { request.Dispose(); throw; } // Preserve staged files on failed delivery.
    }

    internal static void Completion(Span<byte> result, MutationClientCompletion completion)
    {
        BinaryPrimitives.WriteInt32LittleEndian(result.Slice(12), completion.NativeResult);
        uint flags = (completion.NativeResultKnown ? 8u : 0u) | (completion.PossibleSubmission ? 1u : 0u);
        // Existing native custody/local-settlement flags require exact client F.
        // Retained-only observations remain available as a correlated diagnostic,
        // never a fresh native completion/settlement grant. The C adapter preserves
        // any independently known historical facts without upgrading freshness.
        if (completion.ExactFrozenContent)
            flags |= (completion.PublicationComplete ? 2u : 0u) | (completion.Retrieved ? 4u : 0u) |
                (completion.PreparationConfirmed ? 16u : 0u) | (completion.AcceptanceConfirmed ? 32u : 0u) |
                (completion.CancellationObserved ? 64u : 0u) | (completion.CancellationConfirmed ? 128u : 0u) |
                (completion.ExecutionAbandoned ? 256u : 0u) | (completion.AbandonmentConfirmed ? 512u : 0u) |
                (MutationClientEvidence.IsObsoleteTerminal(completion.Observation) ? 1024u : 0u);
        // Historical P/A comes from independently committed checkpoint evidence,
        // never from merely matching observed head bytes or transport success.
        BinaryPrimitives.WriteUInt32LittleEndian(result.Slice(16), flags);
        completion.Request.TryWriteBytes(result.Slice(36, 16), true, out _);
        BinaryPrimitives.WriteInt32LittleEndian(result.Slice(52), (int)completion.Next);
        Code(result, completion.Code);
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private static int Close(long id, byte[] result)
    {
        Connection connection;
        bool release;
        lock (gate)
        {
            if (!connections.TryGetValue(id, out connection!))
                throw new LedgerException("CLIENT_CONNECTION_CLOSED", 4, "Native connection is already closed.");
            if (connection.Closing) { Code(result, "CLOSE_PENDING"); return Ok; }
            connection.Closing = true;
            connection.CloseNotifying = true;
        }
        // Keep the entry alive until notification is finished: an active call
        // may finish concurrently, but cannot dispose this cancellation source.
        // Never run cancellation callbacks while holding the shared index.
        try { connection.Stop.Cancel(); }
        finally
        {
            try { connection.Client.Dispose(); }
            finally
            {
                lock (gate)
                {
                    connection.CloseNotifying = false;
                    release = !connection.Active;
                    if (release) connections.Remove(id);
                }
                if (release) connection.Dispose();
            }
        }
        Code(result, release ? "CONNECTION_CLOSED" : "CLOSE_PENDING");
        return Ok;
    }
}
