using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace UserDimensions.Ledger;

// Private hostfxr ABI for the shipped native SQLite adapter, not a public SQL or
// ledger-signing API. Every operational call uses the normal authenticated pipe.
// Buffers are caller-owned and bounded. No managed exception may cross the ABI.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
public static class MutationNativeBridge
{
    private const int Header = 32, ResultSize = 136, MaximumInput = FrozenIntent.MaxTotal + 8192;
    private const int Ok = 0, Error = 1, Busy = 5, NoMemory = 7, Interrupt = 9, CantOpen = 14, Misuse = 21;
    private const int MaxConnections = 64, MaxRequests = 64;
    private static readonly object gate = new();
    private static readonly Dictionary<long, Connection> connections = new();
    private static long nextHandle;
    private static int opening;

    private enum Operation { Open = 1, Capture, Submit, Lookup, Resume, Reconnect, CloseRequest, Recover, Snapshot, Close, OriginalIdentity, AllocateIdentities, RetainNativeError, NativeDiagnostics, Cancel, ReadBarrier, ProjectionPreflight }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    private sealed class Connection(MutationClientConnection client)
    {
        internal readonly MutationClientConnection Client = client;
        internal readonly Dictionary<long, MutationNativeRequest> Requests = new();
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
    // A successful Lookup/Snapshot is NOT SQL COMMIT success. Submit/Resume
    // success additionally requires all exact frozen events durably published
    // and successful native evaluation. Actual autocommit remains SQLite-owned.
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    public static int Invoke(IntPtr input, int inputLength, IntPtr output, int outputCapacity)
    {
        if (input == IntPtr.Zero || output == IntPtr.Zero || inputLength < Header ||
            inputLength > MaximumInput || outputCapacity < ResultSize) return Misuse;
        if (inputLength == Header && outputCapacity >= ResultSize + 16 &&
            Marshal.ReadInt32(input, 8) == (int)Operation.NativeDiagnostics)
            return ReadDiagnostics(input, output);
        byte[]? result = null;
        int rc = Error;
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
            if (OperatingSystem.IsLinux() && BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8)) == (int)Operation.ProjectionPreflight)
            {
                Errors.Require(
                    BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(12)) == 0 &&
                    BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(20)) == 0 &&
                    bytes.Length > Header && bytes.Length - Header <= 128000, "NATIVE_CALL_INVALID", 2,
                    "Linux preflight requires an original database open.");
                var path = Binary.Utf8.GetString(bytes, Header, bytes.Length - Header);
                Errors.Require(!path.Contains('\0'), "NATIVE_CALL_INVALID", 2, "Native path contains a terminator.");
                var endpoint = LinuxMutationEndpoint.Installed();
                var target = MutationOriginalIdentity.Target(path);
                using var original = MutationOriginalIdentity.ReadOriginal(target);
                var reply = endpoint.Identity(target, new(original, target), Guid.NewGuid(), CancellationToken.None)
                    .GetAwaiter().GetResult();
                Code(result, reply.Retrieved ? "PROJECTION_UNAVAILABLE" : reply.Code);
                rc = CantOpen;
            }
            else if (MutationClientPlatform.Supported) rc = Run(bytes, result);
            else throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Unsupported native adapter platform.");
        }
        catch (OutOfMemoryException) { rc = NoMemory; if (result is not null) Code(result, "CLIENT_ALLOCATION_FAILED"); }
        catch (Exception e)
        {
            rc = e is LedgerException le && le.Code is "CLIENT_CONNECTION_BUSY" or "CLIENT_REQUEST_BUSY" ? Busy : Error;
            if (result is not null) Code(result, e is LedgerException failure ? failure.Code : "NATIVE_ADAPTER_FAILURE");
        }
        if (result is not null)
        {
            BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(8), rc);
            Marshal.Copy(result, 0, output, result.Length);
        }
        return rc;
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
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(connection.Stop.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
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
                connection.Client.Reconnect();
                // Bind the refreshed transport through a normal per-call proof;
                // it does not change request epochs or service lifecycle fences.
                var identity = connection.Client.Identity(Guid.NewGuid(), deadline.Token).GetAwaiter().GetResult();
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

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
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
            client = MutationInstalledClient.Open(path);
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var reply = client.Identity(Guid.NewGuid(), stop.Token).GetAwaiter().GetResult();
            if (!reply.Retrieved || reply.Registration is null)
            {
                Code(result, reply.Code);
                return CantOpen;
            }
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

    private static void Completion(Span<byte> result, MutationClientCompletion completion)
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
                (completion.ExecutionAbandoned ? 256u : 0u) | (completion.AbandonmentConfirmed ? 512u : 0u);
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
