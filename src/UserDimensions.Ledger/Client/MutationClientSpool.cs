using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Buffers.Binary;

namespace UserDimensions.Ledger;

// Client-side exact correlation, not service custody or publication evidence.
// The root is explicitly provisioned by its owning local identity, outside the
// official database/support tree. Missing state is never silently recreated.
// A one-use live preparation permits the first transmission; restart never
// upgrades observed files into that capability.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed partial class MutationClientSpool
{
    private readonly string root;
    private readonly MutationDatabaseTarget target;
    private readonly InstanceManifest original;
    private readonly DurableFiles files;
    private readonly MutationClientRoute? route;
    private const int MaxSlots = 1024;

    internal MutationClientSpool(string root, MutationDatabaseTarget target, DurableFiles files,
        MutationClientRoute? route = null)
    {
        this.root = Paths.Absolute(root);
        this.target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        original = new(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash));
        this.files = files ?? throw new ArgumentNullException(nameof(files));
        this.route = route;
        RequireSeparateRoot(this.root, this.target);
        ValidateRoot();
    }

    // Explicit initialization of a pre-created protected, empty client root.
    // Never initializes an existing spool on open or repairs an incomplete one.
    internal static void ProvisionEmpty(string root, MutationDatabaseTarget target, DurableFiles files,
        MutationClientRoute? route = null)
    {
        root = Paths.Absolute(root);
        target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        RequireSeparateRoot(root, target);
        MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
        Errors.Require(!Directory.EnumerateFileSystemEntries(root).Any(), "OUTPUT_EXISTS", 4,
            "Client initialization requires an explicitly supplied empty private root.");
        // No-overwrite publication is the initialization claim. Concurrent or
        // interrupted initialization is preserved and cannot silently become open.
        files.Publish(Path.Combine(root, "provision"), RouteBinding(target, route));
        foreach (var name in new[] { "intents", "owners", "transmissions" })
            files.Directory(Path.Combine(root, name));
        files.Publish(Path.Combine(root, "owners", "index.lock"), []);
        files.Publish(Path.Combine(root, "binding"), RouteBinding(target, route));
        _ = new MutationClientSpool(root, target, files, route);
    }

    private static void RequireSeparateRoot(string root, MutationDatabaseTarget target)
    {
        foreach (var other in new[] { target.InstanceRoot, target.DatabasePath })
            Errors.Require(!root.Equals(other, Paths.Comparison) &&
                !root.StartsWith(other + Path.DirectorySeparatorChar, Paths.Comparison) &&
                !other.StartsWith(root + Path.DirectorySeparatorChar, Paths.Comparison),
                "INVALID_ARGUMENT", 2, "Client recovery storage must be separate from the database and support tree.");
    }

    private byte[] Binding() => RouteBinding(target, route);
    private static byte[] RouteBinding(MutationDatabaseTarget target, MutationClientRoute? route)
    {
        if (OperatingSystem.IsWindows()) return Binding(target, route?.Disposable);
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var unix = route?.Unix ?? throw new LedgerException("CLIENT_CORRELATION_INVALID", 4, "Linux client route is missing.");
        using var bytes = new MemoryStream();
        using var writer = new BinaryWriter(bytes, Binary.Utf8, true);
        writer.Write("UDDL-CLIENT-SPOOL-v3"u8);
        MutationCallBinding.WriteTarget(writer, target);
        writer.Write(unix.ServiceUid);
        writer.Write(unix.SocketPath);
        return bytes.ToArray();
    }

    [SupportedOSPlatform("windows")]
    internal static byte[] Binding(MutationDatabaseTarget target, MutationDisposableHost? disposable)
    {
        using var bytes = new MemoryStream();
        using var w = new BinaryWriter(bytes, Binary.Utf8, true);
        w.Write(disposable is null ? "UDDL-CLIENT-SPOOL-v1"u8 : "UDDL-CLIENT-SPOOL-v2"u8);
        MutationCallBinding.WriteTarget(w, target);
        if (disposable is not null)
        {
            w.Write(Binary.GuidBytes(disposable.Id));
            w.Write(disposable.PipeName);
            w.Write(disposable.Principal);
            w.Write(disposable.Root);
        }
        return bytes.ToArray();
    }

    private void ValidateRoot()
    {
        MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
        var binding = Path.Combine(root, "binding");
        MutationServiceStorage.ValidatePrivateFile(binding);
        Errors.Require(Paths.ReadBounded(binding, 256 * 1024).AsSpan().SequenceEqual(Binding()),
            "CLIENT_CORRELATION_INVALID", 4, "Client spool belongs to another original host or target.");
        foreach (var name in new[] { "intents", "owners", "transmissions" })
            MutationServiceStorage.ValidatePrivateRoot(Path.Combine(root, name));
    }

    internal Lease Freeze(FrozenIntent intent)
    {
        intent = FrozenIntent.Restore(intent.ManifestCopy(), intent.PayloadCopy(), original);
        ValidateRoot();
        var owner = Acquire(intent.Request, out bool allocated);
        try
        {
            // First-submit knowledge requires both this live reference allocation
            // and this exact completed Stage. An existing original reference with
            // missing F cannot be restaged as new work after recovery or restart.
            var store = new FrozenIntentStore(Path.Combine(root, "intents"), files);
            if (allocated)
            {
                var prior = Path.Combine(root, "transmissions", intent.Request.ToString("N"));
                Paths.Safe(prior);
                try
                {
                    _ = File.GetAttributes(prior);
                    throw new LedgerException("CLIENT_RECONCILIATION_REQUIRED", 4,
                        "Prior transmission or diagnostic storage cannot become a fresh request.");
                }
                catch (FileNotFoundException) { } // Other absence/access failures remain unknown.
            }
            var readiness = allocated ? store.Stage(intent) : store.Observe(intent);
            bool fresh = allocated && readiness == FrozenReadiness.WriteCompleted;
            Errors.Require(fresh || readiness == FrozenReadiness.ObservedExact,
                "CLIENT_FREEZE_FAILED", 6, "Exact payload/correlation is not ready; reconcile the original request.");
            return new(this, owner, intent, fresh);
        }
        catch { owner.Dispose(); throw; }
    }

    internal Lease Open(Guid request)
    {
        ValidateRoot();
        var owner = Acquire(request, out _, allowAllocation: route?.Disposable is null);
        try
        {
            var slot = Path.Combine(root, "intents", request.ToString("N"));
            MutationServiceStorage.ValidatePrivateRoot(slot);
            var manifest = Paths.ReadBounded(Path.Combine(slot, "manifest"), FrozenIntent.MaxManifestBytes);
            var payload = Paths.ReadBounded(Path.Combine(slot, "payload"), FrozenIntent.MaxTotal);
            var intent = FrozenIntent.Restore(manifest, payload, original);
            Errors.Require(intent.Request == request &&
                new FrozenIntentStore(Path.Combine(root, "intents"), files).Observe(intent) == FrozenReadiness.ObservedExact,
                "CLIENT_CORRELATION_INVALID", 4, "Exact client intent is missing or incomplete; preserve original request identity.");
            return new(this, owner, intent, false);
        }
        catch { owner.Dispose(); throw; }
    }

    // Retain an exact original reference even when its local payload is missing.
    // This owns only correlation in the already provisioned target-bound spool;
    // it grants no first submission or permission to repair missing client F.
    internal IDisposable Reference(Guid request)
    {
        ValidateRoot();
        return Acquire(request, out _, allowAllocation: route?.Disposable is null);
    }

    internal void RequireKnownRequest(Guid request)
    {
        using var index = AcquireIndex(FileAccess.Read);
        Errors.Require(ReadOwnerIndex().Contains(request), "CLIENT_CORRELATION_INVALID", 4,
            "The original request has no retained association with this host.");
    }

    // Discovery enumerates stable references, including a reference whose F was
    // never completed or is now missing. It establishes no custody, no-submit or
    // terminal fact. Unexplained artifacts fail the whole observation, not zero.
    internal IReadOnlyList<Guid> Discover()
    {
        ValidateRoot();
        using var index = AcquireIndex();
        var ids = ReadOwnerIndex();
        foreach (var directory in new[] { "intents", "transmissions" })
        {
            int count = 0;
            foreach (var path in Directory.EnumerateFileSystemEntries(Path.Combine(root, directory)))
            {
                var name = Path.GetFileName(path);
                bool valid = Guid.TryParseExact(name, "N", out var id);
                Errors.Require(++count <= MaxSlots && valid && id != Guid.Empty &&
                    name == id.ToString("N") && ids.Contains(id) && Directory.Exists(path),
                    "CLIENT_CORRELATION_INVALID", 4,
                    "Client discovery contains incomplete or unowned request evidence.");
                MutationServiceStorage.ValidatePrivateRoot(path);
            }
        }
        return Array.AsReadOnly(ids.Order().ToArray());
    }

    // Short index ownership coordinates bounded reference allocation/recovery.
    // No service traffic, payload reading or transaction-lifetime work occurs
    // under it. Request-owner acquisition is nonblocking before index release.
    private FileStream AcquireIndex(FileAccess access = FileAccess.ReadWrite)
    {
        var path = Path.Combine(root, "owners", "index.lock");
        MutationServiceStorage.ValidatePrivateFile(path);
        return new FileStream(path, FileMode.Open, access, FileShare.None);
    }

    private byte[] ReferenceRecord(Guid request)
    {
        var bytes = new byte[56];
        (route?.Unix is not null ? "UDDLCOR3"u8 : route?.Disposable is null ? "UDDLCOR1"u8 : "UDDLCOR2"u8).CopyTo(bytes);
        Binary.GuidBytes(request).CopyTo(bytes, 8);
        var digest = route?.Unix is null && route?.Disposable is null
            ? StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32)
            : SHA256.HashData(Binding());
        digest.CopyTo(bytes, 24);
        return bytes;
    }

    private Guid ReadReference(string path)
    {
        MutationServiceStorage.ValidatePrivateFile(path);
        // Owners open with write access and share read only. A second owner is
        // excluded, but bounded index observation can read immutable references.
        // Sharing write here acknowledges that existing owner's access; this
        // reader itself has no write/delete capability.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        Errors.Require(stream.Length == 56, "CLIENT_CORRELATION_INVALID", 4,
            "Client reference is incomplete or has an unsupported format.");
        var bytes = new byte[56];
        stream.ReadExactly(bytes);
        var request = new Guid(bytes.AsSpan(8, 16), bigEndian: true);
        Errors.Require(request != Guid.Empty && bytes.AsSpan().SequenceEqual(ReferenceRecord(request)) &&
            stream.ReadByte() == -1, "CLIENT_CORRELATION_INVALID", 4,
            "Client reference does not bind this original request and target.");
        return request;
    }

    private HashSet<Guid> ReadOwnerIndex(bool reconcile = false)
    {
        var ids = new HashSet<Guid>();
        var pending = new List<(string Source, Guid Request, bool Temporary)>();
        foreach (var entry in Directory.EnumerateFileSystemEntries(Path.Combine(root, "owners")))
        {
            var name = Path.GetFileName(entry);
            if (name == "index.lock") continue;
            Errors.Require(ids.Count < MaxSlots, "CLIENT_CORRELATION_INVALID", 4,
                "Client owner index exceeds its bound.");
            var id = ReadReference(entry);
            bool temporary = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                name.EndsWith(".tmp", StringComparison.Ordinal) &&
                Guid.TryParseExact(name.Substring(6, 32), "N", out var temporaryId) &&
                temporaryId != Guid.Empty && name.Substring(6, 32) == temporaryId.ToString("N");
            string canonical = id.ToString("N");
            Errors.Require((name == canonical || name == ".confirm-" + canonical || temporary) &&
                ids.Add(id), "CLIENT_CORRELATION_INVALID", 4,
                "Client owner index has conflicting, unbound or duplicate reference evidence.");
            if (name != canonical) pending.Add((entry, id, temporary));
        }
        // Validate the entire bounded inventory first. A complete temporary
        // identifies its original request; torn or conflicting bytes never do.
        // Discovery may report that reference but is not a repair operation.
        if (reconcile)
        {
            foreach (var record in pending)
            {
                string path = Path.Combine(root, "owners", record.Request.ToString("N"));
                var bytes = ReferenceRecord(record.Request);
                if (record.Temporary)
                {
                    files.Confirm(record.Source, bytes);
                    files.Move(record.Source, path);
                }
                files.ConfirmNamespace(path, bytes);
                Errors.Require(ReadReference(path) == record.Request,
                    "CLIENT_CORRELATION_INVALID", 4, "Recovered original reference differs.");
            }
        }
        return ids;
    }

    private FileStream Acquire(Guid request, out bool allocated, bool allowAllocation = true)
    {
        allocated = false;
        Errors.Require(request != Guid.Empty, "INVALID_ARGUMENT", 2, "Request identity is required.");
        var path = Path.Combine(root, "owners", request.ToString("N"));
        Paths.Safe(path);
        // This share-mode lease also coordinates other adapter processes.
        using var index = AcquireIndex();
        var ids = ReadOwnerIndex(reconcile: true);
        if (!ids.Contains(request))
        {
            Errors.Require(allowAllocation, "CLIENT_CORRELATION_INVALID", 4,
                "The original request has no retained association with this host.");
            Errors.Require(ids.Count < MaxSlots, "RESOURCE_LIMIT", 5, "Client correlation capacity exhausted.");
            files.Publish(path, ReferenceRecord(request));
            Errors.Require(ReadReference(path) == request, "CLIENT_CORRELATION_INVALID", 4,
                "New original reference lacks exact readback.");
            allocated = true; // Live successful allocation only; never inferred on reopen.
        }
        // Existing/recovered references never grant another first submission.
        // Read sharing permits index observation; write access plus no write
        // sharing still excludes every cooperating request owner across processes.
        // This share-mode lease may be disposed after an asynchronous transport
        // call on a different managed thread, unlike the ledger mutex.
        return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
    }

    internal sealed class Lease : IDisposable
    {
        private readonly MutationClientSpool spool;
        private readonly FileStream owner;
        private readonly object gate = new();
        private bool fresh, disposed, active;

        internal IDisposable BeginCall()
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5, "This request already owns a transport call.");
                active = true;
                return new CallLease(this);
            }
        }

        private sealed class CallLease(Lease lease) : IDisposable
        {
            private Lease? current = lease;
            public void Dispose()
            {
                var value = Interlocked.Exchange(ref current, null);
                if (value is null) return;
                lock (value.gate)
                {
                    value.active = false;
                    if (value.disposed) value.owner.Dispose();
                }
            }
        }
        internal FrozenIntent Intent { get; }
        internal MutationDatabaseTarget Target => spool.target;
        internal bool MayHaveSubmitted { get; private set; }
        // Live, one-use knowledge only; never reconstructed from marker absence.
        internal bool CanMakeFirstSubmission
        {
            get { lock (gate) return fresh && !disposed && !active; }
        }

        internal Lease(MutationClientSpool spool, FileStream owner, FrozenIntent intent, bool fresh)
        {
            this.spool = spool; this.owner = owner; Intent = intent; this.fresh = fresh;
            // A reopened spool always needs service reconciliation, even if an
            // old backup has lost its local transmission marker.
            MayHaveSubmitted = !fresh;
        }

        private byte[] NativeResultRecord(int native)
        {
            if (native < 0 || (native & 255) == 100) throw new ArgumentException("Terminal native result required.");
            var bytes = new byte[92];
            "UDDLNRC1"u8.CopyTo(bytes);
            Binary.GuidBytes(Intent.Request).CopyTo(bytes, 8);
            StrictJson.Hex(MutationCallBinding.TargetDigest(Target), 32).CopyTo(bytes, 24);
            SHA256.HashData(Intent.ManifestCopy()).CopyTo(bytes, 56);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(88), native);
            return bytes;
        }

        internal void RecordNativeResult(int native)
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(fresh && !active, "CLIENT_RECONCILIATION_REQUIRED", 4,
                    "Native completion evidence must precede the first submission.");
                spool.ValidateRoot();
                var bytes = NativeResultRecord(native);
                var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
                spool.files.Directory(slot);
                MutationServiceStorage.ValidatePrivateRoot(slot);
                Errors.Require(!Directory.EnumerateFileSystemEntries(slot).Any(), "CLIENT_RECONCILIATION_REQUIRED", 4,
                    "Prior completion or send evidence cannot be replaced.");
                var path = Path.Combine(slot, "native");
                spool.files.Publish(path, bytes);
                MutationServiceStorage.ValidatePrivateFile(path);
                Errors.Require(Paths.ReadBounded(path, bytes.Length).AsSpan().SequenceEqual(bytes),
                    "CLIENT_COMPLETION_UNCERTAIN", 6, "Native completion lacks exact readback; no submission is permitted.");
            }
        }

        internal int ReadNativeResult()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            spool.ValidateRoot();
            var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
            return ReadNativeResult(ReadDiagnosticInventory(slot));
        }

        private int ReadNativeResult(IReadOnlyDictionary<string, string> records)
        {
            Errors.Require(records.TryGetValue("native", out var path),
                "CLIENT_DIAGNOSTIC_UNCERTAIN", 6, "Original native completion evidence is unavailable.");
            MutationServiceStorage.ValidatePrivateFile(path!);
            var bytes = Paths.ReadBounded(path!, 92);
            Errors.Require(bytes.Length == 92, "CLIENT_CORRELATION_INVALID", 4, "Native completion evidence is incomplete.");
            int native = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(88));
            Errors.Require(bytes.AsSpan().SequenceEqual(NativeResultRecord(native)),
                "CLIENT_CORRELATION_INVALID", 4, "Native completion evidence belongs to another request.");
            return native;
        }

        // These bounded immutable slots are local diagnostic evidence only.
        // They cannot establish custody, cancellation, freshness or permission
        // to resend. First error in each category wins; F is never rewritten.
        internal int RecordNativeFailure(int error, bool cleanup)
        {
            if (error <= 0 || (error & 255) is 0 or 100 or 101)
                throw new ArgumentException("A native failure code is required.");
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5,
                    "Native diagnostic persistence cannot race a transport call.");
                spool.ValidateRoot();
                var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
                var records = ReadDiagnosticInventory(slot);
                _ = ReadNativeResult(records);
                var kind = cleanup ? "cleanup-error" : "final-error";
                var path = Path.Combine(slot, kind);
                if (records.TryGetValue(kind, out var source))
                {
                    int retained = ReadFailure(source, cleanup);
                    // Retry only this exact first error. A previous write or
                    // namespace-confirmation reply may have been lost.
                    spool.files.ConfirmNamespace(path, FailureRecord(retained, cleanup));
                    return retained;
                }
                var bytes = FailureRecord(error, cleanup);
                spool.files.Publish(path, bytes);
                MutationServiceStorage.ValidatePrivateFile(path);
                Errors.Require(Paths.ReadBounded(path, bytes.Length).AsSpan().SequenceEqual(bytes),
                    "CLIENT_DIAGNOSTIC_UNCERTAIN", 6, "Native error lacks exact readback.");
                return error;
            }
        }

        private byte[] FailureRecord(int error, bool cleanup)
        {
            var bytes = new byte[96];
            "UDDLNRE1"u8.CopyTo(bytes);
            Binary.GuidBytes(Intent.Request).CopyTo(bytes, 8);
            StrictJson.Hex(MutationCallBinding.TargetDigest(Target), 32).CopyTo(bytes, 24);
            SHA256.HashData(Intent.ManifestCopy()).CopyTo(bytes, 56);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(88), cleanup ? 2 : 1);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(92), error);
            return bytes;
        }

        private int ReadFailure(string path, bool cleanup)
        {
            MutationServiceStorage.ValidatePrivateFile(path);
            var bytes = Paths.ReadBounded(path, 96);
            Errors.Require(bytes.Length == 96, "CLIENT_CORRELATION_INVALID", 4,
                "Native diagnostic evidence is incomplete.");
            int error = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(92));
            Errors.Require(error > 0 && (error & 255) is not (0 or 100 or 101) &&
                bytes.AsSpan().SequenceEqual(FailureRecord(error, cleanup)),
                "CLIENT_CORRELATION_INVALID", 4, "Native diagnostic binding or category differs.");
            return error;
        }

        private static Dictionary<string, string> ReadDiagnosticInventory(string slot)
        {
            MutationServiceStorage.ValidatePrivateRoot(slot);
            var records = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var path in Directory.EnumerateFileSystemEntries(slot))
            {
                var name = Path.GetFileName(path);
                if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
                Errors.Require(records.Count < 4 && records.TryAdd(name, path) &&
                    name is "native" or "send" or "final-error" or "cleanup-error",
                    "CLIENT_DIAGNOSTIC_UNCERTAIN", 6,
                    "Unexplained, duplicate or partial diagnostic/transmission artifacts require reconciliation.");
                MutationServiceStorage.ValidatePrivateFile(path);
            }
            // Use the observed path, including an interrupted confirmation name.
            // File.Exists suppresses access/I/O failures. A later failed read of
            // an inventoried error must remain unknown, never become error zero.
            return records;
        }

        internal MutationClientNativeDiagnostics ReadNativeDiagnostics()
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5, "Request transport is active.");
                spool.ValidateRoot();
                var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
                var records = ReadDiagnosticInventory(slot);
                int original = ReadNativeResult(records);
                bool confirmed = records.All(r => Path.GetFileName(r.Value) == r.Key);
                return new(original, records.TryGetValue("final-error", out var final) ? ReadFailure(final, false) : 0,
                    records.TryGetValue("cleanup-error", out var cleanup) ? ReadFailure(cleanup, true) : 0, confirmed);
            }
        }


        // Explicit same-request local recovery under the existing cross-process
        // request owner. Complete diagnostic/send bytes may survive a lost
        // publication reply, but none of them establishes service custody or
        // recreates the one-use first-submission capability.
        internal MutationClientNativeDiagnostics ReconcileNativeDiagnostics()
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(!fresh && !active, "CLIENT_REQUEST_BUSY", 5,
                    "Only an inactive recovered request may reconcile diagnostic storage.");
                spool.ValidateRoot();
                Errors.Require(new FrozenIntentStore(Path.Combine(spool.root, "intents"), spool.files).Observe(Intent) ==
                    FrozenReadiness.ObservedExact, "CLIENT_CORRELATION_INVALID", 4,
                    "Diagnostic recovery requires the exact unchanged frozen request.");
                var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
                MutationServiceStorage.ValidatePrivateRoot(slot);
                var records = new Dictionary<string, (string Source, byte[] Bytes)>(StringComparer.Ordinal);
                string? temporaryKind = null;
                int count = 0;
                foreach (var path in Directory.EnumerateFileSystemEntries(slot))
                {
                    Errors.Require(++count <= 5, "CLIENT_DIAGNOSTIC_UNCERTAIN", 6,
                        "Diagnostic recovery exceeds its bounded artifact inventory.");
                    MutationServiceStorage.ValidatePrivateFile(path);
                    string name = Path.GetFileName(path);
                    bool temporary = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                        name.EndsWith(".tmp", StringComparison.Ordinal) &&
                        Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
                        name.Substring(6, 32) == id.ToString("N");
                    if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
                    Errors.Require(temporary || name is "native" or "send" or "final-error" or "cleanup-error",
                        "CLIENT_DIAGNOSTIC_UNCERTAIN", 6, "Unexplained client artifact must be preserved.");
                    var bytes = Paths.ReadBounded(path, 96);
                    string kind = DiagnosticRecordKind(bytes);
                    Errors.Require((temporary || name == kind) && records.TryAdd(kind, (path, bytes)) &&
                        (!temporary || temporaryKind is null), "CLIENT_DIAGNOSTIC_UNCERTAIN", 6,
                        "Conflicting, duplicate or multiple temporary diagnostic records must be preserved.");
                    if (temporary) temporaryKind = kind;
                }
                Errors.Require(records.ContainsKey("native") &&
                    (temporaryKind != "native" || records.Count == 1),
                    "CLIENT_DIAGNOSTIC_UNCERTAIN", 6,
                    "Original native completion is missing or conflicts with later transmission evidence.");

                // Finish only an already validated exact artifact. No missing
                // native result, send marker or error is invented. Validate the
                // WHOLE inventory before the first flush/rename; retain every
                // artifact if framing, binding, category or accounting fails.
                foreach (var name in new[] { "native", "send", "final-error", "cleanup-error" })
                {
                    if (!records.TryGetValue(name, out var record)) continue;
                    var path = Path.Combine(slot, name);
                    if (record.Source == path) continue;
                    if (temporaryKind == name)
                    {
                        spool.files.Confirm(record.Source, record.Bytes);
                        spool.files.Move(record.Source, path);
                    }
                    spool.files.ConfirmNamespace(path, record.Bytes);
                    MutationServiceStorage.ValidatePrivateFile(path);
                    Errors.Require(Paths.ReadBounded(path, record.Bytes.Length).AsSpan().SequenceEqual(record.Bytes),
                        "CLIENT_DIAGNOSTIC_UNCERTAIN", 6, "Recovered diagnostic readback differs.");
                }
                // Reopen stays conservative even when no send marker was found.
                // All same-request service actions retain their existing gates.
                MayHaveSubmitted = true;
                return ReadNativeDiagnostics();
            }
        }

        private string DiagnosticRecordKind(byte[] bytes)
        {
            string name;
            byte[] expected;
            if (bytes.Length == 92 && bytes.AsSpan(0, 8).SequenceEqual("UDDLNRC1"u8))
            {
                int native = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(88));
                Errors.Require(native >= 0 && (native & 255) != 100, "CLIENT_CORRELATION_INVALID", 4,
                    "Native completion record is not terminal.");
                name = "native"; expected = NativeResultRecord(native);
            }
            else if (bytes.Length == 96 && bytes.AsSpan(0, 8).SequenceEqual("UDDLNRE1"u8))
            {
                int category = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(88));
                int error = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(92));
                Errors.Require(category is 1 or 2 && error > 0 && (error & 255) is not (0 or 100 or 101),
                    "CLIENT_CORRELATION_INVALID", 4, "Invalid diagnostic category or error.");
                name = category == 2 ? "cleanup-error" : "final-error";
                expected = FailureRecord(error, category == 2);
            }
            else
            {
                Errors.Require(bytes.Length == 88 && bytes.AsSpan(0, 8).SequenceEqual("UDDLSND1"u8),
                    "CLIENT_CORRELATION_INVALID", 4, "Incomplete or unsupported client diagnostic record.");
                name = "send"; expected = SendRecord();
            }
            Errors.Require(bytes.AsSpan().SequenceEqual(expected), "CLIENT_CORRELATION_INVALID", 4,
                "Diagnostic artifact does not bind the original request, target and exact manifest.");
            return name;
        }

        private int ReadNativeDiagnosticsForSend(IReadOnlyDictionary<string, string> records)
        {
            int original = ReadNativeResult(records);
            foreach (var item in new[] { ("final-error", false), ("cleanup-error", true) })
                if (records.TryGetValue(item.Item1, out var path)) _ = ReadFailure(path, item.Item2);
            return original;
        }

        internal void BeforeFirstSubmission(MutationCallBinding call)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(fresh && call.Operation is (MutationCallOperation.Prepare or MutationCallOperation.PreparePublication) &&
                call.Matches(MutationCallBinding.Create(Target, call.Operation, Intent.Request, Intent)),
                "CLIENT_RECONCILIATION_REQUIRED", 4, "Only the original live frozen request can make its first submission.");
            // Consume before any possible I/O. Failure cannot recreate this live
            // capability; the original reference remains the only recovery route.
            fresh = false;
            spool.ValidateRoot();
            Errors.Require(new FrozenIntentStore(Path.Combine(spool.root, "intents"), spool.files).Observe(Intent) ==
                FrozenReadiness.ObservedExact, "CLIENT_FREEZE_FAILED", 6, "Frozen payload changed before submission.");
            var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
            spool.files.Directory(slot);
            MutationServiceStorage.ValidatePrivateRoot(slot);
            // The native adapter records its primary result before submission.
            // No unrelated or partial artifact may be mistaken for no-submit.
            var records = ReadDiagnosticInventory(slot);
            Errors.Require(!records.ContainsKey("send"),
                "CLIENT_RECONCILIATION_REQUIRED", 4, "Prior transmission evidence exists; query the original request.");
            if (records.Count != 0) _ = ReadNativeDiagnosticsForSend(records);
            var record = SendRecord();
            var path = Path.Combine(slot, "send");
            // Send intent is durable before an acceptance-capable network write.
            spool.files.Publish(path, record);
            Errors.Require(Paths.ReadBounded(path, record.Length).AsSpan().SequenceEqual(record),
                "CLIENT_SEND_INTENT_UNCERTAIN", 6, "Send intent lacks exact readback; no submission is permitted.");
            MayHaveSubmitted = true;
        }


        // A same-request Resume can complete reserved preparation. Persist a
        // conservative transmission marker before that acceptance-capable call
        // even when this handle was reopened. It never restores first-submit
        // knowledge or claims that an earlier call did not reach the service.
        internal void BeforeResume(MutationCallBinding call, bool requireNativeCompletion = true)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(call.Matches(MutationCallBinding.Create(Target, MutationCallOperation.Resume, Intent.Request, Intent)),
                "CLIENT_CORRELATION_INVALID", 4, "Resume must carry the original exact frozen request.");
            fresh = false;
            RequireSameRequest(call);
            var slot = Path.Combine(spool.root, "transmissions", Intent.Request.ToString("N"));
            MutationServiceStorage.ValidatePrivateRoot(slot);
            var records = ReadDiagnosticInventory(slot);
            if (requireNativeCompletion || records.Keys.Any(name => name != "send"))
                _ = ReadNativeDiagnosticsForSend(records);
            // Management publication has no native SQLite completion result.
            // Its same-request Resume still requires exact F and durable send
            // intent; missing native evidence is never promoted to SQL success.
            var record = SendRecord();
            var path = Path.Combine(slot, "send");
            if (records.TryGetValue("send", out var source))
            {
                MutationServiceStorage.ValidatePrivateFile(source);
                Errors.Require(Paths.ReadBounded(source, record.Length).AsSpan().SequenceEqual(record),
                    "CLIENT_CORRELATION_INVALID", 4, "Existing transmission evidence does not match the original request.");
                spool.files.ConfirmNamespace(path, record);
            }
            else spool.files.Publish(path, record);
            Errors.Require(Paths.ReadBounded(path, record.Length).AsSpan().SequenceEqual(record),
                "CLIENT_SEND_INTENT_UNCERTAIN", 6, "Resume transmission evidence lacks exact durable readback.");
            MayHaveSubmitted = true;
        }

        private byte[] SendRecord()
        {
            var record = new byte[8 + 16 + 32 + 32];
            "UDDLSND1"u8.CopyTo(record);
            Binary.GuidBytes(Intent.Request).CopyTo(record, 8);
            StrictJson.Hex(MutationCallBinding.TargetDigest(Target), 32).CopyTo(record, 24);
            SHA256.HashData(Intent.ManifestCopy()).CopyTo(record, 56);
            return record;
        }

        internal void ForbidFirstSubmission()
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                Errors.Require(!active, "CLIENT_REQUEST_BUSY", 5, "A transport call already owns this request.");
                // A cancellation attempt consumes the live first-send capability
                // before its first possible network effect. Reopen never restores
                // that capability, including after a lost cancellation reply.
                fresh = false;
            }
        }

        internal void RequireSameRequest(MutationCallBinding call)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(call.Request == Intent.Request && MutationCallBinding.SameTarget(call.Target, Target),
                "CLIENT_CORRELATION_INVALID", 4, "Recovery cannot retarget or replace the original request.");
            spool.ValidateRoot();
            Errors.Require(new FrozenIntentStore(Path.Combine(spool.root, "intents"), spool.files).Observe(Intent) ==
                FrozenReadiness.ObservedExact, "CLIENT_CORRELATION_INVALID", 4, "Recovery requires the exact frozen request.");
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                fresh = false;
                // An in-flight call retains the cross-process request lease until
                // it has either received a response or preserved uncertainty.
                if (!active) owner.Dispose();
            }
            // Never delete exact intent, transmission evidence or discovery state
            // merely because a statement/connection/application closes.
        }
    }
}
