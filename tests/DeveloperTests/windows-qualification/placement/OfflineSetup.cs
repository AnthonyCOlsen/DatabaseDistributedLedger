// Private Windows hosted fixture only. Compile with the exact installer ReceiptNative
// declaration and the SAME-JOB UserDimensions.Ledger.dll. No service or ACL edits.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using UserDimensions.Ledger;

static class OfflineSetup
{
    // Report bounded failure stages via the SCM service-specific exit code.
    enum Phase { Dispatch = 1, Admission, Identity, FreshRoots, Instance, Genesis,
        RegistryInput, Provision, RegistryPublish, ServiceLog, Access, Stop }
    static Phase phase = Phase.Dispatch;
    static void Require(bool ok) { if (!ok) throw new InvalidOperationException(); }

    static int provisionFailure = (int)Phase.Provision;

    static JsonElement Call(bool service, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = service
            ? LedgerServiceManagement.Run(args, output, error, CancellationToken.None)
            : Management.Run(args, output, error);
        if (phase == Phase.Provision)
        {
            if (exit != 0)
                provisionFailure = ProvisionError(exit, output);
            else
                provisionFailure = error.GetStringBuilder().Length != 0 ? 80002 : 80003;
        }
        Require(exit == 0 && error.ToString().Length == 0);
        var result = JsonSerializer.Deserialize<JsonElement>(output.ToString());
        Require(result.GetProperty("ok").GetBoolean());
        return service ? result : result.GetProperty("data");
    }

    // Phase 8 only. SCM 8EOCC carries exit category E, outcome O and a
    // closed code index CC. No error text or receipt values leave this process.
    static readonly string[] ProvisionCodes = {
        "OTHER", "ADMINISTRATION_FAILED", "INVALID_ARGUMENT", "SERVICE_CONFIGURATION_UNAVAILABLE",
        "SERVICE_IDENTITY_REQUIRED", "SERVICE_REGISTRY_INVALID", "SERVICE_BINDING_MISMATCH",
        "SERVICE_STORAGE_UNTRUSTED", "DUPLICATE_INSTANCE", "IDENTITY_MISMATCH", "GENESIS_CONFLICT",
        "RESOURCE_LIMIT", "INTERRUPTED", "IO_ERROR", "INTERNAL_ERROR", "ACCESS_DENIED", "OUTPUT_EXISTS",
        "DURABILITY_UNCERTAIN", "RECOVERY_REQUIRED", "SERVICE_SETUP_RECOVERY_REQUIRED",
        "PROJECTOR_NOT_INSTALLED", "PROJECTION_ENGINE_MISMATCH", "PROJECTION_STAGE_INVALID",
        "PROJECTION_RECOVERY_REQUIRED", "JOURNAL_CREDENTIAL_UNAVAILABLE", "CHECKPOINT_CONFLICT",
        "CHECKPOINT_IDENTITY_MISMATCH", "CHECKPOINT_INVALID", "CHECKPOINT_MISSING",
        "CHECKPOINT_ROLLBACK", "CHECKPOINT_UNKNOWN", "LEDGER_HISTORY_INCOMPLETE",
        "LEDGER_IDENTITY_MISMATCH", "HISTORY_EVIDENCE_UNAVAILABLE", "CONFIG_CORRUPT",
        "UNSUPPORTED_PLATFORM", "EVENT_LOG_PERSISTENCE_FAILED", "REQUEST_CONFLICT",
        "REQUEST_EVIDENCE_INVALID", "REQUEST_EVIDENCE_UNAVAILABLE", "REQUEST_RECOVERY_REQUIRED",
        "BLOCK_GUID_CONFLICT", "DEPENDENCY_UNRESOLVED", "CONFIG_IDENTITY_MISMATCH", "CONFIG_LOAD_FAILED",
        "CONFIG_PUBLICATION_UNCERTAIN", "LOCATION_UNAVAILABLE", "LOCATION_IDENTITY_UNAVAILABLE",
        "UNSUPPORTED_VERSION", "GENESIS_MISMATCH", "GENESIS_BINDING_INCOMPLETE", "HASH_MISMATCH",
        "LEDGER_HISTORY_CORRUPT", "HISTORY_CHECKPOINT_UNKNOWN", "BAD_SIGNATURE", "BAD_FRAME",
        "NOT_AUTHORIZED", "AUTHORITY_UNRESOLVED", "RECOVERY_UNCERTAIN", "DATABASE_PROOF_INVALID",
        "DATABASE_PROOF_REQUIRED", "SERVICE_OPERATION_REQUIRED", "SERVICE_ROUTING_REQUIRED"
    };

    static int ProvisionError(int exit, StringWriter output)
    {
        int prefix = 80000 + (exit is >= 1 and <= 6 ? exit : 9) * 1000;
        try
        {
            if (output.GetStringBuilder().Length > 4096) return prefix + 301;
            using var doc = JsonDocument.Parse(output.ToString(), new JsonDocumentOptions { MaxDepth = 4 });
            var row = doc.RootElement;
            if (row.ValueKind != JsonValueKind.Object ||
                row.EnumerateObject().Select(p => p.Name).Distinct().Count() != row.EnumerateObject().Count() ||
                row.GetProperty("operation").GetString() != "service.provision" ||
                row.GetProperty("ok").GetBoolean() || row.GetProperty("code").GetString() is not { Length: > 0 } code)
                return prefix + 302;
            int outcome = !row.TryGetProperty("outcome", out var value) ? 0 :
                value.ValueKind != JsonValueKind.String ? 4 :
                value.GetString() switch { "not_started" => 1, "possible_effect" => 2, _ => 4 };
            return prefix + outcome * 100 + Math.Max(0, Array.IndexOf(ProvisionCodes, code));
        }
        catch (JsonException) { return prefix + 303; }
        catch (Exception) { return prefix + 302; }
    }

    // Observe only the synchronous service.provision call. Never inspect payloads
    // or call diagnostics on the first-chance exception path.
    sealed class ProvisionIo
    {
        readonly int thread = Environment.CurrentManagedThreadId;
        LedgerException first = null!;
        bool ambiguous;
        bool observing;

        public void Observe(object sender, System.Runtime.ExceptionServices.FirstChanceExceptionEventArgs args)
        {
            if (thread != Environment.CurrentManagedThreadId || observing) return;
            observing = true;
            try
            {
                if (args.Exception is LedgerException { Code: "IO_ERROR", ExitCode: 6 } e)
                {
                    if (first is null) first = e;
                    else if (!ReferenceEquals(first, e)) ambiguous = true;
                }
            }
            finally { observing = false; }
        }

        // 0x10..0x28 in the high word, Win32 error in the low word.
        // Unrecognized evidence must never obscure the original failure.
        public int Detail(string support, string service, string checkpoint, Guid instance,
            string signer, string genesis)
        {
            const int unknown = 0x100000;
            if (ambiguous) return 0x110000;
            try
            {
                if (first is null || first.TargetSite?.DeclaringType != typeof(DurableFiles)) return unknown;
                var data = first.Details;
                var type = data.GetType();
                if (type.Assembly != typeof(LedgerException).Assembly ||
                    type.GetProperty("native_error")?.GetValue(data) is not int native ||
                    native is <= 0 or > 65535 or 80 or 183 ||
                    type.GetProperty("path")?.GetValue(data) is not string path) return unknown;
                string stage = Path.Combine(support, ".uddl-wal-stages");
                if (first.TargetSite.Name == "EnsureStageDirectory" && path == stage)
                    return 0x120000 | native;
                if (first.TargetSite.Name != "MoveCore") return unknown;

                string slot = Path.Combine(checkpoint, "history", instance.ToString("N"));
                string[] destinations = {
                    service, checkpoint, stage, Path.Combine(service, "sqlite3.projector.dll"),
                    Path.Combine(service, "projection-engine.v1.json"), Path.Combine(service, "journal-credential.v1"),
                    Path.Combine(checkpoint, "identity"), Path.Combine(checkpoint, "requests"),
                    Path.Combine(checkpoint, "registrations"), Path.Combine(checkpoint, "history"),
                    Path.Combine(service, "requests"), Path.Combine(service, "registrations"),
                    Path.Combine(service, "history"), Path.Combine(service, "history", "candidates"),
                    slot, Path.Combine(slot, "0000.checkpoint"), Path.Combine(service, "history", "state"),
                    Path.Combine(slot, ".confirm-0000.checkpoint"), Path.Combine(slot, "0001.checkpoint"),
                    Binding(support, instance, signer, genesis)
                };
                int index = Array.IndexOf(destinations, path);
                if (index < 0) return unknown;
                if (index == 15)
                {
                    var frames = new StackTrace(first, false).GetFrames();
                    bool Has(string name) => frames.Any(f => f.GetMethod()?.DeclaringType == typeof(DurableFiles)
                        && f.GetMethod()?.Name == name);
                    if (Has("ConfirmNamespace")) return 0x270000 | native;
                    if (!Has("PublishCore")) return 0x280000 | native;
                }
                return ((0x13 + index) << 16) | native;
            }
            catch { return unknown; }
        }

        // Mirror MutationCallBinding.TargetDigest for this single synthetic target.
        static string Binding(string support, Guid instance, string signer, string genesis)
        {
            using var bytes = new MemoryStream();
            using var writer = new BinaryWriter(bytes);
            writer.Write("UDDL-DATABASE-BINDING-v1"u8);
            writer.Write(support + ".DLDB");
            writer.Write(support);
            writer.Write(instance.ToByteArray(bigEndian: true));
            writer.Write(Convert.FromHexString(signer));
            writer.Write(Convert.FromHexString(signer));
            writer.Write(Convert.FromHexString(genesis));
            string digest = Convert.ToHexStringLower(SHA256.HashData(bytes.ToArray()));
            return Path.Combine(support, "mutation-service." + digest + ".binding.v2.json");
        }
    }

    static void Fresh(string path, string sid)
    {
        // Only under the freshly allocated, protected fixture parent.
        Require(!Directory.Exists(path) && !File.Exists(path));
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (string principal in new[]{sid, "S-1-5-18", "S-1-5-32-544"})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(principal),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        var dir = new DirectoryInfo(path);
        dir.Create(acl);
        var actual = dir.GetAccessControl();
        Require(actual.AreAccessRulesProtected
            && (dir.Attributes & FileAttributes.ReparsePoint) == 0 && !dir.EnumerateFileSystemInfos().Any());
    }

    // Diagnostic only. No file data, policy queries, retry or access changes.
    // Stage codes always decode to the original projector rename denial.
    static class ProjectorEvidence
    {
        internal const int Original = 0x160005;

        internal static string Anchor(string work)
        {
            try { return Identity(work, true) + ":" + Identity(Path.Combine(work, "service"), true); }
            catch { return null; }
        }

        // Preserve the original denial; encode only a bounded observation stage
        // and the native error from a failed pin or identity call, if available.
        internal enum Step { Input,
            Anchor,
            WorkPin,
            WorkIdentity,
            ParentPin,
            ParentIdentity,
            RootPin,
            RootIdentity,
            Enumerate,
            Empty,
            Multiple,
            Name,
            FilePin,
            FileIdentity,
            Attributes,
            UnsafeAttributes,
            ParentDescriptor,
            FileDescriptor,
            Encode,
            AnchorChanged,
            RootChanged,
            EnumerateAgain,
            NameChanged,
            FileChanged,
            AttributesChanged,
            ParentDescriptorChanged,
            FileDescriptorChanged,
            TempRoot,
            Media,
            Layout,
            Token,
            Publish,
            Callback,
            MissingCallback,
            PublishedIdentity,
            Cleanup }

        internal static int Failure(Step step, Exception error = null)
        {
            int native = error is System.ComponentModel.Win32Exception e ? e.NativeErrorCode : 0;
            return 0x3000000 + ((int)step << 16) + (native is > 0 and <= 65535 ? native : 0);
        }

        static string OnlyTemporary(string storage, ref Step step)
        {
            var entries = Entries(storage).Take(2).ToArray();
            if (entries.Length == 0) { step = Step.Empty; throw new IOException(); }
            if (entries.Length != 1) { step = Step.Multiple; throw new IOException(); }
            step = Step.Name;
            string path = entries[0];
            string leaf = Path.GetFileName(path);
            Require(leaf.Length == 42 && Guid.TryParseExact(leaf.Substring(6,32), "N", out Guid id)
                && id != Guid.Empty && path == Path.Combine(storage, ".uddl-" + id.ToString("N") + ".tmp"));
            return path;
        }

        internal static int Capture(string work, string storage, string anchor, WindowsIdentity current,
            out string retained)
        {
            retained = null;
            Step step = Step.Input;
            try
            {
                Require(storage == Path.Combine(work, "service", "instance") ||
                        storage == Path.Combine(work, "service", "control"));
                step = Step.Anchor;
                Require(anchor != null);
                step = Step.WorkPin;
                using var workPin = Pin(work);
                step = Step.WorkIdentity;
                Require(Anchor(work) == anchor);
                step = Step.ParentPin;
                using var parentPin = Pin(Path.Combine(work, "service"));
                step = Step.ParentIdentity;
                Require(Anchor(work) == anchor);
                step = Step.RootPin;
                using var rootPin = Pin(storage);
                step = Step.RootIdentity;
                string rootId = Identity(storage, true);
                step = Step.Enumerate;
                string file = OnlyTemporary(storage, ref step);
                step = Step.FilePin;
                using var filePin = Pin(file);
                step = Step.FileIdentity;
                string fileId = Identity(file, false);
                step = Step.Attributes;
                var attributes = Attributes(file);
                step = Step.UnsafeAttributes;
                Require((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory |
                    FileAttributes.Device | FileAttributes.Offline)) == 0);
                step = Step.ParentDescriptor;
                var parent = Descriptor(storage, true);
                step = Step.FileDescriptor;
                var child = Descriptor(file, false);
                step = Step.Encode;
                int result = Encode(current, parent, child, (attributes & FileAttributes.ReadOnly) != 0);
                step = Step.AnchorChanged;
                Require(Anchor(work) == anchor);
                step = Step.RootChanged;
                Require(rootId == Identity(storage, true));
                step = Step.EnumerateAgain;
                string second = OnlyTemporary(storage, ref step);
                step = Step.NameChanged;
                Require(file == second);
                step = Step.FileChanged;
                Require(fileId == Identity(file, false));
                step = Step.AttributesChanged;
                Require(attributes == Attributes(file));
                step = Step.ParentDescriptorChanged;
                Require(Same(parent, Descriptor(storage, true)));
                step = Step.FileDescriptorChanged;
                Require(Same(child, Descriptor(file, false)));
                retained = fileId;
                return result;
            }
            catch (Exception error) { return Failure(step, error); }
        }

        static bool Same(byte[] a, byte[] b) => a == null ? b == null : b != null && a.SequenceEqual(b);

        // Seven base-3 digits in controller order. 0 unknown, 1 false, 2 true.
        static int Encode(WindowsIdentity current, byte[] parent, byte[] child, bool readOnly)
        {
            RawSecurityDescriptor Parse(byte[] bytes) => bytes == null ? null : new RawSecurityDescriptor(bytes, 0);
            var root = Parse(parent);
            var temp = Parse(child);
            bool? Protected(RawSecurityDescriptor d) => d == null ? null :
                (d.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
            bool? inherited = temp?.DiscretionaryAcl?.Cast<GenericAce>().Any(a => a.IsInherited);
            int n = 0;
            void Add(bool? value) => n = 3 * n + (value == null ? 0 : value.Value ? 2 : 1);
            Add(Check(current, parent, 0x2));     // FILE_ADD_FILE
            Add(Check(current, parent, 0x40));    // FILE_DELETE_CHILD
            Add(Check(current, child, 0x10000));  // DELETE
            Add(readOnly);
            Add(Protected(root));
            Add(Protected(temp));
            Add(inherited);
            return 10000000 + n;
        }

        static string Identity(string path, bool directory) => ReceiptNative.Identity(path, directory);
        static System.Collections.Generic.IEnumerable<string> Entries(string path) =>
            Directory.EnumerateFileSystemEntries(path);
        static FileAttributes Attributes(string path) => File.GetAttributes(path);

        // Hold names stable only while sampling. OPEN_EXISTING, zero desired
        // access, share read/write, BACKUP_SEMANTICS for directories, no following links.
        static Microsoft.Win32.SafeHandles.SafeFileHandle Pin(string path)
        {
            var handle = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw new System.ComponentModel.Win32Exception(error, "Metadata pin failed");
        }

        static byte[] Descriptor(string path, bool directory)
        {
            try
            {
                const AccessControlSections sections = AccessControlSections.Owner |
                    AccessControlSections.Group | AccessControlSections.Access;
                FileSystemSecurity security = directory ? new DirectoryInfo(path).GetAccessControl(sections)
                    : new FileInfo(path).GetAccessControl(sections);
                return security.GetSecurityDescriptorBinaryForm();
            }
            catch { return null; }
        }

        // AccessCheck models discretionary access only. Use an identification
        // copy of the existing setup token, never impersonate or open for DELETE.
        static bool? Check(WindowsIdentity current, byte[] descriptor, uint mask)
        {
            if (descriptor == null) return null;
            try
            {
                if (!DuplicateToken(current.AccessToken, 1, out var token)) return null;
                using (token)
                {
                    var mapping = new Mapping { Read=0x120089, Write=0x120116, Execute=0x1200a0, All=0x1f01ff };
                    byte[] privileges = new byte[1024];
                    uint length = (uint)privileges.Length;
                    if (!AccessCheck(descriptor, token, mask, ref mapping, privileges, ref length,
                        out uint granted, out bool allowed)) return null;
                    return allowed && (granted & mask) == mask;
                }
            }
            catch { return null; }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Mapping { internal uint Read, Write, Execute, All; }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path, uint access,
            uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("advapi32.dll")]
        static extern bool DuplicateToken(Microsoft.Win32.SafeHandles.SafeAccessTokenHandle original,
            int level, out Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token);
        [DllImport("advapi32.dll")]
        static extern bool AccessCheck(byte[] descriptor, Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token,
            uint mask, ref Mapping mapping, [Out] byte[] privileges, ref uint length, out uint granted, out bool allowed);
    }

    static void Provision(string root, Guid id, string sid)
    {
        phase = Phase.Identity;
        using var current = WindowsIdentity.GetCurrent();
        Require(current.User?.Value == sid);
        phase = Phase.FreshRoots;
        foreach (var leaf in new[]{"state","data","service","checkpoints"})
            Fresh(Path.Combine(root, leaf), sid);
        var rows = new System.Collections.Generic.List<object>();
        var members = new System.Collections.Generic.List<object>();
        var bindings = new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
        var signers = new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
        var instances = new System.Collections.Generic.HashSet<Guid>();
        foreach (var tag in new[]{"ABC","DEF"})
        {
            string slot = tag == "ABC" ? "instance" : "control";
            string support = Path.Combine(root, "data", tag);
            string storage = Path.Combine(root, "service", slot);
            string checkpoint = Path.Combine(root, "checkpoints", slot);
            string single = Path.Combine(root, "state", "singleton-" + tag + ".json");
            phase = Phase.Instance;
            var identity = Call(false, "--instance-root", support, "instance", "init");
            Require(identity.GetProperty("durable").GetBoolean() && identity.GetProperty("instance_root").GetString() == support);
            phase = Phase.Genesis;
            var genesis = Call(false, "--instance-root", support, "ledger", "init");
            Require(genesis.GetProperty("binding_durable").GetBoolean() && genesis.GetProperty("durable").GetBoolean());
            string signer = identity.GetProperty("public_key_hex").GetString()!;
            Require(signer.Length == 64 && signer == genesis.GetProperty("ledger_id_hex").GetString());
            var target = new {database_path = support + ".DLDB", instance_root = support,
                instance_id = identity.GetProperty("instance_guid").GetGuid(), signer, ledger_id = signer,
                genesis_hash = genesis.GetProperty("genesis_sha512").GetString()};
            Require(target.instance_id != Guid.Empty && instances.Add(target.instance_id) && signers.Add(signer));
            var row = new {target, service_root = storage, checkpoint_root = checkpoint};
            var source = new {format = "UDDL-SERVICE-REGISTRY", version = 1, registry_id = id,
                service_principal = sid, databases = new[]{row}};
            phase = Phase.RegistryInput;
            using (var f = new FileStream(single, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(f, source);
                f.Flush(true);
            }
            Report(StartPending);
            string serviceAnchor = ProjectorEvidence.Anchor(root);
            phase = Phase.Provision;
            provisionFailure = 80001;
            var observer = new ProvisionIo();
            JsonElement provision;
            AppDomain.CurrentDomain.FirstChanceException += observer.Observe;
            try { provision = Call(true, "service","provision","--registry",single); }
            finally
            {
                AppDomain.CurrentDomain.FirstChanceException -= observer.Observe;
                // Only EXIT_6 POSSIBLE_EFFECT IO_ERROR corroborates this observation.
                if (provisionFailure == 86213)
                    provisionFailure = observer.Detail(support, storage, checkpoint, target.instance_id,
                        signer, target.genesis_hash!);
                if (provisionFailure == ProjectorEvidence.Original)
                    provisionFailure = ProjectorEvidence.Capture(root, storage, serviceAnchor, current, out _);
            }
            provisionFailure = 80004;
            Require(provision.GetProperty("operation").GetString() == "service.provision" &&
                provision.GetProperty("registry_id").GetGuid() == id && provision.GetProperty("outcome").GetString() == "provisioned" &&
                provision.GetProperty("activation").GetString() == "not_started" && provision.GetProperty("publication").GetString() == "not_implied");
            provisionFailure = 80005;
            Report(StartPending);
            string digest = provision.GetProperty("target_digest").GetString()!;
            Require(!string.IsNullOrEmpty(digest) && bindings.Add(digest));
            rows.Add(row);
            members.Add(new {tag, identity, genesis, provision});
        }
        string input = Path.Combine(root, "state", "input.json");
        string registry = Path.Combine(root, "state", "registry.json");
        phase = Phase.RegistryInput;
        using (var f = new FileStream(input, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(f, new {format = "UDDL-SERVICE-REGISTRY", version = 1,
                registry_id = id, service_principal = sid, databases = rows});
            f.Flush(true);
        }
        phase = Phase.RegistryPublish;
        var result = Call(true, "service","registry-publish","--input",input,"--output",registry);
        Require(result.GetProperty("operation").GetString() == "service.registry-publish" &&
            result.GetProperty("registry_id").GetGuid() == id && result.GetProperty("contexts").GetInt32() == 2 &&
            result.GetProperty("outcome").GetString() == "published_and_read_back" &&
            result.GetProperty("activation").GetString() == "not_started" && result.GetProperty("publication").GetString() == "not_implied" &&
            result.GetProperty("sha256").GetString() == Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(registry))).ToLowerInvariant());
        phase = Phase.ServiceLog;
        var host = JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(Path.Combine(root,"state","eventlog-host.v1.json")));
        var locations = host.GetProperty("locations");
        Require(host.GetProperty("registry_id").GetGuid() == id && host.GetProperty("service_principal").GetString() == sid &&
            locations.GetArrayLength() == 2);
        var seen = new System.Collections.Generic.HashSet<Guid>();
        foreach (var location in locations.EnumerateArray())
        {
            Guid key = location.GetProperty("location_id").GetGuid();
            Require(key != Guid.Empty && seen.Add(key) &&
                bindings.Remove(location.GetProperty("target_digest").GetString()!));
        }
        Require(bindings.Count == 0);
        foreach (var leaf in new[]{"rotation.v1.json","allocation.lock"})
            Require(File.Exists(Path.Combine(root, "state", "eventlog", leaf)));
        // Only synthetic public identity, genesis binding and the read-back receipt.
        using var evidence = new FileStream(Path.Combine(root,"state","binding.json"),
            FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(evidence, new { members, receipt = result });
        evidence.Flush(true);
    }

    // Evidence for the trusted provisioning controller only. This is neither
    // a deployment receipt nor a substitute for observing the SCM process.
    static void RecordAccess(string root, Guid id, string sid)
    {
        phase = Phase.Access;
        string state = Path.Combine(root, "state");
        string log = Path.Combine(state, "eventlog");
        string registry = Path.Combine(state, "registry.json");
        using var process = Process.GetCurrentProcess();
        string access = ReceiptNative.AccessFingerprint(state, log, registry);
        var observed = new {
            format = "UDDL-SCM-PROVISION", version = 1, registry_id = id,
            service_sid = sid, process_id = process.Id,
            start_ticks = process.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture),
            state_id = ReceiptNative.Identity(state, true, 3),
            log_id = ReceiptNative.Identity(log, true, 3),
            registry_file_id = ReceiptNative.Identity(registry, false, 1),
            registry_sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(registry))),
            access_sha256 = access
        };
        Require(access == ReceiptNative.AccessFingerprint(state, log, registry));
        using var file = new FileStream(Path.Combine(state, "scm-provision.v1.json"),
            FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(file, observed);
        file.Flush(true);
    }

    // A finite SCM job. RUNNING means ready for the controller to inspect
    // and stop the job. There is no listener, projector, or HOST readiness.
    const string ServiceName = "UDDLLedgerService";
    const uint Stopped = 1, StartPending = 2, StopPending = 3, Running = 4;
    static readonly object Gate = new();
    static readonly ManualResetEventSlim Stop = new(false);
    static readonly ServiceMain Entry = Service;
    static readonly Handler HandlerRoot = Control;
    static IntPtr handle;
    static ServiceStatus status = new() { ServiceType = 0x10 };
    static int entered, result = (int)Phase.Dispatch;
    static bool stopReported;
    static string[] inputs = Array.Empty<string>();

    static void Report(uint state, int error = 0)
    {
        lock (Gate)
        {
            status.CurrentState = state;
            status.ControlsAccepted = state == Running ? 1u : 0;
            status.Win32ExitCode = error == 0 ? 0u : 1066u;
            status.ServiceSpecificExitCode = (uint)error;
            status.CheckPoint = state is StartPending or StopPending ? status.CheckPoint + 1 : 0;
            status.WaitHint = state is StartPending or StopPending ? 120000u : 0;
            Require(SetServiceStatus(handle, ref status));
        }
    }

    static uint Control(uint code, uint eventType, IntPtr data, IntPtr context)
    {
        if (code == 4) return 0;
        if (code != 1) return 120;
        lock (Gate)
        {
            if (status.CurrentState != Running) return 1061;
            try
            {
                Report(StopPending);
                stopReported = true;
                return 0;
            }
            catch { return 1064; }
            finally { Stop.Set(); }
        }
    }

    static void Service(uint count, IntPtr args)
    {
        if (Interlocked.Exchange(ref entered, 1) != 0) return;
        try
        {
            handle = RegisterServiceCtrlHandlerExW(ServiceName, HandlerRoot, IntPtr.Zero);
            Require(handle != IntPtr.Zero);
            Report(StartPending);
            phase = Phase.Admission;
            Require(count == 1 && args != IntPtr.Zero &&
                Marshal.PtrToStringUni(Marshal.ReadIntPtr(args)) == ServiceName);
            Require(inputs.Length == 2);
            var id = Guid.ParseExact(inputs[0], "N");
            string sid = new SecurityIdentifier(inputs[1]).Value;
            string setup = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
            string outer = Path.GetDirectoryName(setup)!;
            string root = Path.Combine(outer, "work");
            Require(id != Guid.Empty && Path.GetFileName(setup) == "setup" &&
                Path.GetFileName(outer) == "UDDL-" + id.ToString("N"));
            foreach (string dir in new[]{outer, setup, root}) ReceiptNative.Identity(dir, true);
            Require(!Directory.EnumerateFileSystemEntries(root).Any());
            Provision(root, id, sid);
            RecordAccess(root, id, sid);
            phase = Phase.Stop;
            Report(Running);
            Require(Stop.Wait(TimeSpan.FromSeconds(120)) && stopReported);
            result = 0;
        }
        catch { result = phase == Phase.Provision ? provisionFailure : (int)phase; }
        finally
        {
            if (handle != IntPtr.Zero)
            {
                try { Report(Stopped, result); }
                catch { result = (int)Phase.Stop; }
            }
        }
    }

    // Non-service mode. No registry, installer, service dispatch or product data.
    static int EvidenceSelfTest()
    {
        var step = ProjectorEvidence.Step.TempRoot;
        int sample = 0;
        try
        {
            string work = Directory.CreateTempSubdirectory("UDDL-sample-").FullName;
            step = ProjectorEvidence.Step.Media;
            var drive = new DriveInfo(Path.GetPathRoot(work)!);
            Require(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS");
            step = ProjectorEvidence.Step.Layout;
            string parent = Path.Combine(work, "service");
            string storage = Path.Combine(parent, "instance");
            string path = Path.Combine(storage, "synthetic.bin");
            string workId = ReceiptNative.Identity(work, true);
            Require(!Directory.EnumerateFileSystemEntries(work).Any());
            Directory.CreateDirectory(parent);
            string anchor = ProjectorEvidence.Anchor(work);
            Require(anchor != null && ReceiptNative.Identity(work, true) == workId);
            Directory.CreateDirectory(storage);
            string rootId = ReceiptNative.Identity(storage, true);
            Require(!Directory.EnumerateFileSystemEntries(storage).Any());
            step = ProjectorEvidence.Step.Token;
            using var current = WindowsIdentity.GetCurrent();
            int count = 0;
            string retained = null;
            step = ProjectorEvidence.Step.Publish;
            new DurableFiles(name =>
            {
                if (name != "before-rename:synthetic.bin") return;
                step = ProjectorEvidence.Step.Callback;
                Require(++count == 1);
                sample = ProjectorEvidence.Capture(work, storage, anchor, current, out retained);
                step = ProjectorEvidence.Step.Publish;
            }).Publish(path, "UDDL synthetic"u8.ToArray());
            if (sample >= 0x3000000) return sample;
            step = ProjectorEvidence.Step.MissingCallback;
            Require(count == 1 && retained != null);
            step = ProjectorEvidence.Step.PublishedIdentity;
            Require(ProjectorEvidence.Anchor(work) == anchor && ReceiptNative.Identity(storage, true) == rootId &&
                Directory.EnumerateFileSystemEntries(storage).Take(2).Single() == path &&
                ReceiptNative.Identity(path, false) == retained);
            step = ProjectorEvidence.Step.Cleanup;
            File.Delete(path);
            Directory.Delete(storage);
            Directory.Delete(parent);
            Directory.Delete(work);
            return sample;
        }
        catch (Exception error)
        {
            // Preserve first failure. Uncertain remnants retire with the disposable VM.
            return sample >= 0x3000000 ? sample : ProjectorEvidence.Failure(step, error);
        }
    }

    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) return (int)Phase.Admission;
        if (args.Length == 1 && args[0] == "--evidence-self-test") return EvidenceSelfTest();
        inputs = args;
        var table = new[] { new ServiceEntry { Name = ServiceName, Main = Entry }, default };
        return StartServiceCtrlDispatcherW(table) ? result : (int)Phase.Dispatch;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMain(uint count, IntPtr arguments);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint Handler(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] internal string Name;
        [MarshalAs(UnmanagedType.FunctionPtr)] internal ServiceMain Main;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceEntry[] services);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string name, Handler handler, IntPtr context);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
}
