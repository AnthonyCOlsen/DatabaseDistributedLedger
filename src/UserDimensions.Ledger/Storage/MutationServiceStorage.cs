using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal static partial class MutationServiceStorage
{
    private static StringComparison PathComparison => OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    internal static string ServicePrincipal()
    {
        if (OperatingSystem.IsLinux())
        {
            var uid = LinuxServicePaths.EffectiveUid();
            Errors.Require(uid != 0 && uid != uint.MaxValue, "SERVICE_IDENTITY_REQUIRED", 4,
                "A dedicated unprivileged Linux service identity is required.");
            return "uid:" + uid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value ?? throw new UnauthorizedAccessException("No service identity.");
        }
        throw new PlatformNotSupportedException();
    }

    private const string BindingName = "mutation-service.binding.v1.json";
    internal static void Provision(LedgerInstance ledger, string serviceRoot, string checkpointRoot, DurableFiles files,
        Action<byte[]>? retainBinding = null, MutationDatabaseTarget? target = null)
        => ProvisionCore(ledger, serviceRoot, checkpointRoot, files, retainBinding, target, null);

    private static void ProvisionCore(LedgerInstance ledger, string serviceRoot, string checkpointRoot,
        DurableFiles files, Action<byte[]>? retainBinding, MutationDatabaseTarget? target, Action? reserve)
    {
        ledger.EnsureConfig();
        var original = ledger.Manifest;
        if (original.Binding is null) throw new LedgerException("RECOVERY_REQUIRED", 4, "A pinned ledger must already exist.");
        serviceRoot = Paths.Absolute(serviceRoot);
        checkpointRoot = Paths.Absolute(checkpointRoot);
        if (target is not null) ValidateStorageTarget(ledger, target);
        var bindingPath = NewBindingPath(ledger, target);
        Errors.Require(!ExistsOrRefuse(bindingPath) &&
            (target is null || !ExistsOrRefuse(Path.Combine(ledger.Root, BindingName))) &&
            !ExistsOrRefuse(serviceRoot) && !ExistsOrRefuse(checkpointRoot),
            "OUTPUT_EXISTS", 4, "Provisioning requires a new service root and an instance without an existing service binding.");
        Errors.Require(!serviceRoot.Equals(ledger.Root, PathComparison) &&
            !serviceRoot.StartsWith(ledger.Root + Path.DirectorySeparatorChar, PathComparison),
            "INVALID_ARGUMENT", 2, "Service credentials and request state must be outside ordinary instance backups.");
        foreach (var pair in new[] { (checkpointRoot, ledger.Root), (checkpointRoot, serviceRoot), (serviceRoot, checkpointRoot) })
            Errors.Require(!pair.Item1.Equals(pair.Item2, PathComparison) &&
                !pair.Item1.StartsWith(pair.Item2 + Path.DirectorySeparatorChar, PathComparison),
                "INVALID_ARGUMENT", 2, "Independent checkpoint storage must be outside both instance and request-store backups.");
        var principal = ServicePrincipal();
        ValidateBindingCapacity(original, serviceRoot, checkpointRoot, principal, target);
        if (OperatingSystem.IsLinux())
        {
            LinuxServicePaths.RequirePrivateRoot(Path.GetDirectoryName(serviceRoot)!);
            LinuxServicePaths.RequirePrivateRoot(Path.GetDirectoryName(checkpointRoot)!);
        }
#if UDDL_WIN_REGISTERED_WAL
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var publish = target is null ? null : ProjectionNativeImage.PrepareWindowsProjector();
#endif
        // Validate the bundle before consuming the sole first-setup reservation.
        reserve?.Invoke();
        CreatePrivateRoot(serviceRoot, files);
        CreatePrivateRoot(checkpointRoot, files);
#if UDDL_WIN_REGISTERED_WAL
        if (target is not null)
        {
            PrepareWindowsStage(target, create: true);
            publish!(serviceRoot, files);
        }
#endif
        MutationCredential.Provision(serviceRoot, original, files);
        using (var credential = MutationCredential.Open(serviceRoot, original))
            MutationCheckpoints.Provision(checkpointRoot, original, credential.Key, files);
        files.Directory(Path.Combine(serviceRoot, "requests"));
        files.Directory(Path.Combine(serviceRoot, "registrations"));
        files.Directory(Path.Combine(serviceRoot, "history"));
        files.Directory(Path.Combine(serviceRoot, "history", "candidates"));
        using (var credential = MutationCredential.Open(serviceRoot, original))
        using (var checkpoints = new MutationCheckpoints(checkpointRoot, original, credential.Key, files))
        using (var history = new MutationHistory(Path.Combine(serviceRoot, "history"), original, credential.Key, files, checkpoints))
            history.Initialize(ledger.EvaluateRetained());
        var keyPacket = Paths.ReadBounded(Path.Combine(serviceRoot, "journal-credential.v1"), 4096);
        var serviceId = Guid.NewGuid().ToString("D");
        var bindingBytes = EncodeServiceBinding(original, serviceRoot, checkpointRoot,
            principal, target, serviceId, Binary.Hex(SHA256.HashData(keyPacket)));
        // Automatic setup retains the exact final binding independently before
        // publishing it. A later retry can complete these same bytes, not mint a
        // replacement service identity or journal credential.
        retainBinding?.Invoke(bindingBytes);
        files.Publish(bindingPath, bindingBytes);
        ValidateBinding(ledger, serviceRoot, checkpointRoot, target);
    }


    // Only a configured first-setup grant plus a freshly authenticated Identity
    // call may reach this method. Normal Open is never a regeneration fallback.
    internal static void ProvisionOnValidatedCall(LedgerInstance ledger,
        MutationDatabaseTarget target, string serviceRoot, string checkpointRoot, DurableFiles files, string? projector = null)
    {
        if (CompleteRetainedSetupBinding(ledger, target, serviceRoot, checkpointRoot, files)) return;
        var reservation = FirstSetupReservation(ledger, target, serviceRoot, checkpointRoot);
        if (reservation is null) return;
        var (path, bytes) = reservation.Value;
        void Reserve()
        {
            files.Publish(path, bytes);
            ValidatePrivateFile(path);
            Errors.Require(Paths.ReadBounded(path, 128 * 1024).AsSpan().SequenceEqual(bytes),
                "SERVICE_SETUP_RECOVERY_REQUIRED", 4, "First-setup reservation readback differs.");
        }
#if UDDL_WIN_REGISTERED_WAL
        Action? reservationWriter = Reserve;
#else
        Reserve();
        Action? reservationWriter = null;
#endif
        ProvisionCore(ledger, serviceRoot, checkpointRoot, files, bindingBytes => {
#if UDDL_WAL_TARGET_READER
            // Publish only in a proven fresh, reserved location. Recovery must
            // validate the same installed pair, never silently replace it.
            if (OperatingSystem.IsLinux() && projector is not null)
                ProjectionNativeImage.InstallAutomatic(serviceRoot, projector, files);
#endif
            var retainedPath = path + ".binding";
            files.Publish(retainedPath, bindingBytes);
            ValidatePrivateFile(retainedPath);
            files.ConfirmNamespace(retainedPath, bindingBytes);
        }, target, reservationWriter);
    }

#if UDDL_WIN_REGISTERED_WAL
    [SupportedOSPlatform("windows")]
    internal static void PrepareWindowsStage(MutationDatabaseTarget target, bool create)
    {
        var stage = ProjectionStagingWriter.StageDirectory(target, create);
        ValidatePrivateRoot(stage, requireProtected: true);
    }
#endif

    // Registry publication validates eligibility without creating storage.
    internal static void ValidateFirstSetup(LedgerInstance ledger, MutationDatabaseTarget target,
        string serviceRoot, string checkpointRoot)
        => _ = FirstSetupReservation(ledger, target, serviceRoot, checkpointRoot);

    private static (string Path, byte[] Bytes)? FirstSetupReservation(LedgerInstance ledger,
        MutationDatabaseTarget target, string serviceRoot, string checkpointRoot)
    {
        serviceRoot = Paths.Absolute(serviceRoot);
        checkpointRoot = Paths.Absolute(checkpointRoot);
        ValidateStorageTarget(ledger, target);
        var bindingPath = NewBindingPath(ledger, target);
        // Existing or partial state follows normal verification/recovery. Do not
        // infer freshness from a failed Open or overwrite its original credential.
        if (ExistsOrRefuse(bindingPath) || ExistsOrRefuse(Path.Combine(ledger.Root, BindingName)) || ExistsOrRefuse(serviceRoot) || ExistsOrRefuse(checkpointRoot))
        {
            ValidateBinding(ledger, serviceRoot, checkpointRoot, target);
            return null;
        }
        var parent = Path.GetDirectoryName(checkpointRoot)!;
        ValidatePrivateRoot(Path.GetDirectoryName(serviceRoot)!, requireProtected: true);
        ValidatePrivateRoot(parent, requireProtected: true);
        foreach (var protectedRoot in new[] { ledger.Root, serviceRoot })
            Errors.Require(!parent.Equals(protectedRoot, PathComparison) &&
                !parent.StartsWith(protectedRoot + Path.DirectorySeparatorChar, PathComparison),
                "INVALID_ARGUMENT", 2, "First-setup reservation must remain outside instance and service-store backups.");
        var reservation = SetupReservationPath(checkpointRoot);
        // This independent, retained reservation outlives either child root.
        // Existence means a prior attempt, not permission to retry key creation.
        // Full witness loss/rollback is not detected by this local mechanism.
        Errors.Require(!ExistsOrRefuse(reservation),
            "SERVICE_SETUP_RECOVERY_REQUIRED", 4,
            "First setup was already reserved; restore or reconcile the original state without generating another credential.");
        _ = ledger.EvaluateRetained();
        var principal = ServicePrincipal();
        ValidateBindingCapacity(ledger.Manifest, serviceRoot, checkpointRoot, principal, target);
        var bytes = SetupReservationBytes(ledger, target, serviceRoot, checkpointRoot);
        Errors.Require(bytes.Length <= 128 * 1024, "RESOURCE_LIMIT", 5, "First-setup reservation exceeds its bound.");
        // Any subsequent failure retains the reservation and partial artifacts.
        // Completed state may reopen; an incomplete attempt cannot recreate keys.
        return (reservation, bytes);
    }

    internal static void CreatePrivateRoot(string root, DurableFiles files)
    {
        if (OperatingSystem.IsLinux())
        {
            LinuxServicePaths.RequirePrivateRoot(Path.GetDirectoryName(root)!);
            files.Directory(root);
            LinuxServicePaths.RequirePrivateRoot(root);
            return;
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        files.Directory(root);
        new DirectoryInfo(root).SetAccessControl(PrivateRootSecurity());
        ValidatePrivateRoot(root, requireProtected: true);
    }

    [SupportedOSPlatform("windows")]
    internal static DirectorySecurity PrivateRootSecurity()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User ?? throw new UnauthorizedAccessException("No service identity.");
        var security = new DirectorySecurity();
        security.SetOwner(sid);
        security.SetAccessRuleProtection(true, false);
        foreach (var trustee in new[] { sid, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) }.Distinct())
            security.AddAccessRule(new FileSystemAccessRule(trustee, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }
    internal static void ValidatePrivateRoot(string root, bool requireProtected = false)
    {
        if (OperatingSystem.IsLinux()) { LinuxServicePaths.RequirePrivateRoot(root); return; }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        Paths.Safe(root);
        ValidateSecurity(new DirectoryInfo(root).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), requireProtected);
    }

    internal static void ValidatePrivateFile(string path)
    {
        if (OperatingSystem.IsLinux()) { LinuxServicePaths.RequirePrivateFile(path); return; }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        Paths.Safe(path);
        ValidateSecurity(new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), false);
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateSecurity(FileSystemSecurity security, bool requireProtected)
    {
        var current = WindowsIdentity.GetCurrent().User ?? throw new UnauthorizedAccessException("No service identity.");
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        Errors.Require((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0 && descriptor.DiscretionaryAcl is not null,
            "SERVICE_STORAGE_UNTRUSTED", 4, "Service storage requires an explicit non-null discretionary ACL.");
        Errors.Require(!requireProtected || security.AreAccessRulesProtected,
            "SERVICE_STORAGE_UNTRUSTED", 4, "Service root must exclude inherited access grants.");
        Errors.Require(Equals(security.GetOwner(typeof(SecurityIdentifier)), current),
            "SERVICE_STORAGE_UNTRUSTED", 4, "Service storage is not owned by the current service identity.");
        var trusted = new HashSet<string>(StringComparer.Ordinal) { current.Value, "S-1-5-18", "S-1-5-32-544" };
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            Errors.Require(rule.AccessControlType != AccessControlType.Allow || trusted.Contains(rule.IdentityReference.Value),
                "SERVICE_STORAGE_UNTRUSTED", 4, "Service storage grants access beyond its service identity and host administrators.");
    }
    internal static void ValidateBinding(LedgerInstance ledger, string serviceRoot, string checkpointRoot, MutationDatabaseTarget? target = null)
    {
        serviceRoot = Paths.Absolute(serviceRoot);
        checkpointRoot = Paths.Absolute(checkpointRoot);
        ValidatePrivateRoot(serviceRoot, requireProtected: true);
        if (target is not null) ValidateStorageTarget(ledger, target);
        var path = ExistingBindingPath(ledger, target);
        var bytes = Paths.ReadBounded(path, 8192);
        using var document = StrictJson.Parse(bytes, 8192);
        Errors.Require(StrictJson.Integer(document.RootElement, "version") ==
            (Path.GetFileName(path) == BindingName ? 1 : 2),
            "SERVICE_BINDING_MISMATCH", 4, "Binding filename and private format version differ.");
        ValidateBindingBytes(ledger, serviceRoot, checkpointRoot, bytes, target);
    }
    private static void ValidateBindingBytes(LedgerInstance ledger, string serviceRoot, string checkpointRoot, byte[] bytes, MutationDatabaseTarget? target)
    {
        if (target is not null) ValidateStorageTarget(ledger, target);
        ValidateBindingBytesCore(ledger.Manifest, serviceRoot, checkpointRoot, bytes, target);
    }

    // Offline, service-owned diagnostics only. This intentionally needs no ledger
    // signing key and neither opens a live service nor repairs any original state.
    // Normal calls continue through ValidateOriginalTarget and per-call proof.
    internal static void ValidateRecoveryBinding(InstanceManifest original, MutationDatabaseRegistration registration)
    {
        var target = registration.Target;
        Errors.Require(original == new InstanceManifest(target.InstanceId, target.Signer,
            new LedgerBinding(target.LedgerId, target.GenesisHash)), "SERVICE_BINDING_MISMATCH", 4,
            "Recovery manifest differs from the protected original registration.");
        var path = Path.Combine(target.InstanceRoot,
            "mutation-service." + MutationCallBinding.TargetDigest(target) + ".binding.v2.json");
        Errors.Require(!ExistsOrRefuse(Path.Combine(target.InstanceRoot, BindingName)),
            "SERVICE_BINDING_MISMATCH", 4, "Keyless inspection requires an unambiguous location-bound recovery binding.");
        var bytes = Paths.ReadBounded(path, 8192);
        using var doc = StrictJson.Parse(bytes, 8192);
        Errors.Require(StrictJson.Integer(doc.RootElement, "version") == 2,
            "SERVICE_BINDING_MISMATCH", 4, "Keyless inspection requires the exact location-bound version.");
        ValidateBindingBytesCore(original, registration.ServiceRoot, registration.CheckpointRoot, bytes, target);
    }

    private static void ValidateBindingBytesCore(InstanceManifest original, string serviceRoot, string checkpointRoot,
        byte[] bytes, MutationDatabaseTarget? target)
    {
        ValidatePrivateRoot(serviceRoot, requireProtected: true);
        using var doc = StrictJson.Parse(bytes, 8192);
        var b = doc.RootElement;
        long version = StrictJson.Integer(b, "version");
        string[] fields = ["format", "version", "service_id", "instance_guid", "public_key_hex", "ledger_id_hex",
            "genesis_sha512", "service_root", "checkpoint_root", "service_principal", "credential_sha256"];
        StrictJson.Fields(b, version == 2 ? [.. fields, "target_digest", "database_path", "instance_root"] : fields);
        Errors.Require(version is 1 or 2, "SERVICE_BINDING_MISMATCH", 4, "Unsupported service binding version.");
        if (version == 2)
        {
            Errors.Require(target is not null, "SERVICE_BINDING_MISMATCH", 4, "Location-bound recovery requires its exact original target.");
            Errors.Require(StrictJson.Text(b, "target_digest") == MutationCallBinding.TargetDigest(target!) &&
                StrictJson.Text(b, "database_path") == target!.DatabasePath &&
                StrictJson.Text(b, "instance_root") == target.InstanceRoot,
                "SERVICE_BINDING_MISMATCH", 4, "Recovery binding belongs to another original location; do not retarget it.");
        }
        _ = StrictJson.Uuid(StrictJson.Text(b, "service_id"));

        var principal = ServicePrincipal();
        Errors.Require(StrictJson.Text(b, "format") == "UDDL-MUTATION-SERVICE" &&
            StrictJson.Uuid(StrictJson.Text(b, "instance_guid")) == original.InstanceId &&
            StrictJson.Text(b, "public_key_hex") == original.PublicKey &&
            StrictJson.Text(b, "ledger_id_hex") == original.Binding?.LedgerId &&
            StrictJson.Text(b, "genesis_sha512") == original.Binding?.GenesisHash &&
            Paths.Absolute(StrictJson.Text(b, "service_root")).Equals(serviceRoot, PathComparison) &&
            Paths.Absolute(StrictJson.Text(b, "checkpoint_root")).Equals(checkpointRoot, PathComparison) &&
            StrictJson.Text(b, "service_principal") == principal,
            "SERVICE_BINDING_MISMATCH", 4, "Service root, original identity or service principal differs from the explicit binding.");
        ValidatePrivateFile(Path.Combine(serviceRoot, "journal-credential.v1"));
        var packet = Paths.ReadBounded(Path.Combine(serviceRoot, "journal-credential.v1"), 4096);
        Errors.Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(packet), StrictJson.Hex(StrictJson.Text(b, "credential_sha256"), 32)),
            "JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Original journal credential differs from its provisioned pin.");
        foreach (var child in new[] { "requests", "registrations", "history" }) ValidatePrivateRoot(Path.Combine(serviceRoot, child));
        ValidatePrivateRoot(checkpointRoot, requireProtected: true);
    }
}
