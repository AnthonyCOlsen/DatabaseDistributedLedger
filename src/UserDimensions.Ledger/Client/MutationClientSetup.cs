using System.Runtime.Versioning;
using System.Security.Principal;

namespace UserDimensions.Ledger;

// First-use local correlation only. No service request, producer permission or
// publication is created here. Existing/incomplete spools never initialize again.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal static class MutationClientSetup
{
    private const string ParentMarker = "client-request-parent.v1";
    private const int MaxEntries = 2048;

    private static byte[] ParentBytes(string sid, string application, string parent)
        => StrictJson.Write(new {
            format = "UDDL-CLIENT-SETUP-PARENT", version = 1,
            principal = sid, application_root = application, spool_parent = parent
        });

#if UDDL_WAL_TARGET_READER
    // Module startup can precede the first managed open. Initialize only
    // the neutral private parent in a fresh profile, under the same lease
    // as explicit provisioning. An existing parent is never adopted here.
    internal static void EnsureFreshLogParent(string local, DurableFiles files)
    {
        var application = Path.Combine(local, "UDDL");
        var parent = Path.Combine(application, "ClientRequests");
        if (Exists(application)) return;
        using var lease = Acquire("client-spool-parent:" + Paths.LeaseName(parent));
        if (Exists(application)) return;
        var bytes = ParentBytes(MutationServiceStorage.ServicePrincipal(), application, parent);
        Errors.Require(bytes.Length <= 128 * 1024, "RESOURCE_LIMIT", 5, "Client setup evidence exceeds its bound.");
        if (OperatingSystem.IsLinux())
        {
            var uid = LinuxServicePaths.EffectiveUid();
            LinuxServicePaths.RequireParents(application, uid);
            Errors.Require(LinuxServicePaths.Inspect(local).Owner == uid, "CLIENT_CONFIGURATION_UNAVAILABLE", 4,
                "The local application directory must belong to the client.");
            files.Directory(application);
            LinuxServicePaths.RequirePrivateRoot(application);
        }
        else MutationServiceStorage.CreatePrivateRoot(application, files);
        var marker = Path.Combine(application, ParentMarker);
        files.Publish(marker, bytes);
        files.ConfirmNamespace(marker, bytes);
        MutationServiceStorage.CreatePrivateRoot(parent, files);
    }
#endif

    internal static void Ensure(MutationDatabaseTarget target, MutationClientRoute route,
        bool requireNew = false, Action? beforeWrite = null)
    {
        target = MutationCallBinding.Create(target, MutationCallOperation.Identity, target.InstanceId).Target;
        MutationClientConnection.VerifyTargetIdentity(target);
        var root = MutationInstalledClient.SpoolRoot(target);
        var parent = Path.GetDirectoryName(root)!;
        var application = Path.GetDirectoryName(parent)!;
        var local = Path.GetDirectoryName(application)!;
        Paths.Safe(local);
        Errors.Require(Directory.Exists(local), "CLIENT_CONFIGURATION_UNAVAILABLE", 4,
            "The current user's local application directory must already exist.");
        // Same nonblocking ownership order for native open and explicit setup.
        // No asynchronous work occurs while these thread-affine leases are held.
        using var parentOwner = Acquire("client-spool-parent:" + Paths.LeaseName(parent));
        using var owner = Acquire("client-spool:" + Paths.LeaseName(root));
        bool applicationExists = Exists(application);
        bool parentExists = applicationExists && Exists(parent);
        bool rootExists = parentExists && Exists(root);
        if (rootExists)
        {
            Errors.Require(!requireNew, "OUTPUT_EXISTS", 4,
                "Existing client storage must reopen without initialization.");
            _ = new MutationClientSpool(root, target, new(), route);
            return;
        }
        foreach (var path in new[] { target.DatabasePath, target.InstanceRoot })
            Errors.Require(!Overlaps(application, path), "INVALID_ARGUMENT", 2,
                "Client setup must remain outside the database and its support tree.");
        var sid = MutationServiceStorage.ServicePrincipal();
        byte[] parentBytes;
        var marker = Path.Combine(application, ParentMarker);
        var reservation = Reservation(application, target);
        var reservationBytes = ReservationBytes(target, sid, root, route);
        var files = new DurableFiles();
        if (applicationExists)
        {
            MutationServiceStorage.ValidatePrivateRoot(application, requireProtected: true);
            // Legacy or interrupted parent setup is not evidence of never having
            // held this target's requests. Do not adopt it as a new empty parent.
            Errors.Require(parentExists && Exists(DurableFiles.ConfirmationSource(marker)),
                "CLIENT_SETUP_RECOVERY_REQUIRED", 4,
                "Prior client parent evidence is missing or incomplete; preserve it without automatic migration.");
            MutationServiceStorage.ValidatePrivateRoot(parent, requireProtected: true);
            var markerSource = DurableFiles.ConfirmationSource(marker);
            MutationServiceStorage.ValidatePrivateFile(markerSource);
            parentBytes = Paths.ReadBounded(markerSource, 128 * 1024);
            ValidateParent(parentBytes, application, parent);
            int count = 0;
            foreach (var entry in Directory.EnumerateFileSystemEntries(application))
            {
                Errors.Require(++count < MaxEntries, "RESOURCE_LIMIT", 5, "Client setup inventory exceeds its bound.");
                Paths.Safe(entry);
                Errors.Require(!Path.GetFileName(entry).StartsWith(".uddl-", StringComparison.Ordinal),
                    "CLIENT_SETUP_RECOVERY_REQUIRED", 4, "Unresolved client setup temporary remains.");
            }
            Errors.Require(!Exists(DurableFiles.ConfirmationSource(reservation)),
                "CLIENT_SETUP_RECOVERY_REQUIRED", 4,
                "This target was already reserved; missing client requests cannot become a fresh spool.");
        }
        else parentBytes = ParentBytes(sid, application, parent);
        Errors.Require(parentBytes.Length <= 128 * 1024 && reservationBytes.Length <= 128 * 1024,
            "RESOURCE_LIMIT", 5, "Client setup evidence exceeds its bound.");
        // The reservation lives outside the per-target spool and its parent, so
        // loss of either never authorizes regeneration. Loss/rollback of the
        // whole user application tree and every witness is not detected locally.
        beforeWrite?.Invoke();
        if (!applicationExists)
        {
            if (OperatingSystem.IsLinux())
            {
                var uid = LinuxServicePaths.EffectiveUid();
                LinuxServicePaths.RequireParents(application, uid);
                Errors.Require(LinuxServicePaths.Inspect(local).Owner == uid, "CLIENT_CONFIGURATION_UNAVAILABLE", 4,
                    "The local application directory must belong to the client.");
                files.Directory(application);
                LinuxServicePaths.RequirePrivateRoot(application);
            }
            else MutationServiceStorage.CreatePrivateRoot(application, files);
            files.Publish(marker, parentBytes);
            files.ConfirmNamespace(marker, parentBytes);
            MutationServiceStorage.CreatePrivateRoot(parent, files);
        }
        else files.ConfirmNamespace(marker, parentBytes);
        files.Publish(reservation, reservationBytes);
        MutationServiceStorage.ValidatePrivateFile(reservation);
        files.ConfirmNamespace(reservation, reservationBytes);
        MutationServiceStorage.CreatePrivateRoot(root, files);
        MutationClientSpool.ProvisionEmpty(root, target, files, route);
        _ = new MutationClientSpool(root, target, files, route);
    }

    // Lookup and legacy routing cannot forget a disposable association simply
    // because a database setting or the primary spool is missing.
    internal static void RequireOriginalRoute(MutationDatabaseTarget target, MutationClientRoute? route,
        Guid? request = null, bool requireSpool = false)
    {
        var root = MutationInstalledClient.SpoolRoot(target);
        var parent = Path.GetDirectoryName(root)!;
        var application = Path.GetDirectoryName(parent)!;
        bool applicationExists = Exists(application);
        if (applicationExists)
        {
            MutationServiceStorage.ValidatePrivateRoot(application, requireProtected: true);
            var reservation = Reservation(application, target);
            if (Exists(DurableFiles.ConfirmationSource(reservation)))
            {
                var source = DurableFiles.ConfirmationSource(reservation);
                MutationServiceStorage.ValidatePrivateFile(source);
                ValidateReservation(Paths.ReadBounded(source, 128 * 1024), target, root, route);
            }
            if (Exists(parent) && Exists(root))
            {
                var spool = new MutationClientSpool(root, target, new(), route);
                if (route?.Disposable is not null && request is { } original) spool.RequireKnownRequest(original);
                return;
            }
        }
        Errors.Require(!requireSpool, "CLIENT_CORRELATION_INVALID", 4,
            "The original disposable client spool is unavailable.");
    }

    // A Windows setup SID records who created the evidence. Validate its
    // canonical spelling in the exact original record without requiring the
    // same caller. The disposable service principal still comes from the route.
    private static string EvidencePrincipal(byte[] bytes, string code)
    {
        if (!OperatingSystem.IsWindows()) return MutationServiceStorage.ServicePrincipal();
        try
        {
            using var document = StrictJson.Parse(bytes, 128 * 1024);
            return new SecurityIdentifier(StrictJson.Text(document.RootElement, "principal")).Value;
        }
        catch (Exception e) when (e is LedgerException or KeyNotFoundException or InvalidOperationException or ArgumentException)
        {
            throw new LedgerException(code, 4, "Invalid client setup evidence.");
        }
    }

    internal static void ValidateParent(byte[] bytes, string application, string parent)
    {
        const string code = "CLIENT_SETUP_RECOVERY_REQUIRED";
        var principal = EvidencePrincipal(bytes, code);
        Errors.Require(bytes.AsSpan().SequenceEqual(ParentBytes(principal, application, parent)),
            code, 4, "Client setup parent binding differs.");
    }

    internal static void ValidateReservation(byte[] bytes, MutationDatabaseTarget target, string root,
        MutationClientRoute? route)
    {
        const string code = "CLIENT_CORRELATION_INVALID";
        var principal = EvidencePrincipal(bytes, code);
        Errors.Require(bytes.AsSpan().SequenceEqual(ReservationBytes(target, principal, root, route)),
            code, 4, "The retained client setup belongs to another original host or target.");
    }

    private static string Reservation(string application, MutationDatabaseTarget target)
        => Path.Combine(application, "client-setup-" + MutationCallBinding.TargetDigest(target) + ".v1");

    private static byte[] ReservationBytes(MutationDatabaseTarget target, string sid, string root,
        MutationClientRoute? route)
    {
        var digest = MutationCallBinding.TargetDigest(target);
        if (OperatingSystem.IsLinux())
        {
            var unix = route?.Unix ?? throw new LedgerException("CLIENT_CORRELATION_INVALID", 4, "Linux client route is missing.");
            return StrictJson.Write(new { format = "UDDL-CLIENT-FIRST-SETUP", version = 3, principal = sid,
                target_digest = digest, spool_root = root, service_uid = unix.ServiceUid, socket_path = unix.SocketPath });
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var disposable = route?.Disposable;
        if (disposable is null)
            return StrictJson.Write(new {
                format = "UDDL-CLIENT-FIRST-SETUP", version = 1, principal = sid,
                target_digest = digest, spool_root = root
            });
        return StrictJson.Write(new {
            format = "UDDL-CLIENT-FIRST-SETUP", version = 2, principal = sid,
            target_digest = digest, spool_root = root, host_scope = disposable.Id,
            pipe_name = disposable.PipeName, service_principal = disposable.Principal, scope_root = disposable.Root
        });
    }

    private static IdentityLease Acquire(string name)
    {
        try { return new IdentityLease(name); }
        catch (LedgerException e) when (e.Code == "DUPLICATE_INSTANCE")
        {
            throw new LedgerException("CLIENT_CONNECTION_BUSY", 5,
                "Another client setup owns this local recovery namespace; no mutation was submitted.");
        }
    }

    private static bool Overlaps(string a, string b)
        => a.Equals(b, Paths.Comparison) ||
           a.StartsWith(Path.TrimEndingDirectorySeparator(b) + Path.DirectorySeparatorChar, Paths.Comparison) ||
           b.StartsWith(Path.TrimEndingDirectorySeparator(a) + Path.DirectorySeparatorChar, Paths.Comparison);

    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException)
        {
            var parent = Path.GetDirectoryName(path)!;
            Paths.Safe(parent);
            using var entries = Directory.EnumerateFileSystemEntries(parent).GetEnumerator();
            _ = entries.MoveNext();
            return false;
        }
        // Missing parent, inaccessible paths and I/O uncertainty are not absence.
    }
}
