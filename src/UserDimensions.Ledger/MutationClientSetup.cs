using System.Runtime.Versioning;
using System.Security.Principal;

namespace UserDimensions.Ledger;

// First-use local correlation only. No service request, producer permission or
// publication is created here. Existing/incomplete spools never initialize again.
[SupportedOSPlatform("windows")]
internal static class MutationClientSetup
{
    private const string ParentMarker = "client-request-parent.v1";
    private const int MaxEntries = 2048;

    internal static void Ensure(MutationDatabaseTarget target, bool requireNew = false, Action? beforeWrite = null)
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
        using var parentOwner = Acquire("client-spool-parent:" + parent.ToUpperInvariant());
        using var owner = Acquire("client-spool:" + root.ToUpperInvariant());
        bool applicationExists = Exists(application);
        bool parentExists = applicationExists && Exists(parent);
        bool rootExists = parentExists && Exists(root);
        if (rootExists)
        {
            Errors.Require(!requireNew, "OUTPUT_EXISTS", 4,
                "Existing client storage must reopen without initialization.");
            _ = new MutationClientSpool(root, target, new());
            return;
        }
        foreach (var path in new[] { target.DatabasePath, target.InstanceRoot })
            Errors.Require(!Overlaps(application, path), "INVALID_ARGUMENT", 2,
                "Client setup must remain outside the database and its support tree.");
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? throw new UnauthorizedAccessException("No client identity.");
        var parentBytes = StrictJson.Write(new {
            format = "UDDL-CLIENT-SETUP-PARENT", version = 1,
            principal = sid, application_root = application, spool_parent = parent
        });
        var marker = Path.Combine(application, ParentMarker);
        var reservation = Path.Combine(application, "client-setup-" + MutationCallBinding.TargetDigest(target) + ".v1");
        var reservationBytes = StrictJson.Write(new {
            format = "UDDL-CLIENT-FIRST-SETUP", version = 1, principal = sid,
            target_digest = MutationCallBinding.TargetDigest(target), spool_root = root
        });
        Errors.Require(parentBytes.Length <= 128 * 1024 && reservationBytes.Length <= 128 * 1024,
            "RESOURCE_LIMIT", 5, "Client setup evidence exceeds its bound.");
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
            Errors.Require(Paths.ReadBounded(markerSource, 128 * 1024).AsSpan().SequenceEqual(parentBytes),
                "CLIENT_SETUP_RECOVERY_REQUIRED", 4, "Client setup parent binding differs.");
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
        // The reservation lives outside the per-target spool and its parent, so
        // loss of either never authorizes regeneration. Loss/rollback of the
        // whole user application tree and every witness is not detected locally.
        beforeWrite?.Invoke();
        if (!applicationExists)
        {
            MutationServiceStorage.CreatePrivateRoot(application, files);
            files.Publish(marker, parentBytes);
            files.ConfirmNamespace(marker, parentBytes);
            MutationServiceStorage.CreatePrivateRoot(parent, files);
        }
        else files.ConfirmNamespace(marker, parentBytes);
        files.Publish(reservation, reservationBytes);
        MutationServiceStorage.ValidatePrivateFile(reservation);
        files.ConfirmNamespace(reservation, reservationBytes);
        MutationServiceStorage.CreatePrivateRoot(root, files);
        MutationClientSpool.ProvisionEmpty(root, target, files);
        _ = new MutationClientSpool(root, target, files);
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
        => a.Equals(b, StringComparison.OrdinalIgnoreCase) ||
           a.StartsWith(Path.TrimEndingDirectorySeparator(b) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
           b.StartsWith(Path.TrimEndingDirectorySeparator(a) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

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
