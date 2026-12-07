using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;

namespace UserDimensions.Ledger;

// Offline service-account setup only, never a missing-root fallback in the host.
// The witness stays outside both catalog trees and survives either tree's loss.
[SupportedOSPlatform("windows")]
internal static class MutationCatalogSetup
{
    private const int MaxBytes = 128 * 1024, MaxWitnessEntries = 256;
    private sealed record Setup(string Service, string Checkpoint, string Reservation,
        byte[] ReservationBytes, byte[] ReadyBytes)
    {
        internal string Ready => Reservation + ".ready";
    }

    private static Setup Describe(Guid registry, string principal, MutationAdmissionRoots roots)
    {
        var service = Paths.Absolute(roots.ServiceParent);
        var checkpoint = Paths.Absolute(roots.CheckpointParent);
        var witness = Path.GetDirectoryName(checkpoint)!;
        Errors.Require(registry != Guid.Empty && principal == WindowsIdentity.GetCurrent().User?.Value &&
            !Overlaps(service, checkpoint) && !Within(witness, service),
            "SERVICE_BINDING_MISMATCH", 4, "Catalog setup identity or independent root layout is invalid.");
        var reservation = Path.Combine(witness, ".uddl-catalog-setup-" + registry.ToString("N") + ".json");
        var bytes = StrictJson.Write(new {
            format = "UDDL-CATALOG-SETUP", version = 1, registry_id = registry.ToString("D"),
            service_principal = principal, service_parent = service, checkpoint_parent = checkpoint
        });
        var ready = StrictJson.Write(new {
            format = "UDDL-CATALOG-SETUP-COMPLETE", version = 1,
            reservation_sha256 = Binary.Hex(SHA256.HashData(bytes))
        });
        Errors.Require(bytes.Length <= MaxBytes && ready.Length <= MaxBytes,
            "RESOURCE_LIMIT", 5, "Catalog setup evidence exceeds its bound.");
        return new(service, checkpoint, reservation, bytes, ready);
    }

    // Existing independently installed private roots retain their prior contract.
    // Once this setup protocol has left evidence, neither missing completion nor
    // a missing parent may be treated as that legacy installation case.
    internal static void ValidateIfPresent(Guid registry, string principal, MutationAdmissionRoots roots)
    {
        var setup = Describe(registry, principal, roots);
        bool reserved = Exists(DurableFiles.ConfirmationSource(setup.Reservation));
        bool ready = Exists(DurableFiles.ConfirmationSource(setup.Ready));
        if (!reserved && !ready) return;
        MutationServiceStorage.ValidatePrivateRoot(Path.GetDirectoryName(setup.Reservation)!, requireProtected: true);
        Errors.Require(reserved && ready && Exists(setup.Reservation) && Exists(setup.Ready),
            "SERVICE_CATALOG_SETUP_REQUIRED", 4,
            "Catalog setup is unresolved; complete the original offline setup without replacing state.");
        ReadExact(setup.Reservation, setup.ReservationBytes);
        ReadExact(setup.Ready, setup.ReadyBytes);
        ValidateRoots(setup);
    }

    // Caller owns the same machine-service lease as normal host operation and
    // has verified the configured SCM service SID. No database/key is opened.
    internal static void Provision(MutationRegistry registry, string registryPath, DurableFiles files, Action beforeWrite)
    {
        Errors.Require(registry.AutomaticLocations is not null && registry.Databases.Count == 0,
            "INVALID_ARGUMENT", 2, "Catalog setup requires an automatic-only registry with no explicit database bindings.");
        var setup = Describe(registry.Id, registry.ServicePrincipal, registry.AutomaticLocations!);
        MutationServiceStorage.ValidatePrivateRoot(Path.GetDirectoryName(setup.Service)!, requireProtected: true);
        MutationServiceStorage.ValidatePrivateRoot(Path.GetDirectoryName(setup.Reservation)!, requireProtected: true);
        registryPath = Paths.Absolute(registryPath);
        Errors.Require(!Within(registryPath, setup.Service) && !Within(registryPath, setup.Checkpoint) &&
            !registryPath.Equals(setup.Reservation, StringComparison.OrdinalIgnoreCase) &&
            !registryPath.Equals(setup.Ready, StringComparison.OrdinalIgnoreCase),
            "INVALID_ARGUMENT", 2, "Registry must remain outside the two catalog roots and setup evidence.");
        bool reserved = Exists(DurableFiles.ConfirmationSource(setup.Reservation));
        bool ready = Exists(DurableFiles.ConfirmationSource(setup.Ready));
        bool service = Exists(setup.Service), checkpoint = Exists(setup.Checkpoint);
        if (reserved)
        {
            ReadExact(DurableFiles.ConfirmationSource(setup.Reservation), setup.ReservationBytes);
            Errors.Require(service && checkpoint, "SERVICE_CATALOG_SETUP_REQUIRED", 4,
                "Reserved catalog roots are missing or partial; never recreate earlier recovery storage.");
            ValidateRoots(setup);
            if (ready) ReadExact(DurableFiles.ConfirmationSource(setup.Ready), setup.ReadyBytes);
            else
            {
                RequireEmpty(setup.Service);
                RequireEmpty(setup.Checkpoint);
            }
        }
        else Errors.Require(!ready && !service && !checkpoint, "OUTPUT_EXISTS", 4,
            "First catalog setup requires new roots and no prior setup artifacts.");
        // Interrupted anonymous publications cannot be silently skipped even if
        // the canonical reservation/completion name is absent.
        int count = 0;
        foreach (var entry in Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(setup.Reservation)!))
        {
            Errors.Require(++count <= MaxWitnessEntries, "RESOURCE_LIMIT", 5, "Setup witness inventory exceeds its bound.");
            Paths.Safe(entry);
            var name = Path.GetFileName(entry);
            Errors.Require(!name.StartsWith(".uddl-", StringComparison.Ordinal) || !name.EndsWith(".tmp", StringComparison.Ordinal),
                "SERVICE_CATALOG_SETUP_REQUIRED", 4, "Unresolved setup publication temporary remains.");
        }
        int additions = reserved ? (ready ? 0 : 1) :
            3 + (Path.GetDirectoryName(setup.Service)!.Equals(Path.GetDirectoryName(setup.Reservation),
                StringComparison.OrdinalIgnoreCase) ? 1 : 0);
        Errors.Require(count <= MaxWitnessEntries - additions, "RESOURCE_LIMIT", 5,
            "Catalog setup lacks capacity for its completion evidence and roots.");
        beforeWrite();
        if (!reserved) files.Publish(setup.Reservation, setup.ReservationBytes);
        files.ConfirmNamespace(setup.Reservation, setup.ReservationBytes);
        if (!reserved)
        {
            MutationServiceStorage.CreatePrivateRoot(setup.Service, files);
            MutationServiceStorage.CreatePrivateRoot(setup.Checkpoint, files);
        }
        ValidateRoots(setup);
        if (!ready) files.Publish(setup.Ready, setup.ReadyBytes);
        files.ConfirmNamespace(setup.Ready, setup.ReadyBytes);
        ValidateIfPresent(registry.Id, registry.ServicePrincipal, registry.AutomaticLocations!);
    }

    private static void ValidateRoots(Setup setup)
    {
        MutationServiceStorage.ValidatePrivateRoot(setup.Service, requireProtected: true);
        MutationServiceStorage.ValidatePrivateRoot(setup.Checkpoint, requireProtected: true);
    }
    private static void RequireEmpty(string root)
        => Errors.Require(!Directory.EnumerateFileSystemEntries(root).Any(), "SERVICE_CATALOG_SETUP_REQUIRED", 4,
            "Unconfirmed catalog setup contains existing state; preserve it without adoption.");
    private static void ReadExact(string path, byte[] bytes)
    {
        MutationServiceStorage.ValidatePrivateFile(path);
        Errors.Require(Paths.ReadBounded(path, MaxBytes).AsSpan().SequenceEqual(bytes),
            "SERVICE_CATALOG_SETUP_REQUIRED", 4, "Catalog setup evidence differs from its original configuration.");
    }
    private static bool Within(string path, string root)
        => path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
           path.StartsWith(Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    private static bool Overlaps(string a, string b) => Within(a, b) || Within(b, a);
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
    }
}
