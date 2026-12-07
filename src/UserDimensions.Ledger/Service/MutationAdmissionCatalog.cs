using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Dedicated, preinstalled service-owned parents. These are configuration, never
// client-provided paths. Routing evidence is not request custody or authority.
internal sealed record MutationAdmissionRoots(string ServiceParent, string CheckpointParent);

[SupportedOSPlatform("windows")]
internal sealed class MutationAdmissionCatalog
{
    private const int MaxLocations = 64, MaxRecordBytes = 128 * 1024;
    private readonly Guid registry;
    private readonly string principal;
    private readonly MutationAdmissionRoots roots;
    private readonly MutationDisposableHost? excludedDisposable;
    private readonly DurableFiles files = new();
    private readonly Dictionary<string, MutationDatabaseRegistration> retained;
    internal IReadOnlyList<MutationDatabaseRegistration> Registrations => retained.Values.ToArray();

    internal MutationAdmissionCatalog(Guid registry, string principal, MutationAdmissionRoots roots,
        IEnumerable<MutationDatabaseRegistration> configured, MutationDisposableHost? excludedDisposable = null)
    {
        this.registry = registry; this.principal = principal;
        this.excludedDisposable = excludedDisposable;
        this.roots = new(Paths.Absolute(roots.ServiceParent), Paths.Absolute(roots.CheckpointParent));
        Errors.Require(!Overlaps(this.roots.ServiceParent, this.roots.CheckpointParent),
            "SERVICE_BINDING_MISMATCH", 4, "Automatic service and checkpoint parents must be independent.");
        foreach (var registration in configured)
            foreach (var path in new[] { registration.Target.DatabasePath, registration.Target.InstanceRoot,
                         registration.ServiceRoot, registration.CheckpointRoot })
                RequireOutsideParents(path);
        MutationCatalogSetup.ValidateIfPresent(registry, principal, this.roots);
        retained = ReadInventory();
    }

    private static bool Overlaps(string a, string b)
        => a.Equals(b, StringComparison.OrdinalIgnoreCase) ||
           a.StartsWith(Path.TrimEndingDirectorySeparator(b) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
           b.StartsWith(Path.TrimEndingDirectorySeparator(a) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private void RequireOutsideParents(string path)
    {
        Errors.Require(!Overlaps(path, roots.ServiceParent) && !Overlaps(path, roots.CheckpointParent),
            "SERVICE_BINDING_MISMATCH", 4, "Database/configured recovery paths overlap automatic service storage.");
    }

    internal MutationDatabaseRegistration Describe(MutationDatabaseTarget target)
    {
        RequireOutsideParents(target.DatabasePath);
        RequireOutsideParents(target.InstanceRoot);
        excludedDisposable?.RequireOutside(target.DatabasePath);
        excludedDisposable?.RequireOutside(target.InstanceRoot);
        string slot = MutationCallBinding.TargetDigest(target);
        var registration = new MutationDatabaseRegistration(target,
            Path.Combine(roots.ServiceParent, slot), Path.Combine(roots.CheckpointParent, slot), true);
        MutationServiceStorage.ValidateNewBindingCapacity(target, registration.ServiceRoot,
            registration.CheckpointRoot, principal);
        return registration;
    }

    private string RecordPath(MutationDatabaseRegistration registration)
        => Path.Combine(roots.CheckpointParent, "location-" + MutationCallBinding.TargetDigest(registration.Target) + ".json");

    private byte[] Encode(MutationDatabaseRegistration registration) => StrictJson.Write(new {
        format = "UDDL-LOCATION-CATALOG", version = 1, registry_id = registry.ToString("D"), service_principal = principal,
        target = new {
            database_path = registration.Target.DatabasePath, instance_root = registration.Target.InstanceRoot,
            instance_id = registration.Target.InstanceId.ToString("D"), signer = registration.Target.Signer,
            ledger_id = registration.Target.LedgerId, genesis_hash = registration.Target.GenesisHash
        },
        service_root = registration.ServiceRoot, checkpoint_root = registration.CheckpointRoot
    });

    // Caller serializes catalog operations and owns the machine service lease.
    // Every retained route survives inactivity; it is not a permanent lockout.
    internal void ConfirmRetained()
    {
        var current = ReadInventory();
        RequireRetained(current);
        Errors.Require(current.Count == retained.Count, "SERVICE_CATALOG_CHANGED", 4,
            "Catalog changed outside its owning service; preserve the complete inventory.");
        foreach (var entry in current.Values) Confirm(entry);
    }

    internal void Retain(MutationDatabaseRegistration registration)
    {
        Errors.Require(registration == Describe(registration.Target), "SERVICE_BINDING_MISMATCH", 4,
            "Automatic registration must use its original deterministic recovery roots.");
        var current = ReadInventory();
        RequireRetained(current);
        string key = registration.Target.DatabasePath;
        if (current.TryGetValue(key, out var existing))
        {
            Errors.Require(existing == registration && current.Count <= retained.Count + 1 &&
                current.Values.All(value => retained.ContainsKey(value.Target.DatabasePath) || value == registration),
                "SERVICE_BINDING_MISMATCH", 4, "Existing catalog target cannot be reassigned.");
            // A completed original record after a lost reply is reconciled, not
            // replaced. No missing credential or P/A state is recreated here.
            Confirm(existing);
            retained[key] = existing;
            return;
        }
        Errors.Require(current.Count == retained.Count && current.Count < MaxLocations,
            "SERVICE_CATALOG_CHANGED", 4, "Unresolved or full automatic location inventory.");
        byte[] bytes = Encode(registration);
        Errors.Require(bytes.Length <= MaxRecordBytes, "RESOURCE_LIMIT", 5, "Catalog record exceeds its bound.");
        files.Publish(RecordPath(registration), bytes);
        Confirm(registration);
        retained.Add(key, registration);
    }

    private void RequireRetained(Dictionary<string, MutationDatabaseRegistration> current)
    {
        foreach (var prior in retained)
            Errors.Require(current.TryGetValue(prior.Key, out var actual) && actual == prior.Value,
                "SERVICE_CATALOG_ROLLBACK", 4, "Known routing evidence is missing or changed; do not create replacement recovery state.");
    }

    private void Confirm(MutationDatabaseRegistration registration)
    {
        var path = RecordPath(registration);
        var source = DurableFiles.ConfirmationSource(path);
        MutationServiceStorage.ValidatePrivateFile(source);
        var bytes = Encode(registration);
        Errors.Require(Paths.ReadBounded(source, MaxRecordBytes).AsSpan().SequenceEqual(bytes),
            "SERVICE_CATALOG_CHANGED", 4, "Catalog readback differs from its exact original routing record.");
        files.ConfirmNamespace(path, bytes);
    }

    // Both parents are dedicated to this catalog. Enumerate bounded immediate
    // children, including temporary and confirmation artifacts. A missing record
    // with surviving roots/reservation is unresolved, never a fresh location.
    // Loss/rollback of every independent witness is not detectable locally.
    private Dictionary<string, MutationDatabaseRegistration> ReadInventory()
    {
        MutationServiceStorage.ValidatePrivateRoot(roots.ServiceParent, requireProtected: true);
        MutationServiceStorage.ValidatePrivateRoot(roots.CheckpointParent, requireProtected: true);
        var serviceEntries = Entries(roots.ServiceParent);
        var checkpointEntries = Entries(roots.CheckpointParent);
        var result = new Dictionary<string, MutationDatabaseRegistration>(StringComparer.OrdinalIgnoreCase);
        var allowedService = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allowedCheckpoint = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in checkpointEntries)
        {
            var name = Path.GetFileName(entry);
            if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            if (!name.StartsWith("location-", StringComparison.Ordinal) || !name.EndsWith(".json", StringComparison.Ordinal)) continue;
            var path = Path.Combine(roots.CheckpointParent, name);
            var source = DurableFiles.ConfirmationSource(path);
            MutationServiceStorage.ValidatePrivateFile(source);
            var raw = Paths.ReadBounded(source, MaxRecordBytes);
            using var doc = StrictJson.Parse(raw, MaxRecordBytes);
            var value = doc.RootElement;
            StrictJson.Fields(value, "format", "version", "registry_id", "service_principal", "target", "service_root", "checkpoint_root");
            Errors.Require(StrictJson.Text(value, "format") == "UDDL-LOCATION-CATALOG" && StrictJson.Integer(value, "version") == 1 &&
                StrictJson.Uuid(StrictJson.Text(value, "registry_id")) == registry && StrictJson.Text(value, "service_principal") == principal,
                "SERVICE_CATALOG_INVALID", 4, "Catalog belongs to another service configuration.");
            var targetJson = value.GetProperty("target");
            StrictJson.Fields(targetJson, "database_path", "instance_root", "instance_id", "signer", "ledger_id", "genesis_hash");
            var target = new MutationDatabaseTarget(StrictJson.Text(targetJson, "database_path"), StrictJson.Text(targetJson, "instance_root"),
                StrictJson.Uuid(StrictJson.Text(targetJson, "instance_id")), StrictJson.Text(targetJson, "signer"),
                StrictJson.Text(targetJson, "ledger_id"), StrictJson.Text(targetJson, "genesis_hash"));
            target = MutationCallBinding.Create(target, MutationCallOperation.Identity, registry).Target;
            var registration = Describe(target);
            Errors.Require(StrictJson.Text(value, "service_root") == registration.ServiceRoot &&
                StrictJson.Text(value, "checkpoint_root") == registration.CheckpointRoot && RecordPath(registration) == path &&
                raw.AsSpan().SequenceEqual(Encode(registration)), "SERVICE_CATALOG_INVALID", 4, "Catalog bindings or bytes differ.");
            Errors.Require(result.Count < MaxLocations && result.TryAdd(target.DatabasePath, registration),
                "SERVICE_CATALOG_INVALID", 4, "Duplicate or excessive catalog locations.");
            allowedService.Add(registration.ServiceRoot);
            allowedCheckpoint.Add(registration.CheckpointRoot);
            allowedCheckpoint.Add(path);
            allowedCheckpoint.Add(Path.Combine(roots.CheckpointParent, ".confirm-" + name));
            var slot = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(registration.CheckpointRoot.ToUpperInvariant())));
            var reservationName = ".uddl-first-setup-" + slot + ".json";
            allowedCheckpoint.Add(Path.Combine(roots.CheckpointParent, reservationName));
            allowedCheckpoint.Add(Path.Combine(roots.CheckpointParent, reservationName + ".binding"));
            allowedCheckpoint.Add(Path.Combine(roots.CheckpointParent, ".confirm-" + reservationName + ".binding"));
        }
        Errors.Require(serviceEntries.All(allowedService.Contains) && checkpointEntries.All(allowedCheckpoint.Contains),
            "SERVICE_CATALOG_UNRESOLVED", 4, "Unaccounted routing/setup artifacts remain; preserve them without fresh setup.");
        return result;
    }

    private static string[] Entries(string root)
    {
        var entries = new List<string>();
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(entries.Count < MaxLocations * 6, "RESOURCE_LIMIT", 5, "Catalog inventory exceeds its bound.");
            Paths.Safe(path);
            entries.Add(path);
        }
        return entries.ToArray();
    }
}
