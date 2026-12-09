using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;

namespace UserDimensions.Ledger;

// A protected service configuration is a routing inventory, not permission to
// mutate. Per-call database proof and live identity/master checks remain required.
// Configuration is read as one immutable startup snapshot; it cannot retarget an
// existing session or erase any request, retirement or freshness evidence.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed record MutationRegistry(Guid Id, string ServicePrincipal,
    IReadOnlyList<MutationDatabaseRegistration> Databases, MutationAdmissionRoots? AutomaticLocations = null,
    MutationDisposableHost? Disposable = null, MutationDisposableHost? ExcludedDisposable = null)
{
    [SupportedOSPlatform("windows")]
    internal string PipeName => Disposable?.PipeName ?? MutationPipeEndpoint.Default;

    [SupportedOSPlatform("windows")]
    internal IdentityLease AcquireHost() => new(Disposable is null
        ? "machine-ledger-service-v1"
        : "machine-ledger-disposable-v1");

    [SupportedOSPlatform("windows")]
    internal void RequireServiceIdentity()
    {
        if (Disposable is not null) Disposable.RequireService();
        else Errors.Require(ServicePrincipal == MutationInstalledClient.ServicePrincipal(),
            "SERVICE_IDENTITY_REQUIRED", 4, "This operation requires the installed Ledger Service identity.");
    }

    // Canonical administrative snapshot, separate from signed protocol bytes.
    internal byte[] Encode()
    {
        int version = Disposable is not null ? 4 :
            AutomaticLocations is not null ? 3 : Databases.Any(r => r.AllowFirstSetup) ? 2 : 1;
        var value = new Dictionary<string, object?> {
            ["format"] = "UDDL-SERVICE-REGISTRY", ["version"] = version, ["registry_id"] = Id.ToString("D"),
            ["service_principal"] = ServicePrincipal,
            ["databases"] = Databases.Select(r => {
                var row = new Dictionary<string, object?> {
                    ["target"] = new {
                        database_path = r.Target.DatabasePath, instance_root = r.Target.InstanceRoot,
                        instance_id = r.Target.InstanceId.ToString("D"), signer = r.Target.Signer,
                        ledger_id = r.Target.LedgerId, genesis_hash = r.Target.GenesisHash
                    },
                    ["service_root"] = r.ServiceRoot, ["checkpoint_root"] = r.CheckpointRoot
                };
                if (version >= 2) row.Add("automatic_first_setup", r.AllowFirstSetup);
                return row;
            }).ToArray()
        };
        if (AutomaticLocations is { } roots)
            value.Add("automatic_locations", new { service_parent = roots.ServiceParent, checkpoint_parent = roots.CheckpointParent });
        if (Disposable is { } disposable)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            value.Add("endpoint", new { pipe_name = disposable.PipeName });
        }
        return StrictJson.Write(value);
    }

    // Protected roots are explicitly installed/configured. This only reads their
    // retained routes; host activation separately confirms namespace evidence.
    internal MutationHost CreateHost()
    {
        var catalog = OpenCatalog();
        return new MutationHost(Databases.Concat(catalog?.Registrations ?? Array.Empty<MutationDatabaseRegistration>()),
            catalog, resolveGenerations: true);
    }

    internal MutationAdmissionCatalog? OpenCatalog()
        {
        if (AutomaticLocations is null) return null;
        Action<string>? requireOutside = null;
        if (ExcludedDisposable is { } excluded)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            requireOutside = excluded.RequireOutside;
        }
        return new(Id, ServicePrincipal, AutomaticLocations, Databases, requireOutside);
    }

    internal static MutationRegistry Load(string path)
    {
        path = Paths.Absolute(path);
        MutationServiceStorage.ValidatePrivateRoot(Path.GetDirectoryName(path)!, requireProtected: true);
        MutationServiceStorage.ValidatePrivateFile(path);
        using var doc = StrictJson.Parse(Paths.ReadBounded(path, 2 * 1024 * 1024), 2 * 1024 * 1024);
        var root = doc.RootElement;
        long version = StrictJson.Integer(root, "version");
        if (version == 3) StrictJson.Fields(root, "format", "version", "registry_id", "service_principal", "databases", "automatic_locations");
        else if (version == 4) StrictJson.Fields(root, "format", "version", "registry_id", "service_principal", "databases", "endpoint");
        else StrictJson.Fields(root, "format", "version", "registry_id", "service_principal", "databases");
        Errors.Require(StrictJson.Text(root, "format") == "UDDL-SERVICE-REGISTRY" &&
            version is 1 or 2 or 3 or 4, "SERVICE_REGISTRY_INVALID", 4,
            "Unsupported service registry.");
        var id = StrictJson.Uuid(StrictJson.Text(root, "registry_id"));
        var principal = StrictJson.Text(root, "service_principal");
        Errors.Require(id != Guid.Empty && principal == MutationServiceStorage.ServicePrincipal(),
            "SERVICE_REGISTRY_INVALID", 4, "Registry belongs to another service identity.");
        MutationDisposableHost? disposable = null, excludedDisposable = null;
        if (version == 4)
        {
            if (!OperatingSystem.IsWindows())
                throw new LedgerException("SERVICE_REGISTRY_INVALID", 4, "This disposable service profile requires Windows.");
            var endpoint = root.GetProperty("endpoint");
            StrictJson.Fields(endpoint, "pipe_name");
            disposable = MutationDisposableHost.Require(MutationPipeEndpoint.Validate(StrictJson.Text(endpoint, "pipe_name")));
            Errors.Require(id == disposable.Id && principal == disposable.Principal,
                "SERVICE_REGISTRY_INVALID", 4, "Registry differs from the independently provisioned disposable host.");
            disposable.RequireBelow(path, "registry");
        }
        else if (OperatingSystem.IsWindows())
        {
            excludedDisposable = MutationDisposableHost.Read();
            Errors.Require(excludedDisposable is null || principal != excludedDisposable.Principal,
                "SERVICE_IDENTITY_REQUIRED", 4, "The disposable service identity cannot activate the normal host.");
            excludedDisposable?.RequireOutside(path);
        }
        var rows = root.GetProperty("databases");
        Errors.Require(rows.ValueKind == JsonValueKind.Array && rows.GetArrayLength() <= 64 && (rows.GetArrayLength() > 0 || version == 3),
            "RESOURCE_LIMIT", 5, "Registry requires at most 64 explicit bindings and either a binding or automatic location configuration.");
        var registrations = new List<MutationDatabaseRegistration>();
        foreach (var row in rows.EnumerateArray())
        {
            bool setupVersion = version >= 2;
            if (setupVersion) StrictJson.Fields(row, "target", "service_root", "checkpoint_root", "automatic_first_setup");
            else StrictJson.Fields(row, "target", "service_root", "checkpoint_root");
            bool automatic = setupVersion && row.GetProperty("automatic_first_setup").GetBoolean();
            var t = row.GetProperty("target");
            StrictJson.Fields(t, "database_path", "instance_root", "instance_id", "signer", "ledger_id", "genesis_hash");
            var target = new MutationDatabaseTarget(StrictJson.Text(t, "database_path"), StrictJson.Text(t, "instance_root"),
                StrictJson.Uuid(StrictJson.Text(t, "instance_id")), StrictJson.Text(t, "signer"),
                StrictJson.Text(t, "ledger_id"), StrictJson.Text(t, "genesis_hash"));
            // Structural validation does not open credentials or grant authority.
            target = MutationCallBinding.Create(target, MutationCallOperation.Identity, id).Target;
            var serviceRoot = Paths.Absolute(StrictJson.Text(row, "service_root"));
            var checkpointRoot = Paths.Absolute(StrictJson.Text(row, "checkpoint_root"));
            if (OperatingSystem.IsWindows() && disposable is not null)
            {
                Errors.Require(!automatic, "SERVICE_REGISTRY_INVALID", 4,
                    "Disposable locations require explicit offline provisioning.");
                disposable.RequireBelow(target.DatabasePath, "database");
                disposable.RequireBelow(target.InstanceRoot, "database");
                disposable.RequireBelow(serviceRoot, "service");
                disposable.RequireBelow(checkpointRoot, "checkpoints");
            }
            if (OperatingSystem.IsWindows() && excludedDisposable is not null)
                foreach (var location in new[] { target.DatabasePath, target.InstanceRoot, serviceRoot, checkpointRoot })
                    excludedDisposable.RequireOutside(location);
            registrations.Add(new(target, serviceRoot, checkpointRoot, automatic));
        }
        // Host construction performs the whole-set overlap/dependency validation
        // before any location owner starts. Load does not provision state; a v2
        // first-setup grant is consumed only by a validated call on its owner.
        MutationAdmissionRoots? automaticRoots = null;
        if (version == 3)
        {
            var roots = root.GetProperty("automatic_locations");
            StrictJson.Fields(roots, "service_parent", "checkpoint_parent");
            automaticRoots = new(Paths.Absolute(StrictJson.Text(roots, "service_parent")),
                Paths.Absolute(StrictJson.Text(roots, "checkpoint_parent")));
            if (OperatingSystem.IsWindows())
            {
                excludedDisposable?.RequireOutside(automaticRoots.ServiceParent);
                excludedDisposable?.RequireOutside(automaticRoots.CheckpointParent);
            }
        }
        return new(id, principal, registrations.AsReadOnly(), automaticRoots, disposable, excludedDisposable);
    }
}
