using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Explicit offline administration. These operations are never reachable through
// the ordinary client pipe. Existing state is not repaired, replaced or activated.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationServiceAdministration
{
    internal static int Run(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop, Action? progress = null,
        bool installed = false, LinuxMutationEndpoint? linuxEndpoint = null)
    {
        bool possibleEffect = false;
        string operation = args.Length > 1 ? args[1] : "invalid";
        object receipt;
        string? failureCode = null;
        int exit;
        try
        {
            bool provision = args.Length == 4 && args[1] == "provision" && args[2] == "--registry";
            bool publish = args.Length == 6 && args[1] == "registry-publish" &&
                args[2] == "--input" && args[4] == "--output";
            Errors.Require(provision || publish, "INVALID_ARGUMENT", 2,
                "Use service provision --registry ABS or service registry-publish --input ABS --output ABS.");
            stop.ThrowIfCancellationRequested();
            // Same lease as the running service: offline administration cannot
            // change a live context or compete with another administrative writer.
            var registry = MutationRegistry.Load(args[3]);
            Errors.Require(!installed || registry.Disposable is null, "SERVICE_REGISTRY_INVALID", 4,
                "The installed service requires its normal host scope.");
            using var owner = AcquireOwner(registry, provision, linuxEndpoint);
            progress?.Invoke();
            bool catalogSetup = provision && registry.AutomaticLocations is not null && registry.Databases.Count == 0;
            // Fresh catalog roots do not exist yet. Their separate bounded setup
            // validates its exact empty configuration before any storage effect.
            if (!catalogSetup) { using var validation = registry.CreateHost(); }
            if (provision)
            {
                Errors.Require(catalogSetup || registry.Databases.Count == 1, "INVALID_ARGUMENT", 2,
                    "Provision one explicit location or an empty automatic catalog per operation.");
                // Protected storage must bind first provision to the identity
                // the installed service will actually use. An administrator's
                // interactive token is not an interchangeable service identity.
                if (catalogSetup)
                {
                    MutationCatalogSetup.Provision(registry, args[3], new(), () => {
                        stop.ThrowIfCancellationRequested();
                        possibleEffect = true;
                    });
                    using (var validation = registry.CreateHost()) { }
                    progress?.Invoke();
                    receipt = new {
                        ok = true, operation = "service.provision", registry_id = registry.Id,
                        scope = "automatic_catalog_roots", contexts = 0,
                        outcome = "provisioned_and_read_back", activation = "not_started", publication = "not_implied"
                    };
                }
                else
                {
                    var registration = registry.Databases[0];
                    using var ledger = OpenOriginal(registration);
                    using var signingOwner = MutationIdentityOwnership.AcquireSigner(registration.Target.Signer);
                    progress?.Invoke();
                    _ = ledger.EvaluateRetained(); // Authenticate pinned retained history before first write.
                    progress?.Invoke();
                    stop.ThrowIfCancellationRequested();
                    possibleEffect = true;
                    MutationServiceStorage.Provision(ledger, registration.ServiceRoot, registration.CheckpointRoot, new(), target: registration.Target);
                    progress?.Invoke();
                    receipt = new {
                        ok = true, operation = "service.provision", registry_id = registry.Id,
                        target_digest = MutationCallBinding.TargetDigest(registration.Target),
                        outcome = "provisioned", activation = "not_started", publication = "not_implied"
                    };
                }
            }
            else
            {
                var output = Paths.Absolute(args[5]);
                RequireSeparateConfiguration(output, registry);
                if (OperatingSystem.IsWindows())
                {
                    registry.Disposable?.RequireBelow(output, "registry");
                    registry.ExcludedDisposable?.RequireOutside(output);
                }
                MutationServiceStorage.ValidatePrivateRoot(Path.GetDirectoryName(output)!, requireProtected: true);
                Errors.Require(!File.Exists(output) && !Directory.Exists(output), "OUTPUT_EXISTS", 4,
                    "Registry publication requires a new destination; existing snapshots are never overwritten.");
                foreach (var registration in registry.Databases)
                {
                    stop.ThrowIfCancellationRequested();
                    using var ledger = OpenOriginal(registration);
                    using var signingOwner = MutationIdentityOwnership.AcquireSigner(registration.Target.Signer);
                    if (registration.AllowFirstSetup)
                        MutationServiceStorage.ValidateFirstSetup(ledger, registration.Target,
                            registration.ServiceRoot, registration.CheckpointRoot);
                    else MutationServiceStorage.ValidateBinding(ledger, registration.ServiceRoot, registration.CheckpointRoot, registration.Target);
                    _ = ledger.EvaluateRetained();
                }
                var bytes = registry.Encode();
                Errors.Require(bytes.Length <= 2 * 1024 * 1024, "RESOURCE_LIMIT", 5,
                    "Encoded registry exceeds its bounded reader.");
                stop.ThrowIfCancellationRequested();
                possibleEffect = true;
                new DurableFiles().Publish(output, bytes);
                MutationServiceStorage.ValidatePrivateFile(output);
                var actual = Paths.ReadBounded(output, 2 * 1024 * 1024);
                Errors.Require(actual.AsSpan().SequenceEqual(bytes), "SERVICE_REGISTRY_INVALID", 4,
                    "Published registry readback differs; preserve the existing destination and artifacts.");
                var reopened = MutationRegistry.Load(output);
                Errors.Require(reopened.Encode().AsSpan().SequenceEqual(bytes), "SERVICE_REGISTRY_INVALID", 4,
                    "Published registry did not reopen with the same complete bindings.");
                ServiceEventLog.Provision(registry,output,token=>stderr.WriteLine(token));
                receipt = new {
                    ok = true, operation = "service.registry-publish", registry_id = registry.Id,
                    contexts = registry.Databases.Count, sha256 = Binary.Hex(SHA256.HashData(bytes)),
                    outcome = "published_and_read_back", activation = "not_started", publication = "not_implied"
                };
            }
            exit = 0;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
            OperationCanceledException or ArgumentException or JsonException)
        {
            string code = e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "INTERRUPTED" : "ADMINISTRATION_FAILED";
            receipt = new {
                ok = false, operation = "service." + operation, code,
                outcome = possibleEffect ? "possible_effect" : "not_started",
                retry = "inspect_original_state_no_overwrite"
            };
            failureCode = code;
            exit = e is LedgerException failure ? failure.ExitCode : 6;
        }
        // Complete ledger/key and machine-owner cleanup before acknowledging the
        // operation. Keep output outside the operation's catch: a broken output
        // stream cannot produce a second, contradictory administration receipt.
        stdout.WriteLine(JsonSerializer.Serialize(receipt));
        if (failureCode is not null)
            stderr.WriteLine(failureCode + ": Existing state and incomplete artifacts are preserved; no service was started.");
        return exit;
    }

    private static IDisposable AcquireOwner(MutationRegistry registry, bool provision, LinuxMutationEndpoint? linuxEndpoint)
    {
        if (OperatingSystem.IsLinux())
        {
            Errors.Require(registry.Disposable is null && registry.ServicePrincipal == MutationServiceStorage.ServicePrincipal(),
                "SERVICE_IDENTITY_REQUIRED", 4, "Offline administration requires the provisioned service identity.");
            return (linuxEndpoint ?? LinuxMutationEndpoint.Installed()).AcquireOwnership();
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var owner = registry.AcquireHost();
        try
        {
            if (provision || registry.Disposable is not null) registry.RequireServiceIdentity();
            return owner;
        }
        catch { owner.Dispose(); throw; }
    }

    private static LedgerInstance OpenOriginal(MutationDatabaseRegistration registration)
    {
        var ledger = LedgerInstance.OpenOwned(registration.Target.InstanceRoot);
        try
        {
            var target = registration.Target;
            var manifest = ledger.Manifest;
            Errors.Require(manifest.InstanceId == target.InstanceId && manifest.PublicKey == target.Signer &&
                manifest.Binding?.LedgerId == target.LedgerId && manifest.Binding?.GenesisHash == target.GenesisHash,
                "SERVICE_BINDING_MISMATCH", 4, "Registry differs from original identity or pinned genesis.");
            ledger.EnsureConfig();
            _ = MutationLocation.ProjectionMissing(target.DatabasePath);
            return ledger;
        }
        catch { ledger.Dispose(); throw; }
    }

    private static void RequireSeparateConfiguration(string path, MutationRegistry registry)
    {
        if (registry.AutomaticLocations is { } automatic)
            foreach (var parent in new[] { automatic.ServiceParent, automatic.CheckpointParent })
                Errors.Require(!path.Equals(parent, Paths.Comparison) &&
                    !path.StartsWith(Path.TrimEndingDirectorySeparator(parent) + Path.DirectorySeparatorChar, Paths.Comparison),
                    "INVALID_ARGUMENT", 2, "Registry cannot be stored in a dedicated automatic-location parent.");
        foreach (var registration in registry.Databases)
        foreach (var root in new[] { registration.Target.DatabasePath, registration.Target.InstanceRoot,
                     registration.ServiceRoot, registration.CheckpointRoot })
            Errors.Require(!path.Equals(root, Paths.Comparison) &&
                !path.StartsWith(Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar,
                    Paths.Comparison),
                "INVALID_ARGUMENT", 2, "Machine registry must be outside database and per-location recovery storage.");
    }
}
