namespace UserDimensions.Ledger;

internal static partial class MutationServiceStorage
{
    // Validate the exact encoded bound before reserving setup or creating roots.
    // GUID and SHA-256 hex placeholders have the same JSON width as real values;
    // this does not mint an identity or claim that any state was persisted.
    private static void ValidateBindingCapacity(InstanceManifest original, string serviceRoot,
        string checkpointRoot, string principal, MutationDatabaseTarget? target)
        => _ = EncodeServiceBinding(original, serviceRoot, checkpointRoot, principal,
            target, Guid.Empty.ToString("D"), new string('0', 64));

    // Catalog admission needs this size-only check before retaining a new route.
    // Supplied identity fields are not authenticated here; proof and original
    // storage validation remain mandatory at their existing owner boundaries.
    internal static void ValidateNewBindingCapacity(MutationDatabaseTarget target,
        string serviceRoot, string checkpointRoot, string principal)
        => ValidateBindingCapacity(new InstanceManifest(target.InstanceId, target.Signer,
            new LedgerBinding(target.LedgerId, target.GenesisHash)), serviceRoot,
            checkpointRoot, principal, target);

    internal static byte[] EncodeServiceBinding(InstanceManifest original, string serviceRoot,
        string checkpointRoot, string principal, MutationDatabaseTarget? target,
        string serviceId, string credentialDigest)
    {
        if (original.Binding is null)
            throw new LedgerException("RECOVERY_REQUIRED", 4, "A pinned ledger must already exist.");
        var bytes = target is null ? StrictJson.Write(new {
            format = "UDDL-MUTATION-SERVICE", version = 1, service_id = serviceId,
            instance_guid = original.InstanceId.ToString("D"), public_key_hex = original.PublicKey,
            ledger_id_hex = original.Binding.LedgerId, genesis_sha512 = original.Binding.GenesisHash,
            service_root = serviceRoot, checkpoint_root = checkpointRoot, service_principal = principal,
            credential_sha256 = credentialDigest
        }) : StrictJson.Write(new {
            format = "UDDL-MUTATION-SERVICE", version = 2, service_id = serviceId,
            instance_guid = original.InstanceId.ToString("D"), public_key_hex = original.PublicKey,
            ledger_id_hex = original.Binding.LedgerId, genesis_sha512 = original.Binding.GenesisHash,
            service_root = serviceRoot, checkpoint_root = checkpointRoot, service_principal = principal,
            credential_sha256 = credentialDigest, target_digest = MutationCallBinding.TargetDigest(target),
            database_path = target.DatabasePath, instance_root = target.InstanceRoot
        });
        Errors.Require(bytes.Length <= 8192, "RESOURCE_LIMIT", 5, "Service binding exceeds its bounded reader.");
        return bytes;
    }

    // New bindings identify one exact destination. Copying a support directory
    // preserves its old markers but does not retarget their requests or roots.
    private static string NewBindingPath(LedgerInstance ledger, MutationDatabaseTarget? target)
        => Path.Combine(ledger.Root, target is null ? BindingName :
            "mutation-service." + MutationCallBinding.TargetDigest(target) + ".binding.v2.json");

    private static string ExistingBindingPath(LedgerInstance ledger, MutationDatabaseTarget? target)
    {
        var legacy = Path.Combine(ledger.Root, BindingName);
        if (target is null) return legacy;
        var current = NewBindingPath(ledger, target);
        if (!ExistsOrRefuse(current)) return legacy;
        Errors.Require(!ExistsOrRefuse(legacy), "SERVICE_BINDING_MISMATCH", 4,
            "Both legacy and location-bound recovery bindings exist; reconcile original evidence without replacement.");
        return current;
    }

    private static void ValidateStorageTarget(LedgerInstance ledger, MutationDatabaseTarget target)
    {
        var validated = MutationCallBinding.Create(target, MutationCallOperation.Identity, target.InstanceId).Target;
        var original = ledger.Manifest;
        Errors.Require(MutationCallBinding.SameTarget(target, validated) &&
            ledger.Root.Equals(target.InstanceRoot, StringComparison.OrdinalIgnoreCase) &&
            original.InstanceId == target.InstanceId && original.PublicKey == target.Signer &&
            original.Binding?.LedgerId == target.LedgerId && original.Binding?.GenesisHash == target.GenesisHash,
            "SERVICE_BINDING_MISMATCH", 4, "Storage target differs from the validated original location and identity.");
    }
}
