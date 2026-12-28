namespace UserDimensions.Ledger;

internal static class MutationOriginalIdentity
{
    internal static MutationDatabaseTarget Target(string databasePath)
    {
        Errors.Require(ManagedDatabaseName.Exact(databasePath), "SERVICE_BINDING_MISMATCH", 4, "Invalid managed database filename.");
        databasePath = Paths.Absolute(databasePath);
        var support = Path.Combine(Path.GetDirectoryName(databasePath)!,
            Path.GetFileNameWithoutExtension(databasePath));
        var manifest = InstanceManifest.Decode(Paths.ReadBounded(
            Path.Combine(support, "instance.identity.json"), 4096, "IDENTITY_MISMATCH"));
        Errors.Require(manifest.Binding is not null, "RECOVERY_REQUIRED", 4,
            "Native open requires the original pinned database identity.");
        var target = new MutationDatabaseTarget(databasePath, support, manifest.InstanceId, manifest.PublicKey,
            manifest.Binding!.LedgerId, manifest.Binding.GenesisHash);
        return MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
    }

    internal static void VerifyTargetIdentity(MutationDatabaseTarget target)
    {
        using var original = ReadOriginal(target);
    }

    internal static SigningIdentity ReadOriginal(MutationDatabaseTarget target)
    {
        var manifestPath = Path.Combine(target.InstanceRoot, "instance.identity.json");
        var keyPath = Path.Combine(target.InstanceRoot, "signing-key.v1.json");
        var manifest = InstanceManifest.Decode(Paths.ReadBounded(manifestPath, 4096, "IDENTITY_MISMATCH"));
        Errors.Require(manifest.InstanceId == target.InstanceId && manifest.PublicKey == target.Signer &&
            manifest.Binding?.LedgerId == target.LedgerId && manifest.Binding?.GenesisHash == target.GenesisHash,
            "IDENTITY_MISMATCH", 4, "Client target differs from the original identity and genesis.");
        var key = SigningIdentity.Decode(Paths.ReadBounded(keyPath, 4096, "IDENTITY_MISMATCH"));
        try
        {
            Errors.Require(key.InstanceId == target.InstanceId && Binary.Hex(key.PublicKey) == target.Signer &&
                InstanceManifest.Decode(Paths.ReadBounded(manifestPath, 4096, "IDENTITY_MISMATCH")) == manifest,
                "IDENTITY_MISMATCH", 4, "Original client identity is missing or changed.");
            return key;
        }
        catch { key.Dispose(); throw; }
    }
}
