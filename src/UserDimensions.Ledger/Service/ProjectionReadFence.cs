using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// A physical use fence complements the authenticated generation lease. Its
// sharing rules survive Ledger process failure; the leaf is never replaced.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionReadFence
{
    internal const string Leaf = "projection.read-fence.v1";

    internal static byte[] Identity(MutationDatabaseTarget target)
    {
        var identity = new byte[152];
        "UDDLPRF1"u8.CopyTo(identity);
        Binary.GuidBytes(target.InstanceId).CopyTo(identity, 8);
        StrictJson.Hex(target.Signer, 32).CopyTo(identity, 24);
        StrictJson.Hex(target.LedgerId, 32).CopyTo(identity, 56);
        StrictJson.Hex(target.GenesisHash, 64).CopyTo(identity, 88);
        return identity;
    }

    internal static FileStream AcquireWriter(MutationDatabaseTarget target, DurableFiles files, bool requireExisting = false)
    {
        var root = Paths.Absolute(target.InstanceRoot);
        var path = Path.Combine(root, Leaf);
        var identity = Identity(target);
        if (!Paths.ExistsOrRefuse(path))
        {
            Errors.Require(!requireExisting, "PROJECTION_RECOVERY_REQUIRED", 4,
                "The original physical projection fence is unavailable.");
            if (OperatingSystem.IsLinux()) _ = ProjectionPhysicalStorage.PhysicalPath(path);
            files.PublishProjectionFence(path, identity);
        }
        Errors.Require(ProjectionPhysicalStorage.PhysicalPath(path).Equals(
            Path.Combine(ProjectionPhysicalStorage.PhysicalPath(root), Leaf), Paths.Comparison),
            "SERVICE_BINDING_MISMATCH", 4, "The projection fence is not physically bound to the original support root.");
        FileStream pin;
        try { pin = OperatingSystem.IsLinux() ? LinuxDurableFiles.AcquireProjectionWriter(path) :
            new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException e) when ((e.HResult & 0xffff) is 32 or 33)
        {
            throw new LedgerException("REPLAY_IN_PROGRESS", 4, "An original reader still holds the physical projection fence.");
        }
        try
        {
            var bytes = new byte[identity.Length];
            Errors.Require(pin.Length == bytes.Length, "PROJECTION_RECOVERY_REQUIRED", 4,
                "The projection fence has invalid identity length.");
            pin.ReadExactly(bytes);
            Errors.Require(bytes.AsSpan().SequenceEqual(identity), "PROJECTION_RECOVERY_REQUIRED", 4,
                "The physical projection fence differs from its original identity.");
            return pin;
        }
        catch { pin.Dispose(); throw; }
    }
}
