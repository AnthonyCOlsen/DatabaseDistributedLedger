#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// One expressly provisioned fork target in the Linux qualification package.
// Neither the profile nor an SQL argument can select a different log path.
internal static class WalReaderLog
{
    private const string Profile = "/etc/uddl/wal-reader-log.v1.json";
    private static Binding? installed;
    private sealed record Binding(string Root, uint Service, uint Reader, ulong Mount, ulong Parent,
        ulong Leaf, ulong Lock, ulong Health, ulong Receipt, string Digest);

    private static void Require(bool ok)
    {
        if (!ok) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    internal readonly record struct Node(uint Owner, ulong Mount, ulong Inode, uint Links, ushort Mode);
    internal readonly record struct Evidence(Node Receipt, Node Support, Node Leaf, Node Lock, Node Rotation, Node Health);

    internal static void Validate(uint service, uint reader, MutationDatabaseTarget target,
        Evidence e, ReadOnlyMemory<byte> bytes)
    {
        Require(service is > 0 and < uint.MaxValue && reader is > 0 and < uint.MaxValue && service != reader);
        Require(e.Receipt is { Owner: 0, Mode: 0x8124, Links: 1, Inode: > 0, Mount: > 0 }); // root, 0444
        Require(e.Support.Owner == service && e.Support.Mount != 0 && e.Support.Inode != 0 &&
            (e.Support.Mode & 0xf012) == 0x4000);
        Require(Private(e.Leaf, reader, e.Support.Mount, true) && Private(e.Health, reader, e.Support.Mount, true)
            && Private(e.Lock, reader, e.Support.Mount, false) && Private(e.Rotation, reader, e.Support.Mount, false)
            && e.Lock.Inode != e.Rotation.Inode && e.Leaf.Inode != e.Health.Inode);
        using var doc = StrictJson.Parse(bytes.ToArray(), 8192);
        var v = doc.RootElement;
        StrictJson.Fields(v, "version", "service_uid", "reader_uid", "database", "support", "instance",
            "signer", "ledger", "genesis", "support_inode", "leaf_inode", "lock_inode", "health_inode");
        Require(StrictJson.Integer(v, "version") == 1 && StrictJson.Integer(v, "service_uid") == service &&
            StrictJson.Integer(v, "reader_uid") == reader && target.InstanceId != Guid.Empty &&
            StrictJson.Text(v, "database") == target.DatabasePath && StrictJson.Text(v, "support") == target.InstanceRoot &&
            StrictJson.Text(v, "instance") == target.InstanceId.ToString("D") &&
            StrictJson.Text(v, "signer") == target.Signer && StrictJson.Text(v, "ledger") == target.LedgerId &&
            StrictJson.Text(v, "genesis") == target.GenesisHash && Matches("support_inode",e.Support) &&
            Matches("leaf_inode",e.Leaf) && Matches("lock_inode",e.Lock) && Matches("health_inode",e.Health));
        bool Matches(string name, Node node) =>
            StrictJson.Text(v,name) == node.Inode.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static bool Private(Node n, uint uid, ulong mount, bool directory) =>
        n.Owner == uid && n.Mount == mount && n.Inode != 0 &&
        (directory ? n.Mode == 0x41c0 : n.Mode == 0x8180 && n.Links == 1);

    [SupportedOSPlatform("linux")]
    private static Node Inspect(string path)
    {
        var n = LinuxServicePaths.Inspect(path);
        return new(n.Owner,n.MountId,n.Inode,n.Links,n.Mode);
    }

    [SupportedOSPlatform("linux")]
    internal static void Bind(MutationDatabaseTarget target, string root, string digest)
    {
        Require(root == Paths.Absolute(root) && root == Path.Combine(target.InstanceRoot, "eventlog") &&
            target.DatabasePath == Paths.Absolute(target.DatabasePath));
        var service = LinuxMutationEndpoint.Installed().ServiceUid;
        var reader = LinuxServicePaths.EffectiveUid();
        LinuxServicePaths.RequireParents(Profile, 0);
        LinuxServicePaths.RequireParents(root, service);
        var receipt = Inspect(Profile);
        Require(receipt is { Owner: 0, Mode: 0x8124, Links: 1 });
        var leaf = Inspect(root);
        Require(leaf.Owner == reader && leaf.Mode == 0x41c0);
        var e = new Evidence(receipt, Inspect(target.InstanceRoot), leaf, Inspect(Path.Combine(root,"allocation.lock")),
            Inspect(Path.Combine(root,"rotation.v1.json")), Inspect(Path.Combine(root,"health")));
        Validate(service, reader, target, e, Paths.ReadBounded(Profile,8192));
        var value = new Binding(root,service,reader,leaf.Mount,e.Support.Inode,leaf.Inode,e.Lock.Inode,
            e.Health.Inode,receipt.Inode,digest);
        Check(value);
        var prior = Interlocked.CompareExchange(ref installed,value,null);
        Require(prior is null || prior == value);
    }

    [SupportedOSPlatform("linux")]
    private static void Check(Binding b)
    {
        Require(LinuxServicePaths.EffectiveUid() == b.Reader);
        LinuxServicePaths.RequireParents(Profile, 0);
        var receipt = Inspect(Profile);
        Require(receipt is { Owner: 0, Mode: 0x8124, Links: 1 } && receipt.Inode == b.Receipt);
        LinuxServicePaths.RequireParents(b.Root,b.Service);
        var support = Inspect(Path.GetDirectoryName(b.Root)!);
        Require(support.Owner == b.Service && support.Mount == b.Mount && support.Inode == b.Parent);
        var leaf = Inspect(b.Root);
        Require(Private(leaf,b.Reader,b.Mount,true) && leaf.Inode == b.Leaf);
        var allocation = Inspect(Path.Combine(b.Root,"allocation.lock"));
        var health = Inspect(Path.Combine(b.Root,"health"));
        Require(Private(allocation,b.Reader,b.Mount,false) && allocation.Inode == b.Lock &&
            Private(health,b.Reader,b.Mount,true) && health.Inode == b.Health &&
            Private(Inspect(Path.Combine(b.Root,"rotation.v1.json")),b.Reader,b.Mount,false));
    }

    // Only the exact authenticated public sink and its preprovisioned health
    // child have a split owner. Private staging and all service paths stay strict.
    internal static bool IsSink(string root)
    {
        if (!OperatingSystem.IsLinux() || Volatile.Read(ref installed) is not {} b || b.Root != root) return false;
        Check(b);
        return true;
    }

    internal static void ValidatePrivateRoot(string root)
    {
        if (!IsSink(root) && !(Path.GetFileName(root) == "health" && IsSink(Path.GetDirectoryName(root)!)))
            MutationPrivateStorage.ValidatePrivateRoot(root);
    }

    internal static void ValidatePrivateFile(string path)
    {
        string parent = Path.GetDirectoryName(path)!;
        if (OperatingSystem.IsLinux() && Volatile.Read(ref installed) is {} b &&
            (parent == b.Root || parent == Path.Combine(b.Root,"health")))
        {
            Check(b);
            Require(Private(Inspect(path),b.Reader,b.Mount,false));
            return;
        }
        MutationPrivateStorage.ValidatePrivateFile(path);
    }
}
#endif
