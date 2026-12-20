#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Resolve only explicitly provisioned Linux WAL log routes.
// Neither the profile nor an SQL argument can select a different log path.
internal static class WalReaderLog
{
    private const string Profile = "/etc/uddl/wal-reader-log.v1.json";
    private const int ProfileLimit = 540672;
    private static readonly Dictionary<string, Binding> installed = new(Paths.Comparer);
    private sealed record Binding(string Root, uint Service, uint Reader, ulong Mount, ulong Parent,
        ulong Leaf, ulong Lock, ulong Health, Node Receipt, string Digest, string? ExtraPath, Node Extra);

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
        ValidateTarget(v, service, reader, target);
        Require(Matches("support_inode",e.Support) && Matches("leaf_inode",e.Leaf) &&
            Matches("lock_inode",e.Lock) && Matches("health_inode",e.Health));
        bool Matches(string name, Node node) =>
            StrictJson.Text(v,name) == node.Inode.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static void ValidateTarget(JsonElement v, uint service, uint reader, MutationDatabaseTarget target)
    {
        StrictJson.Fields(v, "version", "service_uid", "reader_uid", "database", "support", "instance",
            "signer", "ledger", "genesis", "support_inode", "leaf_inode", "lock_inode", "health_inode");
        Require(StrictJson.Integer(v, "version") == 1 && StrictJson.Integer(v, "service_uid") == service &&
            StrictJson.Integer(v, "reader_uid") == reader && target.InstanceId != Guid.Empty &&
            StrictJson.Text(v, "database") == target.DatabasePath && StrictJson.Text(v, "support") == target.InstanceRoot &&
            StrictJson.Text(v, "instance") == target.InstanceId.ToString("D") &&
            StrictJson.Text(v, "signer") == target.Signer && StrictJson.Text(v, "ledger") == target.LedgerId &&
            StrictJson.Text(v, "genesis") == target.GenesisHash);
    }

    internal sealed record Route(byte[] Stamp, string? Path, Node Extra, Guid? Location, string? Projector);

    [SupportedOSPlatform("linux")]
    private static byte[] ReadProfile(string path, int limit, out Node receipt)
    {
        LinuxServicePaths.RequireParents(path, 0);
        receipt = Inspect(path);
        Require(receipt is { Owner: 0, Mode: 0x8124, Links: 1, Mount: > 0, Inode: > 0 });
        var bytes = Paths.ReadBounded(path, limit);
        Require(Inspect(path) == receipt);
        return bytes;
    }

    // A second protected receipt describes only the operator's prepared
    // physical sink. It cannot admit a database or authenticate a caller.
    [SupportedOSPlatform("linux")]
    internal static Route Select(MutationDatabaseTarget target, uint service, Guid? registry, out Node receipt)
    {
        var bytes = ReadProfile(Profile, ProfileLimit, out receipt);
        using var doc = StrictJson.Parse(bytes, ProfileLimit);
        var v = doc.RootElement;
        long version = StrictJson.Integer(v,"version");
        if (version == 1)
        {
            Require(registry is null && bytes.Length <= 8192);
            return new(bytes,null,default,null,null);
        }
        StrictJson.Fields(v,"version","registry_id","service_uid","reader_uid","automatic","projector","targets");
        var id = StrictJson.Uuid(StrictJson.Text(v,"registry_id"));
        var role = StrictJson.Integer(v,"reader_uid");
        Require(version == 2 && (registry is null || registry == id) && id != Guid.Empty &&
            StrictJson.Integer(v,"service_uid") == service && role is > 0 and < uint.MaxValue && role != service);
        uint reader = (uint)role;
        bool automatic = v.GetProperty("automatic").GetBoolean();
        var entries = v.GetProperty("targets");
        Require(entries.GetArrayLength() <= 64 && (automatic || entries.GetArrayLength() > 1));
        var paths = new HashSet<string>(Paths.Comparer);
        byte[]? selected = null;
        foreach (var row in entries.EnumerateArray())
        {
            string database = StrictJson.Text(row,"database"), support = StrictJson.Text(row,"support");
            Require(paths.Add(database) && paths.Add(support) &&
                StrictJson.Integer(row,"reader_uid") == reader && StrictJson.Integer(row,"service_uid") == service);
            if (database != target.DatabasePath && support != target.InstanceRoot) continue;
            ValidateTarget(row,service,reader,target);
            selected = Binary.Utf8.GetBytes(row.GetRawText());
        }
        if (selected is not null)
        {
            Require(registry is null);
            return new(selected,null,default,null,null);
        }
        Require(automatic && entries.GetArrayLength() < 64);
        string key = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(target.InstanceRoot)));
        string path = "/etc/uddl/wal-location-" + key + ".json";
        var extra = ReadProfile(path,16384,out var node);
        using var item = StrictJson.Parse(extra,16384);
        var e = item.RootElement;
        StrictJson.Fields(e,"version","registry_id","location_id","stage_inode","target");
        var stamp = e.GetProperty("target");
        ValidateTarget(stamp, service, reader, target);
        var location = StrictJson.Uuid(StrictJson.Text(e,"location_id"));
        Require(location != Guid.Empty && StrictJson.Integer(e,"version") == 1 &&
            StrictJson.Uuid(StrictJson.Text(e,"registry_id")) == id);
        var projector = StrictJson.Text(v,"projector");
        _ = StrictJson.Hex(projector,32);
        if (registry is not null)
        {
            LinuxServicePaths.RequireParents(target.InstanceRoot,service);
            var root = Inspect(target.InstanceRoot);
            var stage = Inspect(Path.Combine(Path.GetDirectoryName(target.InstanceRoot)!, ".uddl-wal-stages"));
            var leaf = Inspect(Path.Combine(target.InstanceRoot,"eventlog"));
            Require(root.Owner == service && (root.Mode & 0xf012) == 0x4000 &&
                Private(stage,service,root.Mount,true) && Private(leaf,reader,root.Mount,true) &&
                StrictJson.Text(stamp,"support_inode") == root.Inode.ToString(System.Globalization.CultureInfo.InvariantCulture) &&
                StrictJson.Text(stamp,"leaf_inode") == leaf.Inode.ToString(System.Globalization.CultureInfo.InvariantCulture) &&
                StrictJson.Text(e,"stage_inode") == stage.Inode.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return new(Binary.Utf8.GetBytes(stamp.GetRawText()),path,node,location,projector);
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
    private static Binding ValidateRoute(MutationDatabaseTarget target, string root, string digest)
    {
        Require(root == Paths.Absolute(root) && root == Path.Combine(target.InstanceRoot, "eventlog") &&
            target.DatabasePath == Paths.Absolute(target.DatabasePath));
        var service = LinuxMutationEndpoint.Installed().ServiceUid;
        var reader = LinuxServicePaths.EffectiveUid();
        LinuxServicePaths.RequireParents(Profile, 0);
        LinuxServicePaths.RequireParents(root, service);
        var route = Select(target,service,null,out var receipt);
        var leaf = Inspect(root);
        Require(leaf.Owner == reader && leaf.Mode == 0x41c0);
        var e = new Evidence(receipt, Inspect(target.InstanceRoot), leaf, Inspect(Path.Combine(root,"allocation.lock")),
            Inspect(Path.Combine(root,"rotation.v1.json")), Inspect(Path.Combine(root,"health")));
        Validate(service, reader, target, e, route.Stamp);
        var value = new Binding(root,service,reader,leaf.Mount,e.Support.Inode,leaf.Inode,e.Lock.Inode,
            e.Health.Inode,receipt,digest,route.Path,route.Extra);
        Check(value);
        return value;
    }

    [SupportedOSPlatform("linux")]
    internal static void Bind(MutationDatabaseTarget target, string root, string digest)
    {
        var value = ValidateRoute(target,root,digest);
        lock (installed)
        {
            if (installed.TryGetValue(root,out var prior)) Require(prior == value);
            else
            {
                Require(installed.Count < 64 && !installed.Values.Any(b => b.Mount == value.Mount &&
                    (b.Parent == value.Parent || b.Leaf == value.Leaf || b.Lock == value.Lock || b.Health == value.Health)));
                installed.Add(root,value);
            }
        }
    }

    [SupportedOSPlatform("linux")]
    private static void Check(Binding b)
    {
        Require(LinuxServicePaths.EffectiveUid() == b.Reader);
        LinuxServicePaths.RequireParents(Profile, 0);
        Require(Inspect(Profile) == b.Receipt);
        if (b.ExtraPath is {} path) Require(Inspect(path) == b.Extra);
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
    private static Binding? Lookup(string root)
    {
        lock (installed) return installed.GetValueOrDefault(root);
    }

    internal static bool IsSink(string root)
    {
        if (!OperatingSystem.IsLinux() || Lookup(root) is not {} b) return false;
        Check(b);
        return true;
    }

    // A reader's private custody index spans its original sinks. On restart
    // only the first connection has authenticated so far. Revalidate other
    // retained directories against operator receipts for index validation
    // only. Do not register them, route events, or authorize delivery here.
    internal static void ValidateRetainedRoot(string root)
    {
        if (!OperatingSystem.IsLinux() || IsSink(root) || Path.GetFileName(root) != "eventlog")
        {
            ValidatePrivateRoot(root);
            return;
        }
        Binding? current;
        lock (installed) current = installed.Values.FirstOrDefault();
        if (current is null) { ValidatePrivateRoot(root); return; }
        var support = Path.GetDirectoryName(root)!;
        using var profile = StrictJson.Parse(ReadProfile(Profile,ProfileLimit,out var receipt),ProfileLimit);
        Require(receipt == current.Receipt);
        var v = profile.RootElement;
        Require(StrictJson.Integer(v,"version") == 2);
        var selected = v.GetProperty("targets").EnumerateArray().SingleOrDefault(
            row => StrictJson.Text(row,"support") == support);
        if (selected.ValueKind == JsonValueKind.Undefined)
        {
            Require(v.GetProperty("automatic").GetBoolean());
            var key = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(support)));
            var path = "/etc/uddl/wal-location-" + key + ".json";
            using var extra = StrictJson.Parse(ReadProfile(path,16384,out _),16384);
            selected = extra.RootElement.GetProperty("target").Clone();
        }
        string database = StrictJson.Text(selected,"database");
        Require(StrictJson.Text(selected,"support") == support &&
            Path.ChangeExtension(database,null) == support &&
            Path.GetExtension(database).Equals(".DLDB",StringComparison.OrdinalIgnoreCase));
        var target = new MutationDatabaseTarget(database,support,StrictJson.Uuid(StrictJson.Text(selected,"instance")),
            StrictJson.Text(selected,"signer"),StrictJson.Text(selected,"ledger"),StrictJson.Text(selected,"genesis"));
        var retained = ValidateRoute(target,root,MutationCallBinding.TargetDigest(target));
        Require(retained.Receipt == current.Receipt && retained.Reader == current.Reader && retained.Service == current.Service);
    }

    internal static void ValidatePrivateRoot(string root)
    {
        if (!IsSink(root) && !(Path.GetFileName(root) == "health" && IsSink(Path.GetDirectoryName(root)!)))
            MutationPrivateStorage.ValidatePrivateRoot(root);
    }

    internal static void ValidatePrivateFile(string path)
    {
        string parent = Path.GetDirectoryName(path)!;
        if (OperatingSystem.IsLinux() && (Lookup(parent) ??
            (Path.GetFileName(parent) == "health" ? Lookup(Path.GetDirectoryName(parent)!) : null)) is {} b)
        {
            Check(b);
            Require(Private(Inspect(path),b.Reader,b.Mount,false));
            return;
        }
        MutationPrivateStorage.ValidatePrivateFile(path);
    }
}
#endif
