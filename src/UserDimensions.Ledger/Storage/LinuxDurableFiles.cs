using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// This slice supports x64 Linux with statx mount IDs and local ext4. The
// application still needs its existing exclusive-writer and recovery protocol.
[SupportedOSPlatform("linux")]
internal static partial class LinuxDurableFiles
{
    private const int AtCurrentDirectory = -100, AtEmptyPath = 0x1000, AtNoFollow = 0x100;
    private const int WriteOnly = 1, Create = 0x40, Exclusive = 0x80, NonBlocking = 0x800;
    private const int DirectoryOnly = 0x10000, NoFollow = 0x20000, CloseOnExec = 0x80000;
    private const uint RenameNoReplace = 1, StatFields = 0x1101; // TYPE, INO, MNT_ID
    private const int TypeMask = 0xf000, RegularFile = 0x8000, DirectoryType = 0x4000;
    private const int Exists = 17, InvalidArgument = 22, CrossDevice = 18, NotImplemented = 38, NotSupported = 95;

    // Fixed Linux statx UAPI layout. Unused fields remain padding.
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Stat
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(16)] public uint Links;
        [FieldOffset(20)] public uint Owner;
        [FieldOffset(28)] public ushort Mode;
#if UDDL_WAL_TARGET_READER
        [FieldOffset(40)] public ulong Size;
        [FieldOffset(96)] public long ChangeSeconds;
        [FieldOffset(104)] public uint ChangeNanoseconds;
        [FieldOffset(112)] public long ModifiedSeconds;
        [FieldOffset(120)] public uint ModifiedNanoseconds;
#endif
        [FieldOffset(80)] public long BirthSeconds;
        [FieldOffset(88)] public uint BirthNanoseconds;
        [FieldOffset(136)] public uint DeviceMajor;
        [FieldOffset(140)] public uint DeviceMinor;
        [FieldOffset(32)] public ulong Inode;
        [FieldOffset(144)] public ulong MountId;
        public readonly int Type => Mode & TypeMask;
    }

    // Initialization may need to create missing parents. Walk back only for
    // genuine absence; permission and path errors must refuse admission.
    internal static void RequireInstanceStorage(string root)
    {
        var directory = root;
        while (true)
        {
            try { _ = File.GetAttributes(directory); break; }
            catch (FileNotFoundException) { directory = Parent(directory); }
            catch (DirectoryNotFoundException) { directory = Parent(directory); }
        }
        using var handle = OpenDirectory(directory, root, out _);
    }

    internal static void Publish(string path, string temporary, byte[] bytes, bool replace, Action<string> checkpoint,
        bool projectionReaderAccess = false)
    {
        using var parent = OpenParent(path, out _);
        var name = Leaf(path);
        var staged = Leaf(temporary);
        Flush(parent, path);
        checkpoint("before-write:" + name);
        using (var handle = Open(Descriptor(parent), staged, WriteOnly | Create | Exclusive, path, mode: projectionReaderAccess ? ProjectionCreateMode(parent, path) : 0x180u))
        using (var stream = new FileStream(handle, FileAccess.Write))
        {
            ProductStorageEventLog.Run(path,"WRITE",()=>stream.Write(bytes),true);
            ProductStorageEventLog.Run(path,"FLUSH",stream.Flush,true);
            Flush(handle, temporary);
        }
        Flush(parent, temporary);
        checkpoint("after-flush:" + name);
        Rename(parent, staged, parent, name, path, replace, sameParent: true, checkpoint);
        checkpoint("after-publish:" + name);
    }

    internal static void CreateSupportDirectory(string path)
    {
        using var parent = OpenParent(path, out var origin);
        Flush(parent, path);
        var leaf = Leaf(path);
        if (MkdirAt(parent, leaf, 0x1c0) != 0)
            throw ProductStorageEventLog.ObservedFailure(path, "CREATE",
                Io("create support directory", path, Marshal.GetLastPInvokeError()), false);
        using var directory = Open(Descriptor(parent), leaf, DirectoryOnly, path);
        var pinned = ReadStat(directory, "", AtEmptyPath, path);
        RequireSameMount(origin, pinned, path);
        Flush(directory, path);
        Flush(parent, path);
        var named = ReadStat(parent, leaf, AtNoFollow, path);
        if (named.Type != DirectoryType || named.Inode != pinned.Inode || named.MountId != pinned.MountId)
            throw Uncertain("The newly created support directory changed.", path);
    }

    internal static void PublishDirectory(string path, string temporary, Action<string> checkpoint)
    {
        using var parent = OpenParent(path, out _);
        var staged = Leaf(temporary);
        Flush(parent, path);
        if (MkdirAt(parent, staged, 0x1c0) != 0) // 0700
            throw ProductStorageEventLog.ObservedFailure(path, "CREATE", Io("create staging directory", temporary, Marshal.GetLastPInvokeError()), false);
        using (var directory = Open(Descriptor(parent), staged, DirectoryOnly, temporary))
            Flush(directory, temporary);
        Flush(parent, temporary);
        Rename(parent, staged, parent, Leaf(path), path, replace: false, sameParent: true, checkpoint);
    }

    // Request ownership and its independent checkpoint bind this specific empty
    // staging name. A retry can resume the retained directory, never its contents.
    internal static void PublishReservedDirectory(string path, string staging, Action<string> checkpoint)
    {
        using var parent = OpenParent(path, out var parentStat);
        LinuxServicePaths.RequirePrivateRoot(Parent(path));
        var staged = Leaf(staging);
        checkpoint("before-reserved-directory-create:" + Leaf(path));
        if (MkdirAt(parent, staged, 0x1c0) != 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error != Exists) throw ProductStorageEventLog.ObservedFailure(path, "CREATE", Io("create reserved directory", staging, error), false);
        }
        checkpoint("after-reserved-directory-create:" + Leaf(path));
        LinuxServicePaths.RequirePrivateRoot(staging);
        using var directory = OpenExisting(parent, staging, parentStat.MountId, regularOnly: false);
        var identity = ReadStat(directory, "", AtEmptyPath, staging);
        Errors.Require(identity.Type == DirectoryType && !Directory.EnumerateFileSystemEntries(staging).Any(),
            "RECOVERY_REQUIRED", 4, "Reserved staging directory must be empty; preserve it.");
        Flush(directory, staging);
        Flush(parent, staging);
        var named = ReadStat(parent, staged, AtNoFollow, staging);
        if (named.MountId != identity.MountId || named.Inode != identity.Inode)
            throw ProductStorageEventLog.ObservedFailure(path, "CREATE", Uncertain("Reserved staging directory changed before publication.", staging), true);
        Rename(parent, staged, parent, Leaf(path), path, replace: false, sameParent: true, checkpoint);
        checkpoint("after-reserved-directory-publish:" + Leaf(path));
    }

    internal static void Move(string source, string destination, bool replace, Action<string> ensureDirectory,
        Action<string> checkpoint)
    {
        using var from = OpenParent(source, out var fromStat);
        using var original = OpenExisting(from, source, fromStat.MountId, regularOnly: false);
        var destinationParent = Parent(destination);
        if (!Directory.Exists(destinationParent))
        {
            var ancestor = destinationParent;
            while (!Directory.Exists(ancestor))
                ancestor = Path.GetDirectoryName(ancestor) ?? throw Uncertain("No destination ancestor was found.", destination);
            using var existing = OpenDirectory(ancestor, destination, out var ancestorStat);
            RequireSameMount(fromStat, ancestorStat, destination);
            ensureDirectory(destinationParent);
        }
        using var to = OpenParent(destination, out var toStat);
        RequireSameMount(fromStat, toStat, destination);
        bool sameParent = fromStat.Inode == toStat.Inode;
        Flush(original, source);
        Flush(from, source);
        if (!sameParent) Flush(to, destination);
        Rename(from, Leaf(source), to, Leaf(destination), destination, replace, sameParent, checkpoint);
    }

    internal static void Confirm(string path, byte[] expected, Action<string> checkpoint)
    {
        using var parent = OpenParent(path, out var parentStat);
        using var handle = OpenExisting(parent, path, parentStat.MountId, regularOnly: true);
        using var stream = new FileStream(handle, FileAccess.Read);
        DurableFiles.VerifyExistingBytes(stream, expected, path);
        checkpoint("before-confirm-flush:" + Leaf(path));
        Flush(handle, path);
        var opened = ReadStat(handle, "", AtEmptyPath, path);
        var current = ReadStat(parent, Leaf(path), AtNoFollow, path);
        if (opened.MountId != current.MountId || opened.Inode != current.Inode || current.Type != RegularFile)
            throw ProductStorageEventLog.ObservedFailure(path, "FLUSH", Uncertain("The confirmed file no longer occupies its original name.", path), true);
        checkpoint("after-confirm-flush:" + Leaf(path));
    }

    private static void Rename(SafeFileHandle from, string oldName, SafeFileHandle to, string newName,
        string path, bool replace, bool sameParent, Action<string> checkpoint)
    {
        checkpoint("before-rename:" + newName);
        // Unix rename does not consult advisory locks. Honor the existing
        // destination's share lock and hold its descriptor through the flush.
        using var destination = replace ? LockReplacement(to, newName, path) : null;
        try
        {
            if (RenameAt2(from, oldName, to, newName, destination is null ? RenameNoReplace : 0) != 0)
            {
                int error = Marshal.GetLastPInvokeError();
                var failure=error is InvalidArgument or CrossDevice or NotImplemented or NotSupported
                    ? Uncertain("The mount refused an atomic durable rename.", path, error)
                    : Io("rename", path, error);
                ProductStorageEventLog.Failed(path,"RENAME",failure);
                throw failure;
            }
        }
        catch (EntryPointNotFoundException)
        {
            throw ProductStorageEventLog.ObservedFailure(path, "RENAME", Uncertain("Atomic renameat2 is unavailable.", path), false);
        }

        // Once the rename succeeds, either parent flush can leave an uncertain
        // result. Preserve the observed namespace and never try to undo it.
        Flush(to, path);
        if (!sameParent) Flush(from, path);
        checkpoint("after-rename:" + newName);
    }

    private static SafeFileHandle? LockReplacement(SafeFileHandle parent, string name, string path)
    {
        // Only ENOENT allows a missing destination. In that case the caller
        // uses RENAME_NOREPLACE, including if another name appears meanwhile.
        if (StatAt(parent, name, AtNoFollow, StatFields, out _) != 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == 2) return null;
            throw ProductStorageEventLog.ObservedFailure(path, "READ", Io("inspect replacement destination", path, error), false);
        }
        var mount = ReadStat(parent, "", AtEmptyPath, path).MountId;
        var handle = OpenExisting(parent, path, mount, regularOnly: true);
        try
        {
            const int lockExclusive = 2, lockNonblocking = 4;
            if (Flock(handle, lockExclusive | lockNonblocking) != 0)
                throw ProductStorageEventLog.ObservedFailure(path, "LOCK", Io("lock replacement destination", path, Marshal.GetLastPInvokeError()), false);
            var locked = ReadStat(handle, "", AtEmptyPath, path);
            var named = ReadStat(parent, name, AtNoFollow, path);
            if (locked.MountId != named.MountId || locked.Inode != named.Inode)
                throw ProductStorageEventLog.ObservedFailure(path, "LOCK", Uncertain("The replacement destination changed before its lock was acquired.", path), null);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    // Private by default. An explicit default POSIX ACL on the protected
    // parent may grant read access to provisioned clients. The create mode
    // caps the inherited ACL mask at read and grants no access to other.
    private static uint ProjectionCreateMode(SafeFileHandle parent, string path)
    {
        LinuxServicePaths.RequireParents(path, LinuxServicePaths.EffectiveUid());
        nint size = GetAttribute(parent, "system.posix_acl_default", IntPtr.Zero, 0);
        if (size > 0) return 0x1a0; // 0640
        if (size == 0 || Marshal.GetLastPInvokeError() == 61) return 0x180; // ENODATA: 0600
        throw ProductStorageEventLog.ObservedFailure(path, "READ", Io("inspect provisioned projection access", path, Marshal.GetLastPInvokeError()), false);
    }

    internal static FileStream CreateProjectionStage(string path)
    {
        using var parent = OpenParent(path, out _);
        const int readWrite = 2;
        var stage = Open(Descriptor(parent), Leaf(path), readWrite | Create | Exclusive, path,
            mode: ProjectionCreateMode(parent, path));
        try { return new FileStream(stage, FileAccess.ReadWrite); }
        catch { stage.Dispose(); throw; }
    }

    [DllImport("libc", EntryPoint = "fgetxattr", SetLastError = true)]
    private static extern nint GetAttribute(SafeFileHandle file, [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
        IntPtr value, nuint length);

    internal static void RequireProjectionPath(string path)
    {
        using var parent = OpenParent(path, out var parentIdentity);
        if (StatAt(parent, Leaf(path), AtNoFollow, StatFields, out _) != 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == 2) return;
            throw ProductStorageEventLog.ObservedFailure(path, "READ", Io("inspect projection object", path, error), false);
        }
        using var file = OpenExisting(parent, path, parentIdentity.MountId, regularOnly: false);
        var identity = ReadStat(file, "", AtEmptyPath, path);
        _ = ProjectionIdentity(file, identity.Type == DirectoryType);
    }

    internal static string ProjectionIdentity(string path, bool directory)
    {
        using var parent = OpenParent(path, out var parentIdentity);
        using var file = OpenExisting(parent, path, parentIdentity.MountId, regularOnly: !directory);
        return ProjectionIdentity(file, directory);
    }

    internal static string ProjectionIdentity(SafeFileHandle file, bool directory)
    {
        const uint fields = StatFields | 0x80e; // MODE, NLINK, UID and BTIME
        if (StatAt(file, "", AtEmptyPath, fields, out var node) != 0 || (node.Mask & fields) != fields ||
            node.Type != (directory ? DirectoryType : RegularFile) ||
            (!directory && node.Links != 1) || (node.Owner != 0 && node.Owner != LinuxServicePaths.EffectiveUid()) ||
            (node.Mode & 0x12) != 0)
            throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Cannot establish protected projection object identity.");
        return FormattableString.Invariant($"linux:{node.DeviceMajor:x8}:{node.DeviceMinor:x8}:{node.Inode:x16}:{node.BirthSeconds:x16}:{node.BirthNanoseconds:x8}");
    }

    // Diagnostic owners call this only after retiring a verified private
    // payload/closed segment under its existing custody/allocation lock.
    // Absence plus a qualified parent fsync establishes deletion durability;
    // no existing name is removed or classified by this confirmation.
    internal static void ConfirmLoggingDeletion(string path)
    {
        path=Paths.Absolute(path);
#if UDDL_WAL_TARGET_READER
        if (!WalReaderLog.IsSink(Parent(path)))
#endif
        {
            LinuxServicePaths.RequirePrivateRoot(Parent(path));
            LinuxServicePaths.RequireParents(path,LinuxServicePaths.EffectiveUid());
        }
        using var parent=OpenParent(path,out _);
        RequireAbsent();
        Flush(parent,path);
        RequireAbsent();

        void RequireAbsent()
        {
            if(StatAt(parent,Leaf(path),AtNoFollow,StatFields,out _)==0)
                throw new IOException("The retired diagnostic name is still present.");
            int error=Marshal.GetLastPInvokeError();
            if(error!=2)throw Io("confirm diagnostic deletion",path,error);
        }
    }

    internal static void RemoveProjectionStage(string root, string path, string hash)
    {
        path = Paths.Absolute(path);
        if (Parent(path) != Paths.Absolute(root) || !ProjectionInstallEvidence.IsStageLeaf(Leaf(path)))
            throw new IOException("Cannot identify the original projection stage.");
        LinuxServicePaths.RequireParents(path, LinuxServicePaths.EffectiveUid());
        using var parent = OpenParent(path, out var volume);
        using var stage = OpenExisting(parent, path, volume.MountId, regularOnly: true);
        var identity = ProjectionIdentity(stage, directory: false);
        LockForRemoval(stage, path);
        using var bytes = new FileStream(stage, FileAccess.Read);
        if (bytes.Length is < 100 or > 64 * 1024 * 1024 ||
            Binary.Hex(System.Security.Cryptography.SHA512.HashData(bytes)) != hash)
            throw new IOException("Cannot confirm the unreserved stage bytes.");
        RemoveVerifiedName(parent, path, volume.MountId, identity, directory: false);
    }

    internal static void RemoveRetiredProjectionStat(string root, string leaf, Func<string, bool> ownsIdentity, CancellationToken stop)
    {
        if (!leaf.StartsWith("DEL", StringComparison.Ordinal) || !uint.TryParse(leaf.AsSpan(3), out uint slot) ||
            slot == 0 || leaf != "DEL" + slot.ToString(System.Globalization.CultureInfo.InvariantCulture))
            throw new IOException("Invalid retired STAT slot.");
        string path = Path.Combine(Paths.Absolute(root), leaf);
        LinuxServicePaths.RequireParents(path, LinuxServicePaths.EffectiveUid());
        using var parent = OpenParent(path, out var volume);
        Remove(parent, path, 0);

        void Remove(SafeFileHandle directory, string child, int depth)
        {
            stop.ThrowIfCancellationRequested();
            if (depth > 8) throw new IOException("Retired STAT tree exceeds its depth bound.");
            using var pinned = OpenExisting(directory, child, volume.MountId, regularOnly: false);
            bool isDirectory = ReadStat(pinned, "", AtEmptyPath, child).Type == DirectoryType;
            string identity = ProjectionIdentity(pinned, isDirectory);
            if (depth == 0 && (!isDirectory || !ownsIdentity(identity)))
                throw new IOException("Retired STAT directory differs from its recorded custody.");
            LockForRemoval(pinned, child);
            if (isDirectory)
                foreach (var entry in Directory.EnumerateFileSystemEntries("/proc/self/fd/" + Descriptor(pinned)))
                    Remove(pinned, Path.Combine(child, Leaf(entry)), depth + 1);
            RemoveVerifiedName(directory, child, volume.MountId, identity, isDirectory);
        }
    }

    private static void LockForRemoval(SafeFileHandle pinned, string path)
    {
        if (Flock(pinned, 2 | 4) != 0)
            throw ProductStorageEventLog.ObservedFailure(path, "LOCK", new IOException("The original projection object is in use."), false, "CLEANUP");
    }

    // Caller owns this namespace. All parents are service/admin controlled,
    // including POSIX ACL write masks, and every child lookup is relative to
    // its pinned parent. Recheck identity immediately before unlink.
    private static void RemoveVerifiedName(SafeFileHandle parent, string path, ulong mount, string identity, bool directory)
    {
        using var named = OpenExisting(parent, path, mount, regularOnly: !directory);
        if (ProjectionIdentity(named, directory) != identity ||
            UnlinkAt(parent, Leaf(path), directory ? 0x200 : 0) != 0)
        {
            var failure=new IOException("Unable to remove the verified projection object.");
            ProductStorageEventLog.Failed(path,"DELETE",failure,role:"CLEANUP");
            throw failure;
        }
        Flush(parent, path);
    }

    [DllImport("libc", EntryPoint = "unlinkat", SetLastError = true)]
    private static extern int UnlinkAt(SafeFileHandle parent, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, int flags);

    internal static FileStream AcquireProjectionWriter(string path)
    {
        using var parent = OpenParent(path, out var parentIdentity);
        var file = OpenExisting(parent, path, parentIdentity.MountId, regularOnly: true);
        try
        {
            if (Flock(file, 2 | 4) != 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == 11) throw new LedgerException("REPLAY_IN_PROGRESS", 4, "An original reader holds the physical projection fence.");
                var failure=Io("lock projection fence", path, error);
                ProductStorageEventLog.Failed(path,"LOCK",failure,false);
                throw failure;
            }
            var identity = ProjectionIdentity(file, directory: false);
            Errors.Require(identity == ProjectionIdentity(path, directory: false), "PROJECTION_RECOVERY_REQUIRED", 4,
                "The locked projection fence differs from its original name.");
            return new FileStream(file, FileAccess.Read);
        }
        catch { file.Dispose(); throw; }
    }

    private static SafeFileHandle OpenParent(string path, out Stat identity) =>
        OpenDirectory(Parent(path), path, out identity);

    private static SafeFileHandle OpenDirectory(string directory, string path, out Stat identity)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw Uncertain("The Linux durability adapter requires x64.", path);
        var current = Open(AtCurrentDirectory, "/", DirectoryOnly, path);
        try
        {
            foreach (var segment in directory.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                var next = Open(Descriptor(current), segment, DirectoryOnly, path);
                current.Dispose();
                current = next;
            }
            identity = ReadStat(current, "", AtEmptyPath, path);
            RequireLocalMount(identity.MountId, path);
            return current;
        }
        catch
        {
            current.Dispose();
            throw;
        }
    }

    private static void RequireSameMount(Stat source, Stat destination, string path)
    {
        if (source.MountId != destination.MountId)
            throw Uncertain("A durable move requires source and destination on the same supported mount.", path);
    }

    private static SafeFileHandle OpenExisting(SafeFileHandle parent, string path, ulong mount, bool regularOnly)
    {
        var name = Leaf(path);
        var observed = ReadStat(parent, name, AtNoFollow, path);
        if (observed.MountId != mount || (observed.Type != RegularFile && (regularOnly || observed.Type != DirectoryType)))
            throw Uncertain("The source must be an ordinary object on the original mount.", path);
        var handle = Open(Descriptor(parent), name, NonBlocking | (observed.Type == DirectoryType ? DirectoryOnly : 0), path);
        try
        {
            var opened = ReadStat(handle, "", AtEmptyPath, path);
            if (opened.MountId != mount || opened.Inode != observed.Inode || opened.Type != observed.Type)
                throw Uncertain("The opened source differs from the observed object.", path);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

#if UDDL_WAL_TARGET_READER
    internal static void ObserveWalFile(string path)
    {
        if (WalFileMissing(path)) throw new FileNotFoundException("Missing projection.", path);
    }

    internal static bool WalFileMissing(string path)
    {
        using var parent = OpenParent(path, out var root);
        if (StatAt(parent, Leaf(path), AtNoFollow, StatFields, out var node) != 0)
        {
            var error = Marshal.GetLastPInvokeError();
            if (error == 2)
            {
                if (ManagedDatabaseName.Exact(path))
                {
                    foreach (var variant in ManagedDatabaseName.OtherSuffixSpellings(Leaf(path)))
                    {
                        if (StatAt(parent, variant, AtNoFollow, StatFields, out _) == 0)
                            throw Uncertain("Conflicting stored projection filename.", path);
                        int variantError = Marshal.GetLastPInvokeError();
                        if (variantError != 2) throw Io("observe projection filename", path, variantError);
                    }
                    if (StatAt(parent, Leaf(path), AtNoFollow, StatFields, out _) == 0)
                        throw Uncertain("The projection appeared during the absence check.", path);
                    int exactError = Marshal.GetLastPInvokeError();
                    if (exactError != 2) throw Io("recheck projection filename", path, exactError);
                }
                return true;
            }
            throw Io("observe registered projection", path, error);
        }
        if ((node.Mask & StatFields) != StatFields || node.Type != RegularFile || node.MountId != root.MountId)
            throw Uncertain("The registered projection is not a regular file on its original mount.", path);
        return false;
    }

    internal static void ConfirmWalParent(string path)
    {
        using var parent = OpenParent(path, out _);
        Flush(parent, path);
    }

    internal static void RequireWalMount(ulong id, string path) => RequireLocalMount(id, path);
#endif
    private static void RequireLocalMount(ulong id, string path)
    {
        try
        {
            var expectedId = id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            foreach (var line in File.ReadLines("/proc/self/mountinfo"))
            {
                var fields = line.Split(' ');
                if (fields[0] != expectedId) continue;
                int separator = Array.IndexOf(fields, "-");
                if (separator < 6 || fields.Length <= separator + 3 || fields[separator + 1] != "ext4")
                    break;
                var options = fields[5].Split(',').Concat(fields[separator + 3].Split(','));
                if (!options.Any(option => option is "ro" or "nobarrier" or "barrier=0" or "noload" or "norecovery"))
                    return;
                break;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw ProductStorageEventLog.ObservedFailure(path, "READ", Uncertain("The Linux mount table could not be verified.", path), false);
        }
        throw Uncertain("Linux durability requires a supported writable ext4 mount with barriers enabled.", path);
    }

    private static Stat ReadStat(SafeFileHandle directory, string name, int flags, string path)
    {
        try
        {
            if (StatAt(directory, name, flags, StatFields, out var stat) != 0)
                throw ProductStorageEventLog.ObservedFailure(path, "READ", Uncertain("Linux object and mount identity could not be verified.", path, Marshal.GetLastPInvokeError()), false);
            if ((stat.Mask & StatFields) != StatFields)
                throw ProductStorageEventLog.ObservedFailure(path, "READ", Uncertain("Linux did not return the required object and mount identity.", path), false);
            return stat;
        }
        catch (EntryPointNotFoundException)
        {
            throw ProductStorageEventLog.ObservedFailure(path, "READ", Uncertain("Linux statx is unavailable.", path), false);
        }
    }

    private static string FullPath(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    private static string Parent(string path) =>
        Path.GetDirectoryName(FullPath(path)) ?? throw Uncertain("A parent directory is required.", path);
    private static string Leaf(string path) => Path.GetFileName(FullPath(path));
    private static int Descriptor(SafeFileHandle handle) => handle.DangerousGetHandle().ToInt32();

    private static SafeFileHandle Open(int parent, string name, int flags, string path, uint mode = 0)
    {
        int fd = OpenAt(parent, name, flags | NoFollow | CloseOnExec, mode);
        if (fd < 0) {
            var failure=Io("open", path, Marshal.GetLastPInvokeError());
            ProductStorageEventLog.Failed(path,(flags&Create)!=0?"CREATE":(flags&WriteOnly)!=0?"WRITE":"READ",failure,false);
            throw failure;
        }
        return new SafeFileHandle(new IntPtr(fd), ownsHandle: true);
    }

    private static void Flush(SafeFileHandle handle, string path)
    {
        if (Sync(handle) != 0) {
            var failure=Uncertain("Linux could not confirm the file or directory flush.", path, Marshal.GetLastPInvokeError());
            ProductStorageEventLog.Failed(path,"FLUSH",failure,true);
            throw failure;
        }
    }

    private static LedgerException Io(string operation, string path, int error) =>
        new(error == Exists ? "OUTPUT_EXISTS" : "IO_ERROR", error == Exists ? 4 : 6,
            $"Linux {operation} failed ({error}).", new { path, native_error = error });

    private static LedgerException Uncertain(string message, string path, int? error = null) =>
        new("DURABILITY_UNCERTAIN", 6, message, new { path, native_error = error });

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int OpenAt(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mode);
    [DllImport("libc", EntryPoint = "mkdirat", SetLastError = true)]
    private static extern int MkdirAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mode);
    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int StatAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out Stat stat);
    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static extern int Flock(SafeFileHandle handle, int operation);
    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int Sync(SafeFileHandle handle);
    [DllImport("libc", EntryPoint = "renameat2", SetLastError = true)]
    private static extern int RenameAt2(SafeFileHandle oldParent, [MarshalAs(UnmanagedType.LPUTF8Str)] string oldName,
        SafeFileHandle newParent, [MarshalAs(UnmanagedType.LPUTF8Str)] string newName, uint flags);
}
