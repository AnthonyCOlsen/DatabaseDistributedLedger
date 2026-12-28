#if UDDL_WAL_TARGET_READER
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using CaptureState = UserDimensions.Ledger.ProjectionStagingWriter.CaptureState;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

namespace UserDimensions.Ledger;

internal static partial class ProjectionStagingWriter
{
    internal enum CaptureState
    {
        Indeterminate, Inaccessible, Incomplete, Unrelated, Changed, Sidecars, Missing, Captured
    }
    internal sealed record CaptureResult(CaptureState State, Capture? Evidence = null);

    // Positional reads on a borrowed, already validated handle. No SQLite,
    // opening by pathname, cursor movement, ownership transfer or close.
    internal static byte[]? ReadClosedBytes(SafeFileHandle handle, long expected)
    {
        if (expected is < 0 or > MaxImageBytes || RandomAccess.GetLength(handle) != expected) return null;
        var bytes = new byte[(int)expected];
        for (int used = 0; used < bytes.Length;)
        {
            int size = Math.Min(65536, bytes.Length - used);
            int count = RandomAccess.Read(handle, bytes.AsSpan(used, size), used);
            if (count != size) return null;
            used += count;
        }
        return RandomAccess.GetLength(handle) == expected ? bytes : null;
    }
}

internal static partial class LinuxDurableFiles
{
    private const uint CaptureFields = StatFields | 0xace; // permissions, links, uid, birth, size, mtime, ctime
    private const int NoAtime = 0x40000, PathOnly = 0x200000;

    [DllImport("libc", EntryPoint = "fcntl", SetLastError = true)]
    private static extern int DescriptorFlags(SafeFileHandle descriptor, int command, int unused);

    private sealed class ObservationFailure(CaptureState state) : Exception
    {
        internal CaptureState State => state;
    }

    // Only an offline owner with independent registration, qualified mount,
    // protected parent and continuous quiescence may supply these handles.
    // A bare path, live writer or unbound legacy file is not a capture source.
    internal static ProjectionStagingWriter.CaptureResult CollectClosedProjection(
        Anchor anchor, MutationDatabaseTarget registered, SafeFileHandle parent, SafeFileHandle? image)
    {
        var path = registered.DatabasePath;
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !MutationCallBinding.SameTarget(anchor.Target, registered) ||
            anchor.Service == uint.MaxValue || LinuxServicePaths.EffectiveUid() != anchor.Service ||
            anchor.Mount == 0 || string.IsNullOrEmpty(anchor.ParentIdentity) ||
            string.IsNullOrEmpty(path) || path.Length > 4096 || path.Contains('\0') ||
            !Path.IsPathFullyQualified(path) || Path.GetFullPath(path) != path ||
            !ManagedDatabaseName.Exact(path) ||
            Path.GetFileNameWithoutExtension(path).Length == 0 || path[..^5] != registered.InstanceRoot ||
            registered.InstanceId == Guid.Empty)
            return new(CaptureState.Unrelated);

        bool rechecking = false;
        try
        {
            _ = MutationCallBinding.TargetDigest(registered);
            if (Binary.Utf8.GetByteCount(path) >= 4096 || Binary.Utf8.GetByteCount(Leaf(path)) > 247)
                return new(CaptureState.Indeterminate);
            var layout = RegisteredImagePaths.Live(registered);
            // Retain a second directory descriptor across the entire observation.
            // Never follow an alias or use the main parent for the mapped set.
            var descriptor = OpenAt(Descriptor(parent), Leaf(layout.SupportRoot),
                DirectoryOnly | NoFollow | CloseOnExec, 0);
            if (descriptor < 0) throw Error();
            using var support = new SafeFileHandle(new IntPtr(descriptor), ownsHandle: true);
            var before = Observe(support);
            byte[]? bytes = null;
            if (before.File is { } file)
            {
                if (file.Size > long.MaxValue ||
                    (bytes = ProjectionStagingWriter.ReadClosedBytes(image!, (long)file.Size)) is null)
                    return new(CaptureState.Incomplete);
            }
            rechecking = true;
            var after = Observe(support);
            if (!before.Equals(after)) return new(CaptureState.Changed);
            return new(bytes is null ? CaptureState.Missing :
                CaptureState.Captured, new(before.Name, after.Name, bytes ?? []));
        }
        catch (ObservationFailure e)
        {
            return new(rechecking && e.State is CaptureState.Unrelated or CaptureState.Sidecars
                ? CaptureState.Changed : e.State);
        }
        catch (UnauthorizedAccessException) { return new(CaptureState.Inaccessible); }
        catch (IOException) { return new(CaptureState.Inaccessible); }
        catch (Exception e) when (e is LedgerException or EntryPointNotFoundException or
            ObjectDisposedException or ArgumentException or NotSupportedException)
        { return new(CaptureState.Indeterminate); }

        (Name Name, Stat Parent, Stat Support, Stat? File) Observe(SafeFileHandle support)
        {
            var directory = Parent(path);
            // Absolute ancestor checks are for attribution only. All leaf
            // observations are relative to the pinned directory descriptor.
            var ancestors = new Stack<string>();
            for (var p = directory; p is not null; p = Path.GetDirectoryName(p)) ancestors.Push(p);
            foreach (var p in ancestors)
            {
                const uint attributes = 0xb; // type, mode, UID
                if (StatAt(parent, p, AtNoFollow, attributes, out var ancestor) != 0) throw Error();
                if ((ancestor.Mask & attributes) != attributes || ancestor.Type != DirectoryType ||
                    (ancestor.Mode & 0x12) != 0 ||
                    (ancestor.Owner != 0 && ancestor.Owner != anchor.Service))
                    throw new ObservationFailure(CaptureState.Indeterminate);
            }
            var pinned = Inspect("", parent);
            if (pinned.MountId != anchor.Mount || pinned.Type != DirectoryType ||
                pinned.Owner != anchor.Service || !pinned.Equals(Inspect(directory)) ||
                ProjectionIdentity(parent, true) != anchor.ParentIdentity)
                throw new ObservationFailure(CaptureState.Unrelated);

            var supportNode = Inspect("", support);
            if (supportNode.MountId != anchor.Mount || supportNode.Type != DirectoryType ||
                supportNode.Owner != anchor.Service || (supportNode.Mode & 0x12) != 0 ||
                !supportNode.Equals(Inspect(Leaf(registered.InstanceRoot))))
                throw new ObservationFailure(CaptureState.Unrelated);
            var leaf = Leaf(path);
            foreach (var suffix in new[] { "-journal", "-wal", "-shm" })
                if (LookupLeaf(support, leaf + suffix) is not null || LookupLeaf(parent, leaf + suffix) is not null)
                    throw new ObservationFailure(CaptureState.Sidecars);
            var node = LookupLeaf(parent, leaf);
            if (node is null)
            {
                if (image is not null) throw new ObservationFailure(CaptureState.Changed);
                foreach (var variant in ManagedDatabaseName.OtherSuffixSpellings(leaf))
                    if (LookupLeaf(parent, variant) is not null)
                        throw new ObservationFailure(CaptureState.Unrelated);
                if (LookupLeaf(parent, leaf) is not null) throw new ObservationFailure(CaptureState.Changed);
                return (new(path, anchor.ParentIdentity, 2, null, null, null,
                    Lookup.LeafAbsent, Lookup.LeafAbsent, Lookup.LeafAbsent), pinned, supportNode, null);
            }
            var n = node.Value;
            if (n.Type != RegularFile || n.Links != 1 || n.Owner != anchor.Service ||
                n.MountId != anchor.Mount || n.Inode == 0 || (n.Mode & 0x12) != 0)
                throw new ObservationFailure(CaptureState.Indeterminate);
            if (image is null && rechecking) throw new ObservationFailure(CaptureState.Changed);
            if (image is null || string.IsNullOrEmpty(anchor.FileIdentity))
                throw new ObservationFailure(CaptureState.Incomplete);
            int flags = DescriptorFlags(image, 3, 0); // F_GETFL
            if (flags < 0) throw Error();
            if ((flags & (3 | NoAtime | PathOnly)) != NoAtime)
                throw new ObservationFailure(CaptureState.Indeterminate);
            if (!n.Equals(Inspect("", image)) || ProjectionIdentity(image, false) != anchor.FileIdentity ||
                !ManagedDatabaseName.LinuxStoredNameMatches(image))
                throw new ObservationFailure(CaptureState.Unrelated);
            var file = new WalReaderFiles.File(n.Owner, n.MountId, n.Inode, n.Links, n.Mode);
            return (new(path, anchor.ParentIdentity, 0, file, anchor.FileIdentity, (long)n.Size,
                Lookup.LeafAbsent, Lookup.LeafAbsent, Lookup.LeafAbsent), pinned, supportNode, n);
        }

        Stat? LookupLeaf(SafeFileHandle directory, string name)
        {
            if (StatAt(directory, name, AtNoFollow, CaptureFields, out var n) != 0)
            {
                if (Marshal.GetLastPInvokeError() == 2) return null;
                throw Error();
            }
            return Complete(n);
        }

        Stat Inspect(string name, SafeFileHandle? pinned = null)
        {
            if (StatAt(pinned ?? parent, name, pinned is null ? AtNoFollow : AtEmptyPath,
                CaptureFields, out var n) != 0) throw Error();
            return Complete(n);
        }

        static Stat Complete(Stat n) => (n.Mask & CaptureFields) == CaptureFields ? n :
            throw new ObservationFailure(CaptureState.Incomplete);
        static ObservationFailure Error() => new(Marshal.GetLastPInvokeError() is 1 or 5 or 13
            ? CaptureState.Inaccessible : CaptureState.Indeterminate);
    }
}
#endif
