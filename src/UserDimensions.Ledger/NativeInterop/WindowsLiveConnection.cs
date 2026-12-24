#if UDDL_WIN_REGISTERED_WAL
#if !UDDL_WAL_TARGET_READER || !UDDL_WIN_OWNER_COMPONENT || !UDDL_WIN_STAGE_INGRESS_COMPONENT || UDDL_WAL_PILOT
#error The private Windows writer requires the registered engine, stage and owner together.
#endif
using Microsoft.Win32.SafeHandles;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed partial class ProjectionNativeImage
{
    // All entry points belong to the same pinned private projector.
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int OpenLive(SafeFileHandle main, IntPtr wal, IntPtr shm,
        in WindowsStageKey key, [In] Route route, out IntPtr owner);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int VisitLive(IntPtr owner, LiveAction action);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int LiveAction(IntPtr db);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int CloseLive(IntPtr owner, int drained);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ReadLive(IntPtr owner, IntPtr db, int preview,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string mainId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string walId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string shmId,
        out IntPtr data, out long size);

    internal T LiveEntry<T>(string symbol) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, symbol));
}

internal static partial class ProjectionStagingWriter
{
    // File identity includes the volume, file index and creation timestamp.
    // The projector independently verifies FILE_ID_INFO on the pager handles.
    internal sealed record WindowsSet(string Parent, string Support, string Main, string Wal, string Shm)
    {
        // Fixed role order. Only the private authenticated Windows
        // subscription carries these file IDs. No raw paths are accepted.
        internal string Objects => (Main + Wal + Shm).ToLowerInvariant();

        internal static void RequirePair(bool wal, bool shm) => RequireWal(wal == shm);

        internal static void RequireSameVolume(string parent, string support, string main, string wal, string shm)
        {
            var ids = new[] { parent, support, main, wal, shm };
            RequireWal(ids.All(id => id.Length == 40 && id.AsSpan(0, 8).SequenceEqual(parent.AsSpan(0, 8))) &&
                ids.Distinct(StringComparer.Ordinal).Count() == ids.Length);
        }

        [SupportedOSPlatform("windows")]
        internal static WindowsSet Observe(RegisteredImagePaths paths)
        {
            RequireAbsentCompanions(paths.Main);
            RequireWal(!Paths.ExistsOrRefuse(paths.Journal));
            var parent = Path.GetDirectoryName(paths.Main)!;
            string root = ProjectionPhysicalStorage.PhysicalPath(parent);
            var support = Path.Combine(root, Path.GetFileName(paths.SupportRoot));
            RequireWal(ProjectionPhysicalStorage.PhysicalPath(paths.SupportRoot).Equals(support, Paths.Comparison));
            static string File(string name, string directory)
            {
                Paths.Safe(name);
                RequireWal(ProjectionPhysicalStorage.PhysicalPath(name).Equals(
                    Path.Combine(directory, Path.GetFileName(name)), Paths.Comparison));
                return ProjectionPhysicalStorage.PhysicalFileIdentity(name);
            }
            var result = new WindowsSet(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(parent),
                ProjectionPhysicalStorage.PhysicalDirectoryIdentity(paths.SupportRoot),
                File(paths.Main, root), File(paths.Wal, support), File(paths.Shm, support));
            RequireSameVolume(result.Parent, result.Support, result.Main, result.Wal, result.Shm);
            return result;
        }
    }

    [SupportedOSPlatform("windows")]
    private sealed class WindowsLiveConnection : IDisposable
    {
        private readonly RegisteredImagePaths paths;
        private readonly ProjectionNativeImage.VisitLive visit;
        private readonly ProjectionNativeImage.ReadLive pages;
        private readonly ProjectionNativeImage.CloseLive close;
        private readonly WindowsSet files;
        private GCHandle lifetime;
        private IntPtr owner;
        private bool closing, uncertain;
        private Database? current;
        internal ProjectionNativeImage Engine { get; }
        internal Database Current => current ?? throw new InvalidOperationException("No active projection transaction.");

        internal WindowsLiveConnection(MutationDatabaseTarget target, string root,
            ProjectionInstallEvidence confirmed, string moduleHash, bool requirePair = false)
        {
            RequireWal(OperatingSystem.IsWindows() && Environment.Is64BitProcess &&
                target.InstanceId != Guid.Empty && confirmed.ReplayId != Guid.Empty &&
                confirmed.Generation != Guid.Empty && confirmed.Checkpoint != Guid.Empty);
            paths = RegisteredOpenImage.ForTarget(target).Proposed();
            RequireAbsentCompanions(paths.Main);
            RequireWal(!Paths.ExistsOrRefuse(paths.Journal));
            var parent = Path.GetDirectoryName(paths.Main)!;
            var parentId = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(parent);
            var supportId = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(paths.SupportRoot);
            var physical = ProjectionPhysicalStorage.PhysicalPath(parent);
            RequireWal(ProjectionPhysicalStorage.PhysicalPath(paths.SupportRoot).Equals(
                Path.Combine(physical, Path.GetFileName(paths.SupportRoot)), Paths.Comparison) &&
                ProjectionPhysicalStorage.PhysicalPath(paths.Main).Equals(
                Path.Combine(physical, Path.GetFileName(paths.Main)), Paths.Comparison) &&
                supportId.AsSpan(0, 8).SequenceEqual(parentId.AsSpan(0, 8)));
            bool paired = Paths.ExistsOrRefuse(paths.Wal);
            WindowsSet.RequirePair(paired, Paths.ExistsOrRefuse(paths.Shm));
            using var main = Pin(paths.Main);
            var mainId = ProjectionPhysicalStorage.PhysicalFileIdentity(main);
            RequireWal(mainId == ProjectionPhysicalStorage.PhysicalFileIdentity(paths.Main) &&
                mainId.AsSpan(0, 8).SequenceEqual(parentId.AsSpan(0, 8)));
            using var wal = paired ? Pin(paths.Wal) : null;
            using var shm = paired ? Pin(paths.Shm) : null;
            var before = paired ? WindowsSet.Observe(paths) : null;
            if (before is null) RequireWal(!requirePair && ProjectionImageInstaller.MatchesClosedImage(paths.Main, confirmed.ImageHash));
            else RequireWal(before.Main == mainId && before.Parent == parentId && before.Support == supportId &&
                before.Wal == ProjectionPhysicalStorage.PhysicalFileIdentity(wal!) &&
                before.Shm == ProjectionPhysicalStorage.PhysicalFileIdentity(shm!));

            Engine = ProjectionNativeImage.OpenInstalled(root);
            try
            {
                RequireWal(Engine.ModuleHash == moduleHash);
                var open = Engine.LiveEntry<ProjectionNativeImage.OpenLive>("uddlWinLiveOpen");
                visit = Engine.LiveEntry<ProjectionNativeImage.VisitLive>("uddlWinLiveVisit");
                pages = Engine.LiveEntry<ProjectionNativeImage.ReadLive>("uddlWinLivePages");
                close = Engine.LiveEntry<ProjectionNativeImage.CloseLive>("uddlWinLiveClose");
                var key = new WindowsStageKey(target.InstanceId, confirmed.ReplayId, confirmed.Generation);
                var route = new ProjectionNativeImage.Route { Target = paths.Main, Root = paths.SupportRoot,
                    Leaf = null, Stem = paths.AuxStem, Wal = paths.Wal, Shm = paths.Shm, Journal = paths.Journal };
                lifetime = GCHandle.Alloc(this);
                uncertain = true;
                var rc = open(main, wal?.DangerousGetHandle() ?? IntPtr.Zero,
                    shm?.DangerousGetHandle() ?? IntPtr.Zero, in key, route, out owner);
                GC.KeepAlive(wal);
                GC.KeepAlive(shm);
                uncertain = false;
                RequireWal(rc == 0 && owner != IntPtr.Zero);
                files = WindowsSet.Observe(paths);
                RequireWal(files.Main == mainId && files.Parent == parentId && files.Support == supportId &&
                    (before is null || files == before));
            }
            catch { if (!uncertain) Dispose(); throw; }
        }

        private static SafeFileHandle Pin(string path)
        {
            Paths.Safe(path);
            return File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        }

        internal string Objects { get { Named(); return files.Objects; } }
        internal void Named() => RequireWal(!closing && owner != IntPtr.Zero && files == WindowsSet.Observe(paths));

        internal byte[] Pages(IntPtr db, bool preview)
        {
            Named();
            var rc = pages(owner, db, preview ? 1 : 0, files.Main, files.Wal, files.Shm, out var data, out var length);
            try
            {
                RequireWal(rc == 0 && data != IntPtr.Zero && length is >= 100 and <= MaxImageBytes);
                var copy = new byte[(int)length];
                Marshal.Copy(data, copy, 0, copy.Length);
                Named();
                return copy;
            }
            finally { if (data != IntPtr.Zero) Engine.Api.Free(data); }
        }

        // A native TLS scope lasts only for the synchronous callback, even
        // when later transactions are scheduled on a different pool thread.
        internal T Invoke<T>(Func<T> action)
        {
            RequireWal(!uncertain && current is null);
            Named();
            T result = default!;
            ExceptionDispatchInfo? error = null;
            bool called = false;
            uncertain = true;
            int rc = visit(owner, handle =>
            {
                try
                {
                    RequireWal(!called && handle != IntPtr.Zero);
                    called = true;
                    current = new Database(Engine.Api, this, handle);
                    result = action();
                    return 0;
                }
                catch (Exception ex) { error = ExceptionDispatchInfo.Capture(ex); return 4; }
                finally { current = null; }
            });
            uncertain = false;
            error?.Throw();
            RequireWal(called && rc == 0);
            Named();
            return result;
        }

        internal void Close(bool drained)
        {
            RequireWal(!uncertain && !closing && current is null);
            closing = true;
            if (owner != IntPtr.Zero)
            {
                uncertain = true;
                RequireWal(close(owner, drained ? 1 : 0) == 0);
                owner = IntPtr.Zero;
                uncertain = false;
            }
            // Never unload code or drop the owner after uncertain cleanup.
            Engine.Dispose();
            if (lifetime.IsAllocated) lifetime.Free();
        }

        public void Dispose() => Close(false);
    }
}
#endif
