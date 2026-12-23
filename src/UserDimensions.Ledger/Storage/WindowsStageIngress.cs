#if UDDL_WIN_STAGE_INGRESS_COMPONENT
#if (UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL) || UDDL_WAL_PILOT
#error Isolated Windows component only
#endif
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace UserDimensions.Ledger;

// Private, synchronous comparison for a fresh stage in an already admitted
// replay. No lookup of a module, SQL access, recovery or registration here.
// The existing owner must hold its writer scope throughout the comparison.
[SupportedOSPlatform("windows")]
internal sealed class WindowsStageIngress
{
    [StructLayout(LayoutKind.Sequential)]
    internal sealed class Evidence
    {
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string instance;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string replay;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string generation;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string registeredMain;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string supportRoot;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string activeMain;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string issuedLeaf;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string proposedMain;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string auxStem;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string wal;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string shm;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string journal;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string mainId;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string walId;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string shmId;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int Compare(IntPtr owner, [In] Evidence evidence);

    private static void Require(bool valid) => Errors.Require(valid,
        "PROJECTION_RECOVERY_REQUIRED", 4, "The original private WAL stage binding is unavailable.");

    private static string Exact(string value)
    {
        Require(!string.IsNullOrEmpty(value) && !value.Contains('\0'));
        _ = new UTF8Encoding(false, true).GetByteCount(value);
        return value;
    }

    // Only the original stage object can re-observe its sealed creation
    // identity. Never use a leaf from a caller, re-scan or recovery record.
    private readonly MutationDatabaseTarget target;
    private readonly ProjectionReconstruction.Attempt attempt;
    private readonly WindowsRegisteredStageStorage issued;
    private readonly string leaf;
    private readonly RegisteredOpenImage image;
#if UDDL_WIN_OWNER_COMPONENT
    internal RegisteredOpenImage IssuedImage => image;
    internal ProjectionNativeImage.Route IssuedRoute()
    {
        var map = image.Proposed();
        Require(image.IsStage && image.ActiveMain == issued.Path && map.Main == issued.Path &&
            map.SupportRoot == target.InstanceRoot && map.StageRoot == Path.GetDirectoryName(issued.Path));
        return new()
        {
            Target = Exact(target.DatabasePath), Root = Exact(map.SupportRoot), Leaf = leaf,
            Stem = Exact(map.AuxStem), Wal = Exact(map.Wal), Shm = Exact(map.Shm), Journal = Exact(map.Journal)
        };
    }
#endif

    // Construct at original issuance only, before opening the stage.
    internal WindowsStageIngress(ProjectionReplayPlan cut, ProjectionReconstruction.Attempt attempt,
        WindowsRegisteredStageStorage issued)
    {
        this.attempt = attempt;
        this.issued = issued;
        target = cut.Target;
        Require(OperatingSystem.IsWindows() && IntPtr.Size == 8 &&
            target.InstanceId != Guid.Empty && attempt.ReplayId != Guid.Empty &&
            attempt.Generation != Guid.Empty && attempt.WriterActive && attempt.Context.Connected);
        leaf = Exact(Path.GetFileName(issued.Path));
        image = RegisteredOpenImage.ForIssuedStage(target, issued.Path, leaf);
    }

    // Shadow comparison inside the original private writer transaction.
    internal void CheckIssued(IntPtr owner, Compare compare)
    {
        Require(owner != IntPtr.Zero && attempt.WriterActive && attempt.Context.Connected);
        var map = image.Proposed();
        // Refuse a different active location. Never open a proposed name.
        Require(image.IsStage && image.ActiveMain == issued.Path && map.Main == issued.Path &&
            map.SupportRoot == target.InstanceRoot && map.StageRoot == Path.GetDirectoryName(issued.Path));
        var files = issued.ObservePrivateFileSet();
        var proof = new Evidence
        {
            instance = target.InstanceId.ToString("N"), replay = attempt.ReplayId.ToString("N"),
            generation = attempt.Generation.ToString("N"),
            registeredMain = Exact(target.DatabasePath), supportRoot = Exact(map.SupportRoot),
            activeMain = Exact(image.ActiveMain), issuedLeaf = leaf, proposedMain = Exact(map.Main),
            auxStem = Exact(map.AuxStem), wal = Exact(map.Wal), shm = Exact(map.Shm),
            journal = Exact(map.Journal), mainId = Exact(files.Main),
            walId = Exact(files.Wal), shmId = Exact(files.Shm)
        };
        Require(compare(owner, proof) == 0);
        Require(issued.ObservePrivateFileSet() == files && attempt.WriterActive && attempt.Context.Connected);
    }
}
#endif
