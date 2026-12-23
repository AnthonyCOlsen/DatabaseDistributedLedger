#if UDDL_WIN_OWNER_COMPONENT
#if !UDDL_WIN_STAGE_INGRESS_COMPONENT || (UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL) || UDDL_WAL_PILOT
#error Isolated Windows writer component only
#endif
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace UserDimensions.Ledger;

internal sealed partial class ProjectionNativeImage
{
    // Private projector entry only. No export is added to a deployed module.
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int StageMainCall(SafeFileHandle pin,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string activeMain,
        in WindowsStageKey key, [In] Route route, ApplyStage apply, out IntPtr held, out int closeCode);

    [StructLayout(LayoutKind.Sequential)]
    internal sealed class Route
    {
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Target;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Root;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string? Leaf;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Stem;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Wal;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Shm;
        [MarshalAs(UnmanagedType.LPUTF8Str)] internal required string Journal;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ApplyStage(IntPtr scope, IntPtr borrowed, IntPtr inspect);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int InspectStage(IntPtr scope, [In] WindowsStageIngress.Evidence evidence,
        int phase, out IntPtr pages, out long length);


    private readonly object stageLock = new();
    private StageMainCall? stageCall;
    private bool retireModule;

    // This is the original configured projector. Do not acquire a second
    // library, resolve an inbox provider or use the replay ID as a grant.
    [SupportedOSPlatform("windows")]
    internal StageMainCall RetainStageEntry()
    {
        lock (stageLock)
        {
            Errors.Require(!retireModule && library != IntPtr.Zero && stageCall is null,
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Private projector unavailable.");
            return stageCall = Marshal.GetDelegateForFunctionPointer<StageMainCall>(
                NativeLibrary.GetExport(library, "uddlWinStageSessionCycle"));
        }
    }

    [SupportedOSPlatform("windows")]
    internal void ReleaseStageEntry(StageMainCall call)
    {
        lock (stageLock)
        {
            Errors.Require(ReferenceEquals(stageCall, call) && stageCall is not null,
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Original projector entry required.");
            if (retireModule) DisposeModule();
            stageCall = null;
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct WindowsStageKey(Guid instance, Guid replay, Guid generation)
{
    internal readonly Guid Instance = instance;
    internal readonly Guid Replay = replay;
    internal readonly Guid Generation = generation;
}

internal sealed partial class ProjectionExecutionWork
{
    private int privateStageStarted;

    // Keep the component entry for the isolated stage harness. Integrated
    // work must reuse Build's exact plan, including its original time cut.
#if !UDDL_WIN_REGISTERED_WAL
    [SupportedOSPlatform("windows")]
    private ClosedStageObservation CheckStageMain(CancellationToken stop) =>
        CheckStageMain(PlanForBuild(stop), stop);
#endif
    [SupportedOSPlatform("windows")]
    private ClosedStageObservation CheckStageMain(ProjectionReplayPlan cut, CancellationToken stop)
    {
        var original = Attempt ?? throw new LedgerException(
            "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "A replacement attempt is required.");
        Errors.Require(OperatingSystem.IsWindows() && AppendEvidence is null && AppendProgress is null &&
            original.StatPrepared && original.ReplayId == ReplayId && ReferenceEquals(original.Context, Owner) &&
            Interlocked.Exchange(ref privateStageStarted, 1) == 0,
            "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Original prepared replay work required.");
        stop.ThrowIfCancellationRequested();
        var protectedStageRoot = RegisteredImagePaths.Live(target).StageRoot;
        var lifetime = new StageMainLifetime(this);
        var root = GCHandle.Alloc(lifetime);
        try
        {
            lifetime.Admission = reconstruction.EnterPrivateStage(original, Owner, cut);
#if UDDL_WIN_REGISTERED_WAL
            Errors.Require(ProjectionStagingWriter.StageDirectory(target) == protectedStageRoot,
                "PROJECTION_STAGE_INVALID", 4, "The private Windows stage root must already be provisioned.");
#endif
            lifetime.Call = Engine.RetainStageEntry();
            stop.ThrowIfCancellationRequested();
            var issued = lifetime.Issued = WindowsRegisteredStageStorage.CreateEmpty(protectedStageRoot);
            lifetime.Ingress = new WindowsStageIngress(cut, original, issued);
            var image = lifetime.Ingress.IssuedImage;
            var proposed = image.Proposed();
            Errors.Require(image.IsStage && image.ActiveMain == proposed.Main &&
                proposed.StageRoot == Path.GetDirectoryName(issued.Path) && !issued.Path.Contains('\0'),
                "PROJECTION_STAGE_INVALID", 4, "The issued stage and image map disagree.");
            _ = new UTF8Encoding(false, true).GetByteCount(image.ActiveMain);
            lifetime.Pin = new WindowsRegisteredStageStorage.EmptyMainPin(issued);
            var pin = lifetime.Pin.BorrowBeforeSetup();
            var key = new WindowsStageKey(cut.Target.InstanceId, original.ReplayId, original.Generation);
            Errors.Require(Owner.Connected && original.WriterActive,
                "PROJECTOR_OWNERSHIP_UNRESOLVED", 4, "Stage writer withdrawn.");
            stop.ThrowIfCancellationRequested();
            var route = lifetime.Ingress.IssuedRoute();
            var planImage = ProjectionReplayImage.Build(cut, stop);
            var checkpoint = Guid.NewGuid();
            bool entered = false;
            Exception? failure = null;
            lifetime.Apply = (scope, db, inspect) =>
            {
                // Never propagate an exception across the unmanaged frame.
                try
                {
                    if (entered) return 21;
                    entered = true;
                    stop.ThrowIfCancellationRequested();
                    lifetime.Readback = ProjectionStagingWriter.ApplyBorrowedStage(
                        Engine.Api, lifetime.Ingress, scope, db, inspect, cut, planImage,
                        original.Generation, checkpoint, stop);
                    return 0;
                }
                catch (Exception error)
                {
                    failure = error;
                    return 4; // SQLITE_ABORT. Native cleanup is independent.
                }
            };
            stop.ThrowIfCancellationRequested();
            lifetime.Pending = true;
            lifetime.Operation = lifetime.Call(pin, image.ActiveMain, in key, route, lifetime.Apply,
                out lifetime.Held, out lifetime.CloseCode);
            lifetime.Pending = lifetime.Held != IntPtr.Zero || lifetime.CloseCode != 0;
            Errors.Require(!lifetime.Pending, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "The original stage writer has unresolved cleanup.");
            if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
            Errors.Require(lifetime.Operation == 0 && Owner.Connected && original.WriterActive,
                "PROJECTION_RECOVERY_REQUIRED", 4, "Original Windows stage open unavailable.");
            var readback = lifetime.Readback ?? throw new LedgerException(
                "PROJECTION_RECOVERY_REQUIRED", 4, "No private stage readback.");
            // ConfirmClosed opens with FileShare.Read. Release the read/write
            // main pin only after conclusive native closure. Recheck the
            // original issued identity on each side of the durable flush.
            lifetime.Pin.Dispose();
            lifetime.Pin = null;
            issued.ConfirmClosed(readback.Pages, new DurableFiles());
            stop.ThrowIfCancellationRequested();
            Errors.Require(Owner.Connected && original.WriterActive, "PROJECTOR_OWNERSHIP_UNRESOLVED", 4,
                "Stage writer withdrawn.");
            return new(issued, original.ReplayId, original.Generation, checkpoint,
                readback.ImageHash, readback.MapHash, readback.ProgressHash);
        }
        finally
        {
            // On unknown native completion retain all ownership, including
            // the module, borrowed main, original admission and failure codes.
            // No in-process reuse/retry. A later resolver needs separate review.
            if (!lifetime.Pending)
            {
                lifetime.Pin?.Dispose();
                if (lifetime.Call is { } call) Engine.ReleaseStageEntry(call);
                lifetime.Admission?.Dispose();
                root.Free();
            }
        }
    }

    // No implicit conversion to Stage, VerifiedProgress or an install receipt.
    private sealed record ClosedStageObservation(WindowsRegisteredStageStorage Issued, Guid Replay,
        Guid Generation, Guid Checkpoint, string ImageHash, string MapHash, string ProgressHash);

    [SupportedOSPlatform("windows")]
    private sealed class StageMainLifetime(ProjectionExecutionWork work)
    {
        internal readonly ProjectionExecutionWork Work = work;
        internal WindowsRegisteredStageStorage? Issued;
        internal ProjectionReconstruction.WriteAdmission? Admission;
        internal WindowsStageIngress? Ingress;
        internal ProjectionNativeImage.StageMainCall? Call;
        internal WindowsRegisteredStageStorage.EmptyMainPin? Pin;
        internal ProjectionNativeImage.ApplyStage? Apply;
        internal ProjectionStagingWriter.PrivateReadback? Readback;
        internal bool Pending;
        internal IntPtr Held;
        internal int Operation = -1, CloseCode = -1;
    }
}
#endif
