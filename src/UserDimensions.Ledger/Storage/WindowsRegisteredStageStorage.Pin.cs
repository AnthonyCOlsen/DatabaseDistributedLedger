using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal static partial class MutationServiceStorage
{
    // Check the open object as well as the name. Use the same integrity and
    // non-null DACL policy as ValidatePrivateFile, without changing either.
    [SupportedOSPlatform("windows")]
    internal static void ValidateHeldStage(FileStream file) =>
        ValidateSecurity(file.GetAccessControl(), requireProtected: false);
}

internal sealed partial class WindowsRegisteredStageStorage
{
    // Only a freshly provisioned private stage may produce this pin.
    // No caller path, live image, sidecar or flag selection. Caller must
    // already own the serialized replacement and keep that custody throughout.
    internal sealed class EmptyMainPin : IDisposable
    {
        private readonly WindowsRegisteredStageStorage stage;
        private readonly FileStream stream;
        private int borrowed;

        internal EmptyMainPin(WindowsRegisteredStageStorage stage)
        {
            this.stage = stage;
            Require(ProjectionInstallEvidence.IsStageLeaf(System.IO.Path.GetFileName(stage.Path)));
            stage.VerifyOriginal();
            ProjectionStagingWriter.RequireNoSidecars(stage.Path);
            // Match winOpen for an existing synchronous read-write main.
            // No CREATE, delete sharing, file truncation or read-only fallback.
            const uint ReadWrite = 0xC0000000, OpenReparsePoint = 0x00200000;
            var handle = CreateFileW(stage.Path, ReadWrite, FileShare.ReadWrite,
                IntPtr.Zero, FileMode.Open, OpenReparsePoint, IntPtr.Zero);
            try
            {
                Require(!handle.IsInvalid &&
                    ProjectionPhysicalStorage.PhysicalFileIdentity(handle) == stage.stageIdentity);
                stream = new FileStream(handle, FileAccess.ReadWrite, 1, isAsync: false);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
            try { _ = VerifyHeldEmpty(); }
            catch { stream.Dispose(); throw; }
        }

        // Synchronous borrowed handle for the future private service bridge
        // only. Never close it in native code. No SQLite I/O through this pin.
        // Do not cache this observation as a grant or reuse it after setup.
        internal SafeFileHandle BorrowBeforeSetup()
        {
            Require(Interlocked.Exchange(ref borrowed, 1) == 0);
            return VerifyHeldEmpty();
        }

        private SafeFileHandle VerifyHeldEmpty()
        {
            stage.VerifyOriginal();
            ProjectionStagingWriter.RequireNoSidecars(stage.Path);
            MutationServiceStorage.ValidateHeldStage(stream);
            var h = stream.SafeFileHandle;
            Require(ProjectionPhysicalStorage.PhysicalFileIdentity(h) == stage.stageIdentity &&
                RandomAccess.GetLength(h) == 0);
            stage.VerifyOriginal();
            ProjectionStagingWriter.RequireNoSidecars(stage.Path);
            return h;
        }

        public void Dispose() => stream.Dispose();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
            IntPtr security, FileMode creation, uint flags, IntPtr template);
    }
}
