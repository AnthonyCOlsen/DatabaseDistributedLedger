#if UDDL_WAL_TARGET_READER
using SinkStorage = UserDimensions.Ledger.WalReaderLog;
#else
using SinkStorage = UserDimensions.Ledger.MutationPrivateStorage;
#endif
using System.Runtime.InteropServices;

namespace UserDimensions.Ledger;

// Diagnostic-only V4 files. Never use for product state, allocation,
// retention reservations or legacy capture.
internal static class EventLogFile
{
    // Runtime FileStream disposal may discard OS close errors. Close the
    // unbuffered, privately owned synchronous handle exactly once. A failed
    // close is never retried against a possibly recycled descriptor.
    [DllImport("libc", EntryPoint="close", SetLastError=true)]
    private static extern int CloseUnix(int fd);
    [DllImport("kernel32.dll", EntryPoint="CloseHandle", SetLastError=true)]
    private static extern bool CloseWindows(nint handle);

    internal static void Close(FileStream file)
    {
        using (file)
        {
            var safe=file.SafeFileHandle;
            nint handle=safe.DangerousGetHandle();
            safe.SetHandleAsInvalid();
            bool success=OperatingSystem.IsWindows() ? CloseWindows(handle) : CloseUnix((int)handle)==0;
            if (!success) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,
                EventLogFailure.FromOsError(Marshal.GetLastPInvokeError()));
        }
    }

    internal static void Publish(string path, byte[] bytes, bool replace)
    {
        string parent=Path.GetDirectoryName(path)!;
        SinkStorage.ValidatePrivateRoot(parent);
        if (replace) SinkStorage.ValidatePrivateFile(path);
        string temporary=Path.Combine(parent,".uddl-"+Guid.NewGuid().ToString("N")+".tmp");
        var options=new FileStreamOptions { Mode=FileMode.CreateNew, Access=FileAccess.Write,
            Share=FileShare.None, BufferSize=1 };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
        var stream=new FileStream(temporary,options);
        try { stream.Write(bytes); }
        catch
        {
            try { Close(stream); } catch { } // Preserve the first failed write.
            throw;
        }
        Close(stream);
        SinkStorage.ValidatePrivateFile(temporary);
        File.Move(temporary,path,overwrite:replace);
        SinkStorage.ValidatePrivateFile(path);
    }
}
