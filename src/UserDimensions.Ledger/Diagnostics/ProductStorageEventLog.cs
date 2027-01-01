namespace UserDimensions.Ledger;

// Observes existing product I/O results. No path or exception message is emitted,
// and logger workers have no product scope, so their own I/O cannot recurse here.
internal static class ProductStorageEventLog
{
    private static string Artifact(string path)
    {
        string name=Path.GetFileName(path);
        if(name.EndsWith(".DLDB",StringComparison.OrdinalIgnoreCase))return "DATABASE";
        if(name.EndsWith("-wal",StringComparison.OrdinalIgnoreCase))return "WAL";
        if(name.EndsWith("-shm",StringComparison.OrdinalIgnoreCase))return "SHM";
        if(name.EndsWith("-journal",StringComparison.OrdinalIgnoreCase))return "ROLLBACK_JOURNAL";
        if(name=="instance.config.json")return "CONFIG";
        if(name.Contains("identity",StringComparison.OrdinalIgnoreCase))return "IDENTITY";
        if(name.EndsWith(".BLK",StringComparison.OrdinalIgnoreCase))return "BLOCK_HISTORY";
        return "OTHER_REQUIRED_STATE";
    }
    internal static void Failed(string path,string operation,Exception error,bool? possible=null,string role="ORIGINAL", int? nativePrimary=null)
    {
        try {
            if(EventDiagnostics.Current is null)return;
            string? code=error is LedgerException le?le.Code:
                error is UnauthorizedAccessException?"ACCESS_DENIED":error is IOException?"IO_ERROR":"UNEXPECTED_EXCEPTION";
            EventDiagnostics.Emit("STORAGE_OPERATION_FAILED",new {
                artifact=Artifact(path),operation,error=new EventLogSchema.Error(code, nativePrimary),error_role=role,possible_effect=possible
            });
        }catch{}
    }
    internal static void Missing(string path)
    {
        try{if(EventDiagnostics.Current is not null)EventDiagnostics.Emit("FILE_MISSING_DETECTED",
            new{artifact=Artifact(path),error=new EventLogSchema.Error()});}catch{}
    }
    internal static void Corrupt(string path,string code)
    {
        try{if(EventDiagnostics.Current is not null)EventDiagnostics.Emit("FILE_CORRUPTION_DETECTED",
            new{artifact=Artifact(path),error=new EventLogSchema.Error(code)});}catch{}
    }
    internal static T ObserveIo<T>(string path, string operation, Func<T> action, bool? possible)
    {
        try { return action(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            Failed(path, operation, error, possible);
            throw;
        }
    }

    internal static T ObservedFailure<T>(string path, string operation, T error, bool? possible, string role = "ORIGINAL", int? nativePrimary = null)
        where T : Exception
    {
        Failed(path, operation, error, possible, role, nativePrimary);
        return error;
    }

    internal static void Run(string path,string operation,Action action,bool? possible=null)
    {
        try{action();}
        catch(Exception error) when(error is IOException or UnauthorizedAccessException or LedgerException)
        {Failed(path,operation,error,possible);throw;}
    }
}
