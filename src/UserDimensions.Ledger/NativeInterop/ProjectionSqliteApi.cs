using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionSqliteApi
{
    private static readonly Lazy<ProjectionSqliteApi> inbox = new(() => new(NativeLibrary.Load(
        "winsqlite3.dll", typeof(ProjectionSqliteApi).Assembly, DllImportSearchPath.System32)));

    internal static ProjectionSqliteApi Inbox => OperatingSystem.IsWindows() ? inbox.Value :
        throw new LedgerException("PROJECTOR_NOT_INSTALLED", 4, "Linux projection requires an explicitly pinned engine.");

    internal ProjectionSqliteApi(IntPtr library)
    {
#if UDDL_WAL_PILOT
        FileControl = Export<ControlCall>(library, "sqlite3_file_control");
        if (NativeLibrary.TryGetExport(library, "openPilotWriter", out var pilotOpen))
            OpenWriter = Marshal.GetDelegateForFunctionPointer<OpenV2Call>(pilotOpen);
#endif
#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
        OpenLedger = Export<LedgerOpenCall>(library, "uddlLedgerWalOpen");
        CloseLedger = Export<LedgerCloseCall>(library, "uddlLedgerWalClose");
        LedgerPages = Export<LedgerPagesCall>(library, "uddlLedgerWalPages");
#endif
        OpenV2 = Export<OpenV2Call>(library, "sqlite3_open_v2");
        Close = Export<CloseCall>(library, "sqlite3_close");
        PrepareV2 = Export<PrepareV2Call>(library, "sqlite3_prepare_v2");
        Step = Export<StepCall>(library, "sqlite3_step");
        Reset = Export<ResetCall>(library, "sqlite3_reset");
        Finalize = Export<FinalizeCall>(library, "sqlite3_finalize");
        ColumnInt64 = Export<ColumnInt64Call>(library, "sqlite3_column_int64");
        ColumnDouble = Export<ColumnDoubleCall>(library, "sqlite3_column_double");
        ColumnText = Export<ColumnTextCall>(library, "sqlite3_column_text");
        BindNull = Export<BindNullCall>(library, "sqlite3_bind_null");
        BindInt64 = Export<BindInt64Call>(library, "sqlite3_bind_int64");
        BindDouble = Export<BindDoubleCall>(library, "sqlite3_bind_double");
        BindText = Export<BindTextCall>(library, "sqlite3_bind_text");
        BindBlob = Export<BindBlobCall>(library, "sqlite3_bind_blob");
        BindZeroblob = Export<BindZeroblobCall>(library, "sqlite3_bind_zeroblob");
        Malloc64 = Export<Malloc64Call>(library, "sqlite3_malloc64");
        Deserialize = Export<DeserializeCall>(library, "sqlite3_deserialize");
        ColumnType = Export<ColumnTypeCall>(library, "sqlite3_column_type");
        ColumnBlob = Export<ColumnBlobCall>(library, "sqlite3_column_blob");
        ColumnBytes = Export<ColumnBytesCall>(library, "sqlite3_column_bytes");
        Serialize = Export<SerializeCall>(library, "sqlite3_serialize");
        Free = Export<FreeCall>(library, "sqlite3_free");
    }

    private static T Export<T>(IntPtr library, string name) where T : Delegate
        => Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

#if UDDL_WAL_PILOT
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ControlCall(IntPtr db, IntPtr name, int op, ref int moved);
    internal ControlCall FileControl { get; }
    internal OpenV2Call? OpenWriter { get; }
#endif
#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int LedgerOpenCall([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr db, int seed);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int LedgerCloseCall(IntPtr db, int drained);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int LedgerPagesCall(IntPtr db, int preview, out IntPtr data, out long length);
    internal LedgerOpenCall OpenLedger { get; }
    internal LedgerCloseCall CloseLedger { get; }
    internal LedgerPagesCall LedgerPages { get; }
#endif
    internal OpenV2Call OpenV2 { get; }
    internal CloseCall Close { get; }
    internal PrepareV2Call PrepareV2 { get; }
    internal StepCall Step { get; }
    internal ResetCall Reset { get; }
    internal FinalizeCall Finalize { get; }
    internal ColumnInt64Call ColumnInt64 { get; }
    internal ColumnDoubleCall ColumnDouble { get; }
    internal ColumnTextCall ColumnText { get; }
    internal BindNullCall BindNull { get; }
    internal BindInt64Call BindInt64 { get; }
    internal BindDoubleCall BindDouble { get; }
    internal BindTextCall BindText { get; }
    internal BindBlobCall BindBlob { get; }
    internal BindZeroblobCall BindZeroblob { get; }
    internal Malloc64Call Malloc64 { get; }
    internal DeserializeCall Deserialize { get; }
    internal ColumnTypeCall ColumnType { get; }
    internal ColumnBlobCall ColumnBlob { get; }
    internal ColumnBytesCall ColumnBytes { get; }
    internal SerializeCall Serialize { get; }
    internal FreeCall Free { get; }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int OpenV2Call([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr db, int flags, IntPtr vfs);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int CloseCall(IntPtr db);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int PrepareV2Call(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql, int size, out IntPtr statement, IntPtr tail);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int StepCall(IntPtr statement);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ResetCall(IntPtr statement);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int FinalizeCall(IntPtr statement);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate long ColumnInt64Call(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate double ColumnDoubleCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate IntPtr ColumnTextCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindNullCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindInt64Call(IntPtr statement, int index, long value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindDoubleCall(IntPtr statement, int index, double value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindTextCall(IntPtr statement, int index, byte[] value, int size, IntPtr destroy);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindBlobCall(IntPtr statement, int index, byte[] value, int size, IntPtr destroy);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BindZeroblobCall(IntPtr statement, int index, int size);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate IntPtr Malloc64Call(ulong size);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int DeserializeCall(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string schema, IntPtr buffer, long size, long maximum, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ColumnTypeCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate IntPtr ColumnBlobCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int ColumnBytesCall(IntPtr statement, int index);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate IntPtr SerializeCall(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string schema, out long size, uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void FreeCall(IntPtr address);
}
