using System.Runtime.InteropServices;

namespace UserDimensions.Ledger.Telemetry;

// Resolve the ordinary telemetry engine only from its own packaged module.
// Never bind process-wide sqlite3 symbols or the UDDL reader/projector.
internal sealed class TelemetrySqlite : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int OpenCall([MarshalAs(UnmanagedType.LPUTF8Str)] string file, out nint db, int flags, nint vfs);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Unary(nint handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PrepareCall(nint db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql,
        int length, out nint statement, nint tail);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int BindInt(nint statement, int index, long value);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int BindBytes(nint statement, int index, byte[] bytes, int size, nint lifetime);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate long GetInt(nint statement, int column);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int GetSize(nint statement, int column);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint GetBytes(nint statement, int column);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint Source();

    private nint module, db;
    private readonly Unary close, step, reset, finish;
    private readonly PrepareCall prepare;
    private readonly BindInt bindInt;
    private readonly BindBytes bindBytes;
    private readonly GetInt getInt;
    private readonly GetSize getSize;
    private readonly GetBytes getBytes;
    internal string? SourceId { get; }

    internal TelemetrySqlite(string packageDirectory, string dataDirectory)
    {
        var leaf = OperatingSystem.IsWindows() ? "uddl_telemetry_sqlite3.dll" :
            OperatingSystem.IsMacOS() ? "libuddl_telemetry_sqlite3.dylib" : "libuddl_telemetry_sqlite3.so";
        module = NativeLibrary.Load(Path.Combine(Path.GetFullPath(packageDirectory), leaf));
        T Load<T>(string name) where T : Delegate =>
            Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(module, "sqlite3_" + name));
        try
        {
            SourceId = Marshal.PtrToStringUTF8(Load<Source>("sourceid")());
            close = Load<Unary>("close");
            prepare = Load<PrepareCall>("prepare_v2");
            step = Load<Unary>("step");
            reset = Load<Unary>("reset");
            finish = Load<Unary>("finalize");
            bindInt = Load<BindInt>("bind_int64");
            bindBytes = Load<BindBytes>("bind_blob");
            getInt = Load<GetInt>("column_int64");
            getSize = Load<GetSize>("column_bytes");
            getBytes = Load<GetBytes>("column_blob");
            const int readWriteCreate = 2 | 4, noFollow = 0x01000000;
            var file = Path.Combine(Path.GetFullPath(dataDirectory), "telemetry.sqlite3");
            Check(Load<OpenCall>("open_v2")(file, out db, readWriteCreate | noFollow, 0));
        }
        catch
        {
            if (db != 0) close!(db);
            NativeLibrary.Free(module);
            throw;
        }
    }

    private static void Check(int code)
    {
        if (code != 0) throw new IOException($"Telemetry SQLite error {code}.");
    }

    internal Statement Prepare(string sql)
    {
        ObjectDisposedException.ThrowIf(db == 0, this);
        Check(prepare(db, sql, -1, out var handle, 0));
        return new(this, handle);
    }

    internal void Execute(string sql)
    {
        using var statement = Prepare(sql);
        statement.Execute();
    }

    internal sealed class Statement(TelemetrySqlite api, nint handle) : IDisposable
    {
        internal void Bind(int index, long value) => Check(api.bindInt(handle, index, value));
        internal void Bind(int index, byte[] value) =>
            Check(api.bindBytes(handle, index, value, value.Length, -1)); // SQLITE_TRANSIENT
        internal long Number(int column) => api.getInt(handle, column);
        internal byte[] Bytes(int column)
        {
            nint start = api.getBytes(handle, column);
            if (start == 0) throw new InvalidDataException();
            var bytes = new byte[api.getSize(handle, column)];
            Marshal.Copy(start, bytes, 0, bytes.Length);
            return bytes;
        }

        internal bool Read() => api.step(handle) switch {
            100 => true, 101 => false, var code => throw new IOException($"Telemetry SQLite error {code}.")
        };
        internal void Execute()
        {
            if (Read()) throw new InvalidDataException();
            Check(api.reset(handle));
        }
        public void Dispose() => api.finish(handle);
    }

    public void Dispose()
    {
        if (db == 0) return;
        Check(close(db));
        db = 0;
        NativeLibrary.Free(module);
        module = 0;
    }
}
