#if UDDL_WAL_TARGET_READER
#if !UDDL_WIN_REGISTERED_WAL
using McpDuplex = System.Net.Sockets.NetworkStream;
#endif
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

#if UDDL_WIN_REGISTERED_WAL
[SupportedOSPlatform("windows")]
internal sealed class McpDuplex(Stream input, Stream output) : Stream
{
    private Action? closing;
    private int disposed;
    internal void OnClosing(Action withdraw)
    {
        Interlocked.Exchange(ref closing, withdraw);
        if (Volatile.Read(ref disposed) != 0) Interlocked.Exchange(ref closing, null)?.Invoke();
    }
    internal Stream Input => input;
    public override bool CanRead => input.CanRead;
    public override bool CanWrite => output.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() => output.Flush();
    public override Task FlushAsync(CancellationToken stop) => output.FlushAsync(stop);
    public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default) =>
        input.ReadAsync(buffer, stop);
    public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default) =>
        output.WriteAsync(buffer, stop);
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref disposed, 1) == 0)
        {
            Interlocked.Exchange(ref closing, null)?.Invoke();
            try { input.Dispose(); }
            finally { output.Dispose(); }
        }
        base.Dispose(disposing);
    }
}

[SupportedOSPlatform("windows")]
#else
[SupportedOSPlatform("linux")]
#endif
internal static class McpLaunchFrame
{
    internal const int BodySize = 224;
    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException("Invalid embedded launcher binding.");
    }

    internal static byte[] Encode(McpObservationKey key, MutationDatabaseTarget target, McpModulePins pins, long[] ends)
    {
        Require(ends.Length == 4 && pins.Valid);
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, Binary.Utf8, true);
        writer.Write("UDDLHLP1"u8);
        writer.Write(ends[0]); // private native entry consumes this prefix
        writer.Write("UDDLIPC1"u8);
        foreach (long end in ends) writer.Write(end);
        writer.Write(Binary.GuidBytes(key.Registration.HostRun));
        writer.Write(Binary.GuidBytes(key.Registration.Feed));
        writer.Write(key.Registration.Ordinal);
        writer.Write(Binary.GuidBytes(key.Activation));
        writer.Write(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32));
        foreach (var hash in new[] { pins.Helper, pins.Reader, pins.Bridge }) writer.Write(StrictJson.Hex(hash, 32));
        var result = buffer.ToArray();
        _ = Decode(result.AsSpan(16), target, pins);
        return result;
    }

    internal static (McpObservationKey Key, long[] Ends) Decode(ReadOnlySpan<byte> bytes,
        MutationDatabaseTarget original, McpModulePins measured)
    {
        Require(bytes.Length == BodySize && bytes[..8].SequenceEqual("UDDLIPC1"u8) && measured.Valid);
        var ends = new long[4];
        for (int i = 0; i < ends.Length; i++)
            ends[i] = BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(8 + 8*i, 8));
#if UDDL_WIN_REGISTERED_WAL
        Require(ends.All(x => x > 0) && ends.Distinct().Count() == 4);
#else
        Require(ends is [3, 3, 4, 4]); // One duplex socket per proof channel.
#endif
        var key = new McpObservationKey(new Guid(bytes[80..96], true),
            new(new Guid(bytes[40..56], true), new Guid(bytes[56..72], true),
                BinaryPrimitives.ReadInt64LittleEndian(bytes[72..80])));
        Require(key.Activation != Guid.Empty && key.Registration.HostRun != Guid.Empty &&
            key.Registration.Feed != Guid.Empty && key.Registration.Ordinal > 0 &&
            bytes[96..128].SequenceEqual(StrictJson.Hex(MutationCallBinding.TargetDigest(original), 32)) &&
            bytes[128..160].SequenceEqual(StrictJson.Hex(measured.Helper, 32)) &&
            bytes[160..192].SequenceEqual(StrictJson.Hex(measured.Reader, 32)) &&
            bytes[192..].SequenceEqual(StrictJson.Hex(measured.Bridge, 32)));
        return (key, ends);
    }

#if UDDL_MCP_BOUND_BRIDGE
    // Exact process images and target must agree with inherited evidence
    // before the first signature. The worker keeps the original key alive
    // through completion of the second proof. No ordinary IPC fallback.
    internal static async Task<(McpOpenWire.Helper Session, McpDuplex Identity, McpDuplex Projection,
        McpModulePins Measured, SigningIdentity Key)> Identify(string nativePath, CancellationToken stop)
    {
        Require(Environment.Is64BitProcess && stop.CanBeCanceled);
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        var executable = Environment.ProcessPath ?? throw new InvalidDataException();
        var directory = Path.GetDirectoryName(executable) ?? throw new InvalidDataException();
        var bridge = typeof(McpLaunchFrame).Assembly.Location;
#if UDDL_WIN_REGISTERED_WAL
        const string helperName = "uddl-embedded-read.exe", readerName = "sqlite3.dll";
        const StringComparison comparison = StringComparison.OrdinalIgnoreCase;
#else
        const string helperName = "uddl-embedded-read", readerName = "libsqlite3-uddl.so";
        const StringComparison comparison = StringComparison.Ordinal;
#endif
        var reader = process.Modules.Cast<System.Diagnostics.ProcessModule>()
            .Single(m => string.Equals(m.ModuleName, readerName, comparison)).FileName;
        Require(executable == Path.Combine(directory, helperName) &&
            reader == Path.Combine(directory, readerName) &&
            bridge == Path.Combine(directory, "UserDimensions.Ledger.dll"));
        static string Measure(string path)
        {
            Require(Paths.Absolute(path) == path);
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Binary.Hex(System.Security.Cryptography.SHA256.HashData(file));
        }
        var pins = new McpModulePins(Measure(executable), Measure(reader), Measure(bridge));
        var original = MutationOriginalIdentity.Target(nativePath);
        Require(nativePath == original.DatabasePath);
        using var input = Console.OpenStandardInput();
        var body = new byte[BodySize];
        await input.ReadExactlyAsync(body, stop).ConfigureAwait(false);
        var (key, ends) = Decode(body, original, pins);
        var signer = MutationOriginalIdentity.ReadOriginal(original);
        try
        {
            var session = await Attach(original, pins, signer, stop, key, ends).ConfigureAwait(false);
            return (session.Session, session.Identity, session.Projection, pins, signer);
        }
        catch { signer.Dispose(); throw; }
    }

    // Called exactly once by the future dedicated OPEN. No fallback to
    // ordinary IPC. Retain these channels through native completion.
    private static async Task<(McpOpenWire.Helper Session, McpDuplex Identity, McpDuplex Projection)>
        Attach(MutationDatabaseTarget original, McpModulePins measured,
            SigningIdentity signer, CancellationToken stop, McpObservationKey key, long[] ends)
    {
        static McpDuplex Connect(long read, long write)
        {
#if UDDL_WIN_REGISTERED_WAL
            var input = new NamedPipeClientStream(PipeDirection.In, false, true, new SafePipeHandle((IntPtr)read, true));
            try { return new(input, new AnonymousPipeClientStream(PipeDirection.Out,
                new SafePipeHandle((IntPtr)write, true))); }
            catch { input.Dispose(); throw; }
#else
            Require(read == write);
            var socket = new System.Net.Sockets.Socket(new System.Net.Sockets.SafeSocketHandle((IntPtr)read, true));
            try { return new(socket, ownsSocket: true); }
            catch { socket.Dispose(); throw; }
#endif
        }
        var identity = Connect(ends[0], ends[1]);
        McpDuplex? projection = null;
        try
        {
            projection = Connect(ends[2], ends[3]);
            var session = await McpOpenWire.Helper.Identify(identity, original, key, measured, signer, stop)
                .ConfigureAwait(false);
            return (session, identity, projection);
        }
        catch
        {
            try { identity.Dispose(); }
            finally { projection?.Dispose(); }
            throw;
        }
    }
#endif
}
#endif
