#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Retirement = UserDimensions.Ledger.MutationHost.McpReadExpectation.Retirement;
using Owner = UserDimensions.Ledger.MutationHost.McpReadExpectation;

namespace UserDimensions.Ledger;

// Private x64 package only. No public endpoint and no path supplied by a tool.
[SupportedOSPlatform("windows")]
internal sealed class McpWindowsLauncher
{
    internal const string Helper = "uddl-embedded-read.exe";
    private const string Reader = "sqlite3.dll", Bridge = "UserDimensions.Ledger.dll";
    // Root an uncertain process and all file pins until service teardown.
    private static readonly System.Collections.Concurrent.ConcurrentQueue<McpWindowsLauncher> unresolved = new();
    private readonly List<FileStream> held = new();
    private readonly string directory = Path.Combine(AppContext.BaseDirectory, "embedded");
    private Process? child;
    private McpDuplex? identity, projection;
    private CancellationTokenRegistration kill;
    private readonly Redirects redirects = new();

    // Process.Close can leave accessed standard streams to the caller.
    // Single owner, serial handoff from bootstrap through exchange to retirement.
    internal sealed class Redirects
    {
        internal StreamWriter? Input;
        internal StreamReader? Output, Error;
        private readonly List<Exception> faults = new();
        private bool eof;

        // Exposure transfers local client-end ownership even if acquiring
        // the destination process handle or duplicating the handle fails.
        internal long Transfer(Func<long?> duplicate, Action closeLocal)
        {
            try { return duplicate() ?? throw new IOException("Child pipe transfer failed."); }
            finally
            {
                try { closeLocal(); }
                catch (Exception error) { faults.Add(error); throw; }
            }
        }

        internal void Rollback(IEnumerable<IDisposable> pending)
        {
            // Preserve all faults through Start's failure path to Finish.
            foreach (var pipe in pending)
            {
                try { pipe.Dispose(); }
                catch (Exception error) { faults.Add(error); }
            }
        }

        internal void EndRequest()
        {
            if (eof || Input == null) throw new InvalidOperationException();
            eof = true;
            try { Input.Dispose(); }
            catch (Exception error) { faults.Add(error); throw; }
        }

        internal void Finish(IDisposable? channel, IDisposable? process, IEnumerable<IDisposable> pins)
        {
            void Close(IDisposable? item)
            {
                try { item?.Dispose(); }
                catch (Exception error) { faults.Add(error); }
            }

            if (!eof) Close(Input);
            Close(Output);
            Close(Error);
            Close(channel);
            Close(process);
            foreach (var pin in pins) Close(pin);
            if (faults.Count != 0) throw new McpCleanupFailure(new AggregateException(faults));
        }
    }
    private int buffered;
    private MutationRoutedProjectionRead? closing;
    private McpFenceClose.Supervisor? supervisor;
    private void ArmClose(MutationRoutedProjectionRead grant)
    {
        if (Interlocked.CompareExchange(ref closing, grant, null) != null)
            throw new McpCleanupFailure(new InvalidOperationException());
        supervisor = new(redirects.Error!.BaseStream, grant);
    }
    private byte[]? output;

    private static string Pin(string role)
    {
        var values = typeof(McpWindowsLauncher).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(x => x.Key == "UddlMcp" + role + "Sha256").Select(x => x.Value).ToArray();
        if (values is not [string value] || value.Length != 64 || !value.All(char.IsAsciiHexDigitLower))
            throw new InvalidDataException("Missing or ambiguous embedded package role.");
        return value;
    }

    private string Measure(string leaf)
    {
        var path = Path.Combine(directory, leaf);
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] != '\\' || path.AsSpan(2).Contains(':') || Paths.Absolute(path) != path)
            throw new InvalidDataException("Invalid package path.");
        var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        held.Add(file);
        return Binary.Hex(SHA256.HashData(file));
    }

    private McpModulePins Verify()
    {
        var measured = new McpModulePins(Measure(Helper), Measure(Reader), Measure(Bridge));
        if (!measured.Valid || measured != new McpModulePins(Pin("Helper"), Pin("Reader"), Pin("Bridge")))
            throw new InvalidDataException("Embedded package mismatch.");
        foreach (var (leaf, role) in new[] { ("nethost.dll", "NetHost"), ("BouncyCastle.Cryptography.dll", "Crypto"),
            ("SharpCompress.dll", "Compress"), ("UserDimensions.Ledger.deps.json", "Deps"),
            ("UserDimensions.Ledger.runtimeconfig.json", "RuntimeConfig") })
            if (Measure(leaf) != Pin(role)) throw new InvalidDataException("Embedded package input mismatch.");
        return measured;
    }

    // Only caller is the future bounded typed adapter. No result escapes before
    // validated completion, successful helper exit and supervised release.
    internal static async Task<byte[]?> Run(MutationHost host, McpObservationLease lease, McpObservationKey key,
        ReadOnlyMemory<byte> request, Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || request.Length is < 1 or > 32768)
            return null;
        var started = Stopwatch.GetTimestamp();
        var owner = new McpWindowsLauncher();
        var frozen = request.ToArray();
        bool accepted = await Owner.RunHelperAsync(host, lease, key, Pin("Helper"), stop,
            (target, token) => owner.Start(target, key, token),
            (_, token) => owner.Exchange(frozen, validate, token)).ConfigureAwait(false);
        return owner.closing?.ValidBeforeUtcMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() &&
            CanReturn(accepted, lease, key, started, stop) ? owner.output : null;
    }

    internal static bool CanReturn(bool committed, McpObservationLease lease, McpObservationKey key,
        long started, CancellationToken caller)
    {
        return committed && lease.IsMember(key) && !caller.IsCancellationRequested &&
            Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(15);
    }

    // The loader may not have populated MainModule yet. Query the original
    // process handle in Win32 path format before transferring any pipe ends.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags,
        [Out] char[] path, ref uint length);

    internal static string ImagePath(SafeProcessHandle process)
    {
        var path = new char[32768];
        uint length = (uint)path.Length;
        if (!QueryFullProcessImageNameW(process, 0, path, ref length))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError(), "Helper image query failed.");
        return new string(path, 0, checked((int)length));
    }

    internal static void VerifyStartedImage(Process child, string executable)
    {
        string actual;
        try { actual = ImagePath(child.SafeHandle); }
        catch (System.ComponentModel.Win32Exception error) when (child.HasExited)
        {
            throw new IOException("Helper exited before bootstrap.", error);
        }
        if (child.HasExited) throw new IOException("Helper exited before bootstrap.");
        if (!string.Equals(actual, executable, StringComparison.Ordinal))
            throw new IOException("Unverified helper image.");
    }

    // Duplicate only the four anonymous pipe ends into the just-started private
    // child using its own Process handle. No listener, implicit inheritance of
    // unrelated handles, PID lookup, credential option or environment switch.
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr source, SafePipeHandle pipe, SafeProcessHandle destination,
        out IntPtr handle, uint access, bool inherit, uint options);

    private McpDuplex Connect(Process process, out long read, out long write)
    {
        using var ends = new RemoteEnds(redirects);
        var inbox = ends.Create(PipeDirection.In);
        var outbox = ends.Create(PipeDirection.Out);
        long Copy(AnonymousPipeServerStream pipe) => redirects.Transfer(
            () => DuplicateHandle(new IntPtr(-1), pipe.ClientSafePipeHandle, process.SafeHandle,
                out var remote, 0, false, 2) ? remote.ToInt64() : null,
            pipe.DisposeLocalCopyOfClientHandle);
        read = Copy(outbox);
        write = Copy(inbox);
        return ends.Take(inbox, outbox);
    }

    private sealed class RemoteEnds(Redirects owner) : IDisposable
    {
        private readonly List<AnonymousPipeServerStream> pending = new();
        internal AnonymousPipeServerStream Create(PipeDirection direction)
        {
            var pipe = new AnonymousPipeServerStream(direction, HandleInheritability.None);
            pending.Add(pipe);
            return pipe;
        }
        internal McpDuplex Take(Stream inbox, Stream outbox)
        {
            var result = new McpDuplex(inbox, outbox);
            pending.Clear();
            return result;
        }
        public void Dispose() => owner.Rollback(pending);
    }

    private async Task<Owner.Child?> Start(MutationDatabaseTarget target, McpObservationKey key, CancellationToken stop)
    {
        bool started = false, attempted = false;
        try
        {
            stop.ThrowIfCancellationRequested();
            var measured = Verify();
            var executable = Path.Combine(directory, Helper);
            child = new Process { StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = directory,
                RedirectStandardInput = true, RedirectStandardOutput = true,
                RedirectStandardError = true, StandardInputEncoding = new UTF8Encoding(false),
                ArgumentList = { Path.Combine(directory, Reader), target.DatabasePath }
            }};
            stop.ThrowIfCancellationRequested();
            attempted = true;
            started = child.Start();
            if (!started) throw new IOException("Helper did not start.");
            VerifyStartedImage(child, executable);
            redirects.Input = child.StandardInput;
            redirects.Output = child.StandardOutput;
            redirects.Error = child.StandardError;
            kill = stop.Register(Abort);
            identity = Connect(child, out var ir, out var iw);
            projection = Connect(child, out var pr, out var pw);
            var header = McpLaunchFrame.Encode(key, target, measured, [ir, iw, pr, pw]);
            var pipe = redirects.Input.BaseStream;
            await pipe.WriteAsync(header, stop).ConfigureAwait(false);
            await pipe.FlushAsync(stop).ConfigureAwait(false);
            return new(identity, projection, measured, Retire, ArmClose, Acknowledge);
        }
        catch
        {
            if (started)
            {
                try { projection?.Dispose(); }
                finally
                {
                    if (await Retire().ConfigureAwait(false) == Retirement.Unknown) throw new IOException("Child exit unconfirmed.");
                }
            }
            else if (attempted) { unresolved.Enqueue(this); throw; } // Publication not ruled out. Retain the slot.
            else redirects.Finish(identity, child, held);
            return null;
        }
    }

    private async Task<bool> Exchange(byte[] request, Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop)
    {
        await redirects.Input!.BaseStream.WriteAsync(request, stop).ConfigureAwait(false);
        redirects.EndRequest();
        var data = new byte[131073];
        int count = 0;
        while (count < data.Length)
        {
            int got = await redirects.Output!.BaseStream.ReadAsync(data.AsMemory(count), stop).ConfigureAwait(false);
            if (got == 0) break;
            count += got;
        }
        if (count is 0 or > 131072 || !validate(data.AsMemory(0, count))) return false;
        output = data[..count];
        return true;
    }

    private async Task Acknowledge(CancellationToken token)
    {
        await supervisor!.AcknowledgeAsync(identity!, token).ConfigureAwait(false);
        Volatile.Write(ref buffered, 1);
    }

    private void Abort()
    {
        if (Volatile.Read(ref buffered) == 0) Terminate();
    }

    private void Terminate()
    {
        try { if (child is { HasExited: false }) child.Kill(); }
        catch (InvalidOperationException) when (child?.HasExited == true) { }
    }

    private async Task<Retirement> Retire()
    {
        var process = child!;
        bool finish = Volatile.Read(ref buffered) != 0;
        try
        {
            await kill.DisposeAsync().ConfigureAwait(false);
            var outcome = await ConfirmExit(finish, async token =>
            {
                await identity!.WriteAsync(new byte[] { 0x51 }, token).ConfigureAwait(false);
                await identity.FlushAsync(token).ConfigureAwait(false);
            }, Terminate, process.WaitForExitAsync, () => process.HasExited, () => process.ExitCode,
                TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            // A confirmed exit alone cannot prove the individual fence close.
            // Check the separate one-shot report before releasing the slot,
            // even for a refused result. Never mix control and SQL bytes.
            if (outcome != Retirement.Unknown && Volatile.Read(ref closing) != null)
                await supervisor!.AfterExitAsync().ConfigureAwait(false);
            return outcome;
        }
        finally
        {
            bool exited = false, released = false;
            try
            {
                try { exited = process.HasExited; }
                finally
                {
                    // Always close our pipe ends. Keep process and module pins
                    // rooted if exit cannot be established.
                    redirects.Finish(identity, exited ? process : null, exited ? held : []);
                }
                released = exited;
            }
            finally { if (!released) unresolved.Enqueue(this); }
        }
    }

    internal static async Task<Retirement> ConfirmExit(bool finish, Func<CancellationToken, Task> signal,
        Action terminate, Func<CancellationToken, Task> wait, Func<bool> exited, Func<int> code, TimeSpan budget)
    {
        using var deadline = new CancellationTokenSource(budget);
        bool signaling = finish;
        if (!finish) terminate();
        try
        {
            if (finish) await signal(deadline.Token).ConfigureAwait(false);
            signaling = false;
            await wait(deadline.Token).ConfigureAwait(false);
            deadline.Token.ThrowIfCancellationRequested();
        }
        catch (Exception error)
        {
            var refused = error is OperationCanceledException || deadline.IsCancellationRequested
                ? Retirement.Timeout : signaling ? Retirement.ReleaseFailed : Retirement.WaitFailed;
            terminate();
            await wait(CancellationToken.None).ConfigureAwait(false);
            return exited() ? refused : Retirement.Unknown;
        }
        if (!exited()) return Retirement.Unknown;
        if (!finish) return Retirement.Aborted;
        try { return code() == 0 ? Retirement.Clean : Retirement.Nonzero; }
        catch { return Retirement.CodeUnavailable; }
    }
}
#endif
