#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Retirement = UserDimensions.Ledger.MutationHost.McpReadExpectation.Retirement;
using Owner = UserDimensions.Ledger.MutationHost.McpReadExpectation;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
internal sealed class McpLinuxLauncher
{
    private const string Helper = "uddl-embedded-read", Reader = "libsqlite3-uddl.so", Bridge = "UserDimensions.Ledger.dll";
    private static readonly System.Collections.Concurrent.ConcurrentQueue<McpLinuxLauncher> unresolved = new();
    private readonly List<FileStream> held = new();
    private readonly string directory = Path.Combine(AppContext.BaseDirectory, "embedded");
    private readonly McpLinuxChild child = new();
    private MutationRoutedProjectionRead? closing;
    private McpFenceClose.Supervisor? supervisor;
    private byte[]? output;
    private bool closeReported, independentClose;

    internal static bool Packaged => typeof(McpLinuxLauncher).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .Any(x => x.Key == "UddlMcpHelperSha256");

    private static string Pin(string role)
    {
        var values = typeof(McpLinuxLauncher).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(x => x.Key == "UddlMcp" + role + "Sha256").Select(x => x.Value).ToArray();
        if (values is not [string value] || value.Length != 64 || !value.All(char.IsAsciiHexDigitLower))
            throw new InvalidDataException("Missing or ambiguous embedded package role.");
        return value;
    }

    private string Measure(string leaf)
    {
        var path = Path.Combine(directory, leaf);
        if (Paths.Absolute(path) != path)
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
        foreach (var (leaf, role) in new[] { ("libnethost.so", "NetHost"), ("BouncyCastle.Cryptography.dll", "Crypto"),
            ("SharpCompress.dll", "Compress"), ("UserDimensions.Ledger.deps.json", "Deps"),
            ("UserDimensions.Ledger.runtimeconfig.json", "RuntimeConfig") })
            if (Measure(leaf) != Pin(role)) throw new InvalidDataException("Embedded package input mismatch.");
        return measured;
    }
    internal static async Task<byte[]?> Run(MutationHost host, McpObservationLease lease, McpObservationKey key,
        ReadOnlyMemory<byte> request, Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || request.Length is < 1 or > 32768)
            return null;
        var started = Stopwatch.GetTimestamp();
        var owner = new McpLinuxLauncher();
        var frozen = request.ToArray();
        bool accepted = await Owner.RunHelperAsync(host, lease, key, Pin("Helper"), stop,
            (target, token) => owner.Start(target, key, token),
            (_, token) => owner.Exchange(frozen, validate, token)).ConfigureAwait(false);
        return accepted && owner.closing?.ValidBeforeUtcMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() &&
            lease.IsMember(key) && !stop.IsCancellationRequested &&
            Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(15) ? owner.output : null;
    }

    private async Task<Owner.Child?> Start(MutationDatabaseTarget target, McpObservationKey key, CancellationToken stop)
    {
        try
        {
            stop.ThrowIfCancellationRequested();
            var measured = Verify();
            var header = McpLaunchFrame.Encode(key, target, measured, [3, 3, 4, 4]);
            stop.ThrowIfCancellationRequested();
            child.Start(Path.Combine(directory, Helper), Path.Combine(directory, Reader), target.DatabasePath);
            await child.Input.WriteAsync(header, stop).ConfigureAwait(false);
            return new(child.Identity, child.Projection, measured, Retire, ArmClose, Acknowledge);
        }
        catch
        {
            if (!child.Started) Close(true);
            else if (await Retire().ConfigureAwait(false) == Retirement.Unknown)
                throw new IOException("Child exit unconfirmed.");
            return null;
        }
    }

    private void ArmClose(MutationRoutedProjectionRead grant)
    {
        if (Interlocked.CompareExchange(ref closing, grant, null) != null)
            throw new McpCleanupFailure(new InvalidOperationException());
        supervisor = new(child.Reports, grant);
    }

    private async Task<bool> Exchange(byte[] request, Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop)
    {
        await child.Input.WriteAsync(request, stop).ConfigureAwait(false);
        child.Input.Socket.Shutdown(SocketShutdown.Send);
        var data = new byte[131073];
        int count = 0;
        try
        {
            while (count < data.Length)
            {
                int got = await child.Output.ReadAsync(data.AsMemory(count), stop).ConfigureAwait(false);
                if (got == 0) break;
                count += got;
            }
        }
        catch (Exception error) when ((error is OperationCanceledException or IOException) && child.ReportPending)
        {
            // The identity watcher can observe exit before the final stdout read.
            independentClose = true;
            return false;
        }
        // Success half-closes stdout and waits for 0x50 BEFORE sqlite3_close.
        // A native failure closes SQLite before process exit exposes stdout EOF.
        // Leave any early report untouched for full verification after waitpid.
        if (child.ReportPending)
        {
            independentClose = true;
            return false;
        }
        if (count is 0 or > 131072) return false;
        if (!validate(data.AsMemory(0, count)))
        {
            // EOF can precede a JSON limit refusal. Let the helper close its
            // fence and report before retirement, without committing delivery.
            await Acknowledge(stop).ConfigureAwait(false);
            return false;
        }
        output = data[..count];
        return true;
    }

    private async Task Acknowledge(CancellationToken stop)
    {
        await supervisor!.AcknowledgeAsync(child.Identity, stop).ConfigureAwait(false);
        closeReported = true;
    }

    private void Close(bool exited)
    {
        bool released = false;
        try
        {
            child.Close();
            if (exited) foreach (var file in held) file.Dispose();
            released = exited;
        }
        finally { if (!released) unresolved.Enqueue(this); }
    }

    private async Task<Retirement> Retire()
    {
        bool exited = false;
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            Retirement result = Retirement.Aborted;
            if (closeReported || independentClose)
            {
                try
                {
                    if (closeReported)
                        await child.Identity.WriteAsync(new byte[] { 0x51 }, deadline.Token).ConfigureAwait(false);
                    bool clean = await child.Wait(deadline.Token).ConfigureAwait(false);
                    exited = true;
                    result = clean ? Retirement.Clean : Retirement.Nonzero;
                }
                catch (OperationCanceledException) { result = Retirement.Timeout; }
                catch (Exception error) when (error is IOException or SocketException or ObjectDisposedException)
                {
                    result = Retirement.ReleaseFailed;
                }
            }
            if (!exited)
            {
                await child.Abort().WaitAsync(deadline.Token).ConfigureAwait(false);
                exited = true;
            }
            if (closing != null) await supervisor!.AfterExitAsync().WaitAsync(deadline.Token).ConfigureAwait(false);
            return deadline.IsCancellationRequested ? Retirement.Timeout : result;
        }
        finally { Close(exited); }
    }
}
#endif
