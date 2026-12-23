using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Reflection;
using System.Text;

sealed partial record Query
{
    // Pins are emitted by the package build, never supplied by a request.
    private static string PackagePin(string key) =>
        typeof(Query).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .SingleOrDefault(item => item.Key == key)?.Value ?? "";

    private static readonly string HelperSha256 = PackagePin("UddlMcpHelper");
    private static readonly string LibrarySha256 = PackagePin("UddlMcpReader");

    private static void RequireLocalFile(string path)
    {
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] != '\\' || path.AsSpan(2).Contains(':') ||
            Path.GetFullPath(path) != path || !File.Exists(path))
            throw new Rejected("UNAVAILABLE");
        foreach (string part in path[3..].Split('\\'))
            if (part.Length == 0 || part.EndsWith('.') || part.EndsWith(' '))
                throw new Rejected("UNAVAILABLE");
        for (FileSystemInfo? item = new FileInfo(path); item != null;
             item = item is FileInfo f ? f.Directory : ((DirectoryInfo)item).Parent)
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0 || item.LinkTarget != null)
                throw new Rejected("UNAVAILABLE");
    }

    private static FileStream Pin(string path, string digest)
    {
        RequireLocalFile(path);
        var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!Convert.ToHexString(SHA256.HashData(file)).Equals(digest, StringComparison.OrdinalIgnoreCase))
                throw new Rejected("UNAVAILABLE");
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static ProcessStartInfo WindowsCommand(Target target, string helper)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            Path.GetFileName(helper) != "uddl-read.exe" || Path.GetFileName(target.Library) != "sqlite3.dll" ||
            !LibrarySha256.Equals(target.Digest, StringComparison.OrdinalIgnoreCase) ||
            !target.Database.EndsWith(".DLDB", StringComparison.Ordinal))
            throw new Rejected("UNAVAILABLE");
        RequireLocalFile(target.Database);
        RequireLocalFile(helper);
        RequireLocalFile(target.Library);
        return new(helper)
        {
            UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(helper)!,
            ArgumentList = { target.Library, target.Database },
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
    }

    // One shared post-request budget, including synchronous Stop and Dispose.
    private static readonly TimeSpan CleanupBudget = TimeSpan.FromSeconds(2);

    // An unresolved owner must survive the request, including its process and
    // package pins. There is deliberately no in-process reset or retry.
    private static readonly System.Collections.Concurrent.ConcurrentQueue<
        (IChild Owner, Task Transfer, Task Cleanup)> Unresolved = new();

    private static void RequireHealthyLauncher()
    {
        if (!Unresolved.IsEmpty) throw new Rejected("UNAVAILABLE");
    }

    private async Task<string> ExecuteWindows(Target target, CancellationToken cancel)
    {
        if (HelperSha256.Length != 64 || LibrarySha256.Length != 64)
            throw new Rejected("UNAVAILABLE");
        RequireHealthyLauncher();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        var child = StartWindows(target, deadline.Token, cancel);
        var result = await Exchange(child, deadline.Token, cancel);
        cancel.ThrowIfCancellationRequested();
        if (deadline.IsCancellationRequested) throw new Rejected("LIMIT");
        return result;
    }

    private static OwnedChild StartWindows(Target target, CancellationToken deadline, CancellationToken cancel)
    {
        OwnedChild? child = null;
        try
        {
            string helper = Path.Combine(AppContext.BaseDirectory, "uddl-read.exe");
            child = new OwnedChild(new Process { StartInfo = WindowsCommand(target, helper) });
            child.Image = Pin(helper, HelperSha256);
            child.Library = Pin(target.Library, LibrarySha256);
            cancel.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested) throw new Rejected("LIMIT");
            RequireHealthyLauncher();
            if (!child.Start()) throw new Rejected("UNAVAILABLE");
            return child;
        }
        catch (Exception error)
        {
            child?.Dispose(); // Exchange owns every successfully started child.
            if (error is IOException or UnauthorizedAccessException or ArgumentException or
                NotSupportedException or System.ComponentModel.Win32Exception)
                throw new Rejected("UNAVAILABLE");
            throw;
        }
    }

    private interface IChild : IDisposable
    {
        Stream InputPipe { get; }
        Stream OutputPipe { get; }
        Stream ErrorPipe { get; }
        bool Exited { get; }
        int Code { get; }
        Task Wait(CancellationToken token);
        void Stop();
    }

    private sealed class OwnedChild(Process process) : IChild
    {
        public FileStream? Image, Library;
        public bool Start() => process.Start();
        public void Dispose()
        {
            process.Dispose();
            Library?.Dispose();
            Image?.Dispose();
        }
        public Stream InputPipe => process.StandardInput.BaseStream;
        public Stream OutputPipe => process.StandardOutput.BaseStream;
        public Stream ErrorPipe => process.StandardError.BaseStream;
        public bool Exited => process.HasExited;
        public int Code => process.ExitCode;
        public async Task Wait(CancellationToken token) => await process.WaitForExitAsync(token);
        public void Stop() => process.Kill();
    }

    private static async Task Finish(IChild child, Task transfer, MemoryStream output)
    {
        var started = Stopwatch.GetTimestamp();
        Task cleanup = Task.Run(async () =>
        {
            var left = CleanupBudget - Stopwatch.GetElapsedTime(started);
            using var grace = new CancellationTokenSource(left > TimeSpan.Zero ? left : TimeSpan.Zero);
            if (!child.Exited)
            {
                try { child.Stop(); }
                catch (InvalidOperationException) when (child.Exited) { }
                await child.Wait(grace.Token).WaitAsync(grace.Token);
            }
            if (!child.Exited) throw new Rejected("UNAVAILABLE");
            // Transfer faults belong to Exchange. A faulted task is complete,
            // but a timed-out wait on a still-running task is not.
            try { await transfer.WaitAsync(grace.Token); }
            catch (Exception) when (transfer.IsCompleted) { }
            grace.Token.ThrowIfCancellationRequested();
            output.Dispose();
            child.Dispose();
        });
        try
        {
            // Independent bound even if a synchronous process or pipe operation stalls.
            var left = CleanupBudget - Stopwatch.GetElapsedTime(started);
            if (left <= TimeSpan.Zero) throw new TimeoutException();
            await cleanup.WaitAsync(left);
            if (Stopwatch.GetElapsedTime(started) >= CleanupBudget) throw new TimeoutException();
        }
        catch
        {
            Unresolved.Enqueue((child, transfer, cleanup));
            throw new Rejected("UNAVAILABLE");
        }
    }

    private async Task<bool> Send(Stream pipe, CancellationToken token)
    {
        try
        {
            using (pipe) await pipe.WriteAsync(Input, token);
            return true;
        }
        catch (IOException) { return false; } // Early refusal still needs an exit code.
    }

    private async Task<string> Exchange(IChild child, CancellationToken deadline, CancellationToken cancel)
    {
        var output = new MemoryStream();
        Task transfer = Task.CompletedTask;
        try
        {
            // Windows pipe calls can block synchronously. Keep the timeout independent.
            var send = Task.Run(() => Send(child.InputPipe, deadline));
            var read = Task.Run(() => Receive(child.OutputPipe, output, deadline));
            var drain = Task.Run(() => child.ErrorPipe.CopyToAsync(Stream.Null, deadline));
            var exit = Task.Run(() => child.Wait(deadline));
            transfer = Task.WhenAll(send, read, drain, exit);
            await transfer.WaitAsync(deadline);
            deadline.ThrowIfCancellationRequested();
            if (!child.Exited) throw new Rejected("UNAVAILABLE");
            CheckExit(child.Code);
            if (!await send) throw new Rejected("UNAVAILABLE");
            string value = Decode(output);
            deadline.ThrowIfCancellationRequested();
            return value;
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancel.IsCancellationRequested)
        {
            throw new Rejected("LIMIT");
        }
        finally
        {
            await Finish(child, transfer, output);
        }
    }
}
