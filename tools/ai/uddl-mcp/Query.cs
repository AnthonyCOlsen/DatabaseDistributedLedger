using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Security.Cryptography;

sealed record Target(string Database, string Library, string Digest)
{
    // The operator controls the installed package, helper and parent directories.
    public static Target FromEnvironment() => new(
        Environment.GetEnvironmentVariable("UDDL_DATABASE") ?? "",
        Environment.GetEnvironmentVariable("UDDL_LIBRARY") ?? "",
        Environment.GetEnvironmentVariable("UDDL_LIBRARY_SHA256") ?? "");

    private static void RequireFile(string path)
    {
        if (!Path.IsPathFullyQualified(path) || Path.GetFullPath(path) != path || !File.Exists(path))
            throw new Rejected("UNAVAILABLE");
        for (FileSystemInfo? f = new FileInfo(path); f != null;
             f = f is FileInfo file ? file.Directory : ((DirectoryInfo)f).Parent)
            if (f.LinkTarget != null) throw new Rejected("UNAVAILABLE");
    }

    public ProcessStartInfo Command()
    {
        string helper = Path.Combine(AppContext.BaseDirectory, "uddl-read");
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !Database.EndsWith(".DLDB", StringComparison.Ordinal) ||
            Path.GetFileName(Library) != "libsqlite3-uddl.so") throw new Rejected("UNAVAILABLE");
        RequireFile(Database);
        RequireFile(Library);
        RequireFile(helper);
        using var stream = File.OpenRead(Library);
        if (!Convert.ToHexString(SHA256.HashData(stream)).Equals(Digest, StringComparison.OrdinalIgnoreCase))
            throw new Rejected("UNAVAILABLE");
        return new(helper)
        {
            ArgumentList = { Library, Database }, UseShellExecute = false,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
    }
}

sealed partial record Query
{
    public async Task<string> Execute(Target target, CancellationToken cancel)
    {
        if (OperatingSystem.IsWindows()) return await ExecuteWindows(target, cancel);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var child = new Process { StartInfo = target.Command() };
        timeout.Token.ThrowIfCancellationRequested();
        if (!child.Start()) throw new Rejected("UNAVAILABLE");
        try
        {
            // Drain diagnostics privately. Neither native errors nor SQL go to the client.
            var discard = child.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            using var output = new MemoryStream();
            var receive = Receive(child.StandardOutput.BaseStream, output, timeout.Token);
            try { await child.StandardInput.BaseStream.WriteAsync(Input, timeout.Token); }
            catch (IOException) { /* Early refusal. Still require a clean terminal result. */ }
            finally { child.StandardInput.Close(); }
            await Task.WhenAll(receive, discard, child.WaitForExitAsync(timeout.Token));
            CheckExit(child.ExitCode);
            return Decode(output);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancel.IsCancellationRequested)
        {
            throw new Rejected("LIMIT");
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
                await child.WaitForExitAsync();
            }
        }
    }

    private static void CheckExit(int code)
    {
        if (code != 0) throw new Rejected(code switch
        {
            2 => "REFUSED", 3 => "LIMIT", 5 => "INTERRUPTED", 6 => "BUSY",
            7 => "QUERY_FAILED", _ => "UNAVAILABLE"
        });
    }

    private static async Task Receive(Stream source, MemoryStream output, CancellationToken token)
    {
        byte[] buffer = new byte[8192];
        int n;
        while ((n = await source.ReadAsync(buffer, token)) != 0)
        {
            if (output.Length + n > 131072) throw new Rejected("LIMIT");
            output.Write(buffer, 0, n);
        }
    }
}
