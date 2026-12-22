using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

sealed class Rejected(string code) : Exception
{
    public string Code { get; } = code;
}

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

sealed partial record Query(byte[] Input)
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

    private static void Require(bool condition)
    {
        if (!condition) throw new Rejected("INVALID_REQUEST");
    }

    private static void Put(BinaryWriter writer, byte[] bytes)
    {
        Require(bytes.Length <= 8192);
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    public static Query Parse(JsonElement sql, JsonElement parameters)
    {
        Require(sql.ValueKind == JsonValueKind.String && parameters.ValueKind == JsonValueKind.Array &&
                parameters.GetArrayLength() <= 32);
        var text = sql.GetString()!.TrimStart(' ', '\t', '\r', '\n');
        Require(!text.Contains('\0') && text.StartsWith("SELECT", StringComparison.OrdinalIgnoreCase) &&
                text.Length > 6 && " \t\r\n(".Contains(text[6]));
        using var data = new MemoryStream();
        using var w = new BinaryWriter(data);
        Put(w, Utf8.GetBytes(text));
        w.Write(parameters.GetArrayLength());
        foreach (var cell in parameters.EnumerateArray())
        {
            if (cell.ValueKind == JsonValueKind.Null) { w.Write(5); continue; }
            Require(cell.ValueKind == JsonValueKind.Object && cell.EnumerateObject().Count() == 2 &&
                    cell.TryGetProperty("type", out _) && cell.TryGetProperty("value", out _));
            var value = cell.GetProperty("value");
            switch (cell.GetProperty("type").GetString())
            {
                case "INTEGER":
                    Require(long.TryParse(value.GetString(), NumberStyles.AllowLeadingSign, Invariant, out long i)
                            && i.ToString(Invariant) == value.GetString());
                    w.Write(1); w.Write(i); break;
                case "REAL":
                    Require(value.TryGetDouble(out var real) && double.IsFinite(real));
                    w.Write(2); w.Write(real); break;
                case "TEXT":
                    string str = value.GetString() ?? throw new Rejected("INVALID_REQUEST");
                    Require(!str.Contains('\0'));
                    w.Write(3); Put(w, Utf8.GetBytes(str)); break;
                case "BLOB":
                    string b64 = value.GetString() ?? throw new Rejected("INVALID_REQUEST");
                    Require(b64.Length <= 8192);
                    var blob = Convert.FromBase64String(b64);
                    Require(Convert.ToBase64String(blob) == b64);
                    w.Write(4); Put(w, blob); break;
                default: throw new Rejected("INVALID_REQUEST");
            }
            Require(data.Length <= 32768);
        }
        Require(data.Length <= 32768);
        return new(data.ToArray());
    }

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
            if (child.ExitCode != 0)
                throw new Rejected(child.ExitCode switch
                {
                    2 => "REFUSED", 3 => "LIMIT", 5 => "INTERRUPTED", 6 => "BUSY",
                    7 => "QUERY_FAILED", _ => "UNAVAILABLE"
                });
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

    private static string Decode(MemoryStream output)
    {
        if (output.Length > 131072) throw new Rejected("LIMIT");
        output.Position = 0;
        using var r = new BinaryReader(output);
        byte[] ReadBytes(int n)
        {
            if (n < 0 || n > 65536 || n > output.Length - output.Position) throw new InvalidDataException();
            return r.ReadBytes(n);
        }
        string? ReadText(bool optional = false)
        {
            int n = r.ReadInt32();
            return optional && n == -1 ? null : Utf8.GetString(ReadBytes(n));
        }
        object? Cell() => r.ReadInt32() switch
        {
            1 => new { type = "INTEGER", value = r.ReadInt64().ToString(Invariant) },
            2 => new { type = "REAL", value = r.ReadDouble() },
            3 => new { type = "TEXT", value = ReadText() },
            4 => new { type = "BLOB", value = Convert.ToBase64String(ReadBytes(r.ReadInt32())) },
            5 => null,
            _ => throw new InvalidDataException()
        };

        int count = r.ReadInt32();
        if (count is < 1 or > 32) throw new InvalidDataException();
        var columns = Enumerable.Range(0, count).Select(_ => new { name = ReadText(), declaredType = ReadText(true) }).ToArray();
        var rows = new List<object?[]>();
        int tag;
        while ((tag = r.ReadInt32()) == 1)
        {
            if (rows.Count == 100) throw new InvalidDataException();
            rows.Add(Enumerable.Range(0, count).Select(_ => Cell()).ToArray());
        }
        if (tag is not (0 or 2) || output.Position != output.Length) throw new InvalidDataException();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { columns, rows, truncated = tag == 2 });
        if (bytes.Length > 262144) throw new Rejected("LIMIT");
        return Utf8.GetString(bytes);
    }
}
