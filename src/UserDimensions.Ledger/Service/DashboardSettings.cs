using System.Text.Json;

namespace UserDimensions.Ledger;

// One source per capable service owner, after registry selection. No watcher,
// registry rewrite, environment override or operational storage logging.
internal sealed class DashboardSettings
{
    internal const int DefaultPort = 8787;
    internal const int MaxBytes = 4096;
    internal sealed record Snapshot(int Port, bool Autostart);

    private readonly int defaultPort;
    private readonly string path;
    private readonly Func<string, Stream?> open;
    private readonly Lazy<Snapshot?> startup;

    internal DashboardSettings(string registryPath, Func<string, Stream?>? open = null,
        string suffix = ".dashboard.json", int defaultPort = DefaultPort)
    {
        path = registryPath + suffix;
        this.defaultPort = defaultPort;
        this.open = open ?? Open;
        startup = new(Read);
    }

    // Null is a configuration failure, never permission to bind a fallback.
    // Pass this same snapshot to the initial start if Autostart is true.
    internal Snapshot? Startup => startup.Value;

    // Only after the coordinator reserves a new manual activation.
    internal int? ReadActivationPort() => Read()?.Port;

    private static Stream? Open(string file)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(file); }
        catch (FileNotFoundException)
        {
            // An inaccessible or vanished registry directory isn't a default.
            if ((File.GetAttributes(Path.GetDirectoryName(file)!) & FileAttributes.Directory) == 0)
                throw new IOException();
            return null;
        }
        if ((attributes & FileAttributes.Directory) != 0) throw new IOException();
        if (OperatingSystem.IsLinux())
        {
            // Avoid opening a FIFO or device as a settings document.
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                file = File.ResolveLinkTarget(file, true)?.FullName ?? throw new IOException();
            if ((LinuxServicePaths.Inspect(file).Mode & 0xf000) != 0x8000) throw new IOException();
        }
        return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
    }

    private Snapshot? Read()
    {
        try
        {
            if (!Path.IsPathFullyQualified(path)) return null;
            using var stream = open(path);
            if (stream == null) return new(defaultPort, false);
            var buffer = new byte[MaxBytes + 1];
            int length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (length > MaxBytes) return null;
            using var document = StrictJson.Parse(buffer[..length], MaxBytes);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            int port = defaultPort;
            bool autostart = false;
            foreach (var field in root.EnumerateObject())
            {
                switch (field.Name)
                {
                    case "port":
                        var value = StrictJson.Integer(root, "port");
                        if (value is < 1 or > 65535) return null;
                        port = (int)value;
                        break;
                    case "autostart" when field.Value.ValueKind is JsonValueKind.True or JsonValueKind.False:
                        autostart = field.Value.GetBoolean();
                        break;
                    default:
                        return null;
                }
            }
            return new(port, autostart);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            LedgerException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }
}
