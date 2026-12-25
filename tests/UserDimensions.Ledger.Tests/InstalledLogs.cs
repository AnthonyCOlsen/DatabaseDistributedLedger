#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static int InstalledLogs(string mode, string northId, string southId)
    {
        if (mode is not ("exchange" or "enclosing" or "ambient-cancel" or "outer-deadline" or
            "context-deadline" or "exhausted" or "write-failure" or "nested" or "flush" or "restart"))
            return 2;
        Assert(File.Exists("/.dockerenv") && LinuxServicePaths.EffectiveUid() != 0 && northId != southId);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Assert(profile == "/home/ubuntu/.local/share");
        string staging = Path.Combine(profile, "UDDL", "eventlog");
        Assert(!Path.Exists(staging));

        static MutationDatabaseTarget Bind(string name, string expected)
        {
            var target = MutationOriginalIdentity.Target("/data/db/" + name + ".DLDB");
            Assert(target.InstanceId.ToString("D") == expected);
            MutationOriginalIdentity.VerifyTargetIdentity(target);
            string sink = Path.Combine(target.InstanceRoot, "eventlog");
            WalReaderLog.Bind(target, sink, MutationCallBinding.TargetDigest(target));
            Assert(!Directory.EnumerateFiles(sink, "*.jsonl").Any() &&
                !Directory.EnumerateFileSystemEntries(Path.Combine(sink, "health")).Any());
            return target;
        }

        var north = Bind("North", northId);
        var south = Bind("South", southId);
        switch (mode)
        {
            case "nested":
                RunNativeEventLogV2(north);
                if (Finish() != 0) return 1;
                break;
            case "flush":
                EventLogTimerTests.RegisteredDestinations(north, south, staging);
                break;
            case "restart":
                var files = new DurableFiles();
                MutationClientSetup.EnsureFreshLogParent(profile, files);
                files.Directory(staging);
                CheckRestartDestination(north, south, staging, EventLogSchema.CurrentVersion);
                break;
            default:
                CheckTerminalCapture(mode, north);
                break;
        }
        Assert(!Directory.EnumerateFiles(staging, "*.jsonl").Any() &&
            !Directory.Exists(Path.Combine(staging, "health")));
        foreach (var target in new[] { north, south })
        {
            var rows = Directory.EnumerateFiles(Path.Combine(target.InstanceRoot, "eventlog"), "*.jsonl")
                .SelectMany(LiveLogLines).ToArray();
            bool expected = mode != "exhausted" && (target == north || mode == "flush");
            Assert((rows.Length > 0) == expected);
            foreach (var line in rows)
            {
                using var doc = JsonDocument.Parse(line);
                var row = doc.RootElement;
                Assert(row.GetProperty("component").GetString() == "SQLITE_FORK" &&
                    row.GetProperty("sink").GetString() == "DATABASE");
                var database = row.GetProperty("database_id");
                if (database.ValueKind == JsonValueKind.Null)
                    Assert(row.GetProperty("event").GetString() is
                        "COMPONENT_STARTED" or "COMPONENT_STOPPED" or "EVENT_LOG_RESUMED");
                else Assert(database.GetGuid() == target.InstanceId);
            }
        }
        Console.WriteLine($"PASS registered logs {mode}");
        return 0;
    }
}
#endif
