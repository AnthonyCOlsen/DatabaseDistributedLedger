using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static void InstallationSinks()
    {
        string original = Environment.GetEnvironmentVariable("XDG_DATA_HOME") ?? "";
        string isolated = Path.Combine(Path.GetDirectoryName(LogRoot())!, "appdata");
        new DurableFiles().Directory(isolated);
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", isolated);
        try
        {
            Assert(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) == isolated,
                "Synthetic fork custody requires the fresh isolated profile.");
            CheckInstallationSinks();
        }
        finally { Environment.SetEnvironmentVariable("XDG_DATA_HOME", original.Length == 0 ? null : original); }
    }

    [SupportedOSPlatform("linux")]
    private static void CheckInstallationSinks()
    {
        Check("service cannot redirect records or health away from its selected root", () =>
        {
            string root = LogRoot(), other = LogRoot();
            using var writer = new EventLogWriter("LEDGER_SERVICE", "receipt", _ => { });
            writer.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), root, "SERVICE");
            LogRefuses(() => writer.Emit("COMPONENT_READY", new { ready_scope = "HOST" }, new(), other, "SERVICE"));
            LogRefuses(() => writer.Emit("COMPONENT_READY", new { ready_scope = "HOST" }, new(), root, "SERVICE", other));
            Assert(!Directory.Exists(other) && TriggerRows(root, "COMPONENT_STARTED").Length == 1);
        });
        Check("fork stages exact startup until bound and writes only to the matching database sinks", () =>
        {
            var files = new DurableFiles();
            MutationDatabaseTarget Target()
            {
                string parent = Path.GetDirectoryName(LogRoot())!;
                string support = Path.Combine(parent, "sample");
                files.Directory(support);
                return new(support + ".DLDB", support, Guid.NewGuid(), new string('a',64), new string('b',64), new string('c',128));
            }
            var first = Target(); var second = Target();
            using var writer = new EventLogWriter("SQLITE_FORK", "receipt", _ => { });
            var startup = writer.Emit("COMPONENT_STARTED", new { reason = "MODULE_INITIALIZED" },
                new(), NativeEventLog.UserSink, "DATABASE");
            string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "UDDL", "eventlog");
            Assert(!Directory.EnumerateFiles(staging, "*.jsonl").Any() && !Directory.Exists(Path.Combine(staging,"health")));
            string a = writer.RegisterTarget(first), b = writer.RegisterTarget(second);
            writer.Check(new(DatabaseId:first.InstanceId), a, "DATABASE");
            var row = TriggerRows(a, "COMPONENT_STARTED").Single();
            Assert(row.GetProperty("record_id").GetGuid() == startup && row.GetProperty("sink").GetString() == "DATABASE");
            writer.Emit("COMPONENT_READY", new {ready_scope="DATABASE"},
                new(DatabaseId:second.InstanceId, LocationId:Guid.NewGuid(), GenerationId:Guid.NewGuid()), b, "DATABASE");
            Assert(TriggerRows(a, "COMPONENT_READY").Length == 0 && TriggerRows(b, "COMPONENT_READY").Length == 1);
            Assert(!Directory.EnumerateFiles(staging, "*.jsonl").Any() && !Directory.Exists(Path.Combine(staging,"health")));
            LogRefuses(() => writer.Emit("COMPONENT_FAILED", new {error=new EventLogSchema.Error("IO_ERROR")},
                new(DatabaseId: first.InstanceId), b, "DATABASE"));
            LogRefuses(() => writer.RegisterTarget(first with { InstanceId = Guid.NewGuid() }));
            LogRefuses(() => writer.Emit("COMPONENT_STARTED", new {reason="MODULE_INITIALIZED"}, new(), LogRoot(), "DATABASE"));
            LogRefuses(() => writer.Emit("COMPONENT_STARTED", new {reason="MODULE_INITIALIZED"}, new(), b, "USER_FALLBACK"));
        });
        Check("restart releases captured evidence only at the original authenticated destination", () =>
        {
            MutationDatabaseTarget NewTarget()
            {
                var parent = Path.GetDirectoryName(LogRoot())!;
                var support = Path.Combine(parent, "original");
                new DurableFiles().Directory(support);
                return new(support + ".DLDB", support, Guid.NewGuid(), new string('a',64),
                    new string('b',64), new string('c',128));
            }
            var intended = NewTarget();
            var other = NewTarget();
            string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "UDDL", "eventlog");
            CheckRestartDestination(intended, other, staging, 2);
        });
        Check("pre-target terminal failure cannot claim readability or select an unrelated target", () =>
        {
            using var writer = new EventLogWriter("SQLITE_FORK", "receipt", _ => { });
            var correlation = new EventLogSchema.Correlation(ConnectionId:Guid.NewGuid());
            LogRefuses(() => writer.Emit("COMPONENT_FAILED", new {error=new EventLogSchema.Error("IO_ERROR")},
                correlation, NativeEventLog.UserSink, "DATABASE"));
            string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "UDDL", "eventlog");
            Assert(!Directory.EnumerateFiles(staging, "*.jsonl").Any() && !Directory.Exists(Path.Combine(staging,"health")));
            string saved = Path.Combine(staging,"custody.v3",writer.WriterId.ToString("D"));
            Assert(Directory.EnumerateFiles(saved,"*.record").Count() == 1);
        });
    }

    [SupportedOSPlatform("linux")]
    private static void CheckRestartDestination(MutationDatabaseTarget intended,
        MutationDatabaseTarget other, string staging, int version)
    {
        var old = Guid.NewGuid();
        byte[] line;
        var c = new EventLogSchema.Correlation(DatabaseId:intended.InstanceId);
        using (var prior = new EventLogCustody(staging, old, eventVersion: version))
        {
            var ticket = prior.Reserve("COMPONENT_FAILED", c, destination: MutationCallBinding.TargetDigest(intended),
                recordVersion: version);
            var details = EventLogSchema.Capture("COMPONENT_FAILED", new { error = new EventLogSchema.Error("IO_ERROR") }, c);
            line = EventLogSchema.Encode(new("COMPONENT_FAILED", EventLogSchema.Severity("COMPONENT_FAILED", details),
                123, 1, 1, c, details, ticket.Record), "SQLITE_FORK", "test", old, "DATABASE", version);
            prior.Capture(ticket, line);
        }
        using var restarted = new EventLogWriter("SQLITE_FORK", "test", _ => {});
        string wrong = restarted.RegisterTarget(other), right = restarted.RegisterTarget(intended);
        restarted.Check(new(DatabaseId:other.InstanceId), wrong, "DATABASE");
        Assert(TriggerRows(wrong, "COMPONENT_FAILED").Length == 0);
        restarted.Check(new(DatabaseId:intended.InstanceId), right, "DATABASE");
        restarted.Check(new(DatabaseId:intended.InstanceId), right, "DATABASE");
        Assert(TriggerRows(right, "COMPONENT_FAILED").Length == 1);
        Assert(Directory.EnumerateFiles(right, "*.jsonl").Count(f => File.ReadAllBytes(f).AsSpan().SequenceEqual(line)) == 1);
        Assert(TriggerRows(wrong, "COMPONENT_FAILED").Length == 0);
    }
}
