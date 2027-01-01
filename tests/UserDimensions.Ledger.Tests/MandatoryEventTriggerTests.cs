using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal static void CheckMandatoryTriggers()
    {
        Check("initial config failure is captured at open; optional defaults are silent", () =>
        {
            string sink = LogRoot();
            string instance = Path.Combine(Path.GetDirectoryName(sink)!, "synthetic-instance");
            var manifest = LedgerInstance.Initialize(instance);
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            var diagnostic = new EventDiagnosticContext(writer, sink, "SERVICE", new(DatabaseId: manifest.InstanceId));
            using var scope = EventDiagnostics.Enter(diagnostic);
            using (var optional = LedgerInstance.OpenOwned(instance)) optional.EnsureConfig();
            Assert(TriggerRows(sink, "CONFIG_LOAD_FAILED").Length == 0);
            File.WriteAllText(Path.Combine(instance, "instance.config.json"), "{}");
            using var invalid = LedgerInstance.OpenOwned(instance);
            Assert(invalid.ConfigError == "CONFIG_CORRUPT");
            diagnostic.RequireHealthy();
            var row = TriggerRows(sink, "CONFIG_LOAD_FAILED").Single();
            Assert(row.GetProperty("database_id").GetGuid() == manifest.InstanceId);
            Assert(row.GetProperty("details").GetProperty("error").GetProperty("code").GetString() == invalid.ConfigError);
        });

        Check("missing required projection is observed before engine discovery; inaccessible and existing are distinct", () =>
        {
            string sink = LogRoot();
            string path = Path.Combine(Path.GetDirectoryName(sink)!, "required.DLDB");
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
            // A plain bootstrap existence probe must stay silent.
            Assert(MutationLocation.ProjectionMissing(path));
            Assert(TriggerRows(sink, "FILE_MISSING_DETECTED").Length == 0);
            Assert(MutationLocation.ObserveRequiredProjectionMissing(path));
            File.WriteAllText(path, "present");
            Assert(!MutationLocation.ObserveRequiredProjectionMissing(path));
            try
            {
                MutationLocation.ObserveRequiredProjectionMissing(Path.Combine(path, "not-a-directory.DLDB"));
                throw new Exception("Expected location refusal");
            }
            catch (LedgerException e) when (e.Code == "LOCATION_UNAVAILABLE") { }
            EventDiagnostics.RequireHealthy();
            Assert(TriggerRows(sink, "FILE_MISSING_DETECTED").Single().GetProperty("details")
                .GetProperty("artifact").GetString() == "DATABASE");
        });
        Check("projection failure carries only the last verified checkpoint for this call", () =>
        {
            string sink = LogRoot();
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            var first = new EventDiagnosticContext(writer, sink, "SERVICE", new());
            var other = new EventDiagnosticContext(writer, sink, "SERVICE", new());
            Guid replay = Guid.NewGuid(), generation = Guid.NewGuid(), last = Guid.NewGuid();
            var failure = new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Synthetic fixture");
            first.ObserveCheckpoint(Guid.NewGuid(), generation);
            first.ObserveCheckpoint(last, generation);
            first.ProjectionFailed(failure, replay);
            other.ProjectionFailed(failure, replay);
            first.RequireHealthy();
            other.RequireHealthy();
            var rows = TriggerRows(sink, "PROJECTION_FAILED")
                .OrderBy(row => long.Parse(row.GetProperty("sequence").GetString()!)).ToArray();
            Assert(rows.Length == 2 && rows.All(row => row.GetProperty("replay_id").GetGuid() == replay));
            Assert(rows[0].GetProperty("details").GetProperty("checkpoint_id").GetGuid() == last &&
                rows[0].GetProperty("generation_id").GetGuid() == generation);
            Assert(rows[1].GetProperty("details").GetProperty("checkpoint_id").ValueKind == JsonValueKind.Null &&
                rows[1].GetProperty("generation_id").ValueKind == JsonValueKind.Null);
        });
        Check("stage create diagnostic retains the supplied Win32 number and original exception", () =>
        {
            string sink = LogRoot();
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
            var original = new LedgerException("IO_ERROR", 6, "Synthetic stage failure");
            try
            {
                throw ProductStorageEventLog.ObservedFailure(".uddl-wal-stages", "CREATE", original, null,
                    nativePrimary: 5);
            }
            catch (LedgerException observed)
            {
                Assert(ReferenceEquals(original, observed) && observed.Code == "IO_ERROR" && observed.ExitCode == 6);
            }
            EventDiagnostics.RequireHealthy();
            var detail = TriggerRows(sink, "STORAGE_OPERATION_FAILED").Single().GetProperty("details");
            var error = detail.GetProperty("error");
            Assert(detail.GetProperty("operation").GetString() == "CREATE" &&
                detail.GetProperty("artifact").GetString() == "OTHER_REQUIRED_STATE" &&
                detail.GetProperty("error_role").GetString() == "ORIGINAL" &&
                detail.GetProperty("possible_effect").ValueKind == JsonValueKind.Null &&
                error.GetProperty("code").GetString() == "IO_ERROR" &&
                error.GetProperty("native_primary").GetInt32() == 5 &&
                error.GetProperty("native_extended").ValueKind == JsonValueKind.Null);
        });

        if (OperatingSystem.IsLinux())
            Check("failed replacement lock emits LOCK and preserves original bytes", () =>
            {
                string sink = LogRoot();
                string file = Path.Combine(Path.GetDirectoryName(sink)!, "instance.config.json");
                File.WriteAllText(file, "original");
                using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
                using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
                using (var held = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    try { new DurableFiles().Publish(file, [1], replace:true); throw new Exception("Expected LOCK refusal"); }
                    catch (LedgerException e) when (e.Code == "IO_ERROR") { }
                }
                EventDiagnostics.RequireHealthy();
                Assert(File.ReadAllText(file) == "original");
                RequireStorageRow(sink, "LOCK");
            });
        if (OperatingSystem.IsWindows())
        {
            Check("NTFS failed confirmation open emits READ", () =>
            {
                string sink = LogRoot();
                string file = Path.Combine(Path.GetDirectoryName(sink)!, "instance.config.json");
                File.WriteAllText(file, "original");
                using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
                using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
                using var held = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                try { new DurableFiles().Confirm(file, [1]); throw new Exception("Expected sharing violation"); }
                catch (IOException) { }
                EventDiagnostics.RequireHealthy();
                RequireStorageRow(sink, "READ");
            });
            Check("NTFS failed temporary open emits CREATE for destination class", () =>
            {
                string sink = LogRoot();
                string parent = Path.Combine(Path.GetDirectoryName(sink)!, "synthetic-parent");
                Directory.CreateDirectory(parent);
                var files = new DurableFiles(point =>
                {
                    if (point == "before-write:instance.config.json") Directory.Move(parent, parent + "-parked");
                });
                using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
                using var scope = EventDiagnostics.Enter(new(writer, sink, "SERVICE", new()));
                try { files.Publish(Path.Combine(parent, "instance.config.json"), [1]); throw new Exception("Expected missing parent"); }
                catch (DirectoryNotFoundException) { }
                EventDiagnostics.RequireHealthy();
                RequireStorageRow(sink, "CREATE");
            });
        }
    }

    private static JsonElement[] TriggerRows(string sink, string name) =>
        !Directory.Exists(sink) ? [] : Directory.GetFiles(sink, "*.jsonl")
            .SelectMany(LiveLogLines).Select(line =>
            {
                using var record = JsonDocument.Parse(line);
                return record.RootElement.Clone();
            }).Where(record => record.GetProperty("event").GetString() == name).ToArray();

    private static void RequireStorageRow(string sink, string operation)
    {
        var detail = TriggerRows(sink, "STORAGE_OPERATION_FAILED").Single().GetProperty("details");
        Assert(detail.GetProperty("operation").GetString() == operation &&
            detail.GetProperty("artifact").GetString() == "CONFIG" &&
            detail.GetProperty("error").GetProperty("native_primary").ValueKind == JsonValueKind.Null &&
            detail.GetProperty("error").GetProperty("native_extended").ValueKind == JsonValueKind.Null &&
            detail.GetProperty("error_role").GetString() == "ORIGINAL");
    }
}
