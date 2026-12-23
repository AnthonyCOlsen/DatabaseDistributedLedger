using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal static void CheckCheckpointStopOrder()
    {
#if UDDL_WAL_TARGET_READER
        Check("registered replay settles only the matching historical checkpoint", RegisteredCheckpointRecovery);
#endif
        Check("held physical reader refuses install without a checkpoint debt", () => CheckInstallRefusal(heldReader: true));
        foreach (var suffix in new[] { "-wal", "-shm", "-journal" })
        {
            Check("mapped " + suffix + " refuses installation without checkpoint debt",
                () => CheckInstallRefusal(heldReader: false, suffix: suffix));
            Check("unresolved adjacent " + suffix + " refuses installation without checkpoint debt",
                () => CheckInstallRefusal(heldReader: false, suffix: suffix, adjacent: true));
        }
        Check("drained writer records one clean stop and a durable CLOSED receipt", () =>
        {
            string sink = LogRoot();
            using var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
            log.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), sink, "SERVICE");
            Guid id = log.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), sink, "SERVICE");
            var stop = TriggerRows(sink, "COMPONENT_STOPPED").Single();
            var health = CheckpointStopHealth(sink, log.WriterId);
            Assert(stop.GetProperty("record_id").GetGuid() == id &&
                stop.GetProperty("details").GetProperty("reason").GetString() == "CLEAN_SHUTDOWN");
            Assert(health.GetProperty("state").GetString() == "CLOSED" &&
                health.GetProperty("pending_count").GetString() == "0" &&
                health.GetProperty("readable_through").GetString() == stop.GetProperty("sequence").GetString());
        });
        Check("pending writer refuses clean stop, reports failure and retains the exact original debt", () =>
        {
            string sink = LogRoot();
            EventLogCustody.Ticket pending;
            using (var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { }))
            {
                log.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), sink, "SERVICE");
                pending = log.Prepare("CONFIG_CHANGED", new(AttemptId: Guid.NewGuid()), sink, "SERVICE");
                try
                {
                    log.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), sink, "SERVICE");
                    throw new Exception("Clean stop accepted while an obligation was pending.");
                }
                catch (EventLogFailure e) when (e.Token == "EVENT_LOG_UNAVAILABLE") { }

                var health = CheckpointStopHealth(sink, log.WriterId);
                Assert(health.GetProperty("state").GetString() == "UNAVAILABLE" &&
                    health.GetProperty("pending_count").GetString() == "1");
                Assert(TriggerRows(sink, "COMPONENT_STOPPED").Length == 0, "Clean stop was advertised.");
                log.Emit("COMPONENT_FAILED", new { error = new EventLogSchema.Error("EVENT_LOG_PERSISTENCE_FAILED") },
                    new(), sink, "SERVICE");
                Assert(TriggerRows(sink, "COMPONENT_FAILED").Length == 1 &&
                    CheckpointStopHealth(sink, log.WriterId).GetProperty("state").GetString() != "CLOSED");
            }
            using var saved = new EventLogCustody(sink, pending.Writer, recover: true);
            var retained = saved.Pending().Single();
            Assert(retained.Record == pending.Record && retained.Sequence == 0 &&
                retained.Event == pending.Event && retained.Correlation == pending.Correlation);
        });
        foreach (bool uncertain in new[] { false, true })
        Check(uncertain ? "stop preserves prior unknown coverage" : "undrained stop counts both known reservations", () =>
        {
            string sink = LogRoot();
            using var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
            log.Emit("COMPONENT_STARTED", new { reason = "PROCESS_START" }, new(), sink, "SERVICE");
            for (int i = 0; i < 2; i++)
                log.Prepare("CONFIG_CHANGED", new(AttemptId: Guid.NewGuid()), sink, "SERVICE");
            if (uncertain)
                LogRefuses(() => log.Emit("COMPONENT_READY", new { ready_scope = "HOST" }, new(), LogRoot(), "SERVICE"));
            LogRefuses(() => log.Emit("COMPONENT_STOPPED", new { reason = "CLEAN_SHUTDOWN" }, new(), sink, "SERVICE"));
            var health = CheckpointStopHealth(sink, log.WriterId);
            Assert(health.GetProperty("state").GetString() == "UNAVAILABLE");
            var pending = health.GetProperty("pending_count");
            Assert(uncertain ? pending.ValueKind == JsonValueKind.Null : pending.GetString() == "2");
            Assert(TriggerRows(sink, "COMPONENT_STOPPED").Length == 0);
        });
    }

    private static JsonElement CheckpointStopHealth(string sink, Guid writer)
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(sink, "health", writer.ToString("D") + ".json")));
        return doc.RootElement.Clone();
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static void CheckInstallRefusal(bool heldReader, string suffix = "", bool adjacent = false)
    {
        string sink = LogRoot();
        string root = Path.GetDirectoryName(sink)!;
        var files = new DurableFiles();
        var target = new MutationDatabaseTarget(Path.Combine(root, "synthetic.DLDB"), Path.Combine(root, "synthetic"),
            Guid.NewGuid(), new string('a', 64), new string('b', 64), new string('c', 128));
        files.Directory(target.InstanceRoot);
        byte[] original = "synthetic unchanged predecessor"u8.ToArray();
        files.Publish(target.DatabasePath, original);
        using (ProjectionReadFence.AcquireWriter(target, files)) { }
        using var reader = heldReader ? new FileStream(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf),
            FileMode.Open, FileAccess.Read, FileShare.Read) : null;
        var layout = RegisteredImagePaths.Live(target);
        string side = (adjacent ? target.DatabasePath : Path.Combine(target.InstanceRoot, "synthetic.DLDB")) + suffix;
        if (!heldReader) files.Publish(side, "synthetic sidecar"u8.ToArray());
        string digest = new('0', 128);
        string issued = layout.PrivateStage(".uddl-projection-" + Guid.NewGuid().ToString("N") + ".stage").Main;
        var stage = new ProjectionStagingWriter.Stage(issued, Guid.NewGuid(), Guid.NewGuid(),
            digest, digest, digest);
        using var log = new EventLogWriter("LEDGER_SERVICE", "control", _ => { });
        var ctx = new EventDiagnosticContext(log, sink, "SERVICE", new(DatabaseId: target.InstanceId));
        using var scope = EventDiagnostics.Enter(ctx);
        ctx.Check();
        Throws(heldReader ? "REPLAY_IN_PROGRESS" : "PROJECTION_STAGE_INVALID", () =>
        {
            using var unexpected = new ProjectionReconstruction(target).PrepareFencedInstall(files, Guid.NewGuid(),
                stage.Generation, stage, out _, out _);
        });
        ctx.Check();
        Assert(File.ReadAllBytes(target.DatabasePath).SequenceEqual(original));
        Assert(TriggerRows(sink, "PROJECTION_CHECKPOINT_COMMITTED").Length == 0);
        if (!heldReader)
        {
            Assert(File.ReadAllBytes(side).AsSpan().SequenceEqual("synthetic sidecar"u8));
            using var released = ProjectionReadFence.AcquireWriter(target, files, requireExisting: true);
        }
        string? pending = CheckpointStopHealth(sink, log.WriterId).GetProperty("pending_count").GetString();
        Assert(pending == "0", $"Refused before installation with {pending} pending obligations.");
    }
}
