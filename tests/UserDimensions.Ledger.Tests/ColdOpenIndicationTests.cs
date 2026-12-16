using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static void CheckColdOpenIndication()
    {
        Check("cold-open I/O failure survives readiness, queue fan-out and a readable rejection", () =>
        {
            string sink = LogRoot();
            string blocked = Path.Combine(Path.GetDirectoryName(sink)!, "occupied");
            File.WriteAllText(blocked, "synthetic fixture");
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            var target = new EventLogSchema.Correlation(DatabaseId:Guid.NewGuid());
            var opening = new EventDiagnosticContext(writer, Path.Combine(blocked, "events"), "SERVICE", target);
            var primary = new IOException("synthetic read failure");
            opening.Emit("CONFIG_LOAD_FAILED", new { error = EventDiagnostics.Error(primary) });
            Assert(opening.Failure is not null, "Expected mandatory capture to fail");
            var refused = EventDiagnostics.ColdOpenFailure(primary, opening);
            Assert(ReferenceEquals(refused, primary));
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var queued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            ready.SetException(refused);
            queued.SetException(refused);
            var request = new EventDiagnosticContext(writer, sink, "SERVICE", target);
            request.Emit("REQUEST_REJECTED", new {
                reason = "STATE", error = EventDiagnostics.Error(primary), limit = new EventLogSchema.Limit("NONE")
            });
            request.RequireHealthy();
            Assert(TriggerRows(sink, "REQUEST_REJECTED").Length == 1);
            foreach (var completion in new[] { ready.Task, queued.Task })
            {
                try { completion.GetAwaiter().GetResult(); throw new Exception("Expected primary I/O error"); }
                catch (IOException error)
                {
                    Assert(ReferenceEquals(primary, error));
                    Assert(EventDiagnostics.HasLoggingFailure(error, request));
                    Assert(EventDiagnostics.HasLoggingFailure(EventDiagnostics.WithLoggingFailure(error, request)));
                }
            }
            Assert(!EventDiagnostics.HasLoggingFailure(new IOException(primary.Message), request));
        });
        Check("original public outcome and details survive a secondary capture failure", () =>
        {
            using var writer = new EventLogWriter("LEDGER_SERVICE", null, _ => {});
            var owner = new EventDiagnosticContext(writer, LogRoot(), "SERVICE", new());
            var details = new { original = true };
            var primary = new LedgerException("CONFIG_CORRUPT", 4, "Invalid configuration", details);
            Assert(ReferenceEquals(primary, EventDiagnostics.ColdOpenFailure(primary, owner)));
            Assert(!EventDiagnostics.HasLoggingFailure(primary, owner));
            var outage = new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            owner.Failed(outage);
            var reported = (LedgerException)EventDiagnostics.ColdOpenFailure(primary, owner);
            Assert(reported.Code == primary.Code && reported.ExitCode == primary.ExitCode &&
                ReferenceEquals(reported.Details, primary.Details));
            Assert(reported.Message.EndsWith(" EVENT_LOG_PERSISTENCE_FAILED", StringComparison.Ordinal));
            Assert(EventDiagnostics.HasLoggingFailure(reported) && !EventDiagnostics.HasLoggingFailure(primary));
            Assert(ReferenceEquals(reported, EventDiagnostics.WithLoggingFailure(reported, owner)));
            Assert(ReferenceEquals(outage, EventDiagnostics.ColdOpenFailure(outage, owner)));
            Assert(EventDiagnostics.HasLoggingFailure(outage));
            try { owner.RequireHealthy(); throw new Exception("Unhealthy owner passed readiness"); }
            catch (EventLogFailure failure) { Assert(ReferenceEquals(failure, outage)); }
        });
    }
}
