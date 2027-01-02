using System.Diagnostics;

namespace UserDimensions.Ledger;

internal sealed partial class EventLogWriter
{
    private readonly Dictionary<string, (string Digest, Guid Database)> targetBindings = new(Paths.Comparer);
    private readonly HashSet<string> scannedBindings = new(StringComparer.Ordinal);
    private bool stagedUnbound;
    private readonly HashSet<EventLogSchema.Correlation> priorUnbound = new();

    private bool MatchesPriorUnbound(EventLogSchema.Correlation current) =>
        priorUnbound.Any(old => old.ConnectionId is { } connection && connection == current.ConnectionId ||
                                 old.AttemptId is { } attempt && attempt == current.AttemptId);
    private readonly Dictionary<Guid,string> ownedConnections = new();

    // Called with the original authenticated target. The private route digest includes
    // the path and original identity, so a reused pathname cannot inherit a ticket.
    internal string RegisterTarget(MutationDatabaseTarget target, Guid? connection = null)
    {
        string root = Path.Combine(target.InstanceRoot, "eventlog");
        string binding = MutationCallBinding.TargetDigest(target);
        lock (gate)
        {
            if (targetBindings.TryGetValue(root, out var prior))
            {
                if (prior != (binding, target.InstanceId)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            }
            else
            {
                if (targetBindings.Count >= 64) throw new EventLogFailure("EVENT_LOG_CAPACITY");
#if UDDL_WAL_TARGET_READER
                if (OperatingSystem.IsLinux()) WalReaderLog.Bind(target,root,binding);
#endif
                targetBindings.Add(root, (binding, target.InstanceId));
            }
            if (connection is {} id)
            {
                if (ownedConnections.TryGetValue(id, out var priorRoot))
                {
                    if (!Paths.Comparer.Equals(priorRoot, root)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                }
                else
                {
                    if (ownedConnections.Count >= 64) throw new EventLogFailure("EVENT_LOG_CAPACITY");
                    ownedConnections.Add(id, root);
                }
            }
        }
        return root;
    }

    internal void ForgetConnection(Guid connection)
    {
        lock (gate) ownedConnections.Remove(connection);
    }

    private string? ConnectionRoot(Guid? connection)
    {
        lock (gate) return connection is {} id && ownedConnections.TryGetValue(id, out var root) ? root : null;
    }

    private string ForkBinding(string root, Guid? database = null)
    {
        lock (gate) return targetBindings.TryGetValue(root, out var binding) &&
            (database is null || binding.Database == database) ? binding.Digest :
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }

    private static string ForkStagingRoot()
    {
        return ForkStagingRoot(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify));
    }

    internal static string ForkStagingRoot(string local)
    {
        if (!Path.IsPathFullyQualified(local)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        Paths.Safe(local);
        var parent = Path.Combine(local, "UDDL");
        if (OperatingSystem.IsLinux()) LinuxServicePaths.RequireParents(parent, LinuxServicePaths.EffectiveUid());
        else MutationPrivateStorage.ValidatePrivateRoot(local);
        var files = new DurableFiles();
#if UDDL_WAL_TARGET_READER
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) MutationClientSetup.EnsureFreshLogParent(local, files);
        else
#endif
            files.Directory(parent);
        MutationPrivateStorage.ValidatePrivateRoot(parent);
        // Retain earlier outboxes in place. This location is never opened as a public sink.
        var root = Path.Combine(parent, "eventlog");
        files.Directory(root);
        MutationPrivateStorage.ValidatePrivateRoot(root);
        return root;
    }

    private EventLogCustody.Ticket StageUnbound(Job job)
    {
        var store = custody!;
        if (job.Probe || job.Historical is not null || job.ResolveUnusedOverride || job.BindRequestOnly ||
            job.Name == "COMPONENT_STOPPED")
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
#if UDDL_WAL_TARGET_READER
        var ticket = job.Prepared ?? store.ReserveUnboundFork(job.Name, job.Correlation, job.Recovery, job.ReserveOnly, job.Wait);
#else
        var ticket = job.Prepared ?? store.Reserve(job.Name, job.Correlation, job.Recovery,recordVersion:EventLogSchema.CurrentVersion,durableReservation:job.ReserveOnly,wait:job.Wait);
#endif
        if (store.Destination(ticket) is not null) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        stagedUnbound = true;
        if (job.ReserveOnly) return ticket;
        ticket = store.Capture(ticket, assigned => EventLogSchema.Encode(new(job.Name,
            EventLogSchema.Severity(job.Name, job.Details), job.Timestamp, Math.Max(0, job.Elapsed - elapsedOrigin),
            assigned.Sequence, job.Correlation, job.Details, assigned.Record), component, build, writer, "DATABASE",assigned.RecordVersion));
        // Startup can await its first validated destination. Every other completion
        // must expose the unavailable public sink until its own binding is established.
        if (job.Name != "COMPONENT_STARTED")
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE", true) { CapturedRecord = ticket.Record };
        return ticket;
    }

    private void ReconcileFork(Job job, string binding)
    {
        var store = custody!;
        if (stagedUnbound)
        {
            bool remaining = false;
            foreach (var item in store.Pending().OrderBy(item => item.Sequence))
            {
                string? original = store.Destination(item);
                if (original is not null && original != binding) continue;
                if (original is null)
                {
                    if (item.Event != "COMPONENT_STARTED" && (item.Correlation.ConnectionId is null ||
                        item.Correlation.ConnectionId != job.Correlation.ConnectionId))
                    { remaining = true; continue; }
                    store.BindDestination(item, binding);
                }
                if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                if (store.IsCaptured(item) && !store.IsReadable(item))
                    DeliverSavedForkRecord(store, item, job.Root, job.Wait);
            }
            stagedUnbound = remaining;
        }
        if (scannedBindings.Contains(binding)) return;
        // An earlier unbound incarnation cannot be attached to this connection.
        // A saved original binding is required for cross-incarnation delivery.
        foreach (var directory in Directory.GetDirectories(Path.Combine(store.Root, "custody.v3")))
        {
            if (!Guid.TryParseExact(Path.GetFileName(directory), "D", out var id) || id == Guid.Empty)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if (id == writer) continue;
            EventLogCustody old;
            try { old = new(store.Root, id, recover: true, forkScanRoot: job.Root); }
            catch (IOException e) when ((e.HResult & 0xffff) is 11 or 32 or 33) { continue; }
            using (old)
            {
                if (old.SkipForkRecovery) continue;
                old.ReconcilePruning(job.Root);
                bool preTarget = old.UnboundForkStartup();
                foreach (var original in old.Pending().OrderBy(t => t.Sequence))
                {
                    if (Stopwatch.GetTimestamp() >= job.Deadline) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                    string? route = old.Destination(original);
                    if (route is not null && route != binding) continue;
                    if (old.IsReadable(original))
                    {
                        if (route == binding)
                        {
                            old.PublishHealth(job.Root, "RECOVERING");
                        }
                        continue;
                    }
                    if (route is null || !old.IsCaptured(old.ReconcileCapturedPayload(original)))
                    {
                        // Keep historical coverage unknown and the tickets in their
                        // original outbox. No target or shutdown debt transfers.
                        if (preTarget) priorUnbound.Add(original.Correlation);
                        else if (!unresolved.Contains(original.Correlation)) unresolved.Add(original.Correlation);
                        continue;
                    }
                    DeliverSavedForkRecord(old, old.Pending().Single(t => t.Record == original.Record), job.Root, job.Wait);
                    recoveredCount++;
                    resumePending = true;
                }
                if (old.Pending().Any(t => old.IsReadable(t) && old.Destination(t) == binding))
                    old.RetireReadable(job.Wait);
            }
        }
        scannedBindings.Add(binding);
    }

    private void DeliverSavedForkRecord(EventLogCustody store, EventLogCustody.Ticket ticket, string root, EventLogCustody.CapacityWait wait)
    {
        if (store.IsReadable(ticket)) return;
        using var previous = store.Writer == writer ? null : new EventLogDirectory(root, store.Writer);
        var output = previous ?? Sink(root).Directory;
        output.EnsureRoot();
        output.BindCustody(store.Root);
        output.Append(store.Read(ticket), utc().ToUnixTimeMilliseconds(),ticket.RecordVersion);
        store.MarkReadable(ticket, output.CurrentSegment);
        store.PublishHealth(root, Flush.Failed || store.Pending().Any(t => !store.IsReadable(t)) ? "RECOVERING" : "HEALTHY");
        if (store.Writer == writer) store.RetireReadable(wait);
    }
}
