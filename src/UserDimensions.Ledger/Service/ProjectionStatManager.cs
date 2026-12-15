using System.Globalization;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// One owned STAT tree per registered location. These records are caches of
// verified originals and transactional progress; no projector reads them.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionStatManager(MutationDatabaseTarget target, DurableFiles files, string protectedRoot)
{
    private const int MaxRetired = 1024;
    private readonly string active = Path.Combine(target.InstanceRoot, "STAT");
    private readonly string retirement = Path.Combine(protectedRoot, "projection-stat-retirement");
    private readonly string prepared = Path.Combine(protectedRoot, "projection-stat-prepared.v1.json");
    private readonly object custodyLock = new();

    internal string? BeginReplay(Guid replayId)
    {
        Errors.Require(replayId != Guid.Empty, "PROJECTION_RECOVERY_REQUIRED", 4, "STAT preparation requires the original replay ID.");
        lock (custodyLock)
        {
            bool exists = Paths.ExistsOrRefuse(prepared);
            var targetDigest = MutationCallBinding.TargetDigest(target);
            if (exists)
            {
                var previous = Paths.ReadBounded(prepared, 4096, "PROJECTION_RECOVERY_REQUIRED");
                using var document = StrictJson.Parse(previous);
                var fields = document.RootElement;
                StrictJson.Fields(fields, "version", "target", "replay_id");
                Errors.Require(StrictJson.Integer(fields, "version") == 1 && StrictJson.Text(fields, "target") == targetDigest,
                    "PROJECTION_RECOVERY_REQUIRED", 4, "STAT preparation differs from the registered target.");
                if (StrictJson.Uuid(StrictJson.Text(fields, "replay_id")) == replayId)
                {
                    files.Confirm(prepared, previous);
                    EnsureActive();
                    return null;
                }
            }

            var retired = Rotate();
            // Preserve the completed rotation before creating the new STAT.
            // Retrying an uncertain create must not rotate that new directory.
            files.Publish(prepared, StrictJson.Write(new { version = 1, target = targetDigest, replay_id = replayId }),
                replace: exists);
            EnsureActive();
            return retired;
        }
    }

    private void EnsureActive()
    {
        files.Directory(active);
        RequireDirectory(active);
    }

    private string? Rotate()
    {
        string? retired = null;
        if (Paths.ExistsOrRefuse(active))
        {
            RequireDirectory(active);
            for (int slot = 1; slot <= MaxRetired; slot++)
            {
                var candidate = Path.Combine(target.InstanceRoot, "DEL" + slot.ToString(CultureInfo.InvariantCulture));
                if (Paths.ExistsOrRefuse(candidate)) continue;
                retired = candidate;
                break;
            }
            Errors.Require(retired is not null, "RESOURCE_LIMIT", 5, "The retired STAT slot limit has been reached.");
            var identity = ProjectionPhysicalStorage.PhysicalDirectoryIdentity(active);
            var custody = Path.Combine(retirement, Path.GetFileName(retired) + ".json");
            files.Directory(Path.GetDirectoryName(custody)!);
            var record = Custody(Path.GetFileName(retired!), identity);
            if (!Paths.ExistsOrRefuse(custody))
                files.Publish(custody, record);
            else if (!Paths.ReadBounded(custody, 256000).AsSpan().SequenceEqual(record))
                files.Publish(custody, record, replace: true);
            try { files.Move(active, retired!); }
            catch (LedgerException e) when (e.Code is "IO_ERROR" or "OUTPUT_EXISTS")
            {
                throw new LedgerException("PROJECTION_STAT_BUSY", 4,
                    "The STAT directory could not be retired. The original replay remains pending.",
                    new { directory = active, cause = e.Code, system = e.Details });
            }
            Errors.Require(ProjectionPhysicalStorage.PhysicalDirectoryIdentity(retired!) == identity,
                "PROJECTION_RECOVERY_REQUIRED", 4, "The retired STAT directory differs from the original physical directory.");
        }
        return retired;
    }

    private byte[] Custody(string leaf, string identity) => StrictJson.Write(new
    {
        version = 1, target.InstanceId, target.InstanceRoot, leaf, identity
    });

    internal void CleanRetired(CancellationToken stop)
    {
        if (!Directory.Exists(retirement)) return;
        foreach (var slotFile in Directory.EnumerateFiles(retirement, "DEL*.json"))
        {
            stop.ThrowIfCancellationRequested();
            var leaf = Path.GetFileNameWithoutExtension(slotFile);
            if (!leaf.StartsWith("DEL", StringComparison.Ordinal) ||
                !int.TryParse(leaf.AsSpan(3), NumberStyles.None, CultureInfo.InvariantCulture, out var slot) ||
                slot is < 1 or > MaxRetired || leaf != "DEL" + slot.ToString(CultureInfo.InvariantCulture)) continue;
            var path = Path.Combine(target.InstanceRoot, leaf);
            var custody = Path.Combine(retirement, leaf + ".json");
            try
            {
                byte[] record;
                lock (custodyLock)
                {
                    if (!Paths.ExistsOrRefuse(custody) || !Paths.ExistsOrRefuse(path)) continue;
                    record = Paths.ReadBounded(custody, 256000);
                    if (OperatingSystem.IsLinux())
                    {
                        LinuxDurableFiles.RemoveRetiredProjectionStat(target.InstanceRoot, leaf,
                            identity => record.AsSpan().SequenceEqual(Custody(leaf, identity)), stop);
                        continue;
                    }
                }
                if (OperatingSystem.IsWindows())
                    MutationDisposableHost.RemoveRetiredStat(target.InstanceRoot, leaf,
                        identity => record.AsSpan().SequenceEqual(Custody(leaf, identity)), stop);
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                // A locked, missing or substituted retired object cannot delay replay.
            }
        }
    }

    internal async Task RunCleanup(Func<bool> registrationConfirmed, CancellationToken stop)
    {
        using var tick = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            do
            {
                try { if (registrationConfirmed()) CleanRetired(stop); }
                catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
                {
                    // Retry enumeration when the protected directory is available.
                }
            }
            while (await tick.WaitForNextTickAsync(stop).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    internal void Regenerate(IReadOnlyList<SignedBlock> retained, ProjectionStagingWriter.VerifiedProgress progress)
    {
        files.Directory(active);
        RequireDirectory(active);
        foreach (var block in retained)
        {
            var path = StatPath(target.InstanceRoot, block);
            string state;
            if (progress.Applied.TryGetValue(block.Id, out var exact) && exact == block.Hash)
                state = progress.Deferred?.Contains(block.Id) == true ? "deferred_dependency" :
                    progress.SchemaConflicts?.Contains(block.Id) == true ? "schema_conflict" :
                    progress.ValueConflicts?.Contains(block.Id) == true ? "value_conflict" : "evaluated";
            else state = block.Event is { Kind: < 0x20 } ? "pending" : "not_relational";
            var bytes = StrictJson.Write(new {
                format = "UDDL-PROJECTION-STAT", version = 1, block_id = block.Id, block_sha512 = block.Hash,
                generation = progress.Generation, checkpoint = progress.Checkpoint, state,
                omission_count = state == "evaluated" ? progress.OmissionCounts?.GetValueOrDefault(block.Id) ?? 0 : (int?)null
            });
            files.Directory(Path.GetDirectoryName(path)!);
            files.Publish(path, bytes, replace: Paths.ExistsOrRefuse(path));
        }
    }

    internal static string StatPath(string root, SignedBlock block)
    {
        var prefix = Path.Combine(root, "BLK");
        var relative = Path.GetRelativePath(prefix, LedgerInstance.RetainedBlockPath(root, block, archive: false));
        return Path.Combine(root, "STAT", Path.ChangeExtension(relative, ".STAT"));
    }

    private void RequireDirectory(string path)
    {
        Errors.Require((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory &&
            ProjectionPhysicalStorage.PhysicalPath(path).Equals(Path.Combine(ProjectionPhysicalStorage.PhysicalPath(target.InstanceRoot),
                Path.GetFileName(path)), Paths.Comparison),
            "PROJECTION_RECOVERY_REQUIRED", 4, "The STAT tree is not the original physical support directory.");
    }
}
