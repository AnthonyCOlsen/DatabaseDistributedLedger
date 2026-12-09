using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal
{
    internal const int MaxRequestSlots = 1024;
    private const string AllocationPrefix = ".request-allocate-v1-";
    private string Allocation(Guid request) => Path.Combine(root, AllocationPrefix + request.ToString("N"));

    // The initial independent checkpoint binds this name before allocation.
    // No anonymous legacy directory is interpreted as belonging to a request.
    private (bool Slot, bool Staging) InspectAllocation(Guid request)
    {
        var slotName = Path.GetFileName(Slot(request));
        var stagingName = AllocationPrefix + slotName;
        MutationPrivateStorage.ValidatePrivateRoot(root);
        bool slot = false, staging = false;
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(++count <= MaxRequestSlots, "RESOURCE_LIMIT", 5,
                "Request allocation inventory exceeds its bound; preserve evidence.");
            var name = Path.GetFileName(path);
            if (!name.Equals(slotName, StringComparison.OrdinalIgnoreCase) &&
                !name.Equals(stagingName, StringComparison.OrdinalIgnoreCase)) continue;
            Errors.Require(name == slotName || name == stagingName, "REQUEST_RECOVERY_REQUIRED", 4,
                "Request allocation uses a noncanonical identity name.");
            MutationPrivateStorage.ValidatePrivateRoot(path);
            if (name == slotName) slot = true; else staging = true;
        }
        Errors.Require(!(slot && staging), "REQUEST_RECOVERY_REQUIRED", 4,
            "Both final and staging request allocations exist; preserve both.");
        return (slot, staging);
    }

    // Complete bounded name inventory for offline inspection. A staging name
    // contributes only an ID with authenticated unresolved allocation evidence;
    // it never supplies F, P/A, terminal zero or a new submission capability.
    internal IReadOnlyDictionary<Guid, bool> InspectRecoveryAllocations(ResourceLimits limits, CancellationToken stop)
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Request journal owner thread required.");
        ObjectDisposedException.ThrowIf(disposed, this);
        MutationPrivateStorage.ValidatePrivateRoot(root);
        var result = new Dictionary<Guid, bool>();
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(result.Count < MaxRequestSlots && watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Recovery allocation inventory exceeds its count/time bound.");
            var name = Path.GetFileName(path);
            bool staging = name.StartsWith(AllocationPrefix, StringComparison.Ordinal);
            var idText = staging ? name[AllocationPrefix.Length..] : name;
            Errors.Require(Guid.TryParseExact(idText, "N", out var id) && id != Guid.Empty && idText == id.ToString("N"),
                "REQUEST_RECOVERY_REQUIRED", 4, "Unknown request allocation artifact; preserve it.");
            MutationPrivateStorage.ValidatePrivateRoot(path);
            Errors.Require(result.TryAdd(id, staging), "REQUEST_RECOVERY_REQUIRED", 4,
                "Multiple allocations claim the same original request.");
            if (staging)
            {
                RequireEmptyAllocation(path);
                var witness = checkpoints.Read(MutationCheckpointKind.Request, id);
                Errors.Require(witness.Committed is null && witness.Pending is { Version: 0 } &&
                    checkpoints.ReadInitial(MutationCheckpointKind.Request, id) == witness.Pending,
                    "REQUEST_CUSTODY_UNRESOLVED", 4,
                    "Staging allocation lacks its exact authenticated initial reservation.");
            }
        }
        stop.ThrowIfCancellationRequested();
        Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
            "RESOURCE_LIMIT", 5, "Recovery allocation inspection exceeded its time bound.");
        return result;
    }

    private static void RequireEmptyAllocation(string path)
    {
        MutationPrivateStorage.ValidatePrivateRoot(path);
        Errors.Require(!Directory.EnumerateFileSystemEntries(path).Any(), "REQUEST_RECOVERY_REQUIRED", 4,
            "An allocation contains unexplained evidence and cannot be repurposed.");
    }

    private void RequirePendingAllocation(Guid request, MutationCheckpointValue expected)
    {
        var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
        Errors.Require(expected.Version == 0 && witness.Committed is null && witness.Pending == expected &&
            checkpoints.ReadInitial(MutationCheckpointKind.Request, request) == expected,
            "REQUEST_CUSTODY_UNRESOLVED", 4,
            "Only the exact independently reserved initial transition may allocate this request.");
    }

    // Inventory exemption ONLY for the same request already matched to exact F
    // and a pending P/C digest by its caller. Other requests remain blocked by
    // the unmaterialized ownership. No payload, custody, or zero fact is inferred.
    internal bool IsPendingAllocation(string path, Guid request)
    {
        if (path != Allocation(request)) return false;
        var observed = InspectAllocation(request);
        Errors.Require(observed.Staging && !observed.Slot, "REQUEST_RECOVERY_REQUIRED", 4,
            "Pending allocation changed during the owned inventory.");
        RequireEmptyAllocation(path);
        var witness = checkpoints.Read(MutationCheckpointKind.Request, request);
        Errors.Require(witness.Committed is null && witness.Pending is { Version: 0 } &&
            checkpoints.ReadInitial(MutationCheckpointKind.Request, request) == witness.Pending,
            "REQUEST_CUSTODY_UNRESOLVED", 4, "Staging allocation lacks its original independent reservation.");
        return true;
    }

    // Called under service/request ownership after the exact P/C checkpoint is
    // staged. A lost create/rename reply leaves one deterministic empty location.
    // Finish that location unchanged; never move an allocation containing P/C.
    private void AllocateRequestSlot(Guid request, MutationCheckpointValue expected)
    {
        RequirePendingAllocation(request, expected);
        var observed = InspectAllocation(request);
        var slot = Slot(request);
        var staging = Allocation(request);
        if (observed.Slot)
        {
            RequireEmptyAllocation(slot);
            files.Move(slot, staging);
        }
        else if (observed.Staging) RequireEmptyAllocation(staging);
        files.PublishEmptyDirectory(slot, staging);
        RequireEmptyAllocation(slot);
    }
}
