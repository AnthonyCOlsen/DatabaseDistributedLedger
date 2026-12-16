using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// A pipe loss is not evidence that an admitted native operation stopped.
// Release needs the original session, process-exit proof or an exclusive
// physical fence for a lease whose native caller had already opened its image.
internal sealed class ProjectionReadLeases(ProjectionReconstruction reconstruction)
{
    private const int MaxLeases = 256;
    private readonly object gate = new();
    private readonly Dictionary<Guid, Entry> leases = new();
    private sealed record Entry(ProjectionApplicationContext Owner, ProjectionGenerationGate.Admission Admission,
        string? PhysicalFenceIdentity);
    internal sealed record Token(Guid Id, Guid Generation, string? ImageHash = null);

    internal Token Acquire(ProjectionApplicationContext owner, Guid? openedGeneration, Guid? leaseId = null,
        string? physicalFenceIdentity = null)
    {
        lock (gate)
        {
            ReapExitedCore();
            Errors.Require(owner.Connected, "PROJECTOR_CONTEXT_UNAVAILABLE", 4, "The original native context disconnected.");
            Errors.Require(leases.Count < MaxLeases, "RESOURCE_LIMIT", 5, "Projection admission capacity exhausted.");
            var id = leaseId ?? Guid.NewGuid();
            Errors.Require(id != Guid.Empty && !leases.ContainsKey(id), "PROJECTION_LEASE_MISMATCH", 4,
                "The native lease ID is missing or already acquired.");
            var admission = reconstruction.Enter(openedGeneration);
            try
            {
                Errors.Require(admission.ImageHash is not null, "PROJECTION_GENERATION_UNCONFIRMED", 4,
                    "The generation has no witnessed closed image digest.");
                leases.Add(id, new(owner, admission, physicalFenceIdentity));
            }
            catch { admission.Dispose(); throw; }
            return new(id, admission.Generation, admission.ImageHash);
        }
    }

    internal void Release(ProjectionApplicationContext owner, Token token)
    {
        lock (gate)
        {
            Errors.Require(leases.TryGetValue(token.Id, out var entry) && ReferenceEquals(entry.Owner, owner) &&
                entry.Admission.Generation == token.Generation, "PROJECTION_LEASE_MISMATCH", 4,
                "The release differs from the acquired native context and generation.");
            leases.Remove(token.Id);
            entry!.Admission.Dispose();
        }
    }

    // Only the transport can attest to the original acquired peer. A native
    // client may not assert the death of its own or another process.
    internal void ReapExited()
    {
        lock (gate) ReapExitedCore();
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    internal bool ReapDetachedReaders(MutationDatabaseTarget target, DurableFiles files)
    {
        lock (gate)
        {
            int before = leases.Count;
            ReapExitedCore();
            if (!leases.Values.Any(Detached)) return leases.Count != before;
            // Only fence-first admission records a physical fence identity.
            // Older opens and unpinned diagnostics still require release or exit.
            using var pin = ProjectionReadFence.AcquireWriter(target, files, requireExisting: true);
            string identity = ProjectionPhysicalStorage.PhysicalFileIdentity(pin.SafeFileHandle);
            var detached = leases.Where(item => Detached(item.Value)).ToArray();
            Errors.Require(detached.All(item => item.Value.PhysicalFenceIdentity == identity),
                "PROJECTION_RECOVERY_REQUIRED", 4, "The original readers' physical projection fence changed.");
            foreach (var item in detached)
            {
                leases.Remove(item.Key);
                item.Value.Admission.Dispose();
            }
            return leases.Count != before;
        }

        static bool Detached(Entry entry) => entry.PhysicalFenceIdentity is not null && !entry.Owner.Connected;
    }

    private void ReapExitedCore()
    {
        foreach (var item in leases.Where(item => item.Value.Owner.ExitConfirmed).ToArray())
        {
            leases.Remove(item.Key);
            item.Value.Admission.Dispose();
        }
    }
}
