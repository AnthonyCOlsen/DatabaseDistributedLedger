#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Text.Json;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

namespace UserDimensions.Ledger;

// Offline rehearsal of one stopped, explicitly registered Linux target.
// There is deliberately no installed provider, work delegate, returned lease
// or write operation. Successful return means the rehearsal has ENDED.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class WalMaintenanceProbe
{
    internal enum Part
    {
        Deployment, LaunchExclusion, NormalHost, Root, Identity, Signer, Service,
        WriterDrain, PhysicalReaders, ServiceCustody, ForkCustody
    }

    internal sealed record Binding(Guid Installation, string Configuration, Guid Registry, uint ServiceUid,
        MutationDatabaseRegistration Registration, Guid Generation, Guid Checkpoint,
        string DeploymentIdentity, string HostLockIdentity, string FenceIdentity);

    internal sealed record Evidence(Binding Current, MutationRegistry Registry,
        ReadOnlyMemory<byte> PhysicalFence, Inventory Logs);

    // Each acquisition belongs to one synchronous owner. The provider must
    // nonblockingly acquire the actual resource or refuse, retain it until
    // Dispose, and unwind anything it did not transfer on failure. Current
    // must revalidate the held resource, not echo a previous observation.
    internal sealed class Attempt(Binding original)
    {
        internal Binding Original { get; } = original;
    }

    internal interface IClaim : IDisposable
    {
        Part Resource { get; }
        Attempt? Current { get; }
    }

    internal interface IParticipants
    {
        IClaim? TryHold(Attempt attempt, Part resource);
        Evidence ReadStopped();
    }

    internal enum Failure { Binding, Conflict, Lost, Custody, Fence }
    internal sealed class Refusal(Failure reason, Part? resource = null) : Exception
    {
        internal Failure Reason => reason;
        internal Part? Resource => resource;
    }

    private static readonly Part[] Order =
    [
        Part.Deployment, Part.LaunchExclusion, Part.NormalHost, Part.Root, Part.Identity,
        Part.Signer, Part.Service, Part.WriterDrain, Part.PhysicalReaders, Part.ServiceCustody, Part.ForkCustody
    ];

    internal static void Rehearse(Binding original, Inventory retained, IParticipants actors, CancellationToken stop) =>
        Check(original, retained, actors, stop, null);

    internal static void RehearseDeployment(WalOfflinePreflight.Original pin, Inventory retained,
        WalOfflinePreflight.IOffline actors, CancellationToken stop) =>
        Check(pin.Binding, retained, actors, stop, pin);

    private static void Check(Binding original, Inventory retained, IParticipants actors, CancellationToken stop,
        WalOfflinePreflight.Original? pin)
    {
        stop.ThrowIfCancellationRequested();
        var registration = original.Registration;
        if (original.Installation == Guid.Empty || original.Registry == Guid.Empty ||
            original.Generation == Guid.Empty || original.Checkpoint == Guid.Empty ||
            original.ServiceUid is 0 or uint.MaxValue || registration.Target.InstanceId == Guid.Empty ||
            registration.AllowFirstSetup || registration.RecoveryAnchor is not null ||
            registration.RecoveryGenerations is not null ||
            string.IsNullOrEmpty(original.DeploymentIdentity) || string.IsNullOrEmpty(original.HostLockIdentity) ||
            string.IsNullOrEmpty(original.FenceIdentity) || original.HostLockIdentity == original.FenceIdentity ||
            string.IsNullOrEmpty(registration.CheckpointRoot) || string.IsNullOrEmpty(registration.ServiceRoot) ||
            string.IsNullOrEmpty(registration.Target.DatabasePath) || string.IsNullOrEmpty(registration.Target.InstanceRoot))
            throw new Refusal(Failure.Binding);
        _ = StrictJson.Hex(original.Configuration, 32);
        var identity = ProjectionReadFence.Identity(registration.Target);
        // Don't let a later in-place change update both sides of a comparison.
        var baseline = new Inventory(retained.Files.ToArray(), retained.Writers.Select(h =>
        {
            if (h.Receipt.Length is 0 or > 8192) throw new Refusal(Failure.Custody);
            return h with { Receipt = h.Receipt.ToArray() };
        }).ToArray(), retained.UnsettledObligations);
        var attempt = new Attempt(original);
        var held = new List<IClaim>(Order.Length);
        WalOfflinePreflight.Snapshot? first = null;
        Exception? primary = null;
        try
        {
            foreach (var part in Order)
            {
                CheckHeld();
                var claim = actors.TryHold(attempt, part) ?? throw new Refusal(Failure.Conflict, part);
                if (held.Any(c => ReferenceEquals(c, claim))) throw new Refusal(Failure.Lost, part);
                held.Add(claim);
            }
            CheckHeld();
            CheckDeployment();
            var observed = actors.ReadStopped();
            CheckHeld();
            var registry = observed.Registry;
            if (observed.Current != original || registry.Id != original.Registry ||
                registry.ServicePrincipal != FormattableString.Invariant($"uid:{original.ServiceUid}") ||
                registry.AutomaticLocations is not null || registry.Disposable is not null ||
                registry.ExcludedDisposable is not null || registry.Databases.Count != 1 ||
                registry.Databases[0] != registration)
                throw new Refusal(Failure.Binding);
            if (!observed.PhysicalFence.Span.SequenceEqual(identity)) throw new Refusal(Failure.Fence);
            if (Compare(baseline, observed.Logs) != Continuity.InventoryMatches)
                throw new Refusal(Failure.Custody);
            // A matching HEALTHY inventory is not proof of a stopped writer.
            // Restrict this rehearsal to fully closed original writer sets.
            foreach (var writer in baseline.Writers)
            {
                using var health = JsonDocument.Parse(writer.Receipt);
                if (health.RootElement.GetProperty("state").GetString() != "CLOSED")
                    throw new Refusal(Failure.Custody);
            }
            CheckHeld();
            CheckDeployment();
        }
        catch (Exception e) { primary = e; throw; }
        finally
        {
            List<Exception>? errors = null;
            for (int i = held.Count - 1; i >= 0; i--)
            {
                try { held[i].Dispose(); }
                catch (Exception e) { (errors ??= []).Add(e); }
            }
            if (errors is not null)
            {
                if (primary is not null) errors.Insert(0, primary);
                throw new AggregateException("Maintenance release incomplete.", errors);
            }
        }

        // Both independently sampled edges are inside the same complete claim set.
        void CheckDeployment()
        {
            if (pin is null) return;
            var snapshot = ((WalOfflinePreflight.IOffline)actors).Sample();
            CheckHeld();
            if (snapshot is null || ReferenceEquals(snapshot, first))
                throw new Refusal(Failure.Lost, Part.Deployment);
            WalOfflinePreflight.Inspect(pin, baseline.Files, attempt, snapshot);
            first ??= snapshot;
            CheckHeld();
        }

        void CheckHeld()
        {
            stop.ThrowIfCancellationRequested();
            for (int i = 0; i < held.Count; i++)
                if (held[i].Resource != Order[i] || !ReferenceEquals(held[i].Current, attempt))
                    throw new Refusal(Failure.Lost, Order[i]);
        }
    }
}
#endif
