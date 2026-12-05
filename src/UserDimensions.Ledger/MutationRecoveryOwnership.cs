using System.Runtime.Versioning;
using System.Security.Principal;

namespace UserDimensions.Ledger;

// Offline installed-service ownership for an existing exact location. Opening
// never starts a context, repairs evidence, provisions storage or reads the old
// ledger signing key. Evidence and any separately authorized future reset phase
// must stay inside this lifetime; a returned diagnostic is not a capability.
[SupportedOSPlatform("windows")]
internal sealed class MutationRecoveryOwnership : IDisposable
{
    private const int MaxResources = 16;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly List<IDisposable> resources = new(MaxResources);
    private readonly DurableFiles files = new();
    private MutationCredential credential = null!;
    private MutationCheckpoints checkpoints = null!;
    private MutationJournal journal = null!;
    private bool disposed, resetPhaseStarted;
    private MutationRecoveryOwnership? relatedParent;
    private MutationDatabaseRegistration[] relatedRegistrations = Array.Empty<MutationDatabaseRegistration>();
    private RelatedGroup? relatedGroup;

    internal MutationDatabaseRegistration Registration { get; private set; } = null!;
    internal MutationDatabaseTarget Target => Registration.Target;
    internal bool HasRelatedLocations => relatedRegistrations.Length != 0;
    internal InstanceManifest Original { get; private set; } = null!;
    internal bool OriginalManifestPresent { get; private set; }
    internal string ManifestObservation => OriginalManifestPresent
        ? "ORIGINAL_MANIFEST_OBSERVED" : "STAGED_REPLACEMENT_MANIFEST_OBSERVED";
    internal ResourceLimits Limits { get; private set; } = null!;
    internal MutationJournal Journal { get { CheckOwner(); return journal; } }
    internal MutationCheckpoints Checkpoints { get { CheckOwner(); return checkpoints; } }

    private MutationRecoveryOwnership() { }

    internal static MutationRecoveryOwnership Open(string registryPath, string databasePath,
        CancellationToken stop, string? originalTargetDigest = null)
    {
        var owner = new MutationRecoveryOwnership();
        try
        {
            owner.Acquire(registryPath, databasePath, stop, originalTargetDigest);
            return owner;
        }
        catch (Exception acquisition)
        {
            // Reverse all successful acquisitions even if a later constructor
            // fails. Never lose the acquisition error behind a cleanup failure.
            try { owner.Dispose(); }
            catch (Exception cleanup) { throw new AggregateException(
                "Recovery acquisition and resource release failed.", acquisition, cleanup); }
            throw;
        }
    }

    private void Acquire(string registryPath, string databasePath, CancellationToken stop, string? originalTargetDigest)
    {
        stop.ThrowIfCancellationRequested();
        Own(new IdentityLease("machine-ledger-service-v1"));
        var registry = MutationRegistry.Load(registryPath);
        using var identity = WindowsIdentity.GetCurrent();
        Errors.Require(identity.User?.Value == MutationInstalledClient.ServicePrincipal(),
            "SERVICE_IDENTITY_REQUIRED", 4, "Recovery requires the installed Ledger Service identity.");
        MutationAdmissionCatalog? catalog = registry.AutomaticLocations is null ? null :
            new(registry.Id, registry.ServicePrincipal, registry.AutomaticLocations, registry.Databases);
        var registrations = registry.Databases.Concat(
            catalog?.Registrations ?? Array.Empty<MutationDatabaseRegistration>()).ToArray();
        // Structural validation only. No host operation, catalog confirmation,
        // automatic first setup or normal mutation admission is invoked.
        Own(new MutationHost(registrations));
        databasePath = Paths.Absolute(databasePath);
        Registration = registrations.SingleOrDefault(r => r.Target.DatabasePath.Equals(databasePath,
            StringComparison.OrdinalIgnoreCase)) ?? throw new LedgerException("SERVICE_BINDING_MISMATCH", 4,
                "Recovery requires an existing exact registered location.");
        var anchor = Registration;
        if (originalTargetDigest is not null && MutationCallBinding.TargetDigest(Registration.Target) != originalTargetDigest)
            Registration = MutationResetRoutes.Capture(anchor, offlinePendingTail: true)
                .SingleOrDefault(r => MutationCallBinding.TargetDigest(r.Target) == originalTargetDigest)
                ?? throw new LedgerException("RESET_TARGET_MISMATCH", 4, "Original target is not a verified retained generation.");
        Registration = Registration with { RecoveryAnchor = anchor };
        relatedRegistrations = registrations.Where(r => r.Target.LedgerId == Target.LedgerId &&
            !r.Target.DatabasePath.Equals(Target.DatabasePath, StringComparison.OrdinalIgnoreCase))
            .Select(MutationResetRoutes.Select).OrderBy(r => r.Target.DatabasePath, StringComparer.OrdinalIgnoreCase).ToArray();
        AcquireLocation(Registration, acquireIdentity: true, stop);
    }

    private void AcquireLocation(MutationDatabaseRegistration registration, bool acquireIdentity,
        CancellationToken stop)
    {
        Registration = registration;
        stop.ThrowIfCancellationRequested();
        Own(new IdentityLease("root:" + Target.InstanceRoot.ToUpperInvariant()));
        if (acquireIdentity) Own(new IdentityLease("identity:" + Target.InstanceId.ToString("D")));
        Own(new IdentityLease("mutation-service:" + Registration.ServiceRoot.ToUpperInvariant()));
        Paths.Safe(Target.InstanceRoot);
        var manifestPath = Path.Combine(Target.InstanceRoot, "instance.identity.json");
        Paths.Safe(manifestPath);
        var observed = InstanceManifest.Decode(Paths.ReadBounded(manifestPath, 4096, "IDENTITY_MISMATCH"));
        // Original identity is anchored by the protected registration and its
        // original binding/credential/witness, never adopted from changed files.
        Original = new(Target.InstanceId, Target.Signer, new(Target.LedgerId, Target.GenesisHash));
        OriginalManifestPresent = observed == Original;
        MutationServiceStorage.ValidateRecoveryBinding(Original, Registration);
        credential = Own(MutationCredential.Open(Registration.ServiceRoot, Original));
        checkpoints = Own(new MutationCheckpoints(Registration.CheckpointRoot, Original, credential.Key, files));
        journal = Own(new MutationJournal(Path.Combine(Registration.ServiceRoot, "requests"),
            Original, credential.Key, files, checkpoints));
        var activationWitness = checkpoints.ReadResetActivation(Original.InstanceId);
        if (OriginalManifestPresent && activationWitness.Committed is null && activationWitness.Pending is null)
            Limits = LedgerInstance.ReadRecoveryLimits(Target.InstanceRoot, Original.InstanceId);
        else
        {
            // Diagnostic view of old requests after an observed identity switch.
            // This does not complete/authorize the switch or operate the new key.
            using var mapping = new MutationResetMapping(Registration.ServiceRoot, Original, Target,
                credential.Key, checkpoints, files);
            var binding = mapping.RequireStagedBinding();
            if (!OriginalManifestPresent)
            {
                var generations = MutationResetRoutes.Capture(Registration.RecoveryAnchor ?? Registration, offlinePendingTail: true);
                bool known = generations.Any(g => g.Target.InstanceId == observed.InstanceId &&
                    g.Target.Signer == observed.PublicKey && g.Target.LedgerId == observed.Binding?.LedgerId &&
                    g.Target.GenesisHash == observed.Binding?.GenesisHash);
                // Pending installation may have installed its immediate mapped
                // manifest before routing was committed. Otherwise only an
                // independently confirmed retained descendant is diagnostic input.
                if (!known) _ = mapping.RequireObservedReplacement(observed);
            }
            using var snapshot = new MutationResetOriginal(Registration, Original, binding,
                credential.Key, checkpoints, files);
            Limits = snapshot.RequireRetainedLimits();
        }
        stop.ThrowIfCancellationRequested();
    }

    // Related views borrow this parent's machine lease and already-acquired
    // identity leases. The group owns each distinct identity once, each location
    // root/service lease separately, and remains alive through the reset effects.
    internal IReadOnlyList<MutationRecoveryOwnership> OpenRelatedOwners(CancellationToken stop)
    {
        CheckOwner();
        Errors.Require(relatedParent is null, "RESET_OWNER_REQUIRED", 4,
            "A borrowed related view cannot acquire another recovery group.");
        if (relatedGroup is null) relatedGroup = Own(new RelatedGroup(this, stop));
        return relatedGroup.Owners;
    }

    private sealed class RelatedGroup : IDisposable
    {
        private readonly int thread = Environment.CurrentManagedThreadId;
        private readonly List<MutationRecoveryOwnership> owners;
        internal IReadOnlyList<MutationRecoveryOwnership> Owners { get; }
        private bool disposed;

        internal RelatedGroup(MutationRecoveryOwnership parent, CancellationToken stop)
        {
            Errors.Require(parent.relatedRegistrations.Length <= 63, "RESOURCE_LIMIT", 5,
                "Related recovery ownership exceeds the registered location bound.");
            owners = new(parent.relatedRegistrations.Length);
            Owners = owners.AsReadOnly();
            var identities = new HashSet<Guid> { parent.Target.InstanceId };
            try
            {
                foreach (var registration in parent.relatedRegistrations)
                {
                    stop.ThrowIfCancellationRequested();
                    parent.CheckOwner();
                    var child = new MutationRecoveryOwnership { relatedParent = parent };
                    try
                    {
                        child.AcquireLocation(registration,
                            identities.Add(registration.Target.InstanceId), stop);
                        owners.Add(child); // capacity was reserved before acquisition
                    }
                    catch (Exception acquisition)
                    {
                        try { child.DisposeCore(); }
                        catch (Exception cleanup) { throw new AggregateException(
                            "Related recovery acquisition and release failed.", acquisition, cleanup); }
                        throw;
                    }
                }
            }
            catch (Exception acquisition)
            {
                try { Dispose(); }
                catch (Exception cleanup) { throw new AggregateException(
                    "Recovery group acquisition and release failed.", acquisition, cleanup); }
                throw;
            }
        }

        public void Dispose()
        {
            if (Environment.CurrentManagedThreadId != thread)
                throw new InvalidOperationException("Release related recovery on its acquiring thread.");
            if (disposed) return;
            disposed = true;
            List<Exception>? failures = null;
            // Later same-identity borrowers close before the first owning child.
            for (int i = owners.Count - 1; i >= 0; i--)
                try { owners[i].DisposeCore(); }
                catch (Exception e) { (failures ??= new()).Add(e); }
            owners.Clear();
            if (failures is not null) throw new AggregateException("Related recovery release failed.", failures);
        }
    }

    // These views are owned by THIS lifetime, not by the recipient. Do not
    // dispose them separately or carry them across an asynchronous continuation.
    internal MutationHistory OpenHistory()
    {
        RequireCapacity();
        return Own(new MutationHistory(Path.Combine(Registration.ServiceRoot, "history"),
            Original, credential.Key, files, checkpoints));
    }

    internal MutationConsentStore OpenConsents()
    {
        RequireCapacity();
        return Own(new MutationConsentStore(Registration.ServiceRoot, Target, credential.Key, checkpoints, files));
    }

    internal MutationResetMapping OpenResetMapping()
    {
        RequireCapacity();
        return Own(new MutationResetMapping(Registration.ServiceRoot, Original, Target, credential.Key, checkpoints, files));
    }

    internal MutationResetOriginal.Observation ReadResetOriginal(MutationResetMapping mapping)
    {
        CheckOwner();
        using var snapshot = new MutationResetOriginal(Registration, Original,
            mapping.RequireStagedBinding(), credential.Key, checkpoints, files);
        return snapshot.Read();
    }

    internal MutationResetFiles.Observation InspectReplacementFiles(MutationResetMapping mapping)
    {
        CheckOwner();
        using var snapshot = new MutationResetOriginal(Registration, Original,
            mapping.RequireStagedBinding(), credential.Key, checkpoints, files);
        return mapping.InspectReplacementFiles(snapshot.RequireRetainedLimits());
    }

    internal sealed record ResetPreparation(string Phase, MutationResetMapping.Observation Mapping,
        IReadOnlyList<Guid> ExecutionFencedRequests, IReadOnlyList<Guid>? AbandonedRequests = null,
        IReadOnlyList<Guid>? ExecutionFencedConsents = null, IReadOnlyList<string>? AccountedTargets = null,
        MutationResetOriginal.Observation? OriginalRecovery = null,
        MutationResetFiles.Observation? ReplacementFiles = null);

    // Explicit internal reset phase, never called by normal open, inspection,
    // admission or autonomous recovery. The finite management command invokes
    // this phase only; it does not activate a replacement identity.
    // A failed/lost result reopens the SAME mapping and request fences; it is
    // not permission to mint a different replacement or remove old evidence.
    internal ResetPreparation PrepareReset(Guid reset, CancellationToken stop)
        => ResetRequests(reset, stop, abandon: false);

    // Request execution only. No original bytes are disposed and no replacement
    // identity is activated. Related locations are held for coherent accounting
    // and receive no reset effects. Issued signed consents remain retained and are
    // not revoked by retirement of their exact local request execution.
    internal ResetPreparation AbandonResetRequests(Guid reset, CancellationToken stop)
        => ResetRequests(reset, stop, abandon: true);

    private ResetPreparation ResetRequests(Guid reset, CancellationToken stop, bool abandon)
    {
        CheckOwner();
        Errors.Require(relatedParent is null, "RESET_OWNER_REQUIRED", 4,
            "A related accounting view cannot reset another destination.");
        if (reset == Guid.Empty) throw new ArgumentException("Reset identity is required.");
        Errors.Require(OriginalManifestPresent, "RESET_ACTIVATION_RECONCILIATION_REQUIRED", 4,
            "Observed replacement files permit original diagnostics only; do not restart original reset phases.");
        Errors.Require(!resetPhaseStarted, "RESET_REOPEN_REQUIRED", 4,
            "One reset preparation phase per owned lifetime; reconcile failures by reopening exact evidence.");
        resetPhaseStarted = true;
        var inventory = MutationRecoveryInspection.RequireResetPreparation(this, stop, abandon);
        var requests = inventory.Requests;
        stop.ThrowIfCancellationRequested();
        var mapping = OpenResetMapping();
        var staged = mapping.Stage(reset);
        if (inventory.Consents.Count != 0)
        {
            var consents = OpenConsents();
            foreach (var request in inventory.Consents)
            {
                stop.ThrowIfCancellationRequested();
                var fence = consents.FenceForReset(request, mapping);
                Errors.Require(fence.Confirmed && fence.Reset == reset &&
                    fence.Replacement == staged.Replacement, "CONSENT_RESET_UNRESOLVED", 4,
                    "Consent retirement must preserve the original confirmed reset mapping.");
            }
        }
        var fenced = new List<Guid>(requests.Count);
        foreach (var request in requests)
        {
            stop.ThrowIfCancellationRequested();
            var fence = journal.FenceForReset(request, mapping);
            Errors.Require(fence.Confirmed && fence.Reset == reset &&
                fence.Replacement == staged.Replacement, "REQUEST_RESET_FENCE_UNRESOLVED", 4,
                "Reset preparation must retain its original confirmed replacement and request fence.");
            fenced.Add(request);
        }
        if (abandon)
        {
            foreach (var request in requests)
            {
                stop.ThrowIfCancellationRequested();
                _ = journal.AbandonForReset(request, mapping);
            }
            // Preserve the original configuration before a later activation may
            // change the active instance. This exact snapshot is independently
            // witnessed; failure retains abandonment and the same reset identity.
            using var snapshot = new MutationResetOriginal(Registration, Original,
                mapping.RequireStagedBinding(), credential.Key, checkpoints, files);
            var retained = snapshot.Retain(Limits, stop);
            var replacementFiles = mapping.MaterializeReplacementFiles(snapshot.RequireRetainedLimits(), stop);
            // Exact previously confirmed receipts survive; the remainder will
            // not execute. This is not all-events-published success or a claim
            // that no signed copy could exist outside the accounted location.
            return new("RESET_REQUEST_EXECUTION_ABANDONED", staged, fenced.AsReadOnly(),
                requests, inventory.Consents, inventory.AccountedTargets, retained, replacementFiles);
        }
        // A phase receipt only: published/canceled outcomes remain untouched.
        // F, signed history and consent evidence all remain. Abandonment,
        // replacement activation and replay are separate phases.
        return new("RESET_REQUEST_EXECUTION_FENCED", staged, fenced.AsReadOnly(),
            AccountedTargets: inventory.AccountedTargets);
    }

    // Explicit offline activation, separate from P/A and from request retirement.
    // Machine/root/store ownership stays held through evidence, installation,
    // route confirmation and resource release. A retry uses the SAME reset.
    internal MutationResetActivation.Observation ActivateReset(Guid reset, CancellationToken stop)
    {
        CheckOwner();
        Errors.Require(relatedParent is null && !resetPhaseStarted, "RESET_OWNER_REQUIRED", 4,
            "Activation requires a fresh original offline owner.");
        resetPhaseStarted = true;
        var mapping = OpenResetMapping();
        var staged = mapping.RequireStagedBinding();
        Errors.Require(staged.Reset == reset, "RESET_TARGET_MISMATCH", 4, "Activation names another original reset.");
        using var snapshot = new MutationResetOriginal(Registration, Original, staged, credential.Key, checkpoints, files);
        _ = snapshot.RequireRetainedLimits();
        using var activation = new MutationResetActivation(Registration, Original, mapping, snapshot, credential.Key, checkpoints, files);
        var prior = activation.Read();
        if (prior?.Witness.Committed?.Version == 1)
        {
            Errors.Require(prior.Witness.Pending is null, "RESET_ACTIVATION_UNRESOLVED", 4, "Confirmed activation has an unexplained transition.");
            // Historical completion only. In particular, do not overwrite a
            // subsequently returned original copy or reset its later requests.
            return new("REPLACEMENT_GENERATION_PREVIOUSLY_CONFIRMED", reset, prior.Replacement.InstanceId,
                Binary.Hex(System.Security.Cryptography.SHA256.HashData(prior.Packet)));
        }
        var inventory = MutationRecoveryInspection.RequireResetPreparation(this, stop, forAbandonment: true);
        foreach (var request in inventory.Requests)
        {
            var fence = journal.ReadResetFence(request);
            Errors.Require(fence is { Confirmed: true } && fence.Reset == reset &&
                fence.MappingDigest == staged.PacketDigest && fence.Replacement == staged.Replacement &&
                journal.ReadResetAbandonment(request)?.Confirmed == true,
                "RESET_ABANDONMENT_REQUIRED", 4, "Every unfinished original request requires its exact confirmed disposition.");
        }
        if (inventory.Consents.Count != 0)
        {
            var consents = OpenConsents();
            foreach (var request in inventory.Consents)
            {
                var fence = consents.ReadResetFence(request);
                Errors.Require(fence is { Confirmed: true } && fence.Reset == reset &&
                    fence.MappingDigest == staged.PacketDigest && fence.Replacement == staged.Replacement,
                    "RESET_ABANDONMENT_REQUIRED", 4, "Every original consent requires its exact confirmed execution fence.");
            }
        }
        var prepared = activation.Retain(inventory.History, stop);
        activation.BeginInstallation(prepared);
        prepared = activation.Read()!;
        MutationResetInstallation.InitializeRecovery(prepared, inventory.History, files, stop);
        MutationResetInstallation.InstallActiveFiles(Registration, prepared, snapshot.CopyRetainedConfiguration(), files, stop);
        stop.ThrowIfCancellationRequested();
        return activation.ConfirmInstallation(prepared, inventory.History);
    }

    private T Own<T>(T resource) where T : IDisposable
    {
        try
        {
            RequireCapacity();
            resources.Add(resource);
            return resource;
        }
        catch (Exception acquisition)
        {
            try { resource.Dispose(); }
            catch (Exception cleanup) { throw new AggregateException(
                "Recovery resource tracking and release failed.", acquisition, cleanup); }
            throw;
        }
    }

    private void RequireCapacity()
    {
        CheckOwner();
        Errors.Require(resources.Count < MaxResources, "RESOURCE_LIMIT", 5,
            "Recovery resource ownership exceeded its bounded lifetime.");
    }

    private void CheckOwner()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Use recovery ownership on its acquiring thread.");
        ObjectDisposedException.ThrowIf(disposed, this);
        relatedParent?.CheckOwner();
    }

    public void Dispose()
    {
        if (relatedParent is not null)
            throw new InvalidOperationException("Related recovery views are released only by their owning group.");
        DisposeCore();
    }

    private void DisposeCore()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Release recovery ownership on its acquiring thread.");
        if (disposed) return;
        disposed = true;
        List<Exception>? failures = null;
        // Stores erase their credential copies before releasing the original
        // credential and leases. The machine lease is always released last.
        for (int i = resources.Count - 1; i >= 0; i--)
        {
            try { resources[i].Dispose(); }
            catch (Exception e) { (failures ??= new()).Add(e); }
        }
        resources.Clear();
        if (failures is not null)
            throw new AggregateException("Recovery resources did not fully release.", failures);
    }
}
