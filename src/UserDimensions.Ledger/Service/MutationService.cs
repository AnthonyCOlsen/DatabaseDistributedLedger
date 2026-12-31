using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationPublishedEvent(Guid Request, int Position, Guid Block, string Hash,
    string RetainedStatus, byte[] Bytes)
{
    [System.Text.Json.Serialization.JsonIgnore]
    internal int? DiagnosticRequired { get; init; }
}
internal sealed record MutationRecoveryObservation(Guid? Request, string Code, bool Progressed);
internal sealed record MutationDiscoveredRequest(Guid Request, Guid Business, string FrozenContentHash);
// A correlated refusal, not a read-generation grant or a publication observation.
// Step 3 must supply qualified finite-cut/progress and invalidation ownership
// before any future consumer can admit a relational view.
internal sealed record MutationReadBarrierObservation(Guid Correlation, string Code, bool ProjectionFileMissing);
internal sealed record MutationEventObservation(int Position, Guid Block, string? Hash,
    bool RecordedDurable, string RetainedStatus, MutationEventProjection? Projection = null);
internal sealed record MutationRequestObservation(Guid Request, bool PreparedObserved, bool HeadObserved,
    bool PublicationComplete, string Code, IReadOnlyList<MutationEventObservation> Events, string FrozenContentHash)
{
    public bool PreparationConfirmed { get; init; }
    public bool AcceptanceConfirmed { get; init; }
    public bool CancellationObserved { get; init; }
    public bool CancellationConfirmed { get; init; }
    public bool ExecutionFenced { get; init; }
    public bool ExecutionFenceConfirmed { get; init; }
    public bool ExecutionAbandoned { get; init; }
    public bool AbandonmentConfirmed { get; init; }
}

// This is the owned managed core, not a public transport or a native COMMIT adapter.
// The host must establish local-only transport and intact service-state freshness
// before activation. It must never expose these internal administration operations
// as an application permission. Only confirmed active event bytes may leave the
// guarded event egress method. Separately checkpointed management consent is not
// an event publication, SQL acceptance or COMMIT result.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationService : IDisposable
{
    // Bound once by the registered context. This only reads its current passive slot.
    internal Func<BlockActivity?>? BlockSource { private get; set; }
    private const int MaxRequests = MutationJournal.MaxRequestSlots;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly LedgerInstance ledger;
    private readonly MutationDatabaseTarget databaseTarget;
    private readonly ProjectionReconstruction reconstruction;
    internal ProjectionChange? TrackProjectionSample() => reconstruction.TrackSample();
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    internal void BindCustodyTest(ReplayTestHold hook) => ledger.CustodyObserver = hook;
#endif
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    internal void BindWalTest(ReplayTestHold hook, Guid location)
        => reconstruction.WalTest = (hook, location);
#endif
    private readonly ProjectionReadLeases projectionReads;
#if UDDL_WAL_PILOT
    private ProjectionStagingWriter.PilotWriter? pilotWriter;
#endif
    private readonly IdentityLease serviceLease;
    private readonly MutationCredential credential;
    private readonly MutationJournal journal;
    private readonly DurableFiles serviceFiles;
    private readonly MutationCheckpoints checkpoints;
    private readonly MutationHistory history;
    private readonly MutationRetainedGenerations retainedGenerations;
    private readonly MutationRegistrations registrations;
    private readonly string serviceRoot;
    private readonly string checkpointRoot;
    private readonly string requestRoot;
    private readonly CancellationTokenSource stopStatCleanup = new();
    private readonly Task statCleanup;
    private readonly ProjectionStatManager projectionStat;
    private readonly Dictionary<(Guid Request, int Position), string> currentPublicationReceipts = new();
    private bool entered, disposed, historyUncertain;
    private volatile bool registrationUncertain;
    private Guid? recoveryCursor;
    internal bool ProjectionFileMissing { get; private set; }

    private MutationService(LedgerInstance ledger, IdentityLease serviceLease, MutationCredential credential,
        string serviceRoot, string checkpointRoot, DurableFiles files, MutationDatabaseTarget databaseTarget,
        MutationRetainedGenerations retainedGenerations)
    {
#if !UDDL_WAL_TARGET_READER && !UDDL_WAL_PILOT
        // A portable legacy binary copied to Linux must never publish a closed-image append.
        Errors.Require(!OperatingSystem.IsLinux(), "PROJECTOR_NOT_INSTALLED", 4,
            "The registered Linux WAL package is required.");
#endif
        this.databaseTarget = databaseTarget;
#if UDDL_WAL_PILOT
        if (PilotTrace.Restart) ProjectionStagingWriter.PilotWriter.RequireStopped(databaseTarget, serviceRoot);
        else ProjectionStagingWriter.PilotWriter.RequireFresh(databaseTarget, serviceRoot);
#endif
        reconstruction = new(databaseTarget);
#if UDDL_WAL_TARGET_READER
        sqlEngine = new RegisteredSqlEngine(databaseTarget, serviceRoot, files, reconstruction);
        projectionAdvisory = new() { Notify = reconstruction.Push.WakeWorkers };
#endif
        projectionReads = new(reconstruction);
        this.retainedGenerations = retainedGenerations;
        serviceFiles = files;
        this.ledger = ledger;
        this.serviceLease = serviceLease;
        this.credential = credential;
        this.serviceRoot = serviceRoot;
        this.checkpointRoot = checkpointRoot;
        requestRoot = Path.Combine(serviceRoot, "requests");
        checkpoints = new(checkpointRoot, ledger.Manifest, credential.Key, files);
        try { journal = new(requestRoot, ledger.Manifest, credential.Key, files, checkpoints); }
        catch { checkpoints.Dispose(); throw; }
        try { registrations = new(Path.Combine(serviceRoot, "registrations"), ledger.Manifest, () => credential.Key.ToArray(), files, checkpoints); }
        catch { try { journal.Dispose(); } finally { checkpoints.Dispose(); } throw; }
        try { history = new(Path.Combine(serviceRoot, "history"), ledger.Manifest, credential.Key, files, checkpoints); }
        catch { try { journal.Dispose(); } finally { checkpoints.Dispose(); } throw; }
        try { registrations.RegisterDatabase(databaseTarget, requestRoot); }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException) { registrationUncertain = true; }
        catch { try { history.Dispose(); } finally { try { journal.Dispose(); } finally { checkpoints.Dispose(); } } throw; }
        ledger.BindMutationConfirmationEvidence(HasConfirmationCustody);
        try { history.Reconcile(ledger.EvaluateRetained()); }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException) { historyUncertain = true; }
        catch { try { history.Dispose(); } finally { try { journal.Dispose(); } finally { checkpoints.Dispose(); } } throw; }
        projectionStat = new(databaseTarget, serviceFiles, serviceRoot);
        journal.ConfirmedUnsignedTerminals = intent => ObsoletePositions(intent);
        statCleanup = Task.Run(() => projectionStat.RunCleanup(() => !registrationUncertain, stopStatCleanup.Token));
    }

    internal static MutationService Open(string instanceRoot, string serviceRoot, string checkpointRoot, DurableFiles? files = null,
        MutationDatabaseTarget? expectedTarget = null, MutationIdentityOwnership? identityOwnership = null,
        bool firstSetupAuthorized = false, MutationDatabaseRegistration? registration = null, string? projector = null)
    {
        ArgumentNullException.ThrowIfNull(expectedTarget);
        serviceRoot = Paths.Absolute(serviceRoot);
        checkpointRoot = Paths.Absolute(checkpointRoot);
        files ??= new();
        LedgerInstance? ledger = null;
        IdentityLease? lease = null;
        MutationCredential? credential = null;
        MutationRetainedGenerations? retained = null;
        try
        {
            registration ??= new(expectedTarget, serviceRoot, checkpointRoot, firstSetupAuthorized);
            var resolved = MutationResetRoutes.Select(registration);
            Errors.Require(MutationCallBinding.SameTarget(resolved.Target, expectedTarget) &&
                resolved.ServiceRoot.Equals(serviceRoot, Paths.Comparison) &&
                resolved.CheckpointRoot.Equals(checkpointRoot, Paths.Comparison),
                "CONTEXT_CHANGED", 4, "Context opening must retain the resolved exact generation.");
            // Acquisition, every operation, and release stay on this thread. The
            // instance is never lent to callers that could import/reclassify outside
            // the same short operation boundary.
            ledger = identityOwnership is null ? LedgerInstance.OpenOwned(instanceRoot, files) :
                LedgerInstance.OpenManaged(instanceRoot, files, identityOwnership);
            ValidateOriginalTarget(ledger, expectedTarget);
            _ = MutationLocation.ProjectionMissing(expectedTarget.DatabasePath);
            lease = new IdentityLease("mutation-service:" + Paths.LeaseName(serviceRoot));
            if (firstSetupAuthorized)
                MutationServiceStorage.ProvisionOnValidatedCall(ledger, expectedTarget, serviceRoot, checkpointRoot, files, projector);
#if UDDL_WAL_TARGET_READER
            if (OperatingSystem.IsLinux() && projector is not null)
            {
                using var installed = ProjectionNativeImage.OpenInstalled(serviceRoot);
                Errors.Require(installed.ModuleHash == projector, "PROJECTION_ENGINE_MISMATCH", 4,
                    "Automatic projector does not match the installed package.");
            }
#endif
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, expectedTarget);
            credential = MutationCredential.Open(serviceRoot, ledger.Manifest);
            retained = new(resolved, files);
            return new(ledger, lease, credential, serviceRoot, checkpointRoot, files, expectedTarget, retained);
        }
        catch
        {
            try { retained?.Dispose(); }
            finally { try { credential?.Dispose(); }
                finally { try { lease?.Dispose(); } finally { ledger?.Dispose(); } } }
            throw;
        }
    }

    private static void ValidateOriginalTarget(LedgerInstance ledger, MutationDatabaseTarget target)
    {
        var original = ledger.Manifest;
        // Recheck on every owned operation: an in-memory key must not keep a
        // location active after its persistent original identity disappears.
        try
        {
            var manifestPath = Path.Combine(ledger.Root, "instance.identity.json");
            var keyPath = Path.Combine(ledger.Root, "signing-key.v1.json");
            Paths.Safe(manifestPath); Paths.Safe(keyPath);
            var current = InstanceManifest.Decode(Paths.ReadBounded(manifestPath, 4096, "IDENTITY_MISMATCH"));
            using var currentKey = SigningIdentity.Decode(Paths.ReadBounded(keyPath, 4096, "IDENTITY_MISMATCH"));
            Errors.Require(current == original && currentKey.InstanceId == original.InstanceId &&
                Binary.Hex(currentKey.PublicKey) == original.PublicKey, "IDENTITY_MISMATCH", 4, "Original location identity changed.");
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            throw new LedgerException("LOCATION_IDENTITY_UNAVAILABLE", 4,
                "Original location identity is missing, unusable or changed; a later valid call must revalidate it before ordinary activity.");
        }
        Errors.Require(ledger.Root.Equals(target.InstanceRoot, Paths.Comparison) &&
            original.InstanceId == target.InstanceId && original.PublicKey == target.Signer &&
            original.Binding is not null && original.Binding.LedgerId == target.LedgerId && original.Binding.GenesisHash == target.GenesisHash,
            "SERVICE_BINDING_MISMATCH", 4, "Live context differs from the registered original identity and genesis.");
    }

    internal void ValidateTarget(MutationDatabaseTarget target)
    {
        Enter();
        try
        {
            ValidateOriginalTarget(ledger, target);
            bool missing = MutationLocation.ProjectionMissing(target.DatabasePath);
            if (missing && !ProjectionFileMissing)
                System.Diagnostics.Trace.TraceWarning("UDDL projection missing at {0}; authenticated Step 3 rebuild is required, not yet performed.", target.DatabasePath);
            ProjectionFileMissing = missing;
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
        }
        finally { entered = false; }
    }
    // Per-call proof permits same-request reconciliation, not a replacement request.
    internal MutationRequestObservation Resume(MutationAuthenticatedCall call, FrozenIntent intent)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Resume, intent.Request, intent);
            var canceled = ObserveCancellation(intent.Request, intent);
            if (canceled is not null)
                return canceled.CancellationConfirmed ? canceled : CompleteCancellationCore(intent.Request);
            var permission = DatabaseBinding();
            intent = FrozenIntent.Restore(intent.ManifestCopy(), intent.PayloadCopy(), ledger.Manifest);
            if (journal.CanCompleteEmptyCancellation(intent, permission))
                return CancelUnpreparedCore(intent, permission);
            if (journal.HasRecoverablePreparation(intent, permission)) RecoverReservedPreparation(intent, permission);
            var stored = journal.Read(intent.Request);
            SamePermission(stored.Registration, permission);
            // A request key alone cannot authorize progress for different frozen
            // content. Compare before any acceptance/signature/publication action.
            Errors.Require(stored.Intent.ManifestCopy().AsSpan().SequenceEqual(intent.ManifestCopy()) &&
                stored.Intent.PayloadCopy().AsSpan().SequenceEqual(intent.PayloadCopy()),
                "REQUEST_CONFLICT", 4, "Resume differs from the original exact frozen request.");
        }
        finally { entered = false; }
        return Advance(intent.Request);
    }

    private void RecoverReservedPreparation(FrozenIntent intent, MutationRegistration permission)
    {
        RequireWritableFacts();
        var canceled = new Dictionary<Guid, MutationCancellationRead>();
        var requests = InventoryRequests(canceled, intent.Request);
        const string inventoryError="Preparation recovery exceeds the bounded ownership inventory.";
        Errors.Within((long)requests.Count+canceled.Count+1,MaxRequests,null,"COUNT",inventoryError);
        Errors.Within(requests.Values.Sum(x=>(long)x.EncodedSize)+intent.EncodedSize,
            Math.Min(8*1024*1024,ledger.Limits.MaxInflightImportBytes/16),null,"BYTES",inventoryError);
        var ids = Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId).ToHashSet();
        Errors.Require(!canceled.Values.Any(c => c.Blocks.Any(ids.Contains)), "REQUEST_CONFLICT", 4,
            "A retired event identity cannot be claimed by preparation recovery.");
        Errors.Require(!canceled.Values.Any(c => !c.Confirmed && c.Registration.Application == permission.Application && c.Business == intent.Business),
            "REQUEST_CONFLICT", 4, "An unresolved cancellation still owns this business operation.");
        foreach (var prior in requests.Values)
        {
            Errors.Require(prior.Registration.Application != permission.Application || prior.Business != intent.Business,
                "REQUEST_CONFLICT", 4, "Another original request already owns this business operation.");
            for (int i = 0; i < prior.Count; i++)
                Errors.Require(!ids.Contains(prior.BlockAt(i)), "REQUEST_CONFLICT", 4,
                    "Another request already owns an intended event identity.");
        }
        for (int i = 0; i < intent.Count; i++)
        {
            var e = intent.EventAt(i);
            // The authenticated reservation already binds these exact bytes.
            // Recovery cannot introduce a new management event or change SQL F.
            _ = MutationPublicationValidation.Validate(ledger.Manifest, e.BlockId, e.Body, intent.Count == 1);
            sharedHistory?.RequireNoOtherOriginal(this, e.BlockId);
            Errors.Require(history.ReadCandidate(e.BlockId, ledger.Limits) is null &&
                ledger.ObserveMutationOriginal(e.BlockId, e.Body) is null,
                "PUBLICATION_UNCERTAIN", 6, "Signed or retained evidence excludes reconstruction of unmaterialized preparation.");
        }
        history.ReserveCapacity(checked(1 + intent.Count + OutstandingPublications(requests)));
        retainedGenerations.RequireDestination(databaseTarget, intent.Request, intent.Business,
                Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId));
            sharedOwnership?.RequireOriginalDestination(this, intent);
        ChangingRequestOwnership();
        journal.RecoverPreparation(intent, permission);
    }

    // Recovery without client F is restricted to already retained, authenticated
    // service custody. Never creates a request/intent from a bare identifier.
    internal MutationRequestObservation ResumeRetained(MutationAuthenticatedCall call, Guid request)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Resume, request);
            var canceled = ObserveCancellation(request);
            if (canceled is not null)
                return canceled.CancellationConfirmed ? canceled : CompleteCancellationCore(request);
            var stored = journal.Read(request);
            SamePermission(stored.Registration, DatabaseBinding());
            // Read verifies the original authenticated intent and its independent
            // checkpoint. Advance must still confirm A before any new signature.
        }
        finally { entered = false; }
        return Advance(request);
    }

    private void Enter()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Service operations and disposal require the acquiring thread.");
        ObjectDisposedException.ThrowIf(disposed, this);
        if (entered) throw new InvalidOperationException("Reentrant mutation service operation.");
        entered = true;
    }
    private void RequireWritableFacts()
    {
        Errors.Require(!registrationUncertain && !historyUncertain, "RECOVERY_REQUIRED", 4,
            "A shared registration or history operation has an unresolved result; preserve requests and diagnose the same instance.");
        ValidateOriginalTarget(ledger, databaseTarget);
        MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
        var snapshot = ledger.EvaluateRetained();
        history.Verify(snapshot);
        retainedGenerations.VerifyKnownHistory(snapshot);
        _ = retainedGenerations.CaptureClaims();
        ledger.RequireSettledMutationArtifacts();
        history.VerifySharedCandidates(snapshot, ledger.Limits);
    }

    private void RequireHistoryBinding()
    {
        // Producer permission uncertainty cannot prevent an otherwise independent
        // authenticated revocation/import from being processed promptly.
        Errors.Require(!historyUncertain, "RECOVERY_REQUIRED", 4, "Shared history needs reconciliation.");
        MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
    }

    private void RequireHistoryFacts()
    {
        RequireHistoryBinding();
        history.Verify(ledger.EvaluateRetained());
    }

    private MutationRegistration DatabaseBinding()
    {
        Errors.Require(!registrationUncertain, "REGISTRATION_RECOVERY_REQUIRED", 4,
            "Database binding has an unresolved update; proof cannot clear its durable fence.");
        return registrations.AuthenticateDatabase(databaseTarget);
    }

    private void RequireCall(MutationAuthenticatedCall call, MutationCallOperation operation, Guid request,
        FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null, MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null)
    {
        ArgumentNullException.ThrowIfNull(call);
        Errors.Require(call.Binding.Matches(MutationCallBinding.Create(databaseTarget, operation, request, intent, position, consent, historyInput, configuration, replayId, projectionGeneration)),
            "DATABASE_PROOF_MISMATCH", 4, "Verified call does not match this original context and exact operation.");
        ValidateOriginalTarget(ledger, databaseTarget);
        MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
    }

    internal MutationRegistration DescribeBinding(MutationAuthenticatedCall call, Guid request)
    {
        Enter();
        try { RequireCall(call, MutationCallOperation.Identity, request); return DatabaseBinding(); }
        finally { entered = false; }
    }

    internal MutationReadBarrierObservation ReadBarrier(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ReadBarrier, correlation);
            _ = DatabaseBinding();
            // File existence, a map generation, authenticated block history, and
            // COMMIT success do not establish a qualified consistent projection.
            // No Step 3 producer is installed. Do not open the relational file,
            // replay it, mint readiness, or delay any accepted work here.
            bool missing = MutationLocation.ProjectionMissing(databaseTarget.DatabasePath);
            ProjectionFileMissing = missing;
            return new(correlation, missing ? "PROJECTION_REPLAY_REQUIRED" : "PROJECTION_NOT_INSTALLED", missing);
        }
        finally { entered = false; }
    }

    // Bounded metadata discovery for the freshly proven original database.
    // Retained intent presence is not A, publication, current authority or a
    // matching client transaction. Callers must recover the selected same request.
    internal IReadOnlyList<MutationDiscoveredRequest> Discover(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Discover, correlation);
            var permission = DatabaseBinding();
            var result = new List<MutationDiscoveredRequest>();
            var canceled = new Dictionary<Guid, MutationCancellationRead>();
            foreach (var pair in InventoryRequests(canceled).OrderBy(x => x.Key))
            {
                SamePermission(pair.Value.Registration, permission);
                result.Add(new(pair.Key, pair.Value.Business, pair.Value.FrozenContentHash));
            }
            foreach (var pair in canceled.OrderBy(x => x.Key))
            {
                SamePermission(pair.Value.Registration, permission);
                result.Add(new(pair.Key, pair.Value.Business, pair.Value.FrozenContentHash));
            }
            return result.AsReadOnly();
        }
        finally { entered = false; }
    }

    // A request fence must still belong to its exact independently confirmed
    // reset operation. Fresh authentication or restored local files cannot
    // replace that mapping. This is request-specific, never an identity blacklist.
    private MutationResetFenceRead? ReadOriginalResetFence(Guid request)
    {
        var fence = journal.ReadResetFence(request);
        if (fence is null) return null;
        using var mapping = new MutationResetMapping(serviceRoot, ledger.Manifest, databaseTarget,
            credential.Key, checkpoints, serviceFiles);
        var original = mapping.RequireStagedBinding();
        Errors.Require(fence.Reset == original.Reset && fence.Replacement == original.Replacement &&
            fence.MappingDigest == original.PacketDigest, "RESET_MAPPING_CONFLICT", 4,
            "Request retirement differs from its original independently confirmed reset mapping.");
        return fence;
    }

    private static void SamePermission(MutationRegistration stored, MutationRegistration current)
        => Errors.Require(stored == current, "REGISTRATION_CHANGED", 4,
            "Original request identity/epoch differs; reauthentication cannot replace custody or clear a fence.");

    // Owned recovery route, not a producer grant. Other queued service operations
    // cannot observe the candidate before exact witness confirmation completes.
    private void ReconcileRegistrationsCore()
    {
        try
        {
            ValidateOriginalTarget(ledger, databaseTarget);
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            registrations.Reconcile();
            _ = registrations.AuthenticateDatabase(databaseTarget);
            registrationUncertain = false;
        }
        catch { WithdrawReaders(); registrationUncertain = true; throw; }
    }

    internal void ReconcileRegistrations()
    {
        Enter();
        try { ReconcileRegistrationsCore(); }
        finally { entered = false; }
    }

    // A bounded owner turn can finish existing exact registration evidence.
    // This never calls RegisterDatabase/Set or creates a replacement grant.
    // Independent authority ingestion remains on its separately reserved path.
    internal MutationRecoveryObservation? AdvanceRegistrationRecovery()
    {
        Enter();
        try
        {
            if (!registrationUncertain) return null;
            try
            {
                return RecoveryWork.Run("REGISTRATION",null,()=>{
                    ReconcileRegistrationsCore();
                    return new(null, "REGISTRATION_EVIDENCE_RECONCILED", true);
                });
            }
            catch (LedgerException e) { return new(null, e.Code, false); }
            catch (IOException) { return new(null, "REGISTRATION_RECOVERY_IO_ERROR", false); }
            catch (UnauthorizedAccessException) { return new(null, "REGISTRATION_RECOVERY_ACCESS_DENIED", false); }
        }
        finally { entered = false; }
    }

    private Dictionary<Guid, MutationIntentRead> InventoryRequests(Dictionary<Guid, MutationCancellationRead>? canceled = null,
        Guid? incompleteRequestSlot = null)
    {
        MutationServiceStorage.ValidatePrivateRoot(requestRoot);
        var requests = new Dictionary<Guid, MutationIntentRead>();
        long retainedBytes = 0;
        int slots = 0;
        var canceledIds = new HashSet<Guid>();
        canceled ??= new();
        long bound = Math.Min(8 * 1024 * 1024, ledger.Limits.MaxInflightImportBytes / 16);
        foreach (var path in Directory.EnumerateFileSystemEntries(requestRoot))
        {
            var name = Path.GetFileName(path);
            Errors.Within(++slots,MaxRequests,null,"COUNT",
                "Request/disposition allocation inventory exceeds its bound.");
            if (incompleteRequestSlot is { } pending && journal.IsPendingAllocation(path, pending)) continue;
            if (!Directory.Exists(path) ||
                !Guid.TryParseExact(name, "N", out var id) || id == Guid.Empty || name != id.ToString("N"))
                throw new LedgerException("REQUEST_RECOVERY_REQUIRED", 4,
                    "Request capacity or unexplained allocation artifacts require diagnosis before dependent work.");
            // Only exact P/C reconciliation supplies this ID, after the journal
            // verified its pending digest and bounded, nonconflicting private slot.
            if (id == incompleteRequestSlot) continue;
            var disposition = journal.ReadCancellation(id);
            if (disposition is not null)
            {
                canceledIds.Add(id);
                canceled.Add(id, disposition);
                continue;
            }
            var entry = journal.ReadIntent(id);
            retainedBytes = checked(retainedBytes + entry.EncodedSize);
            Errors.Within(retainedBytes,bound,null,"BYTES", "Request index exceeds its bounded working set; preserve intents.");
            requests.Add(id, entry);
        }
        foreach (var id in checkpoints.Identities(MutationCheckpointKind.Request))
        {
            if (requests.ContainsKey(id) || canceledIds.Contains(id)) continue;
            var witness = checkpoints.Read(MutationCheckpointKind.Request, id);
            Errors.Require(witness.Committed is null && witness.Pending is { Version: 0 },
                "CHECKPOINT_ROLLBACK", 4, "An independently committed request is missing from local storage.");
            Errors.Require(id == incompleteRequestSlot, "REQUEST_RECOVERY_REQUIRED", 4,
                "An unmaterialized reservation has unresolved business/GUID ownership; reconcile its original frozen request first.");
        }
        foreach (var id in journal.InspectResetFenceRequests(ledger.Limits, CancellationToken.None))
        {
            Errors.Require(requests.ContainsKey(id), "REQUEST_RESET_FENCE_UNRESOLVED", 4,
                "Execution-retired request lost its original payload/ownership; do not admit dependent work.");
            Errors.Require(ReadOriginalResetFence(id) is not null, "REQUEST_RESET_FENCE_UNRESOLVED", 4,
                "Inventoried execution retirement no longer has its exact evidence.");
        }
        var blockOwners = new Dictionary<Guid, Guid>();
        foreach (var pair in canceled)
            foreach (var block in pair.Value.Blocks)
                if (!blockOwners.TryAdd(block, pair.Key))
                    throw new LedgerException("REQUEST_CONFLICT", 4, "Canceled event identity is claimed by multiple requests.");
        foreach (var pair in requests)
            for (int i = 0; i < pair.Value.Count; i++)
                if (!blockOwners.TryAdd(pair.Value.BlockAt(i), pair.Key))
                    throw new LedgerException("REQUEST_CONFLICT", 4, "A block identity is claimed by multiple requests.");
        return requests;
    }

    private int OutstandingPublications(Dictionary<Guid, MutationIntentRead> requests)
    {
        var retained = ledger.EvaluateRetained().Blocks.ToDictionary(x => x.Block.Id, x => x.Block);
        int outstanding = 0;
        foreach (var request in requests.Values)
        {
            // One exact payload at a time. Metadata never substitutes for the
            // original body comparison or establishes publication/custody.
            var intent = journal.ReadFrozenIntent(request.Request);
            Errors.Require(MutationCallBinding.ContentDigest(intent) == request.FrozenContentHash,
                "REQUEST_CONFLICT", 4, "Original intent changed during the owned inventory observation.");
            // A confirmed execution disposition ends this request's future
            // signing obligation, not its GUID/business ownership or retained
            // publication evidence. Pending fencing/abandonment releases nothing.
            bool abandoned = journal.ReadResetAbandonment(request.Request)?.Confirmed == true;
            if (abandoned)
            {
                var terminal = ObserveCore(journal.Read(request.Request));
                Errors.Require(terminal.AbandonmentConfirmed && terminal.ExecutionFenceConfirmed,
                    "RESET_ABANDONMENT_UNRESOLVED", 4,
                    "Capacity release requires exact confirmed disposition and preserved publication evidence.");
            }
            for (int i = 0; i < intent.Count; i++)
            {
                var e = intent.EventAt(i);
                if (!retained.TryGetValue(e.BlockId, out var original))
                {
                    if (!abandoned) outstanding = checked(outstanding + 1);
                    continue;
                }
                Errors.Require(Binary.Hex(original.Signer) == ledger.PublicKey &&
                    original.Compression == (e.Compress ? 1 : 0) && original.EventBytes.AsSpan().SequenceEqual(e.Body),
                    "REQUEST_CONFLICT", 4, "Retained history conflicts with a reserved request identity.");
                // This only budgets future history growth. It does not upgrade an
                // observed original into a durable publication/COMMIT receipt.
            }
        }
        return outstanding;
    }
    internal MutationRequestObservation Prepare(MutationAuthenticatedCall call, FrozenIntent intent)
        => PrepareCore(call, intent, management: false);

    internal MutationRequestObservation PreparePublication(MutationAuthenticatedCall call, FrozenIntent intent)
        => PrepareCore(call, intent, management: true);

    private MutationRequestObservation PrepareCore(MutationAuthenticatedCall call, FrozenIntent intent, bool management)
    {
        using var operation=EventOperation.Service("PUBLICATION_CALL");
        try
        {
            var result=PrepareOwned(call,intent,management);
            operation?.Finish(true);
            return result;
        }
        catch(Exception error)
        {
            operation?.Fail(error,error is LedgerException failure?failure.Code:
                error is EventLogFailure?"EVENT_LOG_PERSISTENCE_FAILED":"UNEXPECTED_EXCEPTION");
            throw;
        }
    }

    private MutationRequestObservation PrepareOwned(MutationAuthenticatedCall call, FrozenIntent intent, bool management)
    {
        Enter();
        try
        {
            RequireWritableFacts();
            RequireCall(call, management ? MutationCallOperation.PreparePublication : MutationCallOperation.Prepare, intent.Request, intent);
            Errors.Require(!management || intent.Count == 1, "BAD_EVENT", 2,
                "A management publication has exactly one original event.");
            // Validate before either new preparation or a same-request reply.
            // Ordinary SQL never gains authority-event admission from this route.
            for (int i = 0; i < intent.Count; i++)
            {
                var e = intent.EventAt(i);
                _ = MutationPublicationValidation.Validate(ledger.Manifest, e.BlockId, e.Body, management);
            }
            var permission = DatabaseBinding();
            intent = FrozenIntent.Restore(intent.ManifestCopy(), intent.PayloadCopy(), ledger.Manifest);
            var cancellation = ObserveCancellation(intent.Request, intent);
            Errors.Require(cancellation is null, "REQUEST_CANCELED", 4, "A canceled request cannot be submitted.");
            var canceled = new Dictionary<Guid, MutationCancellationRead>();
            var requests = InventoryRequests(canceled);
            retainedGenerations.RequireDestination(databaseTarget, intent.Request, intent.Business,
                Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId));
            sharedOwnership?.RequireOriginalDestination(this, intent);
            if (requests.TryGetValue(intent.Request, out var old))
            {
                SamePermission(old.Registration, permission);
                // Prepare verifies complete packet equality, not just a request key.
                ChangingRequestOwnership();
                var reconciliation=EventDiagnostics.Prepare("SERVICE_REQUEST_STATE",request:intent.Request);
                journal.Prepare(intent, permission);
                var original=ObserveCore(journal.Read(intent.Request));
                reconciliation?.Complete(EventDiagnostics.ObservationDetails("RECONCILED",original));
                EventDiagnostics.RequireHealthy();
                return original;
            }
            Errors.Within((long)requests.Count+canceled.Count+1,MaxRequests,null,"COUNT", "Request capacity exhausted; retained dispositions still own their slots.");
            history.ReserveCapacity(checked(1 + intent.Count + OutstandingPublications(requests)));
            long workingSet = requests.Values.Sum(x => (long)x.EncodedSize) + intent.EncodedSize;
            Errors.Within(workingSet,Math.Min(8 * 1024 * 1024, ledger.Limits.MaxInflightImportBytes / 16),
                null,"BYTES", "Candidate would exceed the bounded request ownership index; no preparation was attempted.");
            var business = intent.Business;
            var ids = Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId).ToHashSet();
            Errors.Require(!canceled.Values.Any(c => c.Blocks.Any(ids.Contains)), "REQUEST_CONFLICT", 4,
                "A retired event GUID cannot be reused for new work.");
            Errors.Require(!canceled.Values.Any(c => !c.Confirmed && c.Registration.Application == permission.Application && c.Business == intent.Business),
                "REQUEST_CONFLICT", 4, "Resolve the existing cancellation before replacing this business operation.");
            foreach (var prior in requests.Values)
            {
                Errors.Require(prior.Registration.Application != permission.Application ||
                    prior.Business != business, "REQUEST_CONFLICT", 4,
                    "This business operation already has a request; reconcile that request instead of replacing its key.");
                for (int i = 0; i < prior.Count; i++)
                    Errors.Require(!ids.Contains(prior.BlockAt(i)), "REQUEST_CONFLICT", 4,
                        "A frozen event identity is already owned by another request.");
            }
            ledger.RequireMutationAuthority();
            ledger.ObserveMutationOriginals(intent,
                (_, original) => Errors.Require(original is null, "REQUEST_CONFLICT", 4,
                    "A new request cannot claim existing signed history as its own publication."),
                block => sharedHistory?.RequireNoOtherOriginal(this, block));
            ChangingRequestOwnership();
            var preparation=EventDiagnostics.Current?.Prepare("SERVICE_REQUEST_STATE",request:intent.Request,
                recovery:ServiceLogRecovery.For("P",databaseTarget,intent));
            journal.Prepare(intent, permission);
            preparation?.Complete(EventDiagnostics.StateDetails("PREPARATION_CONFIRMED",required:intent.Count));
            EventDiagnostics.RequireHealthy();
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (!management && EventDiagnostics.Current?.Correlation.LocationId is Guid location)
                ledger.CustodyObserver?.Mark("PREPARED", databaseTarget, intent, location);
#endif
            return ObserveCore(journal.Read(intent.Request));
        }
        finally { entered = false; }
    }

    private MutationRequestObservation? ObserveCancellation(Guid request, FrozenIntent? intent = null)
    {
        var canceled = journal.ReadCancellation(request);
        if (canceled is null) return null;
        SamePermission(canceled.Registration, DatabaseBinding());
        Errors.Require(intent is null || canceled.FrozenContentHash == MutationCallBinding.ContentDigest(intent),
            "REQUEST_CONFLICT", 4, "Cancellation belongs to different frozen content.");
        var events = canceled.Blocks.Select((block, position) =>
            new MutationEventObservation(position, block, null, false, "not_published")).ToArray();
        return new(request, false, false, false,
            canceled.Confirmed ? "CANCELED_NOT_PUBLISHED" : "CANCELLATION_PENDING", events, canceled.FrozenContentHash) {
                CancellationObserved = true, CancellationConfirmed = canceled.Confirmed
            };
    }

    // Called only under the service owner. An existing C may finish its exact
    // checkpoint without client F; this cannot create C, turn P into C, or infer
    // zero from absent history. Shared ownership stays dirty through any error.
    private MutationRequestObservation CompleteCancellationCore(Guid request)
    {
        RequireWritableFacts();
        var cancellations = new Dictionary<Guid, MutationCancellationRead>();
        _ = InventoryRequests(cancellations);
        Errors.Require(cancellations.TryGetValue(request, out var canceled),
            "REQUEST_RECOVERY_REQUIRED", 4, "Retained cancellation evidence is unavailable.");
        SamePermission(canceled!.Registration, DatabaseBinding());
            retainedGenerations.RequireDestination(databaseTarget, canceled.Request, canceled.Business, canceled.Blocks);
            sharedOwnership?.RequireCancellationDestination(this, canceled);
        var retainedIds = ledger.EvaluateRetained().Blocks.Select(x => x.Block.Id).ToHashSet();
        foreach (var block in canceled.Blocks)
        {
            sharedHistory?.RequireNoOtherOriginal(this, block);
            Errors.Require(history.ReadCandidate(block, ledger.Limits) is null && !retainedIds.Contains(block),
                "PUBLICATION_UNCERTAIN", 6, "Signed or retained history conflicts with cancellation recovery.");
        }
        ChangingRequestOwnership();
        _ = journal.ConfirmCancellation(request);
        return ObserveCancellation(request)!;
    }

    internal MutationRequestObservation CancelUnprepared(MutationAuthenticatedCall call, FrozenIntent intent)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Cancel, intent.Request, intent);
            var permission = DatabaseBinding();
            intent = FrozenIntent.Restore(intent.ManifestCopy(), intent.PayloadCopy(), ledger.Manifest);
            return CancelUnpreparedCore(intent, permission);
        }
        finally { entered = false; }
    }

    // Also used by same-request Resume, but only after it independently matches
    // the already reserved C digest. Resume cannot choose a new cancellation.
    // Preserve the original full artifact/GUID accounting before terminal zero.
    private MutationRequestObservation CancelUnpreparedCore(FrozenIntent intent, MutationRegistration permission)
    {
        var canceled = new Dictionary<Guid, MutationCancellationRead>();
        Guid? empty = journal.CanCompleteEmptyCancellation(intent, permission) ? intent.Request : null;
        var requests = InventoryRequests(canceled, empty);
        if (requests.TryGetValue(intent.Request, out var prepared))
        {
            SamePermission(prepared.Registration, permission);
            Errors.Require(prepared.FrozenContentHash == MutationCallBinding.ContentDigest(intent),
                "REQUEST_CONFLICT", 4, "Cancellation cannot replace another frozen request.");
            // P already won. Return its actual custody/publication, without
            // cancellation, fresh signing or checkpoint promotion.
            return ObserveCore(journal.Read(intent.Request));
        }
        if (!canceled.ContainsKey(intent.Request))
        {
            RequireWritableFacts();
            Errors.Within((long)requests.Count+canceled.Count+1,MaxRequests,null,"COUNT",
                "Request/disposition capacity exhausted; preserve existing evidence.");
            var ids = Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId).ToHashSet();
            Errors.Require(!canceled.Values.Any(c => c.Blocks.Any(ids.Contains)), "REQUEST_CONFLICT", 4,
                "A different canceled request already owns an event GUID.");
            foreach (var prior in requests.Values)
                for (int i = 0; i < prior.Count; i++)
                    Errors.Require(!ids.Contains(prior.BlockAt(i)), "REQUEST_CONFLICT", 4,
                        "Cancellation cannot claim an event owned by another request.");
            // Complete local artifact/history accounting under the SAME
            // service owner precedes C. Missing/untrusted history throws;
            // absence of a reply or final file alone is never used as zero.
            for (int i = 0; i < intent.Count; i++)
            {
                var e = intent.EventAt(i);
                sharedHistory?.RequireNoOtherOriginal(this, e.BlockId);
                Errors.Require(history.ReadCandidate(e.BlockId, ledger.Limits) is null &&
                    ledger.ObserveMutationOriginal(e.BlockId, e.Body) is null,
                    "PUBLICATION_UNCERTAIN", 6, "Signed or durable evidence excludes pre-P cancellation.");
            }
        }
        else
        {
            var originalCancellation = canceled[intent.Request];
            SamePermission(originalCancellation.Registration, permission);
            Errors.Require(originalCancellation.FrozenContentHash == MutationCallBinding.ContentDigest(intent),
                "REQUEST_CONFLICT", 4, "Cancellation recovery differs from the original exact frozen request.");
            return originalCancellation.Confirmed ? ObserveCancellation(intent.Request, intent)! :
                CompleteCancellationCore(intent.Request);
        }
        retainedGenerations.RequireDestination(databaseTarget, intent.Request, intent.Business,
                Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId));
            sharedOwnership?.RequireOriginalDestination(this, intent);
        ChangingRequestOwnership();
        _ = journal.CancelUnprepared(intent, permission);
        return ObserveCancellation(intent.Request, intent)!;
    }

    internal MutationRequestObservation Lookup(MutationAuthenticatedCall call, Guid request, FrozenIntent? intent = null)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Lookup, request, intent);
            var canceled = ObserveCancellation(request, intent);
            if (canceled is not null) return canceled;
            var permission = DatabaseBinding();
            if (intent is not null)
            {
                string? reservation = journal.CanCompleteEmptyCancellation(intent, permission) ? "CANCELLATION_RESERVED" :
                    journal.HasRecoverablePreparation(intent, permission) ? "PREPARATION_RESERVED" : null;
                if (reservation is not null)
                {
                    // The initial witness identifies the exact pending action,
                    // not a completed P/C record, A, publication or terminal zero.
                    var events = Enumerable.Range(0, intent.Count).Select(i =>
                        new MutationEventObservation(i, intent.EventAt(i).BlockId, null, false, "unproven")).ToArray();
                    return new(request, false, false, false, reservation, events,
                        MutationCallBinding.ContentDigest(intent));
                }
            }
            var stored = journal.Read(request);
            SamePermission(stored.Registration, permission);
            Errors.Require(intent is null || MutationCallBinding.ContentDigest(stored.Intent) == MutationCallBinding.ContentDigest(intent),
                "REQUEST_CONFLICT", 4, "Lookup differs from the original exact frozen request.");
            return ObserveCore(stored);
        }
        finally { entered = false; }
    }

    // Owner-selected per-event egress: exact final bytes may be returned once this
    // event has independently confirmed publication evidence. Neither a candidate,
    // signature, observed file nor whole-request pending status grants that right.
    internal MutationPublishedEvent ReadPublishedEvent(MutationAuthenticatedCall call, Guid request, int position)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.ReadEvent, request, position: position);
            var permission = DatabaseBinding();
            var stored = journal.Read(request);
            SamePermission(stored.Registration, permission);
            Errors.Require(position >= 0 && position < stored.Intent.Count, "INVALID_ARGUMENT", 2, "Event position is out of range.");
            Errors.Require(!historyUncertain, "HISTORY_CHECKPOINT_UNKNOWN", 4, "Known history must be reconciled before releasing event bytes.");
            history.Verify(ledger.EvaluateRetained());
            var receipt = stored.RecordedPublications.Take(stored.ConfirmedPublicationCount).SingleOrDefault(x => x.Position == position);
            Errors.Require(receipt is not null, "PUBLICATION_UNPROVEN", 6,
                "This event has no confirmed publication receipt; no signed bytes are released.");
            var frozen = stored.Intent.EventAt(position);
            var original = ledger.ObserveMutationOriginal(frozen.BlockId, frozen.Body);
            Errors.Require(original is not null && original.Block.Hash == receipt!.Hash && original.Block.Compression == (frozen.Compress ? 1 : 0),
                "REQUEST_HISTORY_INCOMPLETE", 4, "Published event no longer matches exact retained evidence.");
            // E changes timing, not the existing no-archive-export rule. Report
            // archived publication through diagnostics without releasing its bytes.
            Errors.Require(original!.Status == "retained" && original.Authorization == "authorized", "BLOCK_ARCHIVED", 4,
                "Original publication is archived or unresolved; attempt egress cannot bypass classification rules.");
            return new(request, position, frozen.BlockId, original.Block.Hash, original.Status,
                ledger.ReadActiveMutationOriginal(frozen.BlockId, frozen.Body, receipt!.Hash))
                {DiagnosticRequired=stored.Intent.Count};
        }
        finally { entered = false; }
    }

    internal void ReconcileServiceLog(EventDiagnosticContext? context)
    {
#if UDDL_WAL_PILOT
        if (PilotTrace.Restart)
        {
            PilotCheckpoint.Require(context is not null && !reconstruction.Observe().Ready);
            _ = DatabaseBinding();
            using var engine = ProjectionNativeImage.OpenInstalled(serviceRoot);
            using var fence = ProjectionReadFence.AcquireWriter(databaseTarget,serviceFiles,requireExisting:true);
            ProjectionStagingWriter.PilotWriter.RequireStopped(databaseTarget,serviceRoot);
            var entry = new ProjectionReplayJournal(serviceRoot,databaseTarget,checkpoints,serviceFiles)
                .ReadLatestForOwner(reconcile:false);
            var receipts = new ProjectionInstallReceipt(serviceRoot,databaseTarget,checkpoints,serviceFiles,engine);
            PilotCheckpoint.Require(entry is { State:"pending", Automatic:false });
            var writer = context!.Writer;
            var pending = PilotCheckpoint.Bind(databaseTarget,context.Correlation.LocationId,entry,
                receipts.ReadRecovery(entry!.ReplayId),writer.Outstanding(databaseTarget));
            writer.ArmPilot(pending);
            PilotTrace.Phase($"retained record={pending.Ticket.Record:D} writer={pending.Ticket.Writer:D} checkpoint={pending.Evidence.Checkpoint:D}");
            return;
        }
#endif
        if(context is null)return;
        var outstanding = context.Writer.Outstanding(databaseTarget)
            .Where(ticket => ticket.Correlation.LocationId == context.Correlation.LocationId).ToArray();
        ReconcileCommittedCheckpointLog(context,outstanding);
        foreach (var group in outstanding.Where(t => t.Recovery is ReplayLogRecovery).GroupBy(t => t.Correlation.ReplayId!.Value))
        {
            ProjectionReplayEntry? replay;
            try
            {
                _ = DatabaseBinding();
                replay = new ProjectionReplayJournal(serviceRoot,databaseTarget,checkpoints,serviceFiles)
                    .Observe(group.Key).Selected;
            }
            catch (Exception error) when (error is LedgerException or IOException or UnauthorizedAccessException)
            {
                continue;
            }
            foreach (var ticket in group)
                if (((ReplayLogRecovery)ticket.Recovery!).VerifiedDetail(group.Key,replay) is {} details)
                    context.Writer.Establish(ticket,details,context.Root);
        }
        foreach(var group in outstanding.Where(t => t.Recovery is ServiceLogRecovery).GroupBy(t=>t.Correlation.RequestId!.Value))
        {
            MutationRequestObservation observation;
            try
            {
                var stored=journal.Read(group.Key);
                SamePermission(stored.Registration,DatabaseBinding());
                observation=ObserveCore(stored);
            }
            catch(Exception error) when(error is LedgerException or IOException or UnauthorizedAccessException)
            {
                // Missing or conflicting independent evidence leaves this request fenced.
                continue;
            }
            foreach (var ticket in group)
            {
                if (ticket.Correlation.RequestId != observation.Request) continue;
                var proof = (ServiceLogRecovery)ticket.Recovery!;
                if (proof.VerifiedDetail(observation) is { } details)
                    context.Writer.Establish(ticket, details, context.Root);
                else if (proof.ConfirmsUnsigned(observation))
                    context.Writer.ResolveConfirmedUnsigned(ticket, observation, context.Root);
            }
        }
    }

    private void ReconcileCommittedCheckpointLog(EventDiagnosticContext context, EventLogCustody.Ticket[] outstanding)
    {
        var checkpointsToVerify=outstanding.Where(t=>t.Recovery is CheckpointLogRecovery).ToArray();
        if (checkpointsToVerify.Length == 0) return;
        ProjectionInstallEvidence? confirmed;
        ProjectionStagingWriter.VerifiedProgress? verified;
        try
        {
            _ = DatabaseBinding();
            // Inspect existing evidence only. Binding a pending replacement
            // neither installs its stage nor opens SQL admission.
            using var engine=ProjectionNativeImage.OpenInstalled(serviceRoot);
            using var fence=ProjectionReadFence.AcquireWriter(databaseTarget,serviceFiles,requireExisting:true);
            var receipts=new ProjectionInstallReceipt(serviceRoot,databaseTarget,checkpoints,serviceFiles,engine);
#if UDDL_WAL_TARGET_READER
            if (outstanding.Length == 1 && !sqlEngine.HasWriter && !reconstruction.Observe().Ready &&
                checkpointsToVerify[0].Correlation.ReplayId is null &&
                checkpointsToVerify[0].Recovery is CheckpointLogRecovery proof &&
                receipts.ReadRecovery(proof.InstallReplay) is { PendingWitness:true, CandidatePresent:true } append &&
                append.Evidence.WalCommit)
            {
                _ = receipts.WalPredecessor(append.Evidence);
                var completed = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles)
                    .ReadLatestForOwner(reconcile:false);
                context.Writer.BindReplacement(PilotCheckpoint.BindOrdinary(databaseTarget,
                    context.Correlation.LocationId, completed, append, outstanding));
                return;
            }
            // A reserved replacement cannot be confirmed from a closed predecessor.
            // Retain its original ticket for the authenticated projector only.
#if UDDL_WIN_REGISTERED_WAL
            if (OperatingSystem.IsWindows() &&
#else
            if (OperatingSystem.IsLinux() &&
#endif
                outstanding.Length == 1 && !sqlEngine.HasWriter &&
                !reconstruction.Observe().Ready && checkpointsToVerify[0].Correlation.ReplayId is Guid id &&
                receipts.ReadRecovery(id) is { PendingWitness:true, CandidatePresent:true } pending)
            {
                var entry = new ProjectionReplayJournal(serviceRoot, databaseTarget, checkpoints, serviceFiles)
                    .ReadLatestForOwner(reconcile:false);
                context.Writer.BindReplacement(PilotCheckpoint.Bind(databaseTarget,
                    context.Correlation.LocationId, entry, pending, outstanding));
                return;
            }
#endif
            confirmed=receipts.ReadConfirmedEvidence();
            if (!checkpointsToVerify.Any(t=>((CheckpointLogRecovery)t.Recovery!).Matches(confirmed))) return;
#if UDDL_WAL_TARGET_READER
            // A closed-file verifier must never open/close an inode used by
            // this process's writer. Unconfirmed debt remains closed.
            if (sqlEngine.HasWriter) return;
#endif
            verified=receipts.VerifyCommitted();
        }
        catch(Exception error) when(error is not EventLogFailure &&
            error is LedgerException or IOException or UnauthorizedAccessException)
        {
            // Missing/replaced images, an active reader, or conflicting witnesses
            // cannot establish the original obligation. Preserve the debt.
            return;
        }
        foreach(var ticket in checkpointsToVerify)
            if(((CheckpointLogRecovery)ticket.Recovery!).VerifiedDetail(confirmed,verified) is {} details)
                context.Writer.Establish(ticket,details,context.Root);
    }

    private MutationRequestObservation ObserveCore(MutationJournalRead stored)
    {
        var resetFence = ReadOriginalResetFence(stored.Intent.Request);
        var abandonment = journal.ReadResetAbandonment(stored.Intent.Request);
        Errors.Require(!historyUncertain, "HISTORY_CHECKPOINT_UNKNOWN", 4, "Known history must be reconciled before publication facts are returned.");
        var retained = new LedgerInstance.RetainedObservation(ledger);
        history.Verify(retained.EvaluateLocal());
        var events = new List<MutationEventObservation>();
        var obsolete = ReadObsoleteEvidence(stored.Intent).ToDictionary(item => item.Position);
        var projection = ObserveRequestProjection(out bool refreshOriginals);
        int remainingOmissions = MutationEventProjection.DetailLimit;
        var confirmed = new MutationTerminalProgress(stored.Intent,
            stored.RecordedPublications.Take(stored.ConfirmedPublicationCount),
            obsolete.Values.Select(item => (item.Position, item.Block)));
        bool complete = stored.AcceptanceConfirmed && stored.Ahead is null && confirmed.AllPublished;
        bool archived = false;
        // Receipt order need not match event order. Store one-based journal ordinals
        // (zero is absent). Defer duplicate failures until Visit reaches that event.
        var ordinals = new int[stored.Intent.Count];
        for (int n = 0; n < stored.RecordedPublications.Count; n++)
        {
            int position = stored.RecordedPublications[n].Position;
            if ((uint)position < (uint)ordinals.Length)
                ordinals[position] = ordinals[position] == 0 ? n + 1 : -1;
        }
        retained.Visit(stored.Intent, (i, original) =>
        {
            var e = stored.Intent.EventAt(i);
            int ordinal = ordinals[i];
            var receipt = ordinal switch
            {
                0 => null,
                -1 => stored.RecordedPublications.SingleOrDefault(x => x.Position == i),
                _ => stored.RecordedPublications[ordinal - 1]
            };
            bool unsigned = obsolete.TryGetValue(i, out var obsoleteEvidence);
            Errors.Require(!unsigned || (original is null && receipt is null && stored.Ahead?.Position != i &&
                history.ReadCandidate(e.BlockId, ledger.Limits) is null),
                "PUBLICATION_UNCERTAIN", 6, "Unsigned disposition conflicts with evidence of original publication.");
            Errors.Require(original is null || original.Block.Compression == (e.Compress ? 1 : 0),
                "REQUEST_CONFLICT", 4, "Retained original differs from the frozen representation option.");
            bool matching = receipt is not null && original is not null && receipt.Hash == original.Block.Hash;
            bool proven = matching && ordinal <= stored.ConfirmedPublicationCount;
            if (receipt is not null && !matching)
                throw new LedgerException("REQUEST_HISTORY_INCOMPLETE", 4, "Recorded publication differs from authenticated retained history.");
            complete &= proven;
            archived |= original is not null && original.Status != "retained";
            var disposition = e.Body[0] < 0x20 ? MutationEventProjection.Observe(e.BlockId,
                original?.Block.Hash, original?.Status, projection, obsoleteEvidence, ref remainingOmissions) : null;
            events.Add(new(i, e.BlockId, original?.Block.Hash, proven,
                unsigned ? "obsolete_not_published" : original?.Status ?? "unproven", disposition));
        }, refreshOriginals);
        return new(stored.Intent.Request, true, stored.HeadPresent, complete,
            complete ? (archived ? "ORIGINAL_ARCHIVED" : "PUBLICATION_COMPLETE") :
            abandonment is not null ? (abandonment.Confirmed ? "REQUEST_RESET_ABANDONED" : "REQUEST_RESET_ABANDONMENT_UNCONFIRMED") :
            resetFence is not null ? (resetFence.Confirmed ? "REQUEST_RESET_FENCED" : "REQUEST_RESET_FENCE_UNCONFIRMED") :
            stored.Ahead is not null ? "PUBLICATION_CHECKPOINT_UNKNOWN" :
            stored.AcceptanceConfirmed && confirmed.AllTerminal ? "OBSOLETE_NOT_PUBLISHED" :
            stored.HeadPresent ? "ACCEPTANCE_OBSERVED" : "PREPARED_OBSERVED", events.AsReadOnly(),
            MutationCallBinding.ContentDigest(stored.Intent)) {
                PreparationConfirmed = stored.PreparationConfirmed,
                AcceptanceConfirmed = stored.AcceptanceConfirmed,
                ExecutionFenced = resetFence is not null,
                ExecutionFenceConfirmed = resetFence?.Confirmed == true,
                ExecutionAbandoned = abandonment is not null,
                AbandonmentConfirmed = abandonment?.Confirmed == true
            };
    }

    // One event per call: release operation ownership between events so the host
    // can process revocation/ingestion promptly. No transaction-lifetime lock and
    // no automatic SQL retry. The host must not equate this result with SQLite DONE.
    internal MutationRequestObservation Advance(Guid request)
    {
        using var diagnosticContext=EventDiagnostics.Enter(EventDiagnostics.Current is {} existing ?
            existing with {Correlation=existing.Correlation with {RequestId=request}}:null);
        using var operation=EventOperation.Service("PUBLICATION_CALL");
        try { var result=AdvanceCore(request);operation?.Finish(true);return result; }
        catch(Exception e){operation?.Fail(e,e is LedgerException le?le.Code:e is EventLogFailure?"EVENT_LOG_PERSISTENCE_FAILED":"UNEXPECTED_EXCEPTION");throw;}
    }
    private MutationRequestObservation AdvanceCore(Guid request)
    {
        Enter();
        try
        {
            var cancellations = new Dictionary<Guid, MutationCancellationRead>();
            var requests = InventoryRequests(cancellations);
            if (cancellations.TryGetValue(request, out var canceled))
                return canceled.Confirmed ? ObserveCancellation(request)! : CompleteCancellationCore(request);
            if (!requests.ContainsKey(request))
                throw new LedgerException("REQUEST_UNKNOWN", 4, "Missing request evidence does not prove zero publication.");
            var originalIntent = journal.ReadFrozenIntent(request);
            retainedGenerations.RequireDestination(databaseTarget, originalIntent.Request, originalIntent.Business,
                Enumerable.Range(0, originalIntent.Count).Select(i => originalIntent.EventAt(i).BlockId));
            sharedOwnership?.RequireOriginalDestination(this, originalIntent);
            if (ReadOriginalResetFence(request) is not null)
            {
                // Reconciliation of a fenced original is observation only. Do not
                // promote A, complete a temporary, sign or turn retirement into
                // cancellation. Preserve the published subset and original error.
                ValidateOriginalTarget(ledger, databaseTarget);
                MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
                var fenced = journal.Read(request);
                SamePermission(fenced.Registration, DatabaseBinding());
                return ObserveCore(fenced);
            }
            _ = ObsoletePositions(originalIntent, reconcile: true);
            if (TryCompleteCandidate(request) is { } recovered) return recovered;
            RequireWritableFacts();
            var stored = journal.Read(request);
            var permission = DatabaseBinding();
            SamePermission(stored.Registration, permission);
            var observed = ObserveCore(stored);
            if (observed.PublicationComplete || observed.Code == "OBSOLETE_NOT_PUBLISHED") return observed;
            journal.ReconcilePublicationProgress(request, receipts => ledger.VerifyPublicationOriginals(stored.Intent, receipts));
            var acceptanceObservation=EventDiagnostics.Current?.Prepare("SERVICE_REQUEST_STATE",request:request,
                recovery:ServiceLogRecovery.For("A",databaseTarget,stored.Intent));
            var acceptance = journal.ConfirmAcceptance(request);
            acceptanceObservation?.Complete(EventDiagnostics.StateDetails(
                stored.AcceptanceConfirmed?"RECONCILED":"ACCEPTANCE_CONFIRMED",required:stored.Intent.Count));
            EventDiagnostics.RequireHealthy();
            stored = journal.Read(request);
            observed = ObserveCore(stored);
            if (observed.PublicationComplete) return observed;
            var obsolete = ObsoletePositions(stored.Intent);
            var progress = new MutationTerminalProgress(stored.Intent, stored.RecordedPublications, obsolete);
            int position = progress.NextPosition();
            Errors.Require(position >= 0, "PUBLICATION_UNCERTAIN", 6,
                "All positions are recorded, but their original publication is not fully confirmed.");
            var e = stored.Intent.EventAt(position);
            EventDiagnosticObligation? publicationObservation = null;
            bool publicationMayHaveOccurred=false;
            try
            {
            string hash;
            bool retainedPublication = currentPublicationReceipts.ContainsKey((request,position));
            if (currentPublicationReceipts.TryGetValue((request, position), out var currentHash))
            {
                var original = ledger.ObserveMutationOriginal(e.BlockId, e.Body);
                Errors.Require(original?.Block.Hash == currentHash, "REQUEST_HISTORY_INCOMPLETE", 4,
                    "Current publication receipt no longer matches retained original bytes.");
                publicationObservation = PublicationEventLog.PrepareDurable(databaseTarget, stored.Intent, position);
                hash = currentHash;
                publicationMayHaveOccurred=true;
            }
            else
            {
                Errors.Require(stored.Ahead is null && observed.Events[position].Hash is null,
                    "PUBLICATION_UNCERTAIN", 6, "An original or unconfirmed checkpoint needs exact durability reconciliation; it will not be re-signed.");
                var storedCandidate = history.ReadCandidate(e.BlockId, ledger.Limits);
                Errors.Require(storedCandidate is null, "SIGNED_ORIGINAL_REQUIRES_RECOVERY", 4,
                    "An exact signed candidate is retained privately. Complete that original under recovery; do not create another signature.");
                if (EvaluateObsolete(stored.Intent, position, obsolete.Any(item => item.Position < position), out _) is { } disposition)
                {
                    ObsoleteJournal().Confirm(stored.Intent, position, disposition);
                    return ObserveCore(stored);
                }
                string? prerequisite = null;
                var confirmed = new MutationTerminalProgress(stored.Intent,
                    stored.RecordedPublications.Take(stored.ConfirmedPublicationCount), obsolete);
                if (confirmed.PriorPublished(position) is { } previous)
                {
                    var prior = observed.Events[previous.Position];
                    Errors.Require(prior.RecordedDurable && prior.RetainedStatus == "retained", "DEPENDENCY_UNRESOLVED", 4,
                        "Original ordered prerequisite is not established for fresh signing.");
                    prerequisite = prior.Hash;
                }
                // An established unsigned disposition owes no publication record.
                // Reserve immediately before entering the operation that can publish.
                publicationObservation = PublicationEventLog.PrepareDurable(databaseTarget, stored.Intent, position);
                bool publicationStarted = false;
                BlockActivity.Validation? validation = null;
                SignedBlock published;
                bool duplicate;
                try
                {
                    published = ledger.PublishMutationEvent(databaseTarget, acceptance, position, e.BlockId, e.Body, prerequisite,
                        (prospective, candidate, digest) => {
                            validation = BlockSource?.Invoke()?.Validated(candidate.Id, digest);
                            ChangingSharedHistory(candidate);
                            history.StagePublication(prospective, candidate, request, position, ledger.Limits);
                        }, out publicationStarted, out duplicate, e.Compress).Block;
                    hash = published.Hash;
                }
                catch
                {
                    publicationMayHaveOccurred=publicationStarted;
                    if (publicationStarted) { WithdrawReaders(); historyUncertain = true; }
                    throw;
                }
                publicationMayHaveOccurred=true;
                try { history.Complete(ledger.EvaluateRetained()); }
                catch { WithdrawReaders(); historyUncertain = true; throw; }
                // This receipt is created only after the real publication call has
                // returned. A lost process/failed allocation cannot invent it.
                currentPublicationReceipts.Add((request, position), hash);
                // Fresh local publication only. The retained-receipt, import and
                // reconciliation paths do not enter here. No log, ACK or SQL credit.
                BlockSource?.Invoke()?.Published(validation, published, hash, duplicate);
            }
            PublicationEventLog.Durable(request,e.BlockId,position,stored.Intent.Count,retainedPublication,publicationObservation);
            journal.RecordPublication(acceptance, position, hash);
            currentPublicationReceipts.Remove((request, position));
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (EventDiagnostics.Current?.Correlation.LocationId is Guid location)
                ledger.CustodyObserver?.Mark("PARTIAL", databaseTarget, stored.Intent, location);
#endif
            return ObserveCore(journal.Read(request));
            }
            catch
            {
                if(!publicationMayHaveOccurred && EventDiagnostics.Current?.Failure is null)
                    try{publicationObservation?.ResolveNotOccurred();}catch(EventLogFailure){}
                throw;
            }
        }
        finally { entered = false; }
    }

    // Read-only validation for a deterministic interrupted active-block
    // confirmation. A signed block or matching head alone cannot establish this.
    private bool HasConfirmationCustody(SignedBlock block)
    {
        var candidate = history.ReadCandidate(block.Id, ledger.Limits);
        if (candidate is null || !candidate.Block.Raw.AsSpan().SequenceEqual(block.Raw)) return false;
        if (candidate.Request == Guid.Empty)
            return candidate.Position == -1 && history.HasImportedConfirmationCustody(block);
        if (ReadOriginalResetFence(candidate.Request) is not null) return false;
        var stored = journal.Read(candidate.Request);
        if (!stored.HeadPresent || candidate.Position < 0 || candidate.Position >= stored.Intent.Count ||
            stored.Ahead is not null || stored.RecordedPublications.Any(x => x.Position == candidate.Position)) return false;
        SamePermission(stored.Registration, DatabaseBinding());
        var frozen = stored.Intent.EventAt(candidate.Position);
        return frozen.BlockId == block.Id && block.Compression == (frozen.Compress ? 1 : 0) && Binary.Hex(block.Signer) == ledger.PublicKey &&
            frozen.Body.AsSpan().SequenceEqual(block.EventBytes);
    }

    private MutationRequestObservation? TryCompleteCandidate(Guid request)
    {
        journal.RequireExecutionAllowed(request);
        ValidateOriginalTarget(ledger, databaseTarget);
        // Runs under the same Enter/owner boundary as Advance. A checkpoint whose
        // exact final set is already present may be reconciled without signing.
        MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
        if (historyUncertain)
        {
            try { ChangingSharedHistory(); history.Reconcile(ledger.EvaluateRetained()); historyUncertain = false; }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException) { }
        }
        var stored = journal.Read(request);
        SamePermission(stored.Registration,
            DatabaseBinding());
        var obsolete = ObsoletePositions(stored.Intent);
        var progress = new MutationTerminalProgress(stored.Intent, stored.RecordedPublications, obsolete);
        int position = progress.NextPosition();
        if (position < 0 || currentPublicationReceipts.ContainsKey((request, position))) return null;
        var frozen = stored.Intent.EventAt(position);
        var candidate = history.ReadCandidate(frozen.BlockId, ledger.Limits);
        if (candidate is null) return null;
        Errors.Require(candidate.Request == request && candidate.Position == position &&
            candidate.Block.EventBytes.AsSpan().SequenceEqual(frozen.Body), "REQUEST_CONFLICT", 4,
            "Private signed original belongs to a different request, position or frozen body.");
        // An already authenticated receipt owns recovery of its head; do not
        // run a second namespace confirmation over that publication.
        if (stored.Ahead is not null) return null;
        Errors.Require(stored.Ahead is null, "PUBLICATION_UNCERTAIN", 6,
            "An asserted receipt without its original requires receipt/history reconciliation.");
        string? prerequisite = null;
        if (position > 0)
        {
            var confirmed = new MutationTerminalProgress(stored.Intent,
                stored.RecordedPublications.Take(stored.ConfirmedPublicationCount), obsolete);
            prerequisite = confirmed.PriorPublished(position)?.Hash;
        }
        MutationJournal.Acceptance? acceptance = null;
        bool historyTransitionStarted = false;
        bool historyTransitionCompleted = false;
        var publicationObservation=PublicationEventLog.PrepareDurable(databaseTarget, stored.Intent, position);
        try
        {
            var result = ledger.CompleteMutationCandidate(databaseTarget, candidate.Block.Raw, position, frozen.BlockId, frozen.Body, prerequisite,
                (prospective, original) => {
                    // Reject missing known hashes or a conflicting pending witness
                    // before publication. Acceptance must be confirmed before the
                    // original's final namespace transition, even though no signing occurs.
                    historyTransitionStarted = true;
                    ChangingSharedHistory();
                    history.StagePublication(prospective, original, request, position, ledger.Limits);
                    var acceptedObservation=EventDiagnostics.Current?.Prepare("SERVICE_REQUEST_STATE",request:request,
                        recovery:ServiceLogRecovery.For("A",databaseTarget,stored.Intent));
                    acceptance = journal.ConfirmAcceptance(request);
                    acceptedObservation?.Complete(EventDiagnostics.StateDetails(
                        stored.AcceptanceConfirmed?"RECONCILED":"ACCEPTANCE_CONFIRMED",required:stored.Intent.Count));
                    EventDiagnostics.RequireHealthy();
                    return acceptance;
                }, frozen.Compress);
            history.Complete(ledger.EvaluateRetained());
            historyTransitionCompleted = true;
            historyUncertain = false;
            currentPublicationReceipts[(request, position)] = result.Block.Hash;
            PublicationEventLog.Durable(request,frozen.BlockId,position,stored.Intent.Count,retained:true,obligation:publicationObservation);
            journal.RecordPublication(acceptance ?? throw new InvalidOperationException("Original completion lacks confirmed acceptance."),
                position, result.Block.Hash);
            currentPublicationReceipts.Remove((request, position));
            return ObserveCore(journal.Read(request));
        }
        catch
        {
            if (historyTransitionStarted && !historyTransitionCompleted) historyUncertain = true;
            if(!historyTransitionStarted && EventDiagnostics.Current?.Failure is null)
                try{publicationObservation?.ResolveNotOccurred();}catch(EventLogFailure){}
            throw;
        }
    }
    // One bounded attempt per scheduler turn. Client session lifetime does not
    // own accepted recovery; permission and all shared facts are checked again by
    // Advance. A blocked request does not prevent trying another independent
    // request, but a shared-history gate still blocks every dependent signature.
    internal MutationRecoveryObservation? AdvanceNextPending(Func<FrozenIntent, bool> takeResume)
    {
        Guid? selected = null;
        var priorCursor = recoveryCursor;
        FrozenIntent? pending = null;
        bool compact = false, compactAbandoned = false;
        Enter();
        try
        {
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            Errors.Require(!registrationUncertain, "REGISTRATION_RECOVERY_REQUIRED", 4, "Registration evidence requires recovery.");
            var cancellations = new Dictionary<Guid, MutationCancellationRead>();
            var ids = InventoryRequests(cancellations).Keys.Concat(cancellations.Keys).Order().ToArray();
            if (ids.Length == 0) return new(null, "IDLE", false);
            int start = recoveryCursor is { } cursor ? Array.FindIndex(ids, id => id.CompareTo(cursor) > 0) : 0;
            if (start < 0) start = 0;
            for (int offset = 0; offset < ids.Length; offset++)
            {
                var id = ids[(start + offset) % ids.Length];
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                if (ledger.CustodyObserver?.Paused(databaseTarget, id) == true) continue;
#endif
                recoveryCursor = id;
                if (cancellations.TryGetValue(id, out var canceled))
                {
                    if (canceled.Confirmed) continue;
                    selected = id;
                    break;
                }
                MutationJournalRead stored;
                try
                {
                    bool abandoned = journal.ReadResetAbandonment(id)?.Confirmed == true;
                    stored = journal.Read(id);
                    if (abandoned)
                    {
                        if (stored.PayloadRetired) continue;
                        compact = compactAbandoned = true;
                        selected = id;
                        break; // Housekeeping only; never Advance an abandoned request.
                    }
                }
                catch (LedgerException e) { return new(id, e.Code, false); }
                catch (IOException) { return new(id, "REQUEST_RECOVERY_REQUIRED", false); }
                if (stored.Ahead is null && stored.ConfirmedPublicationCount == stored.Intent.Count)
                {
                    if (stored.CompletionRetired && stored.PayloadRetired) continue;
                    compact = true;
                }
                else if (stored.Ahead is null && stored.AcceptanceConfirmed)
                {
                    try
                    {
                        var progress = new MutationTerminalProgress(stored.Intent,
                            stored.RecordedPublications.Take(stored.ConfirmedPublicationCount), ObsoletePositions(stored.Intent));
                        if (progress.AllTerminal) continue;
                    }
                    catch (LedgerException e) when (e.Code == "PROJECTION_RECOVERY_REQUIRED")
                    {
                        // Let the original request advance through exact witness reconciliation.
                    }
                }
                if (!compact) pending = stored.Intent;
                selected = id;
                recoveryCursor = id;
                break;
            }
        }
        finally { entered = false; }
        if (selected is null) return new(null, "IDLE", false);
        // Only an actual request advance can yield. No recovery event has
        // started. Re-select from fresh state next turn, without skipping this
        // position or sharing an advancement with the ordinary call.
        if (pending is not null && takeResume(pending))
        {
            recoveryCursor = priorCursor;
            return null;
        }
        try
        {
            return RecoveryWork.Run(compact?"REQUEST_COMPACTION":"REQUEST_ADVANCE",selected.Value,()=>{
                if (compact) return CompactTerminalRequest(selected.Value, compactAbandoned);
                var result = Advance(selected.Value);
                EventDiagnostics.Observation("RECONCILED",result);
                return new(selected, result.Code, !result.ExecutionFenced);
            });
        }
        catch (LedgerException e) { return new(selected, e.Code, false); }
        catch (IOException) { return new(selected, "IO_ERROR", false); }
        catch (UnauthorizedAccessException) { return new(selected, "ACCESS_DENIED", false); }
    }
    private MutationRecoveryObservation CompactTerminalRequest(Guid request, bool abandoned)
    {
        Enter();
        try
        {
            RequireWritableFacts();
            var stored = journal.Read(request);
            SamePermission(stored.Registration, DatabaseBinding());
            var observed = ObserveCore(stored);
            Errors.Require(abandoned ? observed.AbandonmentConfirmed && observed.ExecutionFenceConfirmed :
                observed.PublicationComplete, "REQUEST_NOT_COMPLETE", 4,
                "Retirement requires exact confirmed terminal execution and preserved publication evidence.");
            Action<MutationRecordedPublication> verifyOriginal = receipt => {
                var frozen = stored.Intent.EventAt(receipt.Position);
                var original = ledger.ObserveMutationOriginal(frozen.BlockId, frozen.Body);
                Errors.Require(receipt.Block == frozen.BlockId && original?.Block.Hash == receipt.Hash,
                    "REQUEST_HISTORY_INCOMPLETE", 4, "Terminal evidence differs from its retained signed original.");
            };
            bool changed = abandoned ? journal.CompactAbandoned(request, verifyOriginal) :
                journal.CompactCompleted(request, verifyOriginal);
            return new(request, abandoned ? "ABANDONED_PAYLOAD_PACKED" : "PUBLICATION_JOURNAL_COMPACTED", changed);
        }
        finally { entered = false; }
    }

    internal void ImportKnownHistory(byte[] raw)
        => _ = ImportKnownHistory(raw, out _);

    // A successful return follows the destination history/namespace procedure.
    // Duplicate describes an exact retained original observed BEFORE this call;
    // neither value establishes SQL request custody or substitutes for P/A.
    internal BlockDisposition ImportKnownHistory(byte[] raw, out bool duplicate)
    {
        duplicate = false;
        Enter();
        try
        {
            ValidateOriginalTarget(ledger, databaseTarget);
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            raw = raw.ToArray();
            var incoming = BlockCodec.Parse(raw, ledger.Limits);
            Errors.Require(raw.LongLength + 96 <= ledger.Limits.MaxInflightImportBytes / 8 && raw.Length <= MutationLimits.MaxSignedCandidateBytes,
                "RESOURCE_LIMIT", 5, "Exact candidate and authenticated recovery envelope exceed the bounded recovery reader.");
            var before = ledger.EvaluateRetained();
            duplicate = before.Blocks.Any(b => b.Block.Hash == incoming.Hash &&
                b.Block.Raw.AsSpan().SequenceEqual(raw));
            if (ObserveRequestOwnedImport(incoming, before) is { } ownedOriginal)
                return ownedOriginal;
            if (TryRecoverImportedHistory(incoming))
                return ledger.EvaluateRetained().Blocks.Single(b => b.Block.Hash == incoming.Hash);
            RequireHistoryFacts();
            var prospective = ledger.ValidateMutationImport(raw);
            if (incoming.Event?.Kind == 0x21)
            {
                // Use the reserved authority-processing capacity even when an
                // unrelated SQL request is damaged. Such damage still blocks signing.
                history.ReserveCapacity(1, prospective);
            }
            else
            {
                var obligations = OutstandingPublications(InventoryRequests());
                history.ReserveCapacity(checked(obligations + 2), prospective);
            }
            bool changing = false;
            BlockDisposition result;
            try
            {
                if (incoming.IsGenesis)
                {
                    // A managed context already pins and validates its genesis.
                    // Keep the existing genesis path: non-genesis confirmation
                    // recovery must not introduce a new genesis namespace format.
                    changing = true;
                    ChangingSharedHistory();
                    history.StagePublication(prospective, incoming, Guid.Empty, -1, ledger.Limits);
                    result = ledger.Import(raw, out _);
                }
                else
                {
                    result = ledger.CompleteMutationImport(raw, (next, original) => {
                        changing = true;
                        ChangingSharedHistory();
                        // Even a duplicate needs exact authenticated candidate
                        // custody before namespace confirmation can be interrupted.
                        // This never replaces a request-owned P/A candidate.
                        history.StagePublication(next, original, Guid.Empty, -1, ledger.Limits,
                            retainUnchangedCandidate: true);
                    });
                }
                history.Complete(ledger.EvaluateRetained());
                return result;
            }
            catch { if (changing) historyUncertain = true; throw; }
        }
        finally { entered = false; }
    }

    public void Dispose()
    {
        if (Environment.CurrentManagedThreadId != ownerThread || entered)
            throw new InvalidOperationException("Dispose the idle service on its acquiring thread.");
        if (disposed) return;
        reconstruction.Withdraw();
        disposed = true;
        stopStatCleanup.Cancel();
        currentPublicationReceipts.Clear();
        try
        {
            try
            {
#if UDDL_WAL_PILOT
                pilotWriter?.Dispose();
#elif UDDL_WAL_TARGET_READER
                sqlEngine.Dispose();
#endif
                statCleanup.GetAwaiter().GetResult();
            }
            finally
            {
                stopStatCleanup.Dispose();
                try { journal.Dispose(); } finally { try { history.Dispose(); } finally { checkpoints.Dispose(); } }
            }
        }
        finally
        {
            try { retainedGenerations.Dispose(); }
            finally { try { credential.Dispose(); }
                finally { try { serviceLease.Dispose(); } finally { ledger.Dispose(); } } }
        }
    }
}
