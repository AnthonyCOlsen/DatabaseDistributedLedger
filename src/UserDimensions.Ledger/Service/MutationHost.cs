using System.Collections.Concurrent;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Immutable route anchors from protected configuration or proof-validated admission.
// Confirmed reset generations select a current owner without replacing those anchors.
// Trusted recovery roots never come from a client's claimed path. Registration
// grants no mutation/master permission; these types are internal to the service.
internal sealed record MutationDatabaseTarget(string DatabasePath, string InstanceRoot,
    Guid InstanceId, string Signer, string LedgerId, string GenesisHash);
internal sealed record MutationDatabaseRegistration(MutationDatabaseTarget Target,
    string ServiceRoot, string CheckpointRoot, bool AllowFirstSetup = false)
{
    // Service-private resolved state only, never serialized in registry/IPC.
    // The original immutable catalog row remains the anchor for every generation.
    internal MutationDatabaseRegistration? RecoveryAnchor { get; init; }
    internal IReadOnlyList<MutationDatabaseRegistration>? RecoveryGenerations { get; init; }
}
internal sealed record MutationRoutedObservation(MutationDatabaseTarget Target, MutationRequestObservation Request);
internal sealed record MutationRoutedEvent(MutationDatabaseTarget Target, MutationPublishedEvent Event);
internal sealed record MutationRoutedDiscovery(MutationDatabaseTarget Target, Guid Correlation,
    IReadOnlyList<MutationDiscoveredRequest> Requests);
internal sealed record MutationRoutedRegistration(MutationDatabaseTarget Target, MutationRegistration Registration, bool ProjectionFileMissing);
internal sealed record MutationRoutedReadBarrier(MutationDatabaseTarget Target, MutationReadBarrierObservation ReadBarrier);
internal sealed record MutationRoutedLocation(MutationDatabaseTarget Target, Guid Correlation, bool Registered);

// Owns live contexts inside the single installed service. Transport authentication,
// durable registry administration and OS service installation remain host concerns.
// It never opens the official database, exposes a ledger object or grants projector
// permission. Ledger-group threads preserve thread-affine leases and coordinate
// bounded operations across verified locations; unrelated ledgers remain parallel.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationHost : IDisposable
{
    internal ServiceEventLog? EventLog { get; set; }
#if UDDL_REPLAY_TEST
    internal ReplayTestHold? ReplayTest { get; set; }
#endif
    internal const int MaxContexts = 64;
    private const int MaxQueuedCalls = 32;
    private readonly object gate = new();
    private readonly Dictionary<string, Context> contexts = new(Paths.Comparer);
    private readonly List<ContextGroup> groups = new();
    private bool stopped, catalogReady;
    private readonly object admissionGate = new();
    private readonly MutationAdmissionCatalog? admission;
    private readonly HashSet<Session> sessions = new();
    private const int MaxSessions = 64;
    private long inFlightBytes;
    private const long MaxHostBytes = 128L * 1024 * 1024, MaxContextBytes = 32L * 1024 * 1024;
    private readonly SemaphoreSlim projectionWorkers = new(2, 2);

    // One shared source for optional consumers. The host coordinator owns
    // attachment, not individual viewers. No observation buffers by default.
    private Guid observationRun;
    private RegistrationView.Publisher? observations;

    private DashboardAttachment? dashboard;
    private McpObservationLease? mcp;

    internal DashboardAttachment? TryAttachDashboard()
    {
        lock (gate)
        {
            if (stopped || dashboard is not null) return null;
            return dashboard = new DashboardAttachment(StartRegistrationObservations(), leaving =>
            {
                lock (gate)
                {
                    if (dashboard != leaving) return;
                    dashboard = null;
                    if (mcp is null) DetachObservations();
                }
            });
        }
    }

    internal McpObservationLease? TryAttachMcp()
    {
        lock (gate)
        {
            if (stopped || mcp is not null) return null;
            return mcp = new McpObservationLease(StartRegistrationObservations(), leaving =>
            {
                lock (gate)
                {
                    if (mcp != leaving) return;
                    mcp = null;
                    if (dashboard is null) DetachObservations();
                }
            });
        }
    }

    internal RegistrationView StartRegistrationObservations()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (observations is not null) return observations.View;
            if (observationRun == Guid.Empty) observationRun = Guid.NewGuid();
            var publisher = new RegistrationView.Publisher(observationRun, Guid.NewGuid());
            PublishMembership(publisher);
            observations = publisher;
            return publisher.View;
        }
    }

    internal void StopRegistrationObservations()
    {
        lock (gate)
        {
            DetachObservations();
        }
    }

    private void MembershipChanged()
    {
        if (observations is { } publisher) PublishMembership(publisher);
    }

    private void PublishMembership(RegistrationView.Publisher publisher)
    {
        publisher.Publish(contexts.Values.Select(c => c.Registration), DateTimeOffset.UtcNow,
            (registration, selection, worker) => contexts[registration.Target.DatabasePath]
                .AttachProjectionSamples(selection, worker));
    }

    private void DetachObservations()
    {
        if (observations is null) return;
        dashboard?.Revoke();
        mcp?.Revoke();
        dashboard = null;
        mcp = null;
        observations.Close();
        observations = null;
        foreach (var context in contexts.Values) context.DetachProjectionSamples();
    }

    // Registry membership only, including retained automatic locations. This
    // snapshot asserts neither successful activation nor projection readiness.
    internal int RegisteredContextCount { get { lock (gate) return contexts.Count; } }

    internal MutationHost(IEnumerable<MutationDatabaseRegistration> registrations, MutationAdmissionCatalog? admission = null,
        bool resolveGenerations = false)
    {
        ArgumentNullException.ThrowIfNull(registrations);
        this.admission = admission;
        var identities = new Dictionary<Guid, MutationDatabaseTarget>();
        var locations = new List<string>();
        var ledgers = new Dictionary<string, string>(StringComparer.Ordinal);
        var signers = new Dictionary<string, MutationDatabaseTarget>(StringComparer.Ordinal);
        try
        {
        foreach (var source in registrations)
        {
            if (contexts.Count == MaxContexts) throw new LedgerException("RESOURCE_LIMIT", 5, "Database context capacity exceeded.");
            var target = source.Target with {
                DatabasePath = Paths.Absolute(source.Target.DatabasePath),
                InstanceRoot = Paths.Absolute(source.Target.InstanceRoot)
            };
            _ = StrictJson.Hex(target.Signer, 32);
            _ = StrictJson.Hex(target.LedgerId, 32);
            _ = StrictJson.Hex(target.GenesisHash, 64);
            Errors.Require(target.InstanceId != Guid.Empty, "SERVICE_BINDING_MISMATCH", 4, "Empty registered instance identity.");
            if (identities.TryGetValue(target.InstanceId, out var priorIdentity))
                Errors.Require(priorIdentity.Signer == target.Signer && priorIdentity.LedgerId == target.LedgerId &&
                    priorIdentity.GenesisHash == target.GenesisHash, "IDENTITY_MISMATCH", 4,
                    "Locations sharing an instance must preserve the same signer, ledger and full genesis.");
            else identities.Add(target.InstanceId, target);
            if (signers.TryGetValue(target.Signer, out var priorSigner))
                Errors.Require(priorSigner.InstanceId == target.InstanceId && priorSigner.LedgerId == target.LedgerId &&
                    priorSigner.GenesisHash == target.GenesisHash, "IDENTITY_MISMATCH", 4,
                    "A signer cannot be independently rebound to another original instance or ledger.");
            else signers.Add(target.Signer, target);
            if (ledgers.TryGetValue(target.LedgerId, out var genesis))
                Errors.Require(genesis == target.GenesisHash, "GENESIS_CONFLICT", 4,
                    "Registered locations disagree about the full genesis for this ledger.");
            else ledgers.Add(target.LedgerId, target.GenesisHash);
            var registration = source with { Target = target,
                ServiceRoot = Paths.Absolute(source.ServiceRoot), CheckpointRoot = Paths.Absolute(source.CheckpointRoot) };
            // Disallow overlapping backing roots, including a root inside another
            // context's database path. An unknown alias is refused, never guessed.
            foreach (var path in new[] { target.DatabasePath, target.InstanceRoot, registration.ServiceRoot, registration.CheckpointRoot })
            {
                Errors.Require(!locations.Any(prior => Overlaps(prior, path)), "SERVICE_BINDING_MISMATCH", 4,
                    "Registered database and recovery locations must be disjoint.");
                locations.Add(path);
            }
            if (!contexts.TryAdd(target.DatabasePath, new Context(registration, this)))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Duplicate registered database target.");
        }
        if (resolveGenerations)
        {
            foreach (var pair in contexts.ToArray())
            {
                try
                {
                    var resolved = MutationResetRoutes.Select(pair.Value.Registration);
                    _ = pair.Value.Stop(); // Never started; no queued call or owner.
                    contexts[pair.Key] = new Context(resolved, this);
                }
                catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
                {
                    // Keep this original bound context. Its owned Open repeats
                    // the exact gate and reports failure through its readiness.
                    // One unresolved activation must not suppress unrelated
                    // ledgers or turn a registered location into absence.
                }
            }
        }
        foreach (var members in contexts.Values.GroupBy(c => (c.Target.LedgerId, c.Target.GenesisHash)))
            groups.Add(new ContextGroup(members));
        }
        catch
        {
            foreach (var context in contexts.Values) _ = context.Stop();
            foreach (var group in groups) _ = group.Stop();
            throw;
        }
        // No threads or ledger/key opens occur until all registrations are validated.
    }

    private static bool Overlaps(string a, string b)
        => a.Equals(b, Paths.Comparison) ||
           a.StartsWith(Path.EndsInDirectorySeparator(b) ? b : b + Path.DirectorySeparatorChar, Paths.Comparison) ||
           b.StartsWith(Path.EndsInDirectorySeparator(a) ? a : a + Path.DirectorySeparatorChar, Paths.Comparison);

    internal Session Connect(MutationDatabaseTarget supplied, ProjectionPeerLifetime? peer = null, Func<bool>? transportAlive = null)
    {
        var target = MutationCallBinding.Create(supplied, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            contexts.TryGetValue(target.DatabasePath, out var context);
            // A challenge is not admission. A different proven generation is
            // resolved only against retained activation evidence after proof.
            // Connecting/challenging has no activation effect. A returning call
            // must prove its exact database binding before reacquiring an owner.
            Errors.Require(sessions.Count < MaxSessions, "RESOURCE_LIMIT", 5, "Service connection capacity exceeded.");
            var session = new Session(this, target, peer, transportAlive);
            sessions.Add(session);
            return session;
        }
    }

    // A read-only catalog snapshot, not permission for a later direct signature.
    // Confirm retained catalog evidence before answering absence. No context is
    // started, enrolled, reopened or removed by this query. Each invocation still
    // proves its exact database key/path/ledger binding through the live session.
    private MutationRoutedLocation Locate(MutationAuthenticatedCall call)
    {
        Errors.Require(call.Binding.Operation == MutationCallOperation.Route,
            "INVALID_ARGUMENT", 2, "Routing requires a dedicated authenticated query.");
        ConfirmCatalog();
        lock (admissionGate)
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            var target = call.Binding.Target;
            bool found = contexts.TryGetValue(target.DatabasePath, out var context);
            // Any registered original generation keeps this location service
            // routed. A different current identity is never "unregistered" and
            // cannot fall back to direct local signing.
            return new(target, call.Binding.Request, found);
        }
    }

    private static bool SameTarget(MutationDatabaseTarget a, MutationDatabaseTarget b)
        => a.DatabasePath.Equals(b.DatabasePath, Paths.Comparison) &&
           a.InstanceRoot.Equals(b.InstanceRoot, Paths.Comparison) &&
           a.InstanceId == b.InstanceId && a.Signer == b.Signer && a.LedgerId == b.LedgerId && a.GenesisHash == b.GenesisHash;

    // Explicit service-start activation, independent of client connections. All
    // validated contexts start even when another context cannot open; callers get
    // an aggregate startup result and may inspect each bound readiness task.
    internal Task Activate()
    {
        ConfirmCatalog();
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            return Task.WhenAll(contexts.Values.Select(c => c.Start()).ToArray());
        }
    }

    private void ConfirmCatalog()
    {
        if (admission is null || Volatile.Read(ref catalogReady)) return;
        lock (admissionGate)
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                if (catalogReady || admission is null) return;
            }
            admission.ConfirmRetained(); // No registry lock during storage I/O.
            lock (gate) catalogReady = true;
        }
    }

    // Proof has already been consumed. Only Identity may register an unknown
    // target; a mutation/lookup never creates replacement routing or custody.
    private Context Resolve(MutationAuthenticatedCall call)
    {
        ConfirmCatalog();
        var target = call.Binding.Target;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (contexts.TryGetValue(target.DatabasePath, out var known))
            {
                if (MutationCallBinding.SameTarget(known.Target, target)) return known;
            }
        }
        var generation = ResolveGeneration(call);
        if (generation is not null) return generation;
        Errors.Require(admission is not null && call.Binding.Operation == MutationCallOperation.Identity,
            "SERVICE_BINDING_MISMATCH", 4, "Unknown location requires authenticated identity admission before other calls.");
        lock (admissionGate)
        {
            MutationDatabaseRegistration[] snapshot;
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                if (contexts.TryGetValue(target.DatabasePath, out var known))
                {
                    Errors.Require(MutationCallBinding.SameTarget(known.Target, target), "SERVICE_BINDING_MISMATCH", 4,
                        "Concurrent admission bound a different target.");
                    return known;
                }
                snapshot = contexts.Values.Select(c => c.Registration.RecoveryAnchor ?? c.Registration).ToArray();
            }
            var registration = admission!.Describe(target);
            // Whole-set structural/overlap checks, without starting an owner or
            // opening a ledger. Catalog roots come only from protected configuration.
            using (var validation = new MutationHost(snapshot.Append(registration))) { }
            MutationOriginalIdentity.VerifyTargetIdentity(target);
            admission.Retain(registration); // No key creation or request submission.
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                contexts.EnsureCapacity(contexts.Count + 1);
                groups.EnsureCapacity(groups.Count + 1);
                var context = new Context(registration, this);
                try
                {
                    var group = groups.FirstOrDefault(g => g.LedgerId == target.LedgerId && g.GenesisHash == target.GenesisHash);
                    if (group is null) { group = new ContextGroup(new[] { context }); groups.Add(group); }
                    else group.Add(context);
                    contexts.Add(target.DatabasePath, context);
                    MembershipChanged();
                    return context;
                }
                catch { _ = context.Stop(); throw; }
            }
        }
    }

    private Context? ResolveGeneration(MutationAuthenticatedCall call)
    {
        lock (admissionGate)
        {
            Context prior;
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                if (!contexts.TryGetValue(call.Binding.Target.DatabasePath, out prior!)) return null;
                if (SameTarget(prior.Target, call.Binding.Target)) return prior;
            }
            // No registry lock during filesystem/credential observation. Proof
            // was consumed for THIS target; identity files must agree as well.
            MutationOriginalIdentity.VerifyTargetIdentity(call.Binding.Target);
            var resolved = MutationResetRoutes.Select(prior.Registration);
            Errors.Require(SameTarget(resolved.Target, call.Binding.Target) &&
                resolved.Target.LedgerId == prior.Target.LedgerId && resolved.Target.GenesisHash == prior.Target.GenesisHash,
                "SERVICE_BINDING_MISMATCH", 4, "Call is not the current validated retained generation.");
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                Errors.Require(contexts[prior.Target.DatabasePath] == prior,
                    "CONTEXT_CHANGED", 4, "Location changed during generation validation; no call was submitted.");
                var drain = prior.Stop();
                Errors.Require(drain.IsCompleted, "CONTEXT_DRAINING", 5,
                    "Original owner is draining; retry the same correlated call after release.");
                Errors.Require(drain.IsCompletedSuccessfully, "CONTEXT_RELEASE_UNCERTAIN", 4,
                    "Original owner has not established release.");
                var replacement = new Context(resolved, this);
                try { prior.Group.Replace(prior, replacement); }
                catch { _ = replacement.Stop(); throw; }
                contexts[resolved.Target.DatabasePath] = replacement;
                MembershipChanged();
                return replacement;
            }
        }
    }

    private Task KnownReady(MutationDatabaseTarget target)
    {
        lock (gate)
            return contexts.TryGetValue(target.DatabasePath, out var context) && SameTarget(target, context.Target)
                ? context.Ready : Task.FromException(new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Location is not admitted."));
    }

    private Task<T> Submit<T>(Context original, MutationAuthenticatedCall call,
        Func<MutationService, T> operation, int payloadBytes, bool authorityTraffic = false, FrozenIntent? resume = null)
    {
        Context context;
        IDisposable budget;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (original.IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            context = AcquireContext(original, call);
            budget = Reserve(context, payloadBytes, history: authorityTraffic);
            try { context.AuthorizeFirstSetup(call); }
            catch { budget.Dispose(); throw; }
        }
        // The exact original Context and capacity lease remain bound. Enqueue
        // rechecks retirement under its lifecycle lock; logging never waits
        // under the host's registry lock and cannot select a replacement owner.
        try
        {
            var diagnostic=call.Diagnostic??EventLog?.For(call.Binding);
            diagnostic?.Check();
            return context.Enqueue(operation,budget.Dispose,history:authorityTraffic,diagnostic:diagnostic,
                resume: !authorityTraffic && call.Binding.Operation == MutationCallOperation.Resume &&
                    MutationCallBinding.SameTarget(context.Target, call.Binding.Target) &&
                    call.Binding.Request == resume?.Request ? resume : null);
        }
        catch { budget.Dispose(); throw; }
    }

    // Called under gate, only after consuming this call's database-key proof.
    // Inactivity is not an identity ban. A new call may acquire the current owner
    // of its exact original target; a call already queued keeps its captured owner.
    // Never wait for I/O/draining under the registry lock, or retry an operation.
    private Context AcquireContext(Context original, MutationAuthenticatedCall call)
    {
        Errors.Require(SameTarget(original.Target, call.Binding.Target) &&
            contexts.TryGetValue(original.Target.DatabasePath, out var current) &&
            SameTarget(current.Target, original.Target), "SERVICE_BINDING_MISMATCH", 4,
            "Authenticated call differs from the original registered database target.");
        var context = contexts[original.Target.DatabasePath];
        if (!context.Retired) return context;

        var drain = context.Stop();
        Errors.Require(drain.IsCompleted, "CONTEXT_DRAINING", 5,
            "The prior location owner is still draining; reconcile the same request on a later call.");
        Errors.Require(drain.IsCompletedSuccessfully, "CONTEXT_RELEASE_UNCERTAIN", 4,
            "The prior location owner has not confirmed release; preserve original recovery evidence.");

        var replacement = new Context(context.Registration, this);
        try { context.Group.Replace(context, replacement); }
        catch { _ = replacement.Stop(); throw; }
        contexts[context.Target.DatabasePath] = replacement;
        MembershipChanged();
        // Start/Enqueue reopens original service state on the group owner. Its
        // identity, history, witness and target checks run before the operation.
        // No registration epoch, credential or request is recreated here.
        return replacement;
    }

    // Registry lock protects admission; interlocked release may occur on any
    // context owner. Bound retained input bytes as well as queued call count.
    private CallBudget Reserve(Context context, int bytes, bool history = false)
    {
        long hostLimit = history ? MaxHostBytes : MaxHostBytes / 4;
        long contextLimit = history ? MaxContextBytes : MaxContextBytes / 4;
        const string exhausted="Host/context retained-input budget exhausted; call was not queued.";
        Errors.Require(bytes>0,"RESOURCE_LIMIT",5,exhausted);
        Errors.Within(bytes,contextLimit,null,"BYTES",exhausted);
        Errors.Within(Volatile.Read(ref inFlightBytes)+bytes,hostLimit,null,"BYTES",exhausted);
        Errors.Within(Volatile.Read(ref context.InFlightBytes)+bytes,contextLimit,null,"BYTES",exhausted);
        var budget = new CallBudget(this, context, bytes);
        Interlocked.Add(ref inFlightBytes, bytes);
        Interlocked.Add(ref context.InFlightBytes, bytes);
        return budget;
    }

    private sealed class CallBudget(MutationHost host, Context context, int length) : IDisposable
    {
        private int remaining = length;
        public void Dispose()
        {
            int bytes = Interlocked.Exchange(ref remaining, 0);
            if (bytes == 0) return;
            Interlocked.Add(ref context.InFlightBytes, -bytes);
            Interlocked.Add(ref host.inFlightBytes, -bytes);
        }
    }
    // Only trusted registry administration may invoke this recovery operation.
    // Ordinary sessions cannot alter a durable database binding or its epoch.
    internal Task ReconcileRegistrations(MutationDatabaseTarget supplied)
    {
        supplied = supplied with { DatabasePath = Paths.Absolute(supplied.DatabasePath), InstanceRoot = Paths.Absolute(supplied.InstanceRoot) };
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (!contexts.TryGetValue(supplied.DatabasePath, out var context) || !SameTarget(context.Target, supplied))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Recovery target differs from the registered binding.");
            var budget = Reserve(context, 1024, history: true);
            try { return context.Enqueue(service => { service.ReconcileRegistrations(); return true; }, budget.Dispose, history: true); }
            catch { budget.Dispose(); throw; }
        }
    }

    private void Release(Session session)
    {
        lock (gate) sessions.Remove(session);
    }

    // Administrative unload, not cancellation or irreversible identity retirement.
    // CompleteAdding is serialized with acquisition. Queued calls finish/refuse on
    // the original owner before disposal; all durable P/A/evidence remains on disk.
    internal Task Retire(MutationDatabaseTarget supplied)
    {
        supplied = supplied with { DatabasePath = Paths.Absolute(supplied.DatabasePath), InstanceRoot = Paths.Absolute(supplied.InstanceRoot) };
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (!contexts.TryGetValue(supplied.DatabasePath, out var context) || !SameTarget(context.Target, supplied))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Retirement target does not match registration.");
            return context.Stop();
        }
    }

    // Compatibility operation. Ordinary authenticated calls use the same automatic
    // acquisition, so returning callers need no separate manual Reopen step.
    private async Task<Session> Reopen(Context original, MutationAuthenticatedCall call, ProjectionPeerLifetime? peer,
        Func<bool>? transportAlive)
    {
        Task ready;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (original.IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            ready = AcquireContext(original, call).Start();
        }
        await ready.ConfigureAwait(false);
        return Connect(original.Target, peer, transportAlive);
    }

    // Trusted internal history ingress. The separate bounded client route requires
    // an exact registered destination and fresh database-key proof through Session.
    // The ledger verifier authenticates the signed input; this route grants no
    // producer/admin permission and cannot create a signature or projector write.
    internal Task ImportKnownHistory(MutationDatabaseTarget supplied, byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        Errors.Require(raw.Length <= MutationLimits.MaxSignedCandidateBytes, "RESOURCE_LIMIT", 5, "History input exceeds the host frame bound.");
        supplied = supplied with { DatabasePath = Paths.Absolute(supplied.DatabasePath), InstanceRoot = Paths.Absolute(supplied.InstanceRoot) };
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (!contexts.TryGetValue(supplied.DatabasePath, out var context) || !SameTarget(context.Target, supplied))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "History target does not match registration.");
            if (context.Retired) throw new LedgerException("CONTEXT_RETIRED", 4, "Context retired; history input was not queued.");
            var budget = Reserve(context, checked(raw.Length + 512), history: true);
            try
            {
                var owned = raw.ToArray();
                return context.Enqueue(service => { service.ImportKnownHistory(owned); return true; }, budget.Dispose, history: true);
            }
            catch { budget.Dispose(); throw; }
        }
    }
    public void Dispose()
    {
        Task[] completions;
        // Admission may publish a routing record; finish or refuse it before
        // closing the registry. Ordinary context work never takes admissionGate.
        lock (admissionGate)
        lock (gate)
        {
            if (contexts.Values.Any(c => c.IsOwnerThread)) throw new InvalidOperationException("A context owner cannot synchronously dispose its host.");
            stopped = true;
            DetachObservations();
            foreach (var session in sessions.ToArray()) session.Dispose();
            completions = contexts.Values.Select(c => c.Stop()).Concat(groups.Select(g => g.Stop())).ToArray();
        }
        // Never hold the registry lock during I/O, draining or thread-affine disposal.
        Task.WhenAll(completions).GetAwaiter().GetResult();
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
        ReplayTest?.ReportCustody();
#endif
    }

    internal sealed class Session : IDisposable
    {
        private readonly MutationHost host;
        private readonly MutationDatabaseTarget target;
        private readonly MutationAuthenticatedCall.Challenges challenges = new();
        private readonly ProjectionApplicationContext projectionContext;
        private readonly ProjectionPeerLifetime? peer;
        private readonly Func<bool>? transportAlive;
        private Task? projectionDiscoveryPulse;
        private EventDiagnosticContext? projectionDiagnostic;
        private int closed;
        internal EventDiagnosticContext? LastDiagnostic {get;private set;}
        internal void ClearDiagnostic()=>LastDiagnostic=null;
        internal Session(MutationHost host, MutationDatabaseTarget target, ProjectionPeerLifetime? peer, Func<bool>? transportAlive)
        {
            this.host = host;
            this.target = target;
            this.peer = peer;
            this.transportAlive = transportAlive;
            projectionContext = new(peer is null ? null : peer.Exited, transportAlive);
        }

        internal async Task<MutationRoutedProjectionExecution> ExecuteProjection(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, Guid replayId, CancellationToken stop)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ExecuteProjection, correlation, replayId: replayId);
            projectionDiagnostic=call.Diagnostic;
            using var diagnosticScope=EventDiagnostics.Enter(call.Diagnostic);
            await host.projectionWorkers.WaitAsync(stop).ConfigureAwait(false);
            try
            {
                var context = host.Resolve(call);
                var recovered = await host.Submit(context, call,
                    service => service.RecoverProjection(call, correlation, replayId, projectionContext), 1024).ConfigureAwait(false);
                if (recovered is not null) return recovered;
                using var work = await host.Submit(context, call,
                    service => service.PrepareProjection(call, correlation, replayId, projectionContext), 1024).ConfigureAwait(false);
#if UDDL_REPLAY_TEST
                // PrepareProjection has confirmed the journal start, drained generation
                // and STAT rotation. Its owner turn and physical fence have both ended.
                if (host.ReplayTest is { } hook)
                    await work.WaitForTestRelease(hook, stop).ConfigureAwait(false);
#endif
                ProjectionExecutionWork.Built built;
                try { built = await Task.Run(() => work.Build(stop), stop).ConfigureAwait(false); }
                catch (LedgerException e) when (work.Attempt is not null && ProjectionReplayEntry.CanRecordBuildFailure(e))
                {
                    _ = await host.Submit(context, call,
                        service => service.FailUninstalledProjection(call, correlation, work, e), 1024).ConfigureAwait(false);
#if UDDL_REPLAY_TEST
                    host.ReplayTest?.Failed(replayId, target);
#endif
                    throw;
                }
                try
                {
                    return await host.Submit(context, call,
                        service => service.FinishProjection(call, correlation, work, built, stop), 1024).ConfigureAwait(false);
                }
                finally { built.DiscardUnreserved(); }
            }
            catch(Exception error)
            {
#if UDDL_WAL_PILOT
                PilotTrace.Failure("execute", error);
#endif
                call.Diagnostic?.ProjectionFailed(error, replayId);
                if(error is not (LedgerException or IOException or UnauthorizedAccessException or OperationCanceledException))
                    EventDiagnostics.Emit("UNEXPECTED_EXCEPTION",new{error=new EventLogSchema.Error("UNEXPECTED_EXCEPTION"),possible_effect=(bool?)null});
                throw;
            }
            finally { host.projectionWorkers.Release(); }
        }
        internal MutationDatabaseTarget Target => target;

        private MutationCallBinding Bind(MutationDatabaseTarget supplied, MutationCallOperation operation,
            Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref closed) != 0, this);
            var call = MutationCallBinding.Create(supplied, operation, request, intent, position, consent, historyInput, configuration, replayId, projectionGeneration);
            // Every ordinary call supplies its target. A session cannot substitute
            // missing fields or silently retarget another registered database.
            if (!MutationCallBinding.SameTarget(target, call.Target))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Call target differs from this session's original database binding.");
            return call with {Diagnostic=EventCallCorrelation.Current};
        }

        internal MutationDatabaseChallenge Challenge(MutationDatabaseTarget supplied, MutationCallOperation operation,
            Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null)
            => challenges.Issue(Bind(supplied, operation, request, intent, position, consent, historyInput, configuration, replayId, projectionGeneration));

        private MutationAuthenticatedCall Authenticate(MutationDatabaseTarget supplied, MutationDatabaseProof proof,
            MutationCallOperation operation, Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null)
        {
            var result = challenges.Consume(Bind(supplied, operation, request, intent, position, consent, historyInput, configuration, replayId, projectionGeneration), proof);
            LastDiagnostic=result.Diagnostic=host.EventLog?.For(result.Binding);
            LastDiagnostic?.RequireHealthy();
#if UDDL_WAL_PILOT
            if (LastDiagnostic?.Writer.PilotPending is {} pending)
                LastDiagnostic.Pilot = pending.Authorize(result,replayId,projectionGeneration);
#elif UDDL_WAL_TARGET_READER
            if (LastDiagnostic is {} log && log.Writer.Replacement(log.Correlation) is {} pending)
                log.Pilot = pending.Authorize(result, replayId, projectionGeneration);
#endif
            if(LastDiagnostic is { Correlation.RequestId: not null } diagnostic)
            diagnostic.Emit("SERVICE_REQUEST_STATE", new {
                phase="AUTHENTICATED_RECEIVED",outcome="PENDING",required_count=(string?)null,
                durable_count=(string?)null,error=new EventLogSchema.Error(null),next_action="NONE"
            });
            LastDiagnostic?.RequireHealthy();
            return result;
        }

        internal Task<MutationRoutedProjectionRead> ProjectionRead(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, MutationCallOperation operation, Guid leaseId, Guid? generation, int position,
            ProjectionReadiness.Subscription? subscription = null)
        {
            var call = Authenticate(supplied, proof, operation, leaseId, position: position, projectionGeneration: generation);
            return host.Submit(host.Resolve(call), call,
                service => service.ProjectionRead(call, operation, leaseId, generation, position, projectionContext, subscription), 1024);
        }

        internal Task<MutationRoutedReplay> Replay(MutationDatabaseTarget supplied, MutationDatabaseProof proof,
            MutationCallOperation operation, Guid correlation, Guid replayId)
        {
            var call = Authenticate(supplied, proof, operation, correlation, replayId: replayId);
#if UDDL_REPLAY_TEST
            if (host.ReplayTest is { } hook && host.RegisteredContextCount == 1 && hook.IsArmedFor(replayId))
                return host.Submit(host.Resolve(call), call, service =>
                {
                    var result = service.Replay(call, operation, correlation, replayId);
                    if (result.Disposition == "admitted" && result.RequestDurable == true && !result.Replay.Automatic)
                        hook.Admitted(replayId, result.Target);
                    return result;
                }, 1024);
#endif
            return host.Submit(host.Resolve(call), call, service => service.Replay(call, operation, correlation, replayId), 1024);
        }

        internal Task<MutationRoutedProjectionClaim> ClaimProjection(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, Guid replayId)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ClaimProjection, correlation, replayId: replayId);
            return host.Submit(host.Resolve(call), call,
                service => service.ClaimProjection(call, correlation, replayId, projectionContext), 1024);
        }

#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        internal Task<MutationRoutedProjectionHint> StartPilotFeed(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, PilotSender sender)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.WaitProjectionHint, correlation);
            return host.Submit(host.Resolve(call), call,
                service => service.StartPilotFeed(call, correlation, sender), 1024);
        }
#else
        internal async Task<MutationRoutedProjectionHint> WaitProjectionHint(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, CancellationToken stop)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.WaitProjectionHint, correlation);
            var pulse = await host.Submit(host.Resolve(call), call,
                service => service.ObserveProjectionPulse(call, correlation), 1024).ConfigureAwait(false);
            // The owning Ledger scheduler is free before this wait starts.
            var discovered = Interlocked.Exchange(ref projectionDiscoveryPulse, null);
            bool signaled = await ProjectionAdvisory.WaitAfterDiscovery(discovered, pulse, TimeSpan.FromSeconds(1), stop)
                .ConfigureAwait(false);
            Errors.Require(projectionContext.Connected, "SERVICE_RESPONSE_UNAVAILABLE", 4,
                "The original advisory connection is no longer available.");
            return new(target, correlation, signaled);
        }
#endif

        internal Task<MutationRoutedProjectionWork> DiscoverProjectionWork(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.DiscoverProjectionWork, correlation);
            return host.Submit(host.Resolve(call), call, service => service.DiscoverProjectionWork(call, correlation, projectionContext,
                pulse => Volatile.Write(ref projectionDiscoveryPulse, pulse)), 1024);
        }

        private Task<MutationRoutedObservation> Call(MutationAuthenticatedCall call,
            Func<MutationService, MutationRequestObservation> operation, int payloadBytes = 1024, bool authorityTraffic = false, FrozenIntent? resume = null)
            => host.Submit(host.Resolve(call), call, service => new MutationRoutedObservation(target, operation(service)), payloadBytes, authorityTraffic, resume);

        internal Task<MutationRoutedConsent> CountersignConsent(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid request, MutationConsentInput input, bool recoverOnly)
        {
            var operation = recoverOnly ? MutationCallOperation.RecoverConsent : MutationCallOperation.CreateConsent;
            var call = Authenticate(supplied, proof, operation, request, consent: input);
            return host.Submit(host.Resolve(call), call,
                service => new MutationRoutedConsent(target, request,
                    service.CountersignConsent(call, request, input, recoverOnly)), 1024, authorityTraffic: true);
        }

        private bool IsRevocation(FrozenIntent intent)
        {
            if (intent.Count != 1) return false;
            var e = intent.EventAt(0);
            // Proof already bound F. Validate the original consent before using
            // reserved queue capacity; live canonical authority stays on owner.
            return MutationPublicationValidation.Validate(new(target.InstanceId, target.Signer,
                new(target.LedgerId, target.GenesisHash)), e.BlockId, e.Body, allowAuthority: true).Kind == 0x21;
        }

        internal Task<MutationRoutedLocation> Locate(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Route, correlation);
            return Task.FromResult(host.Locate(call));
        }
        internal Task<MutationRoutedGenesis> RecoverGenesis(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.RecoverGenesis, correlation);
            return host.Submit(host.Resolve(call), call, service => service.RecoverGenesis(call, correlation), 1024);
        }
        internal Task<MutationRoutedConfiguration> Configuration(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, MutationConfigurationInput? change)
        {
            var operation = change is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure;
            var call = Authenticate(supplied, proof, operation, correlation, configuration: change);
            return host.Submit(host.Resolve(call), call, service => service.Configuration(call, correlation, change), 1024);
        }
        internal Task<MutationRoutedHistory> ReadHistory(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, MutationHistoryInput input)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ReadHistory, correlation, historyInput: input);
            return host.Submit(host.Resolve(call), call, service => service.ReadHistory(call, correlation, input), input.ResidentBound);
        }
        internal Task<MutationRoutedHistory> ProjectionHistory(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ProjectionHistory, correlation);
            return host.Submit(host.Resolve(call), call, service => service.ProjectionHistory(call, correlation),
                (int)MutationHistorySelection.MaxResultWorkingBytes);
        }
        internal Task<MutationRoutedImport> ImportHistory(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, MutationHistoryInput input)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ImportHistory, correlation, historyInput: input);
            return host.Submit(host.Resolve(call), call, service => service.ImportHistory(call, input),
                input.ResidentBound, authorityTraffic: input.IsRevocation);
        }
        internal Task<MutationRoutedClassifications> ClassifyHistory(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, Guid correlation, MutationHistoryInput input)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ClassifyHistory, correlation, historyInput: input);
            return host.Submit(host.Resolve(call), call, service => service.ClassifyHistory(call, correlation, input),
                input.ResidentBound);
        }
        internal Task<MutationRoutedStatus> Status(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid correlation, Guid? replayId = null)
        {
            var call = Authenticate(supplied, proof, replayId is null ? MutationCallOperation.Status : MutationCallOperation.ReadReplay,
                correlation, replayId: replayId);
            return host.Submit(host.Resolve(call), call, service => service.Status(call, correlation, replayId), 1024);
        }
        internal Task<MutationRoutedRegistration> Identity(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Identity, request);
            return host.Submit(host.Resolve(call), call, service => new MutationRoutedRegistration(target, service.DescribeBinding(call, request), service.ProjectionFileMissing), 1024);
        }
        internal Task<MutationRoutedReadBarrier> ReadBarrier(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ReadBarrier, correlation);
            return host.Submit(host.Resolve(call), call, service => new MutationRoutedReadBarrier(target,
                service.ReadBarrier(call, correlation)), 1024);
        }
        internal Task<MutationRoutedDiscovery> Discover(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Discover, correlation);
            return host.Submit(host.Resolve(call), call, service => new MutationRoutedDiscovery(target, correlation,
                service.Discover(call, correlation)), 256 * 1024);
        }
        internal Task<Session> Reopen(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Reopen, request);
            return host.Reopen(host.Resolve(call), call, peer, transportAlive);
        }
        internal Task<MutationRoutedObservation> Lookup(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request, FrozenIntent? intent = null)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Lookup, request, intent);
            return Call(call, service => service.Lookup(call, request, intent), checked((intent?.EncodedSize ?? 0) + 1024));
        }
        internal Task<MutationRoutedObservation> Cancel(MutationDatabaseTarget supplied, MutationDatabaseProof proof, FrozenIntent intent)
        {
            ArgumentNullException.ThrowIfNull(intent);
            var call = Authenticate(supplied, proof, MutationCallOperation.Cancel, intent.Request, intent);
            return Call(call, service => service.CancelUnprepared(call, intent), checked(intent.EncodedSize + 1024));
        }
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
        internal System.Net.Sockets.NetworkStream? TestTransport { get; set; }
        internal bool LostTestReply { get; private set; }

        private async Task<MutationRoutedObservation> ControlledPrepare(ReplayTestHold hook,
            MutationAuthenticatedCall call, FrozenIntent intent, Guid location)
        {
            try
            {
                if (hook.Possible)
                {
                    // Real loss of delivery before the original operation is queued.
                    // No replacement call, new key or fabricated status.
                    TestTransport!.Socket.Shutdown(System.Net.Sockets.SocketShutdown.Send);
                    LostTestReply = true;
                    hook.Mark("POSSIBLE", target, intent, location);
                    await hook.Released.ConfigureAwait(false);
                }
                var result = await Call(call, service => service.Prepare(call, intent),
                    checked(intent.EncodedSize + 1024)).ConfigureAwait(false);
                // For PARTIAL the normal background owner advances from P.
                // This continuation occupies no owner, transaction or queue slot.
                LostTestReply |= await hook.Reached.ConfigureAwait(false);
                return result;
            }
            catch
            {
                hook.Dispose();
                throw;
            }
        }

        private static async Task<MutationRoutedObservation> AfterControl(Task release,
            Func<Task<MutationRoutedObservation>> submit)
        {
            await release.ConfigureAwait(false);
            return await submit().ConfigureAwait(false);
        }

#endif
        internal Task<MutationRoutedObservation> Prepare(MutationDatabaseTarget supplied, MutationDatabaseProof proof, FrozenIntent intent)
        {
            ArgumentNullException.ThrowIfNull(intent);
            var call = Authenticate(supplied, proof, MutationCallOperation.Prepare, intent.Request, intent);
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (OperatingSystem.IsLinux() && TestTransport is not null && host.ReplayTest is { } hook &&
                host.RegisteredContextCount == 1 && LastDiagnostic?.Correlation.LocationId is Guid location)
            {
                if (hook.SelectSubmission(target, intent, location))
                    return ControlledPrepare(hook, call, intent, location);
                if (hook.Foreground(target, intent.Request) is { } release)
                    return AfterControl(release, () => Call(call, service => service.Prepare(call, intent),
                        checked(intent.EncodedSize + 1024)));
            }
#endif
            return Call(call, service => service.Prepare(call, intent), checked(intent.EncodedSize + 1024));
        }
        internal Task<MutationRoutedHistoricalPublication> HistoricalPublication(MutationDatabaseTarget supplied,
            MutationDatabaseProof proof, FrozenIntent intent)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.HistoricalPublication, intent.Request, intent);
            return host.Submit(host.Resolve(call), call, service => new MutationRoutedHistoricalPublication(target,
                intent.Request, service.ReconcileHistoricalPublication(call, intent)), checked(intent.EncodedSize + 1024),
                authorityTraffic: IsRevocation(intent));
        }

        internal Task<MutationRoutedObservation> PreparePublication(MutationDatabaseTarget supplied, MutationDatabaseProof proof, FrozenIntent intent)
        {
            ArgumentNullException.ThrowIfNull(intent);
            var call = Authenticate(supplied, proof, MutationCallOperation.PreparePublication, intent.Request, intent);
            return Call(call, service => service.PreparePublication(call, intent), checked(intent.EncodedSize + 1024), IsRevocation(intent));
        }
        internal Task<MutationRoutedObservation> Resume(MutationDatabaseTarget supplied, MutationDatabaseProof proof, FrozenIntent intent)
        {
            ArgumentNullException.ThrowIfNull(intent);
            var call = Authenticate(supplied, proof, MutationCallOperation.Resume, intent.Request, intent);
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (host.ReplayTest?.Foreground(target, intent.Request) is { } release)
                return AfterControl(release, () => Call(call, service => service.Resume(call, intent),
                    checked(intent.EncodedSize + 1024), IsRevocation(intent), resume: intent));
#endif
            return Call(call, service => service.Resume(call, intent), checked(intent.EncodedSize + 1024), IsRevocation(intent), resume: intent);
        }
        internal Task<MutationRoutedObservation> ResumeRetained(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Resume, request);
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (host.ReplayTest?.Foreground(target, request) is { } release)
                return AfterControl(release, () => Call(call, service => service.ResumeRetained(call, request)));
#endif
            return Call(call, service => service.ResumeRetained(call, request));
        }
        internal Task<MutationRoutedEvent> ReadPublishedEvent(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request, int position)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.ReadEvent, request, position: position);
            return host.Submit(host.Resolve(call), call, service => new MutationRoutedEvent(target,
                service.ReadPublishedEvent(call, request, position)), 1024);
        }
        // Internal startup completion, never ordinary IPC status or authority.
        internal Task Ready => host.KnownReady(target);
        public void Dispose()
        {
            if (Interlocked.Exchange(ref closed, 1) != 0) return;
            projectionContext.Disconnect();
            if(projectionDiagnostic is {} diagnostic)
                diagnostic.Emit("PROJECTOR_CONTEXT_CHANGED",new{availability="CONNECTION_UNAVAILABLE",reason="DISCONNECT"});
            challenges.Dispose();
            host.Release(this);
            // Already queued P/A work remains owned by its context. Closing
            // destroys unused challenges, not accepted work or request evidence.
        }
    }

    // One owner for the registered dependency group. Its lock protects only the
    // scheduler registry and wakeup; no file, journal or service operation runs
    // under that lock. Independent groups keep separate threads.
    internal sealed class ContextGroup
    {
        internal Guid DiagnosticOwner { get; } = Guid.NewGuid();
        private readonly object lifecycleGate = new();
        private readonly List<Context> members;
        private readonly MutationDatabaseTarget[] bindings;
        private readonly AutoResetEvent available = new(false);
        private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Thread? owner;
        private Exception? startFailure;
        private bool closing, finished;
        internal bool IsOwnerThread => owner == Thread.CurrentThread;
        internal string LedgerId => bindings[0].LedgerId;
        internal string GenesisHash => bindings[0].GenesisHash;

        internal void Add(Context context)
        {
            lock (lifecycleGate)
            {
                Errors.Require(!closing && !finished && members.Count < MaxContexts &&
                    context.Target.LedgerId == LedgerId && context.Target.GenesisHash == GenesisHash &&
                    !members.Any(c => c.Target.DatabasePath.Equals(context.Target.DatabasePath, Paths.Comparison)),
                    "CONTEXT_CHANGED", 4, "Cannot add this location to the existing ledger owner.");
                members.EnsureCapacity(members.Count + 1);
                context.Bind(this);
                members.Add(context);
                available.Set();
            }
        }

        internal ContextGroup(IEnumerable<Context> contexts)
        {
            members = contexts.ToList();
            bindings = members.Select(c => c.Target).ToArray();
            foreach (var context in members) context.Bind(this);
        }

        internal void Start()
        {
            lock (lifecycleGate)
            {
                if (startFailure is not null) throw new InvalidOperationException("Context owner could not start.", startFailure);
                if (closing || finished) throw new LedgerException("CONTEXT_RETIRED", 4, "Context owner is closed.");
                if (owner is not null) return;
                var thread = new Thread(Run) { IsBackground = true, Name = "UDDL ledger " + bindings[0].LedgerId[..16] };
                try { thread.Start(); owner = thread; }
                catch (Exception e)
                {
                    startFailure = e; finished = true;
                    available.Dispose();
                    stopped.TrySetResult(); // No identity or service was acquired.
                    throw;
                }
            }
        }

        internal void Wake()
        {
            lock (lifecycleGate) { if (!finished) available.Set(); }
        }

        internal void Replace(Context original, Context replacement)
        {
            lock (lifecycleGate)
            {
                Errors.Require(!closing && !finished && original.StoppedSuccessfully,
                    "CONTEXT_CHANGED", 4, "Original context has not released its location.");
                int index = members.IndexOf(original);
                Errors.Require(index >= 0 &&
                    original.Target.DatabasePath.Equals(replacement.Target.DatabasePath, Paths.Comparison) &&
                    original.Target.InstanceRoot.Equals(replacement.Target.InstanceRoot, Paths.Comparison) &&
                    original.Target.LedgerId == replacement.Target.LedgerId && original.Target.GenesisHash == replacement.Target.GenesisHash &&
                    (SameTarget(original.Target, replacement.Target) || replacement.Registration.RecoveryAnchor is not null),
                    "CONTEXT_CHANGED", 4, "Replacement must preserve the validated location and ledger generation chain.");
                replacement.Bind(this);
                members[index] = replacement;
                available.Set();
            }
        }

        internal Task Stop()
        {
            Context[] snapshot;
            lock (lifecycleGate)
            {
                closing = true;
                snapshot = members.ToArray();
                if (owner is null && !finished)
                {
                    finished = true;
                    available.Dispose();
                    stopped.TrySetResult();
                }
                else if (!finished) available.Set();
            }
            foreach (var context in snapshot) _ = context.Stop();
            return stopped.Task;
        }

        private void Run()
        {
            MutationIdentityOwnership? identityOwnership = null;
            Exception? failure = null;
            try
            {
                identityOwnership = new MutationIdentityOwnership(bindings);
                var sharedOwnership = new MutationSharedOwnership(bindings);
                var sharedHistory = new MutationSharedHistory(bindings);
                Context[] initial;
                lock (lifecycleGate) initial = members.ToArray();
                foreach (var context in initial)
                    if (bindings.Any(target => target == context.Target)) context.StartForGroup();
                // A location added concurrently with startup is started only by
                // its admitted call, after setup authorization and input budgeting.
                int first = 0;
                while (true)
                {
                    Context[] snapshot; bool ending;
                    lock (lifecycleGate) { snapshot = members.ToArray(); ending = closing; }
                    // Install every newly admitted dependency on this same owner
                    // before any service turn in the snapshot. Unknown facts block
                    // dependent work until actual original inventories are read.
                    foreach (var member in snapshot)
                    {
                        identityOwnership.Register(member.Target);
                        sharedOwnership.Register(member.Target);
                        sharedHistory.Register(member.Target);
                    }
                    bool progressed = false;
                    for (int n = 0; n < snapshot.Length; n++)
                        progressed |= snapshot[(first + n) % snapshot.Length].RunTurn(identityOwnership, sharedOwnership, sharedHistory);
                    first = (first + 1) % snapshot.Length;
                    if (ending && snapshot.All(c => c.Stopped)) break;
                    if (!progressed) available.WaitOne(1000);
                }
            }
            catch (Exception e)
            {
                failure = e;
                Context[] snapshot;
                lock (lifecycleGate) { closing = true; snapshot = members.ToArray(); }
                foreach (var context in snapshot)
                {
                    try { context.FailOwner(e); }
                    catch (Exception cleanup) { failure = new AggregateException(failure, cleanup); }
                }
            }
            finally
            {
                // Each location has already released its borrow on this same
                // thread. Keep the identity lease through retired/reopen gaps.
                try { identityOwnership?.Dispose(); }
                catch (Exception e) { failure = failure is null ? e : new AggregateException(failure, e); }
                lock (lifecycleGate)
                {
                    finished = true;
                    try { available.Dispose(); }
                    catch (Exception e) { failure = failure is null ? e : new AggregateException(failure, e); }
                }
                if (failure is null) stopped.TrySetResult(); else stopped.TrySetException(failure);
            }
        }
    }

    internal sealed class Context
    {
        internal sealed record Call(Action<MutationService> Execute, Action<Exception> Refuse,
            Action<bool,long>? Removed=null, FrozenIntent? Resume=null, Task? Capture=null)
        {
            internal long? Admitted { get; private set; }
            internal bool TryEnqueue(BlockingCollection<Call> destination)
            {
                // A consumer may take this call before TryAdd returns. Sample at
                // the nonblocking admission boundary, before publishing the call.
                // An unsuccessful add never exposes this sample to a consumer.
                if (Removed is not null) Admitted=System.Diagnostics.Stopwatch.GetTimestamp();
                return destination.TryAdd(this);
            }
            internal void Selected() => Removed?.Invoke(false,Admitted!.Value);
            internal void Drain(Exception error)
            {
                try { Removed?.Invoke(true,Admitted!.Value); }
                catch(Exception) { /* original refusal remains primary; queued context carries the fault */ }
                Refuse(error);
            }
        }
        private readonly MutationDatabaseRegistration registration;
        private readonly ConcurrentQueue<Call> ordinary = new();
        private readonly BlockingCollection<Call> queue;
        private readonly BlockingCollection<Call> historyQueue = new(8);
        private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object lifecycleGate = new();
        private ContextGroup? group;
        private MutationService? service;
        private MutationSharedOwnership? sharedOwnership;
        private MutationSharedHistory? sharedHistory;
        private bool started, queuesDisposed, preferMaintenance;
        private const int MaxOrdinaryBurst = 2;
        // Start eligible for due work. Only ordinary FIFO selections consume this burst.
        private int ordinarySinceBackground = MaxOrdinaryBurst;
        private int authorityBurst;
        private bool recoveryOwed;

        // Only the group owner removes calls. Peek without searching or taking
        // an unready head. Retirement and admission serialize with the final take.
        private Call? TakeMatchingResume(FrozenIntent pending)
        {
            if (recoveryOwed || !ordinary.TryPeek(out var head) ||
                head.Capture?.IsCompletedSuccessfully != true || head.Resume is not { } intent ||
                intent.Request != pending.Request ||
                !intent.ManifestCopy().AsSpan().SequenceEqual(pending.ManifestCopy()) ||
                !intent.PayloadCopy().AsSpan().SequenceEqual(pending.PayloadCopy())) return null;
            lock (lifecycleGate)
            {
                if (Retired || !queue.TryTake(out var taken)) return null;
                recoveryOwed = true;
                authorityBurst = 0;
                ordinarySinceBackground = MaxOrdinaryBurst;
                return taken;
            }
        }
        private long nextRecovery, nextMaintenance;
        internal Task Ready => ready.Task;
        internal bool Stopped => stopped.Task.IsCompleted;
        internal bool StoppedSuccessfully => stopped.Task.IsCompletedSuccessfully;
        internal long InFlightBytes;
        internal MutationRecoveryObservation? RecoveryObservation;
        internal MutationRecoveryObservation? MaintenanceObservation;
        private volatile bool retired, firstSetupAuthorized;
        internal void AuthorizeFirstSetup(MutationAuthenticatedCall call)
        {
            if (registration.AllowFirstSetup && call.Binding.Operation == MutationCallOperation.Identity &&
                MutationCallBinding.SameTarget(Target, call.Binding.Target)) firstSetupAuthorized = true;
        }
        private ProjectionSamples? projectionSamples;

        // Attachment is serialized by the host gate. Stop may independently
        // retire a worker, including while the host installs its first slot.
        internal ProjectionSamples? AttachProjectionSamples(RegistrationSelection selection, long worker)
        {
            if (Retired) return null;
            var source = Volatile.Read(ref projectionSamples);
            if (source?.Selection != selection)
            {
                source?.Retire();
                source = new ProjectionSamples(selection, worker);
                Volatile.Write(ref projectionSamples, source);
            }
            if (!Retired) return source;
            DetachProjectionSamples();
            return null;
        }

        internal void ObserveProjection(ProjectionSamples.Publication captured, MutationRoutedStatus observation,
            ProjectionChange? signal = null)
        {
            if (!Retired && ReferenceEquals(captured.Owner, Volatile.Read(ref projectionSamples)) &&
                SameTarget(Target, observation.Target))
                captured.Complete(observation, signal);
        }

        internal void DetachProjectionSamples() => Interlocked.Exchange(ref projectionSamples, null)?.Retire();

        internal bool Retired
        {
            get => retired;
            private set
            {
                retired = value;
                if (value) DetachProjectionSamples();
            }
        }
        internal MutationDatabaseTarget Target => registration.Target;
        internal MutationDatabaseRegistration Registration => registration;
        internal ContextGroup Group => group ?? throw new InvalidOperationException("Context lacks a registered owner.");
        internal bool IsOwnerThread => group?.IsOwnerThread == true;
        private readonly MutationHost host;
        internal Context(MutationDatabaseRegistration registration, MutationHost host)
        { this.registration = registration; this.host=host; queue = new(ordinary, MaxQueuedCalls); }

        internal void Bind(ContextGroup owner)
        {
            if (group is not null) throw new InvalidOperationException("Context ownership cannot be rebound.");
            group = owner;
        }

        // Admission retains this exact Context object. Later reacquisition cannot
        // retarget queued work or replace the original request/P/A evidence.
        internal Task<T> Enqueue<T>(Func<MutationService, T> operation, Action releaseBudget, bool history = false, EventDiagnosticContext? diagnostic = null, FrozenIntent? resume = null)
        {
            if (IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            var queued=diagnostic?.Correlation.RequestId is not null?
                diagnostic.Prepare("SERVICE_REQUEST_STATE"):null;
            var completion=diagnostic?.Correlation.RequestId is not null?
                diagnostic.Prepare("SERVICE_REQUEST_STATE"):null;
            var captured=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            EventDiagnosticObligation? dequeue=null;
            void Removed(bool refuse,long inserted)
            {
                long removed=System.Diagnostics.Stopwatch.GetTimestamp();
                // Take may race with the QUEUED append. Measure before waiting for
                // that exact record, and never include retarget checks or execution.
                captured.Task.GetAwaiter().GetResult();
                diagnostic!.Exchange!.Removed(dequeue!,queued!.RecordId,Group.DiagnosticOwner,refuse,inserted,removed);
            }
            var executed=new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            int released=0,executionStarted=0;
            void Release(){if(Interlocked.Exchange(ref released,1)==0)releaseBudget();}
            try
            {
                if(diagnostic?.Exchange is not null)
                    dequeue=diagnostic.Prepare("PUBLICATION_DEQUEUED");
                lock (lifecycleGate)
                {
                    _ = Start();
                    if (Retired) throw new LedgerException("CONTEXT_RETIRED", 4, "Context cannot accept this call.");
                    var selectedQueue=history ? historyQueue : queue;
                    var call = new Call(
                        service => {
                            using var diagnosticScope=EventDiagnostics.Enter(diagnostic);
                            try
                            {
                                // No host/lifecycle lock is held here. Queue
                                // custody has its own bounded logging wait.
                                captured.Task.GetAwaiter().GetResult();
                                EventDiagnostics.State("EXECUTION_STARTED");
                                EventDiagnostics.RequireHealthy();
                                Volatile.Write(ref executionStarted,1);
                                // Capture the worker slot before execution. Only sample
                                // a result the authenticated caller already requested.
                                var samples = typeof(T) == typeof(MutationRoutedStatus)
                                    ? Volatile.Read(ref projectionSamples) : null;
                                var publication = samples?.BeginPublication();
                                var signal = samples is null ? null : service.TrackProjectionSample();
                                var result = operation(service);
                                if (publication is { } capture && result is MutationRoutedStatus status)
                                    ObserveProjection(capture, status, signal);
                                executed.TrySetResult(result);
                            }
                            catch(Exception error){executed.TrySetException(error);}
                            finally {Release();}
                        },
                        error => {executed.TrySetException(error);Release();},dequeue is null ? null : Removed, resume, captured.Task);
                    if (!call.TryEnqueue(selectedQueue))
                        throw new LedgerException("RESOURCE_LIMIT", 5, "Context queue is full; this call was not submitted to the service.") {
                            DiagnosticLimit=Errors.Measured("RESOURCE",null,selectedQueue.BoundedCapacity,
                                (long)selectedQueue.BoundedCapacity+1,"COUNT")
                        };
                }
                try
                {
                    queued?.Complete(EventDiagnostics.StateDetails("QUEUED"));
                    diagnostic?.RequireHealthy();
                    captured.TrySetResult();
                }
                catch(Exception error){captured.TrySetException(error);}
                Group.Wake();
            }
            catch(Exception error)
            {
                try { dequeue?.ResolveNotOccurred(); }
                catch(Exception logging) { diagnostic?.Failed(logging); }
                // No queue effect occurred. Both private reservations are
                // completed with the actual refusal, never a fictional queue.
                try {queued?.Complete(EventDiagnostics.StateDetails("BLOCKED","BLOCKED",
                    code:error is LedgerException le?le.Code:"UNEXPECTED_EXCEPTION",next:"WAIT_REPAIR"));}
                catch(Exception logging){diagnostic?.Failed(logging);}
                captured.TrySetException(error);executed.TrySetException(error);Release();
            }
            return CompleteReply();
            async Task<T> CompleteReply()
            {
                T result;
                try {result=await executed.Task.ConfigureAwait(false);}
                catch(Exception error)
                {
                    try
                    {
                        completion?.Complete(EventDiagnostics.StateDetails(
                            Volatile.Read(ref executionStarted)!=0?"EXECUTION_FINISHED":"BLOCKED",
                            Volatile.Read(ref executionStarted)!=0?"UNCERTAIN":"BLOCKED",
                            code:error is LedgerException le?le.Code:error is EventLogFailure?
                                "EVENT_LOG_PERSISTENCE_FAILED":"UNEXPECTED_EXCEPTION",
                            next:"LOOKUP"));
                    }
                    catch(Exception logging){diagnostic?.Failed(logging);}
                    throw EventDiagnostics.WithLoggingFailure(error,diagnostic);
                }
                if(result is MutationRoutedObservation observed)
                    completion?.Complete(EventDiagnostics.ObservationDetails("EXECUTION_FINISHED",observed.Request));
                else completion?.Complete(EventDiagnostics.StateDetails("EXECUTION_FINISHED"));
                diagnostic?.RequireHealthy();
                return result;
            }
        }

        internal Task Start()
        {
            lock (lifecycleGate)
            {
                if (Retired) return Task.FromException(new LedgerException("CONTEXT_RETIRED", 4, "Context has retired."));
                if (!started)
                {
                    try { Group.Start(); started = true; Group.Wake(); }
                    catch (Exception e)
                    {
                        Retired = true; ready.TrySetException(e);
                        try { queue.CompleteAdding(); historyQueue.CompleteAdding(); DisposeQueues(); stopped.TrySetResult(); }
                        catch (Exception cleanup) { stopped.TrySetException(cleanup); }
                    }
                }
                return ready.Task;
            }
        }

        internal void StartForGroup()
        {
            lock (lifecycleGate) { if (!Retired) started = true; }
        }

        internal Task Stop()
        {
            lock (lifecycleGate)
            {
                if (!Retired)
                {
                    Retired = true; queue.CompleteAdding(); historyQueue.CompleteAdding();
                    if (started) Group.Wake();
                }
                if (!started && !Stopped)
                {
                    ready.TrySetCanceled();
                    try { DisposeQueues(); stopped.TrySetResult(); }
                    catch (Exception e) { stopped.TrySetException(e); }
                }
                return stopped.Task;
            }
        }

        private void DisposeQueues()
        {
            lock (lifecycleGate)
            {
                if (queuesDisposed) return;
                try { queue.Dispose(); } finally { historyQueue.Dispose(); }
                queuesDisposed = true;
            }
        }

        // Exactly one bounded service turn per scheduler visit. Authority traffic
        // has reserved capacity, with an ordinary turn after at most four calls.
        // A request advances at most one event and never holds this thread while
        // waiting for a client, projection or another transaction.
        internal bool RunTurn(MutationIdentityOwnership identityOwnership, MutationSharedOwnership shared, MutationSharedHistory knownHistory)
        {
            lock (lifecycleGate) { if (!started || Stopped) return false; }
            string? projector = null;
#if UDDL_WAL_TARGET_READER
            if (service is null && registration.AllowFirstSetup)
            {
                try { projector = host.EventLog?.AutomaticProjector(Target); }
                catch (Exception e) { FailOwner(e); return true; }
            }
#endif
            var background=host.EventLog?.ForTarget(Target);
            using var backgroundDiagnostic=EventDiagnostics.Enter(background is null ? null :
                background with {DispatchOwner=Group.DiagnosticOwner});
            if (service is null)
            {
                if (Retired) { FailOwner(new LedgerException("CONTEXT_RETIRED", 4, "Context closed before opening.")); return true; }
                try
                {
                    service = MutationService.Open(Target.InstanceRoot, registration.ServiceRoot, registration.CheckpointRoot,
                        expectedTarget: Target, identityOwnership: identityOwnership, firstSetupAuthorized: firstSetupAuthorized,
                        registration: registration, projector: projector);
                    service.ValidateTarget(Target);
                    service.BlockSource = () => Volatile.Read(ref projectionSamples)?.Blocks;
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                    if (OperatingSystem.IsLinux() && host.ReplayTest is { } observer)
                        service.BindCustodyTest(observer);
#endif
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                    if (OperatingSystem.IsLinux() && host.ReplayTest is { } walHook &&
                        background?.Correlation.LocationId is Guid location && location != Guid.Empty)
                        service.BindWalTest(walHook, location);
#endif
                    sharedOwnership = shared;
                    service.BindSharedOwnership(shared);
                    sharedHistory = knownHistory;
                    service.BindSharedHistory(knownHistory);
                    service.ReconcileServiceLog(EventDiagnostics.Current);
                    EventDiagnostics.RequireHealthy();
                    ready.TrySetResult();
                }
                catch (Exception e) { FailOwner(e, EventDiagnostics.Current); }
                return true;
            }

            Call? next = null;
            bool backgroundAllowed = !Retired && (ordinarySinceBackground == MaxOrdinaryBurst || queue.Count == 0);
            bool recoveryDue = Environment.TickCount64 >= nextRecovery;
            bool maintenanceDue = knownHistory.HasOtherLocations && Environment.TickCount64 >= nextMaintenance;
            if (authorityBurst < 4 && historyQueue.TryTake(out next)) authorityBurst++;
            else if (backgroundAllowed && recoveryDue && (!maintenanceDue || !preferMaintenance))
            {
                next = new(service => {
                    Call? preferred = null;
                    service.MaintainProjectionReaderLeases();
                    var observed = service.AdvanceRetainedImport() ?? service.AdvanceRegistrationRecovery() ??
                        service.AdvanceNextPending(intent => (preferred = TakeMatchingResume(intent)) is not null);
                    if (preferred is not null)
                    {
                        // Keep the recovery due, including on ordinary refusal.
                        next = preferred;
                        Dispatch(preferred);
                        return;
                    }
                    Volatile.Write(ref RecoveryObservation, observed);
                    FinishRecovery();
                }, error => {
                    Volatile.Write(ref RecoveryObservation, new(null,
                        error is LedgerException ledgerError ? ledgerError.Code : "RECOVERY_UNCERTAIN", false));
                    FinishRecovery();
                });
            }
            else if (backgroundAllowed && maintenanceDue)
            {
                // Maintenance cannot renew the FIFO allowance for an already due recovery.
                if (!recoveryDue) ordinarySinceBackground = 0;
                preferMaintenance = false;
                next = new(service => {
                    try
                    {
                        var observed = service.MaintainKnownLocation();
                        var prior = Volatile.Read(ref MaintenanceObservation);
                        Volatile.Write(ref MaintenanceObservation, observed);
                        if (observed.Code is not "MAINTENANCE_CURRENT" and not "MAINTENANCE_COPY_COMPLETED" && prior?.Code != observed.Code)
                            System.Diagnostics.Trace.TraceWarning("UDDL independent maintenance at {0}: {1}", Target.DatabasePath, observed.Code);
                    }
                    finally { nextMaintenance = Environment.TickCount64 + 1000; }
                }, error => {
                    Volatile.Write(ref MaintenanceObservation, new(null,
                        error is LedgerException ledgerError ? ledgerError.Code : "MAINTENANCE_UNCERTAIN", false));
                    nextMaintenance = Environment.TickCount64 + 1000;
                });
            }
            else if (queue.TryTake(out next))
            {
                authorityBurst = 0;
                ordinarySinceBackground = Math.Min(ordinarySinceBackground + 1, MaxOrdinaryBurst);
            }
            else if (historyQueue.TryTake(out next)) authorityBurst = 1;

            if (next is null)
            {
                if (Retired && queue.IsCompleted && historyQueue.IsCompleted) { Finish(); return true; }
                return false;
            }
            void FinishRecovery()
            {
                recoveryOwed = false;
                ordinarySinceBackground = 0;
                preferMaintenance = true;
                nextRecovery = Environment.TickCount64 + 1000;
            }
            void Dispatch(Call selected)
            {
                selected.Selected();
                service.ValidateTarget(Target);
                selected.Execute(service);
            }
            try { Dispatch(next); }
            catch (Exception e)
            {
                if (e is LedgerException { Code: "LOCATION_IDENTITY_UNAVAILABLE" or "LOCATION_UNAVAILABLE" })
                {
                    System.Diagnostics.Trace.TraceWarning("UDDL location {0} left active maintenance: location or identity unavailable.", Target.DatabasePath);
                    _ = Stop();
                }
                next.Refuse(e);
            }
            finally
            {
                try { sharedOwnership?.Refresh(service); }
                finally { sharedHistory?.Refresh(service); }
            }
            return true;
        }

        internal void FailOwner(Exception error, EventDiagnosticContext? opening = null)
        {
            if (Stopped) return;
            using var diagnosticScope=EventDiagnostics.Enter(opening ?? host.EventLog?.ForTarget(Target));
            EventDiagnostics.Emit("COMPONENT_FAILED",new{error=EventDiagnostics.Error(error)});
            error = EventDiagnostics.ColdOpenFailure(error, opening);
            ready.TrySetException(error);
            _ = Stop();
            if (Stopped) return; // Never started; Stop released only empty queues.
            while (historyQueue.TryTake(out var call)) call.Drain(error);
            while (queue.TryTake(out var call)) call.Drain(error);
            Finish();
        }

        private void Finish()
        {
            Exception? failure = null;
            void Release(Action action)
            {
                try { action(); }
                catch (Exception e) { failure = failure is null ? e : new AggregateException(failure, e); }
            }
            if (service is not null)
            {
                var closingService = service;
                Release(() => sharedOwnership?.Refresh(closingService));
                Release(() => sharedHistory?.Refresh(closingService));
                Release(() => sharedOwnership?.Detach(closingService));
                Release(() => sharedHistory?.Detach(closingService));
                Release(closingService.Dispose);
                service = null;
            }
            try { DisposeQueues(); }
            catch (Exception e) { failure = failure is null ? e : new AggregateException(failure, e); }
            // This confirms only location release. The group still owns identity
            // exclusion until host shutdown, including location reactivation gaps.
            // This coordinates unresolved shared work; it is not an identity ban.
            if (failure is null) stopped.TrySetResult(); else stopped.TrySetException(failure);
        }
    }
}
