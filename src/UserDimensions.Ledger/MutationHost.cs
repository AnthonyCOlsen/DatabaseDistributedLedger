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
[SupportedOSPlatform("windows")]
internal sealed class MutationHost : IDisposable
{
    private const int MaxContexts = 64, MaxQueuedCalls = 32;
    private readonly object gate = new();
    private readonly Dictionary<string, Context> contexts = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ContextGroup> groups = new();
    private bool stopped, catalogReady;
    private readonly object admissionGate = new();
    private readonly MutationAdmissionCatalog? admission;
    private readonly HashSet<Session> sessions = new();
    private const int MaxSessions = 64;
    private long inFlightBytes;
    private const long MaxHostBytes = 128L * 1024 * 1024, MaxContextBytes = 32L * 1024 * 1024;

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
            if (!contexts.TryAdd(target.DatabasePath, new Context(registration)))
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
                    contexts[pair.Key] = new Context(resolved);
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
        => a.Equals(b, StringComparison.OrdinalIgnoreCase) ||
           a.StartsWith(Path.EndsInDirectorySeparator(b) ? b : b + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
           b.StartsWith(Path.EndsInDirectorySeparator(a) ? a : a + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    internal Session Connect(MutationDatabaseTarget supplied)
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
            var session = new Session(this, target);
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
        => a.DatabasePath.Equals(b.DatabasePath, StringComparison.OrdinalIgnoreCase) &&
           a.InstanceRoot.Equals(b.InstanceRoot, StringComparison.OrdinalIgnoreCase) &&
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
            MutationClientConnection.VerifyTargetIdentity(target);
            admission.Retain(registration); // No key creation or request submission.
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(stopped, this);
                contexts.EnsureCapacity(contexts.Count + 1);
                groups.EnsureCapacity(groups.Count + 1);
                var context = new Context(registration);
                try
                {
                    var group = groups.FirstOrDefault(g => g.LedgerId == target.LedgerId && g.GenesisHash == target.GenesisHash);
                    if (group is null) { group = new ContextGroup(new[] { context }); groups.Add(group); }
                    else group.Add(context);
                    contexts.Add(target.DatabasePath, context);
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
            MutationClientConnection.VerifyTargetIdentity(call.Binding.Target);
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
                var replacement = new Context(resolved);
                try { prior.Group.Replace(prior, replacement); }
                catch { _ = replacement.Stop(); throw; }
                contexts[resolved.Target.DatabasePath] = replacement;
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
        Func<MutationService, T> operation, int payloadBytes, bool authorityTraffic = false)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (original.IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            var context = AcquireContext(original, call);
            var budget = Reserve(context, payloadBytes, history: authorityTraffic);
            try
            {
                context.AuthorizeFirstSetup(call);
                return context.Enqueue(operation, budget.Dispose, history: authorityTraffic);
            }
            catch { budget.Dispose(); throw; }
        }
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

        var replacement = new Context(context.Registration);
        try { context.Group.Replace(context, replacement); }
        catch { _ = replacement.Stop(); throw; }
        contexts[context.Target.DatabasePath] = replacement;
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
        Errors.Require(bytes > 0 && bytes <= contextLimit &&
            Volatile.Read(ref inFlightBytes) <= hostLimit - bytes &&
            Volatile.Read(ref context.InFlightBytes) <= contextLimit - bytes,
            "RESOURCE_LIMIT", 5, "Host/context retained-input budget exhausted; call was not queued.");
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
    private async Task<Session> Reopen(Context original, MutationAuthenticatedCall call)
    {
        Task ready;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(stopped, this);
            if (original.IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            ready = AcquireContext(original, call).Start();
        }
        await ready.ConfigureAwait(false);
        return Connect(original.Target);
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
            foreach (var session in sessions.ToArray()) session.Dispose();
            completions = contexts.Values.Select(c => c.Stop()).Concat(groups.Select(g => g.Stop())).ToArray();
        }
        // Never hold the registry lock during I/O, draining or thread-affine disposal.
        Task.WhenAll(completions).GetAwaiter().GetResult();
    }

    internal sealed class Session : IDisposable
    {
        private readonly MutationHost host;
        private readonly MutationDatabaseTarget target;
        private readonly MutationAuthenticatedCall.Challenges challenges = new();
        private int closed;
        internal Session(MutationHost host, MutationDatabaseTarget target) { this.host = host; this.target = target; }
        internal MutationDatabaseTarget Target => target;

        private MutationCallBinding Bind(MutationDatabaseTarget supplied, MutationCallOperation operation,
            Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref closed) != 0, this);
            var call = MutationCallBinding.Create(supplied, operation, request, intent, position, consent, historyInput, configuration);
            // Every ordinary call supplies its target. A session cannot substitute
            // missing fields or silently retarget another registered database.
            if (!MutationCallBinding.SameTarget(target, call.Target))
                throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Call target differs from this session's original database binding.");
            return call;
        }

        internal MutationDatabaseChallenge Challenge(MutationDatabaseTarget supplied, MutationCallOperation operation,
            Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null)
            => challenges.Issue(Bind(supplied, operation, request, intent, position, consent, historyInput, configuration));

        private MutationAuthenticatedCall Authenticate(MutationDatabaseTarget supplied, MutationDatabaseProof proof,
            MutationCallOperation operation, Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
            MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null)
            => challenges.Consume(Bind(supplied, operation, request, intent, position, consent, historyInput, configuration), proof);

        private Task<MutationRoutedObservation> Call(MutationAuthenticatedCall call,
            Func<MutationService, MutationRequestObservation> operation, int payloadBytes = 1024, bool authorityTraffic = false)
            => host.Submit(host.Resolve(call), call, service => new MutationRoutedObservation(target, operation(service)), payloadBytes, authorityTraffic);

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
        internal Task<MutationRoutedStatus> Status(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid correlation)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Status, correlation);
            return host.Submit(host.Resolve(call), call, service => service.Status(call, correlation), 1024);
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
            return host.Reopen(host.Resolve(call), call);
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
        internal Task<MutationRoutedObservation> Prepare(MutationDatabaseTarget supplied, MutationDatabaseProof proof, FrozenIntent intent)
        {
            ArgumentNullException.ThrowIfNull(intent);
            var call = Authenticate(supplied, proof, MutationCallOperation.Prepare, intent.Request, intent);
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
            return Call(call, service => service.Resume(call, intent), checked(intent.EncodedSize + 1024), IsRevocation(intent));
        }
        internal Task<MutationRoutedObservation> ResumeRetained(MutationDatabaseTarget supplied, MutationDatabaseProof proof, Guid request)
        {
            var call = Authenticate(supplied, proof, MutationCallOperation.Resume, request);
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
                    !members.Any(c => c.Target.DatabasePath.Equals(context.Target.DatabasePath, StringComparison.OrdinalIgnoreCase)),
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
                    original.Target.DatabasePath.Equals(replacement.Target.DatabasePath, StringComparison.OrdinalIgnoreCase) &&
                    original.Target.InstanceRoot.Equals(replacement.Target.InstanceRoot, StringComparison.OrdinalIgnoreCase) &&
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
        private sealed record Call(Action<MutationService> Execute, Action<Exception> Refuse);
        private readonly MutationDatabaseRegistration registration;
        private readonly BlockingCollection<Call> queue = new(MaxQueuedCalls);
        private readonly BlockingCollection<Call> historyQueue = new(8);
        private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object lifecycleGate = new();
        private ContextGroup? group;
        private MutationService? service;
        private MutationSharedOwnership? sharedOwnership;
        private MutationSharedHistory? sharedHistory;
        private bool started, queuesDisposed, backgroundLast, preferMaintenance;
        private int authorityBurst;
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
        internal bool Retired { get => retired; private set => retired = value; }
        internal MutationDatabaseTarget Target => registration.Target;
        internal MutationDatabaseRegistration Registration => registration;
        internal ContextGroup Group => group ?? throw new InvalidOperationException("Context lacks a registered owner.");
        internal bool IsOwnerThread => group?.IsOwnerThread == true;
        internal Context(MutationDatabaseRegistration registration) => this.registration = registration;

        internal void Bind(ContextGroup owner)
        {
            if (group is not null) throw new InvalidOperationException("Context ownership cannot be rebound.");
            group = owner;
        }

        // Admission retains this exact Context object. Later reacquisition cannot
        // retarget queued work or replace the original request/P/A evidence.
        internal Task<T> Enqueue<T>(Func<MutationService, T> operation, Action releaseBudget, bool history = false)
        {
            if (IsOwnerThread) throw new InvalidOperationException("Reentrant host dispatch is unsupported.");
            lock (lifecycleGate)
            {
                _ = Start();
                if (Retired) throw new LedgerException("CONTEXT_RETIRED", 4, "Context cannot accept this call.");
                var reply = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
                if (!(history ? historyQueue : queue).TryAdd(new(
                    service => { try { reply.TrySetResult(operation(service)); } finally { releaseBudget(); } },
                    error => { try { reply.TrySetException(error); } finally { releaseBudget(); } })))
                    throw new LedgerException("RESOURCE_LIMIT", 5, "Context queue is full; this call was not submitted to the service.");
                Group.Wake();
                return reply.Task;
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
            if (service is null)
            {
                if (Retired) { FailOwner(new LedgerException("CONTEXT_RETIRED", 4, "Context closed before opening.")); return true; }
                try
                {
                    service = MutationService.Open(Target.InstanceRoot, registration.ServiceRoot, registration.CheckpointRoot,
                        expectedTarget: Target, identityOwnership: identityOwnership, firstSetupAuthorized: firstSetupAuthorized,
                        registration: registration);
                    service.ValidateTarget(Target);
                    sharedOwnership = shared;
                    service.BindSharedOwnership(shared);
                    sharedHistory = knownHistory;
                    service.BindSharedHistory(knownHistory);
                    ready.TrySetResult();
                }
                catch (Exception e) { FailOwner(e); }
                return true;
            }

            Call? next = null;
            bool backgroundAllowed = !Retired && (!backgroundLast || queue.Count == 0);
            bool recoveryDue = Environment.TickCount64 >= nextRecovery;
            bool maintenanceDue = knownHistory.HasOtherLocations && Environment.TickCount64 >= nextMaintenance;
            if (authorityBurst < 4 && historyQueue.TryTake(out next)) authorityBurst++;
            else if (backgroundAllowed && recoveryDue && (!maintenanceDue || !preferMaintenance))
            {
                backgroundLast = true; preferMaintenance = true;
                next = new(service => {
                    try { Volatile.Write(ref RecoveryObservation,
                        service.AdvanceRetainedImport() ?? service.AdvanceRegistrationRecovery() ?? service.AdvanceNextPending()); }
                    finally { nextRecovery = Environment.TickCount64 + 1000; }
                }, error => {
                    Volatile.Write(ref RecoveryObservation, new(null,
                        error is LedgerException ledgerError ? ledgerError.Code : "RECOVERY_UNCERTAIN", false));
                    nextRecovery = Environment.TickCount64 + 1000;
                });
            }
            else if (backgroundAllowed && maintenanceDue)
            {
                backgroundLast = true; preferMaintenance = false;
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
            else if (queue.TryTake(out next)) { authorityBurst = 0; backgroundLast = false; }
            else if (historyQueue.TryTake(out next)) authorityBurst = 1;

            if (next is null)
            {
                if (Retired && queue.IsCompleted && historyQueue.IsCompleted) { Finish(); return true; }
                return false;
            }
            try { service.ValidateTarget(Target); next.Execute(service); }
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

        internal void FailOwner(Exception error)
        {
            if (Stopped) return;
            ready.TrySetException(error);
            _ = Stop();
            if (Stopped) return; // Never started; Stop released only empty queues.
            while (historyQueue.TryTake(out var call)) call.Refuse(error);
            while (queue.TryTake(out var call)) call.Refuse(error);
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
