using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Client adapter lifetime owner. Does not open LedgerInstance, take the service's
// identity lease, sign events or claim publication from a transport success.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed class MutationClientConnection : IDisposable
{
    internal MutationDatabaseTarget DiagnosticTarget => target;
    private readonly object gate = new();
    private readonly MutationDatabaseTarget target;
    private readonly SigningIdentity identity;
    private readonly MutationDatabaseProofSigner proof;
    private readonly MutationClientRoute route;
    private readonly MutationClientSpool spool;
    private MutationPipeClient client;
    private bool active, disposed, keyDisposed;
    private MutationRegistration? binding;

    private MutationClientConnection(MutationDatabaseTarget target, SigningIdentity identity,
        MutationClientRoute route, MutationClientSpool spool)
    {
        this.target = target; this.identity = identity; this.route = route; this.spool = spool;
        proof = new(identity, target);
        client = route.Connect(target, proof);
    }

    internal static MutationClientConnection Open(MutationDatabaseTarget target, string clientRoot, MutationClientRoute route)
    {
        target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        // Protected provisioning supplies the route. Opening this connection
        // cannot provision or repair a missing spool.
        var identity = ReadOriginal(target);
        try
        {
            var spool = new MutationClientSpool(clientRoot, target, new(), route);
            return new(target, identity, route, spool);
        }
        catch { identity.Dispose(); throw; }
    }

    internal static SigningIdentity ReadOriginal(MutationDatabaseTarget target) => MutationOriginalIdentity.ReadOriginal(target);

    internal static void VerifyTargetIdentity(MutationDatabaseTarget target)
    {
        using var verified = ReadOriginal(target);
    }

    private MutationPipeClient Begin()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(!active, "CLIENT_CONNECTION_BUSY", 5, "Another operation owns this connection.");
            active = true;
            return client;
        }
    }
    private void End()
    {
        lock (gate)
        {
            active = false;
            if (disposed) DisposeKey();
        }
    }
    private void DisposeKey()
    {
        if (!keyDisposed) { keyDisposed = true; identity.Dispose(); }
    }
    private void VerifyOriginal()
    {
        // A cached key is not permission to continue after original identity loss.
        // The temporary verified key is erased; only the narrow proof owner signs.
        using var current = ReadOriginal(target);
    }

    // Public original identity only, copied under this connection's lifetime
    // owner. This is neither current master authority nor projection freshness.
    // No additional service preflight or new credential is created here.
    internal byte[] CaptureOriginalIdentity()
    {
        _ = Begin();
        try
        {
            VerifyOriginal();
            Errors.Require(binding is not null, "CLIENT_BINDING_UNAVAILABLE", 4,
                "The connection has no authenticated original database binding.");
            var bytes = new byte[144];
            target.InstanceId.TryWriteBytes(bytes.AsSpan(0, 16), true, out _);
            StrictJson.Hex(target.Signer, 32).CopyTo(bytes, 16);
            StrictJson.Hex(target.LedgerId, 32).CopyTo(bytes, 48);
            StrictJson.Hex(target.GenesisHash, 64).CopyTo(bytes, 80);
            return bytes;
        }
        finally { End(); }
    }

    internal async Task<MutationPipeReply> CountersignConsent(Guid request, MutationConsentInput input,
        bool recoverOnly, CancellationToken stop)
    {
        var pipe = Begin();
        try
        {
            VerifyOriginal();
            using var retained = spool.Consent(request, input, recoverOnly);
            return await pipe.CountersignConsent(retained, stop).ConfigureAwait(false);
        }
        finally { End(); }
    }

    internal MutationClientSpool.Lease Capture(Guid originalRequest, Guid business, IntentEvent[] effects)
    {
        _ = Begin();
        try
        {
            VerifyOriginal();
            Errors.Require(binding is not null, "CLIENT_BINDING_UNAVAILABLE", 4,
                "Obtain the authenticated database binding before freezing a new request.");
            var original = new InstanceManifest(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash));
            var frozen = FrozenIntent.Capture(new(originalRequest, business, original, binding!.Epoch), effects);
            var frozenObservation=NativeCommitEventLog.PrepareFrozen(target,frozen.Request,frozen.Count);
            var retained=spool.Freeze(frozen);
            try
            {
                frozenObservation?.Complete(new{required_count=EventLogSchema.Number(frozen.Count)});
                EventDiagnostics.RequireHealthy();
                return retained;
            }
            catch {retained.Dispose();throw;} // Preserve frozen evidence; release only this lease.
        }
        finally { End(); }
    }

    // Called only at a qualified native retained-effects completion boundary,
    // never for SQLITE_ROW, inner RELEASE or an unfinished explicit transaction.
    internal MutationClientRequest CaptureRequest(Guid request, Guid business, IntentEvent[] effects, int nativeResult)
    {
        var frozen = Capture(request, business, effects);
        try
        {
            frozen.RecordNativeResult(nativeResult);
            return new(this, frozen, frozen.ReadNativeDiagnostics());
        }
        catch { frozen.Dispose(); throw; }
    }

    internal MutationNativeRequest RecoverRequest(Guid originalRequest)
    {
        MutationClientSpool.Lease frozen;
        try { frozen = Recover(originalRequest); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            // Missing F permits only the existing service-retained recovery
            // contract. Corruption, permission failures and uncertain diagnostics
            // are NOT converted into missing evidence or a replacement request.
            _ = Begin();
            try
            {
                VerifyOriginal();
                var reference = spool.Reference(originalRequest);
                try { return new MutationRetainedNativeRequest(this, originalRequest, reference); }
                catch { reference.Dispose(); throw; }
            }
            finally { End(); }
        }
        try { return new MutationClientRequest(this, frozen, frozen.ReconcileNativeDiagnostics()); }
        catch { frozen.Dispose(); throw; }
    }

    // Explicit service-observation route, not fallback after a native diagnostic
    // failure. The protected spool retains the original GUID under ownership;
    // no client F/native-result fact is inferred or repaired by this route.
    internal MutationNativeRequest OpenServiceReference(Guid originalRequest)
    {
        _ = Begin();
        try
        {
            VerifyOriginal();
            var reference = spool.Reference(originalRequest);
            try { return new MutationRetainedNativeRequest(this, originalRequest, reference,
                "CLIENT_NATIVE_EVIDENCE_UNOBSERVED"); }
            catch { reference.Dispose(); throw; }
        }
        finally { End(); }
    }

    internal MutationClientSpool.Lease Freeze(FrozenIntent intent)
    {
        _ = Begin();
        try { VerifyOriginal(); return spool.Freeze(intent); }
        finally { End(); }
    }
    internal MutationClientSpool.Lease Recover(Guid originalRequest)
    {
        _ = Begin();
        try { VerifyOriginal(); return spool.Open(originalRequest); }
        finally { End(); }
    }
    internal async Task<MutationPipeReply> ReconcilePublication(Guid originalRequest, byte[] exactBody, bool compress, CancellationToken stop)
    {
        var pipe = Begin();
        try
        {
            VerifyOriginal();
            Errors.Require(binding is not null && spool.Discover().Contains(originalRequest),
                "CLIENT_CORRELATION_INVALID", 4, "Management recovery requires its retained original reference and database binding.");
            using var reference = spool.Reference(originalRequest);
            var original = new InstanceManifest(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash));
            // This is only an exact comparison candidate, not a newly staged F.
            // A different original epoch/manifest/body is refused by the service.
            var exact = FrozenIntent.Capture(new(originalRequest, originalRequest, original, binding!.Epoch),
                [new IntentEvent(originalRequest, exactBody, compress)]);
            return await pipe.ReconcilePublication(exact, stop).ConfigureAwait(false);
        }
        finally { End(); }
    }

    internal IReadOnlyList<Guid> DiscoverLocal()
    {
        _ = Begin();
        try { VerifyOriginal(); return spool.Discover(); }
        finally { End(); }
    }

    private async Task<MutationPipeReply> Call(Func<MutationPipeClient, Task<MutationPipeReply>> invoke)
    {
        var current = Begin();
        try
        {
            VerifyOriginal();
            var reply = await invoke(current).ConfigureAwait(false);
            if (!reply.Retrieved) binding = null;
            else if (reply.Registration is { } observed) binding = observed.Registration;
            // Binding is correlation only. Prepare and every signature still
            // require fresh service identity, epoch and canonical authority.
            return reply;
        }
        catch { binding = null; throw; }
        finally { End(); }
    }

#if UDDL_WAL_TARGET_READER
    internal Task<MutationPipeReply> Identity(Guid correlation, CancellationToken stop)
        => Call(c => c.Identity(correlation, stop));

    internal Task<MutationPipeReply> SubscribeIdentity(Guid correlation, CancellationToken stop)
#else
    internal Task<MutationPipeReply> Identity(Guid correlation, CancellationToken stop)
#endif
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        => Call(async c =>
        {
            var result = await c.Identity(correlation, stop).ConfigureAwait(false);
            if (result.Retrieved && result.Registration is not null && !result.LoggingFailure)
                await c.StartFeed(stop).ConfigureAwait(false);
            return result;
        });

    internal PilotReceiver? Feed => client.Feed;
#else
        => Call(c => c.Identity(correlation, stop));
#endif
    internal Task<MutationPipeReply> ReadBarrier(Guid correlation, CancellationToken stop)
        => Call(c => c.ReadBarrier(correlation, stop));
    internal async Task<MutationPipeReply> OpenProjection(ProjectionSession session, Guid request, CancellationToken stop)
    {
        _ = Begin();
        try
        {
            VerifyOriginal();
            Errors.Require(binding is not null, "CLIENT_BINDING_UNAVAILABLE", 4,
                "A projection requires the authenticated original identity.");
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            // A notice only closes admission. The normal fence-first proof and
            // fresh snapshot lease are still required, even after a ready push.
            var feed = Feed;
            Errors.Require(feed is not null, "PROJECTION_RECOVERY_REQUIRED", 4, "Missing projection subscription.");
            session.Feed = feed;
            var reply = await session.Open(route.Connect(target, proof), request, stop).ConfigureAwait(false);
            if (reply.ProjectionRead is { } grant && feed!.Current.Generation != grant.Generation)
            {
                session.Dispose();
                throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4, "Projection generation unavailable.");
            }
            return reply;
#else
            return await session.Open(route.Connect(target, proof), request, stop).ConfigureAwait(false);
#endif
        }
        finally { End(); }
    }

    internal MutationRoutedProjectionRead? LocalRead(ProjectionSession session, Guid request, Guid generation,
        CancellationToken stop, bool snapshotPinned)
    {
        _ = Begin();
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        try
        {
            if (Feed is null || Feed != session.Feed) return null;
            var read = session.Acquire(request, generation, VerifyOriginal, () => route.Connect(target, proof), stop,
                snapshotPinned);
            if (Feed != session.Feed || Feed?.Current.Generation != generation) return null;
            return read;
        }
#else
        try { return session.Acquire(request, generation, VerifyOriginal, () => route.Connect(target, proof), stop); }
#endif
        finally { End(); }
    }

    internal Task<MutationPipeReply> ProjectionRead(Guid leaseId, Guid? generation, bool release, int position, CancellationToken stop)
        => Call(c => c.ProjectionRead(leaseId, generation, release, position, stop));
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    internal Task<MutationRoutedProjectionHint> WaitProjectionHint(CancellationToken stop)
        => throw new InvalidOperationException("Use the authenticated projection subscription.");
#else
    internal async Task<MutationRoutedProjectionHint> WaitProjectionHint(CancellationToken stop)
    {
        var reply = await Call(c => c.WaitProjectionHint(Guid.NewGuid(), stop)).ConfigureAwait(false);
        return reply.ProjectionHint ?? throw new LedgerException(reply.Code, reply.Code == "RESOURCE_LIMIT" ? 5 : 4,
            "The original projection advisory stream is unavailable.");
    }
#endif
    internal async Task<Guid?> DiscoverProjectionWork(CancellationToken stop)
    {
        var reply = await Call(c => c.DiscoverProjectionWork(Guid.NewGuid(), stop)).ConfigureAwait(false);
        if (reply.ProjectionWork is not { } work)
            throw new LedgerException(reply.Code, reply.PossibleSubmission ? 6 : 4,
                "Reconcile the original projection work before proceeding.");
        return work.ReplayId;
    }

    internal async Task<MutationRoutedConfiguration> ReadProjectionConfiguration(CancellationToken stop)
    {
        var reply = await Call(c => c.Configuration(null, stop)).ConfigureAwait(false);
        return reply.Configuration ?? throw new LedgerException(reply.Code, 4,
            "The original projection configuration could not be read.");
    }
    internal async Task<MutationRoutedProjectionClaim> ClaimProjection(Guid replayId, CancellationToken stop)
    {
        var reply = await Call(c => c.ClaimProjection(replayId, stop)).ConfigureAwait(false);
        return reply.ProjectionClaim ?? throw new LedgerException(reply.Code, reply.Code == "RESOURCE_LIMIT" ? 5 : 4,
            "The original projector context could not reserve this replay.");
    }
    internal async Task<MutationRoutedProjectionExecution> ExecuteProjection(Guid replayId, CancellationToken stop)
    {
        var reply = await Call(c => c.ExecuteProjection(replayId, stop)).ConfigureAwait(false);
        return reply.ProjectionExecution ?? throw new LedgerException(reply.Code, reply.PossibleSubmission ? 6 : 4,
            "The original projection execution requires reconciliation.");
    }
    internal async Task<ProjectionReplayPlan> CaptureProjectionPlan(long delaySeconds, ResourceLimits limits,
        IReadOnlySet<string>? previouslyProjectedSignedHashes, CancellationToken stop)
    {
        LedgerInstance.ValidateProjectionDelay(delaySeconds);
        var reply = await Call(c => c.ProjectionHistory(Guid.NewGuid(), stop)).ConfigureAwait(false);
        if (!reply.Retrieved || reply.History is null)
            throw new LedgerException(reply.Code, reply.Code == "RESOURCE_LIMIT" ? 5 : 4,
                "The authenticated original projection history is unavailable.");
        long cutoff = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - delaySeconds * 1000;
        return ProjectionReplayPlan.Create(target, reply.History.Select(block => block.Raw), cutoff, limits,
            stop, previouslyProjectedSignedHashes);
    }
    internal Task<MutationPipeReply> DiscoverRetained(Guid correlation, CancellationToken stop)
        => Call(c => c.Discover(correlation, stop));
    internal Task<MutationPipeReply> Cancel(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.Cancel(frozen, stop));
    internal Task<MutationPipeReply> Prepare(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.Prepare(frozen, stop));
    internal Task<MutationPipeReply> HistoricalPublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.HistoricalPublication(frozen, stop));
    internal Task<MutationPipeReply> PreparePublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.PreparePublication(frozen, stop));
    internal Task<MutationPipeReply> Lookup(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.Lookup(frozen, stop));
    internal Task<MutationPipeReply> Resume(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.Resume(frozen, stop));
    internal Task<MutationPipeReply> ResumePublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Call(c => c.ResumePublication(frozen, stop));
    internal Task<MutationPipeReply> LookupRetained(Guid originalRequest, CancellationToken stop)
        => Call(c => c.LookupRetained(originalRequest, stop));
    internal Task<MutationPipeReply> ResumeRetained(Guid originalRequest, CancellationToken stop)
        => Call(c => c.ResumeRetained(originalRequest, stop));
    internal Task<MutationPipeReply> ReadEvent(MutationClientSpool.Lease frozen, int position, CancellationToken stop)
        => Call(c => c.ReadEvent(frozen, position, stop));

    internal void Reconnect()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(!active, "CLIENT_CONNECTION_BUSY", 5, "Finish the current operation before reconnecting.");
            VerifyOriginal();
            // Explicit reconnect changes only the transport. No SQL, Prepare or
            // Resume is sent, and no stored request/key/payload is replaced.
            var next = route.Connect(target, proof);
            try { client.Dispose(); }
            catch { next.Dispose(); throw; }
            client = next;
            binding = null;
        }
    }

    public void Dispose()
    {
        MutationPipeClient closing;
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            closing = client;
            if (!active) DisposeKey();
        }
        // Break pipe waits outside our gate; the active operation keeps the proof
        // key alive until its finally, then erases it. Request leases and files
        // are separately owned and never deleted by closing this connection.
        closing.Dispose();
    }
}
