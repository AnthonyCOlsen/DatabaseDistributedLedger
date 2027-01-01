using System.Runtime.Versioning;
using State = UserDimensions.Ledger.ProjectionReadiness.State;

namespace UserDimensions.Ledger;

// Owned by one native connection. Serialized with the connection's other
// calls. A withdrawal or a newer registered WAL checkpoint can require
// reauthentication, always for the same opened generation.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ProjectionSession(MutationDatabaseTarget target) : IDisposable
{
    private readonly int process = Environment.ProcessId;
    private MutationPipeClient? channel;
    private MutationRoutedProjectionRead? ready;
    private string? fenceId;
#if UDDL_WIN_REGISTERED_WAL
    private ProjectionStagingWriter.WindowsSet? imageId;
#elif UDDL_WAL_TARGET_READER
    private WalReaderFiles? imageId;
#else
    private string? imageId;
#endif
    private Guid? pendingGeneration;
    private bool started;
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    internal PilotReceiver? Feed { get; set; }
#endif
#if UDDL_WAL_TARGET_READER
    // A push invalidates cached admission. It never supplies a snapshot digest.
    private PilotPosition registeredAt;
    private long registeredAdvance;
    private long registeredWithdrawal;
    private MutationRoutedProjectionRead? originalGrant;
    private bool registrationConsistent;

    private static bool SameSnapshot(MutationRoutedProjectionRead? prior, MutationRoutedProjectionRead grant) =>
        prior is not null && prior.Generation == grant.Generation && prior.Checkpoint == grant.Checkpoint &&
        prior.ImageHash == grant.ImageHash;
#endif
    internal bool Retired { get; private set; }

    internal async Task<MutationPipeReply> Open(MutationPipeClient pipe, Guid request, CancellationToken stop)
    {
        if (started) pipe.Dispose();
        Errors.Require(!started, "REPLAY_REOPEN_REQUIRED", 4, "Projection registration cannot be renewed.");
        started = true;
        return (await Register(pipe, request, null, stop).ConfigureAwait(false)).Reply;
    }

    private async Task<(MutationPipeReply Reply, State? Withdrawal)> Register(MutationPipeClient pipe, Guid request, Guid? original,
        CancellationToken stop)
    {
        channel = pipe;
        try
        {
            fenceId ??= FenceIdentity();
            Errors.Require(fenceId == FenceIdentity(), "PROJECTION_FENCE_UNAVAILABLE", 4,
                "The original physical fence is unavailable.");
#if UDDL_WAL_TARGET_READER
            // Sample before requesting the grant. A notice racing the reply
            // must remain outstanding for the next unpinned admission.
            var before = Feed?.Observation ?? default;
#endif
            var reply = await pipe.ProjectionRead(request, original, false, MutationCallBinding.ReaderSubscription, stop)
                .ConfigureAwait(false);
            if (original.HasValue && reply.ProjectionRefreshAnswered && !reply.Retrieved && !reply.PossibleSubmission &&
                reply.Code == "REPLAY_REOPEN_REQUIRED") Retired = true;
            if (reply.Retrieved && reply.ProjectionRead is { } selected &&
                selected.Correlation == request && !selected.Released && selected.Generation != Guid.Empty &&
                selected.ImageHash is not null && MutationCallBinding.SameTarget(target, selected.Target) &&
                (original is null || selected.Generation == original) &&
                fenceId == FenceIdentity() &&
                selected.ValidBeforeUtcMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
            {
                // A control byte can already follow the verified invocation reply.
                // Never install that grant. Only a refresh has an original handle.
                var state = pipe.ProjectionState;
                if (state != State.Ready)
                {
                    // No generation was admitted on a fresh open. Use the normal
                    // refusal path so the bridge removes its provisional lease.
                    if (original is null && state == State.Replay && !reply.PossibleSubmission && !reply.LoggingFailure)
                        return (reply with { Retrieved = false, Code = "REPLAY_IN_PROGRESS",
                            Data = null, ProjectionRead = null }, null);
                    if (original.HasValue && reply.ProjectionRefreshAnswered && !reply.PossibleSubmission)
                        return (reply, state);
                    throw new LedgerException("REPLAY_IN_PROGRESS", 4, "Projection changed during registration.");
                }
                // The opening shared fence still pins the named image. Detect a
                // byte-identical replacement even if revocation was missed.
#if UDDL_WAL_TARGET_READER
                // Revalidation may not silently exchange a held SQLite file set.
                var observed = ImageIdentity();
#if UDDL_WIN_REGISTERED_WAL
                Errors.Require(selected.WalObjects == observed.Objects, "REPLAY_REOPEN_REQUIRED", 4,
                    "The reader cannot pin the writer's registered WAL files.");
#endif
                Errors.Require(imageId is null || imageId == observed, "REPLAY_REOPEN_REQUIRED", 4,
                    "The pinned WAL file set changed.");
                imageId = observed;
                Errors.Require(selected.Checkpoint.HasValue && selected.Checkpoint != Guid.Empty,
                    "SERVICE_RESPONSE_INVALID", 4, "Missing authenticated checkpoint.");
                var granted = new PilotPosition(selected.Generation, selected.Checkpoint.GetValueOrDefault());
                bool restored = original.HasValue && !before.Position.Ready && SameSnapshot(originalGrant, selected);
                registeredAt = restored ? granted : before.Position;
                registeredAdvance = before.Advance;
                registeredWithdrawal = before.Withdrawal;
                registrationConsistent = registeredAt == granted &&
                    !(originalGrant is { } priorImage && priorImage.Checkpoint == selected.Checkpoint &&
                        priorImage.Generation == selected.Generation && priorImage.ImageHash != selected.ImageHash);
                if (original is null)
                {
                    Errors.Require(registrationConsistent && Feed?.Observation == before, "REPLAY_IN_PROGRESS", 4,
                        "Checkpoint changed during initial registration.");
                    originalGrant = selected;
                }
#else
                imageId = ImageIdentity();
#endif
                ready = selected;
            }
            else if (reply.Retrieved)
                throw new LedgerException("REPLAY_IN_PROGRESS", 4, "Projection changed during registration.");
            return (reply, null);
        }
        finally { if (ready is null) Dispose(); }
    }

#if UDDL_WIN_REGISTERED_WAL
    private string FenceIdentity() =>
        ProjectionPhysicalStorage.PhysicalFileIdentity(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf));

    private ProjectionStagingWriter.WindowsSet ImageIdentity() => OperatingSystem.IsWindows() && channel is not null
        ? ProjectionStagingWriter.WindowsSet.Observe(RegisteredOpenImage.ForTarget(target).Proposed())
        : throw new LedgerException("PROJECTION_UNAVAILABLE", 4, "Windows WAL reader required.");
#elif UDDL_WAL_TARGET_READER
    private string FenceIdentity() => OperatingSystem.IsLinux() && channel is { } pipe
        ? WalReaderFiles.Fence(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf), pipe.WalServiceUid)
        : throw new LedgerException("PROJECTION_FENCE_UNAVAILABLE", 4, "Linux WAL reader required.");

    private WalReaderFiles ImageIdentity() => OperatingSystem.IsLinux() && channel is { } pipe
        ? WalReaderFiles.Observe(RegisteredOpenImage.ForTarget(target).Proposed().Main, pipe.WalServiceUid)
        : throw new LedgerException("PROJECTION_UNAVAILABLE", 4, "Linux WAL reader required.");
#else
    private string FenceIdentity() =>
        ProjectionPhysicalStorage.PhysicalFileIdentity(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf));

    private string ImageIdentity() =>
        ProjectionPhysicalStorage.PhysicalFileIdentity(target.DatabasePath);
#endif

    private bool StillInstalled(MutationRoutedProjectionRead grant)
    {
        try
        {
#if UDDL_WAL_TARGET_READER
            return fenceId == FenceIdentity() && imageId == ImageIdentity() && grant.ImageHash is not null;
#elif UDDL_WAL_PILOT
            // Native admission verifies the full pinned WAL view, including the
            // checkpoint and map, against this authenticated snapshot digest.
            return target.DatabasePath == ProjectionStagingWriter.PilotWriter.Target &&
                fenceId == FenceIdentity() && imageId == ImageIdentity() && grant.ImageHash is not null;
#else
            return fenceId == FenceIdentity() && imageId == ImageIdentity() &&
                ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath, grant.ImageHash!);
#endif
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or LedgerException)
        { return false; }
    }

    // The fork holds the original shared physical fence for this entire check
    // and all subsequent pager access. Poll last, including when re-entering
    // a retained cursor. An already admitted reader prevents exclusive swap.
    internal MutationRoutedProjectionRead? Acquire(Guid request, Guid generation, Action verifyOriginal,
        Func<MutationPipeClient>? refresh = null, CancellationToken stop = default, bool snapshotPinned = false)
    {
        bool retain = false;
#if UDDL_WAL_TARGET_READER
        bool renewed = false;
#endif
        try
        {
            if (process != Environment.ProcessId || generation != (pendingGeneration ?? ready?.Generation)) return null;
            var state = pendingGeneration.HasValue ? State.Revalidate : channel?.ProjectionState ?? State.Unknown;
            if (state == State.Replay) { Retired = true; return null; }
            if (state == State.Unknown) return null;
            verifyOriginal();
#if UDDL_WAL_TARGET_READER
            // A live cursor, explicit transaction or direct WAL reader owns
            // its original lease. Defer only ordinary checkpoint advances.
            if (state == State.Ready && Feed?.Observation is { } observation &&
                (observation.Withdrawal != registeredWithdrawal || (!snapshotPinned &&
                observation.Position.Generation == generation && (!registrationConsistent || observation.Position != registeredAt ||
                observation.Position.Checkpoint != ready?.Checkpoint || observation.Advance != registeredAdvance))))
                state = State.Revalidate;
#endif
            if (state == State.Revalidate)
            {
                // Revalidation is neither retirement nor a grant. While still
                // physically pinned, reauthenticate once for the SAME generation.
                // No transparent refresh on EOF or other ambiguous state.
#if UDDL_WAL_TARGET_READER
                renewed = true;
#endif
                Dispose();
                if (refresh is null) return null;
                var (reply, withdrawal) = Register(refresh(), request, generation, stop).GetAwaiter().GetResult();
                if (reply.LoggingFailure) throw new EventLogFailure("EVENT_LOG_PERSISTENCE_FAILED");
                if (withdrawal == State.Replay) { Retired = true; return null; }
                if (withdrawal == State.Unknown) return null;
                // An answered invocation can explicitly defer the decision.
                // Keep only the original generation, never stale permission.
                // Challenge failures and uncertain exchanges stay terminal.
                if (withdrawal == State.Revalidate || reply is { ProjectionRefreshAnswered: true, Retrieved: false,
                    PossibleSubmission: false, Code: "REPLAY_IN_PROGRESS" })
                {
                    pendingGeneration = generation;
                    retain = true;
                    return null;
                }
            }
            if (ready is not { } grant || channel is null) return null;
            bool installed = StillInstalled(grant);
#if UDDL_WAL_TARGET_READER
            // Sample the feed first. A restored checkpoint cannot revive a grant
            // withdrawn on its dedicated channel while this observation was taken.
            var finalFeed = Feed?.Observation;
#endif
            state = channel.ProjectionState;
            if (state == State.Replay) { Retired = true; return null; }
            if (state == State.Unknown || !installed || grant.ValidBeforeUtcMs is not long until ||
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() >= until) return null;
            retain = true;
#if UDDL_WAL_TARGET_READER
            // An intervening advance cannot certify this grant. Do not loop
            // or consume the notice on behalf of a still-pinned snapshot.
            if (state != State.Ready || !registrationConsistent || finalFeed is not { } current || current.Position.Generation != generation ||
                ((renewed || !snapshotPinned) && (current.Position != registeredAt || current.Position.Checkpoint != grant.Checkpoint ||
                    current.Advance != registeredAdvance))) return null;
            if (current.Withdrawal != registeredWithdrawal && (!renewed || !SameSnapshot(originalGrant, grant))) return null;
            if (snapshotPinned && !SameSnapshot(originalGrant, grant)) return null;
            registeredWithdrawal = current.Withdrawal;
            originalGrant = grant;
#endif
            // Another withdrawal raced this check. Do not loop or use old data.
            return state == State.Ready ? grant with { Correlation = request } : null;
        }
        finally { if (!retain) Dispose(); }
    }

    public void Dispose()
    {
        started = true;
        pendingGeneration = null;
        ready = null;
        Interlocked.Exchange(ref channel, null)?.Dispose();
    }
}
