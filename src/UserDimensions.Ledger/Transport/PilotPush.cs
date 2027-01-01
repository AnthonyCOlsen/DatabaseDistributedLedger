#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
using System.Buffers.Binary;
using System.Threading.Channels;

namespace UserDimensions.Ledger;

#if UDDL_WAL_PILOT
internal static class PilotTrace
{
    private static readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
    private static int first;
    internal static Action<string, Guid, ProjectionStagingWriter.Stage>? Boundary { get; set; }
    internal static bool Restart { get; set; }
    internal static void Phase(string phase)
    {
        try { Console.Error.WriteLine($"PILOT service_ms={clock.ElapsedMilliseconds} phase={phase}"); }
        catch (IOException) { }
    }

    internal static void Failure(string phase, Exception error)
    {
        if (Interlocked.Exchange(ref first, 1) != 0) return;
        var ledger = error as LedgerException;
        var native = (ledger?.Details as ProjectionSqliteFailure)?.ExtendedCode;
        Phase($"{phase} first_error={ledger?.Code ?? error.GetType().Name} sqlite_extended={native?.ToString() ?? "none"}");
    }
}

#endif

// The authenticated subscription request is the epoch.
// Every notice stays on that session. No notice is a lease or a row.
internal readonly record struct PilotPosition(Guid Generation, Guid Checkpoint)
{
    internal bool Ready => Generation != Guid.Empty;
}

internal static class PilotWire
{
    // A binary discriminator outside UTF-8 JSON keeps replies unambiguous.
    internal const byte Tag = 0xf1;
    internal static byte[] Frame(Guid target, Guid epoch, long sequence, PilotPosition position)
    {
        byte[] bytes = new byte[73];
        bytes[0] = Tag;
        target.TryWriteBytes(bytes.AsSpan(1));
        epoch.TryWriteBytes(bytes.AsSpan(17));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(33), sequence);
        position.Generation.TryWriteBytes(bytes.AsSpan(41));
        position.Checkpoint.TryWriteBytes(bytes.AsSpan(57));
        return bytes;
    }
}

// Each projection coordinator owns exactly one board. Never wait on the wire
// while holding the board, reconstruction or Ledger owner lock.
internal sealed class PilotBoard
{
    private readonly object gate = new();
    private readonly HashSet<PilotSender> listeners = new();
    private PilotPosition position;

#if UDDL_WAL_TARGET_READER
    // Only an application projector asks for work. Coalesce hints until
    // its next discovery. SQL sessions see position transitions only.
    internal void WakeWorkers()
    {
        lock (gate)
            foreach (var sender in listeners)
                if (sender.TakeInterest()) sender.Enqueue(position);
    }
#endif

    internal void Subscribe(PilotSender sender)
    {
        lock (gate)
        {
            listeners.Add(sender);
            sender.Enqueue(position);
        }
    }

    internal void Remove(PilotSender sender) { lock (gate) listeners.Remove(sender); }

    internal void Change(PilotPosition next)
    {
        lock (gate)
        {
            if (position == next) return;
            position = next;
            foreach (var sender in listeners) sender.Enqueue(next);
        }
    }
}

internal sealed class PilotSender(Guid target, Guid epoch) : IDisposable
{
    private readonly Channel<PilotPosition> queue = Channel.CreateBounded<PilotPosition>(8);
    private readonly object gate = new();
    private PilotBoard? board;
    internal bool Attached { get { lock (gate) return board is not null && !closed; } }
    private bool closed;
    private int overflow;

#if UDDL_WAL_TARGET_READER
    private int waiting;
    internal void BeforeDiscovery() => Interlocked.Exchange(ref waiting, 1);
    internal bool TakeInterest() => Interlocked.Exchange(ref waiting, 0) == 1;
#endif

    internal void Attach(PilotBoard source)
    {
        lock (gate)
        {
            if (closed || board is not null) throw new IOException("Duplicate or closed subscription.");
            board = source;
            source.Subscribe(this);
        }
    }

    internal void Enqueue(PilotPosition value)
    {
        if (!queue.Writer.TryWrite(value))
        {
            Volatile.Write(ref overflow, 1);
            queue.Writer.TryComplete();
        }
    }

    internal async Task Send(Stream pipe, SemaphoreSlim writes, CancellationToken stop)
    {
        long sequence = 0;
        try
        {
            await foreach (var position in queue.Reader.ReadAllAsync(stop).ConfigureAwait(false))
            {
                if (Volatile.Read(ref overflow) != 0) throw new IOException("Pilot notice queue full.");
                var frame = PilotWire.Frame(target, epoch, checked(++sequence), position);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                await MutationPipeProtocol.WriteSerialized(pipe, frame, deadline.Token, writes).ConfigureAwait(false);
            }
            if (Volatile.Read(ref overflow) != 0) throw new IOException("Pilot notice queue full.");
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException or ChannelClosedException)
        {
            pipe.Dispose(); // Never silently omit a transition.
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            closed = true;
            board?.Remove(this);
            queue.Writer.TryComplete();
        }
    }
}

internal sealed class PilotReceiver(Guid target, Guid epoch)
{
    private readonly object gate = new();
    private readonly Channel<byte[]> replies = Channel.CreateBounded<byte[]>(1);
    private TaskCompletionSource changed = NewSignal();
    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long sequence;
    private PilotPosition position;
    private bool lost;
    private int expected;
    internal void Expect()
    {
        lock (gate)
            if (lost || Interlocked.Exchange(ref expected, 1) != 0)
                throw new IOException("Pilot reply not available.");
    }
    internal Guid Epoch => epoch;
    internal long Sequence { get { lock (gate) return sequence; } }
#if UDDL_WAL_TARGET_READER
    private PilotPosition lastReady;
    private long lastAdvance;
    private long lastWithdrawal;
    internal (PilotPosition Position, long Advance, long Withdrawal) Observation
    {
        get { lock (gate) return (position, lastAdvance, lastWithdrawal); }
    }
#endif
    internal PilotPosition Current { get { lock (gate) return position; } }

    internal void Invalidate()
    {
        lock (gate)
        {
            lost = true;
            position = default;
            changed.TrySetResult();
            replies.Writer.TryComplete();
        }
    }

    internal void Accept(byte[] frame)
    {
        lock (gate)
        {
            if (lost || frame.Length != 73 || frame[0] != PilotWire.Tag ||
                new Guid(frame.AsSpan(1,16)) != target || new Guid(frame.AsSpan(17,16)) != epoch ||
                sequence == long.MaxValue || BinaryPrimitives.ReadInt64LittleEndian(frame.AsSpan(33)) != sequence + 1)
                Reject();
            var next = new PilotPosition(new Guid(frame.AsSpan(41,16)), new Guid(frame.AsSpan(57,16)));
            if (next.Ready != (next.Checkpoint != Guid.Empty)) Reject();
            sequence++;
#if UDDL_WAL_TARGET_READER
            if (!next.Ready) lastWithdrawal = sequence;
            if (next.Ready && next != lastReady)
            {
                lastReady = next;
                lastAdvance = sequence;
            }
#endif
            position = next;
            changed.TrySetResult();
            changed = NewSignal();
        }

        void Reject()
        {
            Invalidate();
            throw new IOException("Pilot subscription is stale or discontinuous.");
        }
    }

    internal async Task<PilotPosition> After(long previous, CancellationToken stop)
    {
        Task signal;
        lock (gate)
        {
            if (lost) throw new IOException("Pilot subscription ended.");
            if (sequence > previous) return position;
            signal = changed.Task;
        }
        await signal.WaitAsync(stop).ConfigureAwait(false);
        lock (gate)
        {
            if (lost || sequence <= previous) throw new IOException("Pilot subscription ended.");
            return position;
        }
    }

    internal async Task Read(Stream pipe)
    {
        try
        {
            while (true)
            {
                var frame = await MutationPipeProtocol.Read(pipe, CancellationToken.None).ConfigureAwait(false);
                if (frame[0] == PilotWire.Tag) Accept(frame);
                else if (Interlocked.Exchange(ref expected, 0) != 1 || !replies.Writer.TryWrite(frame))
                    throw new IOException("Unexpected pilot reply.");
            }
        }
        catch (Exception e) when (e is IOException or LedgerException or ObjectDisposedException or OperationCanceledException or System.Net.Sockets.SocketException) { }
        finally { Invalidate(); pipe.Dispose(); }
    }

    internal async Task<byte[]> Reply(CancellationToken stop)
    {
        try { return await replies.Reader.ReadAsync(stop).ConfigureAwait(false); }
        catch (ChannelClosedException e) { throw new IOException("Pilot response stream closed.", e); }
    }
}

// Shared with the registered reader. This is an immutable join of an original
// prepared obligation and its independent pending install, never an SQL lease.
internal sealed class PilotCheckpoint
{
    internal readonly MutationDatabaseTarget Target;
    internal readonly EventLogCustody.Ticket Ticket;
    internal readonly ProjectionInstallEvidence Evidence;
    private int settling;
    private PilotCheckpoint(MutationDatabaseTarget target, EventLogCustody.Ticket ticket,
        ProjectionInstallEvidence evidence) => (Target, Ticket, Evidence) = (target, ticket, evidence);

    internal static void Require(bool valid)
    {
        if (!valid) throw new LedgerException("PROJECTION_RECOVERY_REQUIRED", 4,
            "The interrupted checkpoint requires its original evidence.");
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static PilotCheckpoint Bind(MutationDatabaseTarget target, Guid? location,
        ProjectionReplayEntry? entry, ProjectionInstallReceipt.Recovery? state, EventLogCustody.Ticket[] debts)
    {
        Require(location is not null && location != Guid.Empty && debts.Length == 1 &&
            entry is { State:"pending", Automatic:false } &&
            state is { PendingWitness:true, CandidatePresent:true });
        var e = state!.Evidence;
#if UDDL_WAL_TARGET_READER
        Require(e.WalReplacement && !e.WalCommit);
#endif
        var t = debts[0];
        Require(t is { Event:"PROJECTION_CHECKPOINT_COMMITTED", Sequence:0 } &&
            t.Writer != Guid.Empty && t.Record != Guid.Empty &&
            t.Correlation.DatabaseId == target.InstanceId && t.Correlation.LocationId == location &&
            t.Correlation.RequestId is null && t.Correlation.ReplayId == e.ReplayId &&
            t.Correlation.GenerationId == e.Generation && entry!.ReplayId == e.ReplayId &&
            (entry.Generation is null || entry.Generation == e.Generation) &&
            !e.PredecessorAbsent && e.StageLeaf is not null &&
            t.Recovery is CheckpointLogRecovery proof &&
            proof.TargetDigest == MutationCallBinding.TargetDigest(target) && proof.Matches(e));
        t.Recovery!.Validate(t.Event, t.Correlation);
        return new(target, t, e);
    }

#if UDDL_WAL_TARGET_READER
    internal bool Ordinary => Evidence.WalCommit;
    private static bool IsSettlementQuery(MutationCallOperation operation) =>
        operation is MutationCallOperation.Route or MutationCallOperation.Status;
    internal bool Abandoned { get; private set; }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal void Abandon(Permit permit, ProjectionInstallReceipt receipts,
        ProjectionStagingWriter.VerifiedProgress predecessor)
    {
        Require(Ordinary);
        BeginSettlement(permit, Evidence);
        receipts.AbandonUnusedWal(Evidence, predecessor);
        Abandoned = true;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static PilotCheckpoint BindOrdinary(MutationDatabaseTarget target, Guid? location,
        ProjectionReplayEntry? entry, ProjectionInstallReceipt.Recovery state, EventLogCustody.Ticket[] debts)
    {
        var e = state.Evidence;
        Require(location is not null && location != Guid.Empty && debts.Length == 1 &&
            state is { PendingWitness:true, CandidatePresent:true } &&
            e is { WalCommit:true, WalReplacement:false, StageLeaf:null, PredecessorAbsent:false } &&
            entry is { State:"complete" } && entry.ReplayId == e.ReplayId && entry.Generation == e.Generation);
        var t = debts[0];
        // Ordinary append prepares a generation-scoped ticket. Its original
        // install replay is in the recovery proof, not a new replay request.
        Require(t is { Event:"PROJECTION_CHECKPOINT_COMMITTED", Sequence:0 } &&
            t.Writer != Guid.Empty && t.Record != Guid.Empty &&
            t.Correlation.DatabaseId == target.InstanceId && t.Correlation.LocationId == location &&
            t.Correlation.RequestId is null && t.Correlation.ReplayId is null &&
            t.Correlation.GenerationId == e.Generation && t.Recovery is CheckpointLogRecovery proof &&
            proof.TargetDigest == MutationCallBinding.TargetDigest(target) && proof.Matches(e));
        t.Recovery!.Validate(t.Event, t.Correlation);
        return new(target, t, e);
    }
#endif

    internal bool MatchesEntry(ProjectionReplayEntry? entry)
    {
        if (entry is null || entry.ReplayId != Evidence.ReplayId) return false;
#if UDDL_WAL_TARGET_READER
        if (Ordinary) return entry.State == "complete" && entry.Generation == Evidence.Generation;
#endif
        return entry is { State:"pending", Automatic:false };
    }

    internal sealed record Permit(PilotCheckpoint Owner, MutationCallOperation Operation)
    {
#if UDDL_WAL_TARGET_READER
        internal EventLogSchema.Correlation? RefusalOnly { get; init; }
        private int recorded;

        // Called only by the serialized writer after matching the event and original debt.
        // Copies of a diagnostic context share this same single-use refusal.
        internal bool TryRecordRefusal(System.Text.Json.JsonElement details) =>
            details.GetProperty("reason").GetString() == "STATE" &&
            details.GetProperty("error").GetProperty("code").GetString() == "PROJECTION_RECOVERY_REQUIRED" &&
            Interlocked.CompareExchange(ref recorded, 1, 0) == 0;
#endif
    }
    internal Permit Authorize(MutationAuthenticatedCall call, Guid? replay, Guid? generation)
    {
        var b = call.Binding;
        var settlingNow = SettlementStarted;
#if UDDL_WAL_TARGET_READER
        // Authentication succeeded but settlement must still refuse the operation.
        // Keep its single diagnostic separate from the caller's operational permit.
        if (settlingNow && Ordinary && IsSettlementQuery(b.Operation) &&
            replay is null && generation is null && call.Diagnostic is {} log &&
            b.Matches(MutationCallBinding.Create(Target, b.Operation, b.Request)) &&
            log.Correlation == new EventLogSchema.Correlation(DatabaseId:Target.InstanceId,
                LocationId:Ticket.Correlation.LocationId, AttemptId:b.Diagnostic?.Attempt,
                StatementId:b.Diagnostic?.Statement) && log.Writer.Replacement(log.Correlation) == this)
            log.SettlementRefusal = new(this, b.Operation) { RefusalOnly=log.Correlation };
#endif
        Require(!settlingNow && MutationCallBinding.SameTarget(Target,b.Target));
        switch (b.Operation)
        {
#if UDDL_WAL_TARGET_READER
            case MutationCallOperation.Status when Ordinary && replay is null && generation is null:
                break;
            // LedgerInstance.Open first locates this exact registered target.
            // Locate only reads the catalog. ReadReplay proves its ID separately.
            case MutationCallOperation.Route:
#endif
            case MutationCallOperation.Identity:
            case MutationCallOperation.WaitProjectionHint:
            case MutationCallOperation.DiscoverProjectionWork:
                break;
            case MutationCallOperation.AcquireProjectionRead:
#if UDDL_WAL_TARGET_READER
                // The publisher can already hold the exclusive file fence.
                // Neither form of this diagnostic may issue a reader lease.
                Require(generation is null && (MutationCallBinding.IsSubscription(b.Position) ||
                    b.Position == MutationCallBinding.UnpinnedOpenDiagnostic));
#else
                Require(b.Position == MutationCallBinding.SubscribePinned && generation is null);
#endif
                break;
#if UDDL_WAL_TARGET_READER
            case MutationCallOperation.ReadReplay:
#endif
            case MutationCallOperation.ClaimProjection:
            case MutationCallOperation.ExecuteProjection:
                Require(replay == Evidence.ReplayId);
                break;
            default: throw new LedgerException("PROJECTION_RECOVERY_REQUIRED",4,"Checkpoint recovery only.");
        }
        Require(b.Matches(MutationCallBinding.Create(Target,b.Operation,b.Request,position:b.Position,
            replayId:replay,projectionGeneration:generation)));
        return new(this,b.Operation);
    }

    internal bool Allows(Permit? permit, EventLogSchema.Correlation c, string name, bool probe)
    {
        if (permit?.Owner != this || c.DatabaseId != Target.InstanceId ||
            c.LocationId != Ticket.Correlation.LocationId || c.RequestId is not null ||
            (c.ReplayId is {} r && r != Evidence.ReplayId) ||
            (c.GenerationId is {} g && g != Evidence.Generation)) return false;
#if UDDL_WAL_TARGET_READER
        if (permit.RefusalOnly is {} refusal)
            return Ordinary && SettlementStarted && IsSettlementQuery(permit.Operation) &&
                !probe && name == "REQUEST_REJECTED" && c == refusal;
        if (permit.Operation == MutationCallOperation.Route) return !probe && name == "REQUEST_REJECTED";
#endif
        if (probe) return name == "COMPONENT_READY" && Volatile.Read(ref settling) == 0;
        return name switch {
            "ELIGIBILITY_SCAN_STATE" => permit.Operation == MutationCallOperation.DiscoverProjectionWork,
            "PROJECTOR_CONTEXT_CHANGED" => permit.Operation is MutationCallOperation.ClaimProjection
                or MutationCallOperation.ExecuteProjection,
            "REPLAY_PHASE_CHANGED" => permit.Operation is MutationCallOperation.ClaimProjection
                or MutationCallOperation.ExecuteProjection && c.ReplayId == Evidence.ReplayId &&
                c.GenerationId == Evidence.Generation,
            "REQUEST_REJECTED" or "PROJECTION_FAILED" or "UNEXPECTED_EXCEPTION" or
                "STORAGE_OPERATION_FAILED" or "CONFIG_LOAD_FAILED" => true,
            _ => false
        };
    }

    internal bool SettlementStarted => Volatile.Read(ref settling) == 1;

    internal bool OnlyDebt(IReadOnlyList<EventLogSchema.Correlation> unresolved,
        IReadOnlyDictionary<Guid,EventLogCustody.Ticket> historical) =>
#if UDDL_WAL_PILOT
        unresolved.Count == 1 && unresolved[0] == Ticket.Correlation && historical.Count == 1 &&
#else
        unresolved.Count(c => c.DatabaseId == Ticket.Correlation.DatabaseId &&
            c.LocationId == Ticket.Correlation.LocationId) == 1 && unresolved.Contains(Ticket.Correlation) &&
#endif
        historical.TryGetValue(Ticket.Record,out var original) && original == Ticket;

    // A failed or uncertain settlement consumes this attempt. Only the existing
    // writer can establish the retained ticket. Never emit a fresh checkpoint.
    internal void BeginSettlement(Permit? permit, ProjectionInstallEvidence? confirmed)
    {
        Require(permit?.Owner == this && permit.Operation == MutationCallOperation.ExecuteProjection &&
            confirmed == Evidence && Interlocked.CompareExchange(ref settling,1,0) == 0);
    }
}

internal sealed partial class EventLogWriter
{
#if UDDL_WAL_PILOT
    internal volatile PilotCheckpoint? PilotPending;
#else
    // Mutations under the serialized append. Authentication reads by exact
    // service route without waiting for the writer or holding a host lock.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<(Guid?, Guid?), PilotCheckpoint> replacements = new();
    internal PilotCheckpoint? Replacement(EventLogSchema.Correlation c) =>
        replacements.TryGetValue((c.DatabaseId, c.LocationId), out var match) ? match : null;

    internal void BindReplacement(PilotCheckpoint p)
    {
        if (!append.Wait(MaximumWaitMilliseconds)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        try
        {
            var c = p.Ticket.Correlation;
            if (PilotExact(p)) replacements.TryAdd((c.DatabaseId, c.LocationId), p);
        }
        finally { append.Release(); }
    }
#endif
    internal Guid PilotDiagnostic(PilotCheckpoint.Permit p, string name, object? details,
        EventDiagnosticContext context, EventLogSchema.Correlation correlation) =>
        Submit(name, details, correlation, context.Root, context.Sink, context.FallbackRoot,
            probe:details is null, deadline:context.LoggingDeadline,
            cancellation:context.LoggingCancellation, pilot:p).Record;
    // Only evaluated inside the existing serialized append. Never exempt a
    // second obligation, a different prior writer or an actual write failure.
    private bool PilotExact(PilotCheckpoint p) =>
        component == "LEDGER_SERVICE" && p.OnlyDebt(unresolved,historical) &&
#if UDDL_WAL_PILOT
        failedTargets.Count == 0 && !Flush.Failed;
#else
        !failedTargets.Contains((p.Ticket.Correlation.DatabaseId, p.Ticket.Correlation.LocationId)) &&
        !unclassifiedFailures.Contains((p.Ticket.Correlation.DatabaseId, p.Ticket.Correlation.LocationId)) &&
        !failedTargets.Contains((null, null)) && !Flush.Failed;
#endif

    private bool PilotAllows(Job job) =>
#if UDDL_WAL_PILOT
        PilotPending is {} p &&
#else
        Replacement(job.Correlation) is {} p &&
#endif
        PilotExact(p) && job.Prepared is null && !job.ReserveOnly &&
        p.Allows(job.Pilot,job.Correlation,job.Name,job.Probe)
#if UDDL_WAL_TARGET_READER
        && (job.Pilot?.RefusalOnly is null || job.Pilot.TryRecordRefusal(job.Details))
#endif
        ;

#if UDDL_WAL_PILOT
    internal void ArmPilot(PilotCheckpoint p)
    {
        if (!append.Wait(0)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        try
        {
            PilotCheckpoint.Require(PilotPending is null && PilotExact(p));
            PilotPending = p;
        }
        finally { append.Release(); }
    }
#endif
}
#endif
