#if UDDL_REPLAY_TEST
using System.Text;
using System.Threading.Channels;

namespace UserDimensions.Ledger;

// This object belongs to one test host and one inherited stream, never to a
// persisted replay. Only confirmed new admission can bind a target to its arm.
internal sealed class ReplayTestHold : IDisposable
{
    private enum Phase { Waiting, Armed, Held, Building, Publishing, Finishing, Closed }

    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(120);
    private readonly object gate = new();
    private readonly Stream stream;
    private readonly bool publicationEnabled;
    private static readonly TimeProvider Clock = TimeProvider.System;
    private readonly Channel<string> replies = Channel.CreateBounded<string>(3);
    private readonly TaskCompletionSource released = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ITimer expiry;
    private Phase phase;
    private long armedAt;
    private bool heldSendStarted;
    private string? boundary;
    private Guid run, replay;
    private MutationDatabaseTarget? destination;

    // The owner holds the writer fence. Only the private channel can advance
    // this test, never a queued service call. Share the original arm deadline.
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal void AtPublication(string point, Guid id, MutationDatabaseTarget target,
        ProjectionStagingWriter.Stage stage, ProjectionInstallEvidence? prior,
        EventDiagnosticObligation? checkpoint, CancellationToken stop)
    {
        lock (gate)
        {
            if (phase != Phase.Building || boundary != point || replay != id || destination is null ||
                !MutationCallBinding.SameTarget(target, destination) || prior is null || checkpoint is null ||
                EventDiagnostics.Current is not { } log || !InTime() || stop.IsCancellationRequested) return;
            phase = Phase.Publishing;
            Send($"{point} {id:D} {stage.Generation:D} {stage.Checkpoint:D} {checkpoint.RecordId:D} " +
                $"{log.Writer.WriterId:D} {Path.GetFileName(stage.Path)} {prior.ImageHash} {stage.ImageHash}");
            while (phase == Phase.Publishing && InTime() && !stop.IsCancellationRequested)
                Monitor.Wait(gate, 100);
        }
    }

#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    private Guid walInstance, walGeneration;

    internal void AtWal(string point, MutationDatabaseTarget target, ProjectionInstallEvidence next,
        EventDiagnosticObligation obligation, CancellationToken stop)
    {
        lock (gate)
        {
            if (phase != Phase.Armed || walInstance != target.InstanceId || walGeneration != next.Generation ||
                boundary != point || !next.WalCommit || !InTime() || stop.IsCancellationRequested) return;
            var ticket = obligation.WalTestTicket;
            if (ticket.Event != "PROJECTION_CHECKPOINT_COMMITTED" || ticket.Record == Guid.Empty ||
                ticket.Writer == Guid.Empty || ticket.Correlation.DatabaseId != walInstance ||
                ticket.Correlation.GenerationId != walGeneration ||
                ticket.Recovery is not CheckpointLogRecovery proof || !proof.Matches(next) ||
                proof.TargetDigest != MutationCallBinding.TargetDigest(target)) return;
            phase = Phase.Publishing;
            if (!replies.Writer.TryWrite($"WAL_HELD {run:D} {point} {walGeneration:D} {next.Checkpoint:D} {ticket.Record:D} {ticket.Writer:D}\n"))
            {
                CloseSoon();
                return;
            }
            // No queued owner work is needed to disarm. Neither peer I/O nor
            // the expiry callback can extend this monotonic deadline.
            while (phase == Phase.Publishing && InTime() && !stop.IsCancellationRequested)
                Monitor.Wait(gate, 50);
            if (phase == Phase.Publishing) CloseSoon();
        }
    }

#endif
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    private string? custodyPoint;
    private FrozenIntent? selected;
    private Guid selectedLocation;
    private readonly int[] signing = new int[3];
    private int unexpected, authenticated;
    private readonly TaskCompletionSource<bool> reached = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Called only after the real proof has been consumed. The original call
    // stays with its transport until released, never with a blocked owner.
    internal bool SelectSubmission(MutationDatabaseTarget target, FrozenIntent intent, Guid location)
    {
        lock (gate)
        {
            if (selected?.Request == intent.Request) authenticated++;
            if (phase != Phase.Armed || custodyPoint is null || selected is not null ||
                target.InstanceId != walInstance || intent.Count != 3 || location == Guid.Empty ||
                !InTime()) return false;
            selected = intent;
            selectedLocation = location;
            destination = target;
            authenticated = 1;
            return true;
        }
    }

    internal bool Possible { get { lock (gate) return custodyPoint == "POSSIBLE" && phase == Phase.Armed; } }

    internal void Mark(string point, MutationDatabaseTarget target, FrozenIntent intent, Guid location)
    {
        lock (gate)
        {
            if (phase != Phase.Armed || selected is null || selected.Request != intent.Request ||
                destination is null || !MutationCallBinding.SameTarget(destination, target) ||
                location != selectedLocation || point != custodyPoint || !InTime()) return;
            if (!selected.ManifestCopy().AsSpan().SequenceEqual(intent.ManifestCopy()) ||
                !selected.PayloadCopy().AsSpan().SequenceEqual(intent.PayloadCopy()))
            {
                CloseSoon();
                return;
            }
            phase = Phase.Publishing;
            if (!replies.Writer.TryWrite($"CUSTODY_HELD {run:D} {point} {intent.Request:D}\n"))
            {
                CloseSoon();
                return;
            }
            reached.TrySetResult(true);
        }
    }

    internal bool Paused(MutationDatabaseTarget target, Guid request)
    {
        lock (gate) return phase == Phase.Publishing && selected?.Request == request &&
            destination is not null && MutationCallBinding.SameTarget(destination, target) && InTime();
    }

    internal Task? Foreground(MutationDatabaseTarget target, Guid request)
    {
        lock (gate) return selected?.Request == request && destination is not null &&
            MutationCallBinding.SameTarget(destination, target) && phase is Phase.Armed or Phase.Publishing
            ? released.Task : null;
    }

    internal Task<bool> Reached => reached.Task;
    internal Task Released => released.Task;

    internal void Signing(Guid request, Guid block, int position)
    {
        lock (gate)
        {
            if (selected is null || request != selected.Request) return;
            if ((uint)position >= 3 || selected.BlockAt(position) != block || phase == Phase.Publishing)
                unexpected++;
            else signing[position]++;
        }
    }

    // Only after owner threads have stopped. No I/O on the signing path.
    internal void ReportCustody()
    {
        if (selected is not null)
            Console.Error.WriteLine($"TEST_CUSTODY {run:D} {selected.Request:D} {authenticated} " +
                $"{signing[0]} {signing[1]} {signing[2]} {unexpected}");
    }

#endif
    internal ReplayTestHold(Stream stream, bool windowsForeground = false)
    {
        this.stream = stream;
        publicationEnabled = OperatingSystem.IsLinux();
#if UDDL_WIN_REGISTERED_WAL
        // Only the foreground host can inherit the supervisor's private endpoint.
        publicationEnabled |= windowsForeground && OperatingSystem.IsWindows();
#endif
        expiry = Clock.CreateTimer(_ => Dispose(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _ = Task.Run(ReadCommands);
        _ = Task.Run(WriteReplies);
    }

    internal bool IsArmedFor(Guid requested)
    {
        lock (gate)
            return phase == Phase.Armed && destination is null && requested == replay && InTime();
    }

    // Called on the serialized owner immediately after durable manual admission.
    internal void Admitted(Guid requested, MutationDatabaseTarget target)
    {
        lock (gate)
            if (phase == Phase.Armed && requested == replay && InTime() && destination is null)
                destination = target;
    }

    internal void Failed(Guid id, MutationDatabaseTarget target)
    {
        lock (gate)
            if (destination is null || !MutationCallBinding.SameTarget(target, destination) || replay != id ||
                phase is not (Phase.Armed or Phase.Held or Phase.Building)) return;
        Dispose();
    }

    // Outside the group queue, filesystem fence and generation monitor.
    internal async Task HoldIfBound(Guid id, MutationDatabaseTarget target, ProjectionApplicationContext owner,
        CancellationToken stop)
    {
        lock (gate)
        {
            if (phase is not (Phase.Armed or Phase.Held) || replay != id || destination is null ||
                !MutationCallBinding.SameTarget(target, destination) || !InTime()) return;
            if (phase == Phase.Armed)
            {
                if (!owner.Connected || stop.IsCancellationRequested) { CloseSoon(); return; }
                phase = Phase.Held;
                Send("HELD");
            }
        }

        try
        {
            while (!released.Task.IsCompleted)
            {
                if (!owner.Connected || stop.IsCancellationRequested) { Dispose(); break; }
                await Task.WhenAny(released.Task, Task.Delay(100, stop)).ConfigureAwait(false);
            }
        }
        finally { if (!released.Task.IsCompleted) Dispose(); }
    }

    private bool InTime() => Clock.GetElapsedTime(armedAt) < Budget;

    private static Guid Id(string value)
    {
        if (!Guid.TryParseExact(value, "D", out var id) || id == Guid.Empty || id.ToString("D") != value)
            throw new InvalidDataException("Invalid test control identity.");
        return id;
    }

    private async Task ReadCommands()
    {
        bool terminalReply = false;
        try
        {
            var buffer = new byte[128];
            int used = 0;
            while (true)
            {
                var count = await ReplayTestLaunch.Read(stream, buffer.AsMemory(used)).ConfigureAwait(false);
                if (count == 0) break;
                int end = used + count, start = 0;
                for (int i = used; i < end; i++)
                {
                    if (buffer[i] == 10)
                    {
                        var line = Encoding.ASCII.GetString(buffer, start, i - start);
                        if (Dispatch(line))
                        {
                            terminalReply = true; // The writer closes after the terminal reply.
                            return;
                        }
                        start = i + 1;
                    }
                    else if (buffer[i] < 32 || buffer[i] > 126)
                        throw new InvalidDataException("Invalid test control byte.");
                }
                used = end - start;
                if (used == buffer.Length) throw new InvalidDataException("Oversize test control frame.");
                if (start != 0) Buffer.BlockCopy(buffer, start, buffer, 0, used);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or ObjectDisposedException or OperationCanceledException) { }
        finally { if (!terminalReply) Dispose(); }
    }

    private bool Dispatch(string line)
    {
        var fields = line.Split(' ');
        lock (gate)
        {
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (OperatingSystem.IsLinux() && phase == Phase.Waiting &&
                fields is ["ARM_WAL", var token, var instance, var generation, "BEFORE" or "AFTER"])
            {
                run = Id(token);
                walInstance = Id(instance);
                walGeneration = Id(generation);
                if (run == walInstance || run == walGeneration || walInstance == walGeneration)
                    throw new InvalidDataException("Repeated WAL control identity.");
                boundary = fields[4];
                armedAt = Clock.GetTimestamp();
                phase = Phase.Armed;
                expiry.Change(Budget, Timeout.InfiniteTimeSpan);
                Send("ARMED");
                return false;
            }
#endif
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            if (OperatingSystem.IsLinux() && phase == Phase.Waiting &&
                fields is ["ARM_CUSTODY", var trial, var owner, "POSSIBLE" or "PREPARED" or "PARTIAL"])
            {
                run = Id(trial);
                walInstance = Id(owner);
                if (run == walInstance) throw new InvalidDataException("Repeated custody identity.");
                custodyPoint = fields[3];
                armedAt = Clock.GetTimestamp();
                phase = Phase.Armed;
                expiry.Change(Budget, Timeout.InfiniteTimeSpan);
                Send("ARMED");
                return false;
            }
#endif
            if (phase == Phase.Waiting && fields is ["ARM", var first, var second])
            {
                run = Id(first); replay = Id(second);
                if (run == replay) throw new InvalidDataException("Repeated test control identity.");
                armedAt = Clock.GetTimestamp();
                phase = Phase.Armed;
                expiry.Change(Budget, Timeout.InfiniteTimeSpan);
                Send("ARMED");
                return false;
            }
            if (fields.Length != 2 || Id(fields[1]) != run || !InTime())
                throw new InvalidDataException("Unbound test control command.");
            if (publicationEnabled && phase == Phase.Held && heldSendStarted &&
                fields[0] is "BEFORE" or "AFTER")
            {
                boundary = fields[0];
                phase = Phase.Building;
                released.TrySetResult();
                return false;
            }
            string reply = (fields[0], phase) switch
            {
                ("CANCEL", Phase.Armed or Phase.Held or Phase.Building or Phase.Publishing) => "CANCELED",
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                ("RELEASE", Phase.Publishing) when custodyPoint is not null && heldSendStarted => "RELEASED",
#endif
                ("RELEASE", Phase.Held) when heldSendStarted => "RELEASED",
                _ => throw new InvalidDataException("Out-of-order test control command.")
            };
            phase = Phase.Finishing;
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            reached.TrySetResult(false);
#endif
            released.TrySetResult();
            Send(reply);
            replies.Writer.TryComplete();
            return true;
        }
    }

    private void Send(string verb)
    {
        if (!replies.Writer.TryWrite(verb + " " + run.ToString("D") + "\n"))
            throw new InvalidDataException("Test control reply unavailable.");
    }

    private async Task WriteReplies()
    {
        try
        {
            await foreach (string line in replies.Reader.ReadAllAsync().ConfigureAwait(false))
            {
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                if (line.StartsWith("CUSTODY_HELD ", StringComparison.Ordinal))
                    lock (gate) heldSendStarted = true;
#endif
                if (line.StartsWith("HELD ", StringComparison.Ordinal))
                {
                    // ARMED has finished writing. A RELEASE received before we
                    // even start sending HELD cannot be a response to that notice.
                    lock (gate) heldSendStarted = true;
                }
                await stream.WriteAsync(Encoding.ASCII.GetBytes(line)).ConfigureAwait(false);
                await stream.FlushAsync().ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or ObjectDisposedException or OperationCanceledException) { }
        finally { Dispose(); }
    }

    private void CloseSoon() => ThreadPool.QueueUserWorkItem(_ => Dispose());

    public void Dispose()
    {
        lock (gate)
        {
            if (phase == Phase.Closed) return;
            phase = Phase.Closed;
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
            reached.TrySetResult(false);
#endif
            destination = null;
            released.TrySetResult();
            replies.Writer.TryComplete();
        }
        expiry.Dispose();
        stream.Dispose();
    }
}
#endif
