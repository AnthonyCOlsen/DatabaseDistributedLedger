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
                ("RELEASE", Phase.Held) when heldSendStarted => "RELEASED",
                _ => throw new InvalidDataException("Out-of-order test control command.")
            };
            phase = Phase.Finishing;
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
            destination = null;
            released.TrySetResult();
            replies.Writer.TryComplete();
        }
        expiry.Dispose();
        stream.Dispose();
    }
}
#endif
