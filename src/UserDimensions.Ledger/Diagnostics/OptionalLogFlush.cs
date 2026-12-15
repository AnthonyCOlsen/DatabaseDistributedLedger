using System.Collections.Concurrent;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Minute-aligned optional maintenance. Own the actual handle for the
// entire OS call, even after rotation. Never resolve a flush by path.
internal sealed class OptionalLogFlush
{
    internal sealed record Fault(Guid Writer, string Root, string Path, string Operation, int NativeCode);
    private sealed class Segment(Guid writer, string root, FileStream file)
    {
        internal readonly Guid Writer = writer;
        internal readonly string Root = root;
        internal readonly FileStream File = file;
        internal readonly SafeFileHandle Handle = file.SafeFileHandle;
        internal long LastWrite;
        internal bool Dirty, Busy, Changed, Retired;
    }

    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Recent = TimeSpan.FromMinutes(10);
    private readonly object gate = new();
    private readonly Dictionary<FileStream,Segment> live = new();
    private readonly ConcurrentDictionary<string,Fault> failures = new(Paths.Comparer);
    private readonly Func<Fault,Task> notify;
    private readonly Action<SafeFileHandle> synchronize;
    private readonly Action<FileStream> close;
    private readonly TimeProvider clock;
    private readonly ITimer? timer;
    private readonly long origin;
    private long nextMinute = 1;
    private bool stopped;
    private Task job = Task.CompletedTask;

    internal OptionalLogFlush(bool enabled, Func<Fault,Task> notify, TimeProvider? clock = null,
        Action<SafeFileHandle>? synchronize = null, Action<FileStream>? close = null)
    {
        this.notify = notify;
        this.synchronize = synchronize ?? RandomAccess.FlushToDisk;
        this.close = close ?? EventLogFile.Close;
        this.clock = clock ?? TimeProvider.System;
        if (!enabled) return;
        origin = this.clock.GetTimestamp();
        // A timer must not inherit an application diagnostic context.
        if (ExecutionContext.IsFlowSuppressed()) timer = CreateTimer();
        else using (ExecutionContext.SuppressFlow()) timer = CreateTimer();
    }

    private ITimer CreateTimer() => clock.CreateTimer(_ => Tick(), null, Interval, Timeout.InfiniteTimeSpan);
    internal Task CurrentJob { get { lock (gate) return job; } }
    internal Fault? Failure(string root) => failures.GetValueOrDefault(root);
    internal bool Failed => !failures.IsEmpty;
    private Fault? firstFailure;
    internal Fault? FirstFailure => Volatile.Read(ref firstFailure);
    private bool Latch(Fault fault)
    {
        if (!failures.TryAdd(fault.Root,fault))return false;
        Interlocked.CompareExchange(ref firstFailure,fault,null);
        return true;
    }
    internal void RequireAvailable(string root)
    {
        if (failures.TryGetValue(root,out var fault))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true,fault.NativeCode);
    }

    internal void NoteWrite(Guid writer, string root, FileStream file)
    {
        if (timer is null) return;
        lock (gate)
        {
            // An already admitted synchronous append may finish after
            // shutdown disarms the timer. Retire still closes its handle.
            if (stopped) return;
            if (!live.TryGetValue(file,out var entry))
                live.Add(file,entry = new Segment(writer,root,file));
            entry.LastWrite = clock.GetTimestamp();
            entry.Dirty = true;
            if (entry.Busy) entry.Changed = true;
        }
    }

    // Ownership passes to the job iff it has claimed this exact segment.
    // A queued candidate that has not been claimed will be skipped.
    internal void Retire(Guid writer, string root, FileStream file)
    {
        lock (gate)
        {
            if (live.Remove(file,out var entry))
            {
                entry.Retired = true;
                if (entry.Busy) return;
            }
        }
        try { close(file); }
        catch(Exception error)
        {
            Latch(new(writer,root,file.Name,"CLOSE",EventLogFailure.StorageCode(error)));
            throw;
        }
    }

    private void Tick()
    {
        lock (gate)
        {
            if (stopped) return;
            long elapsed = clock.GetElapsedTime(origin).Ticks;
            long minute = elapsed / Interval.Ticks;
            long remaining = Interval.Ticks - elapsed % Interval.Ticks;
            timer!.Change(TimeSpan.FromMilliseconds((remaining + TimeSpan.TicksPerMillisecond - 1)
                / TimeSpan.TicksPerMillisecond), Timeout.InfiniteTimeSpan);
            if (minute < nextMinute) return;
            nextMinute = minute + 1;
            if (!job.IsCompleted) return;
            foreach (var entry in live.Values)
                if (clock.GetElapsedTime(entry.LastWrite) < Recent) entry.Dirty = true;
            var due = live.Values.Where(e => e.Dirty && !failures.ContainsKey(e.Root)).ToArray();
            if (due.Length == 0) return;
            try { job = Task.Run(() => FlushOnce(due)); }
            catch (TaskSchedulerException) { } // No I/O attempted. Leave dirty for next minute.
        }
    }

    private async Task FlushOnce(Segment[] due)
    {
        foreach (var entry in due)
        {
            lock (gate)
            {
                if (stopped || entry.Retired || failures.ContainsKey(entry.Root)) continue;
                entry.Changed = false;
                entry.Busy = true;
            }
            Fault? first = null;
            void Record(string operation,Exception error)
            {
                var fault = new Fault(entry.Writer,entry.Root,entry.File.Name,operation,EventLogFailure.StorageCode(error));
                if (Latch(fault)) first = fault;
            }
            try { synchronize(entry.Handle); }
            catch(Exception error) { Record("SYNC",error); }
            bool retire;
            lock (gate)
            {
                entry.Busy = false;
                retire = entry.Retired;
                if (first is null && !entry.Changed && clock.GetElapsedTime(entry.LastWrite) >= Interval)
                    entry.Dirty = false;
            }
            if (retire)
            {
                try { close(entry.File); }
                catch(Exception error) { Record("CLOSE",error); }
            }
            if (first is not null) await notify(first).ConfigureAwait(false);
        }
    }

    internal Task Stop()
    {
        lock (gate)
        {
            if (!stopped)
            {
                stopped = true;
                timer?.Dispose();
            }
            return job;
        }
    }
}
