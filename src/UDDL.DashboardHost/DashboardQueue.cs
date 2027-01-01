using System.Text.Json;
using UserDimensions.Ledger;

namespace UDDL.DashboardHost;

// One activation, one producer. Full replacements only, no backlog replay.
// A subscription is also a selection lifetime. Close it before switching.
internal sealed class DashboardQueue
{
    internal sealed record Limits(int Viewers, int Rows, int PayloadBytes, long BufferBudget, int WriteMs);
    internal sealed record Frame(Guid Activation, Guid HostRun, Guid Feed, Guid Subscription,
        string? Key, ulong Sequence,
        bool Baseline, bool HistoryGap, ReadOnlyMemory<byte> Snapshot)
    {
        internal Selection? Selected { get; init; }
        internal string? Detail { get; init; }
        internal string? RegisteredPath { get; init; }
        internal Reports? Telemetry { get; init; }
    }

    internal sealed record Selection(string Worker, string Position);

    // One selection lifetime. Only the single in-flight write opens or samples
    // views, outside the queue lock. Release waits for that write to settle.
    internal sealed class Reports(IDashboardReader reader, string? key) : IDisposable
    {
        private IDashboardTelemetryView? machine, registration;

        public void Dispose()
        {
            machine?.Dispose();
            registration?.Dispose();
        }

        internal byte[]? Capture()
        {
            JsonElement? Sample(ref IDashboardTelemetryView? view, string? target)
            {
                try { return (view ??= reader.WatchTelemetry(target))?.Capture(); }
                catch (Exception) { return null; } // A missing report must not interrupt the live feed.
            }
            var all = Sample(ref machine, null);
            var selected = key == null ? null : Sample(ref registration, key);
            if (all == null && selected == null) return null;
            return JsonSerializer.SerializeToUtf8Bytes(new { telemetry = new { machine = all, selected } });
        }
    }

    private sealed class Viewer(string? key, bool reconnect, Selection? selected)
    {
        internal readonly string? Key = key;
        internal readonly Selection? Selected = selected;
        internal readonly bool Reconnect = reconnect;
        internal CancellationTokenSource? WriteSource;
        internal Task? Cancellation;
        internal bool Closed, Started;
        internal Frame? Sending;
        internal bool Writing => Sending is not null;
        internal Frame? Pending;
        internal Reports? Telemetry;
    }

    private readonly object gate = new();
    private readonly Dictionary<Guid, Viewer> viewers = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Limits limits;
    private readonly TimeProvider clock;
    private readonly Guid activation = Guid.NewGuid();
    private (Guid Run, Guid Feed)? origin;
    private ulong sequence;
    private bool producing, stopped, gap, callbackFailed;

    internal DashboardQueue(Limits limits, TimeProvider? clock = null)
    {
        // Count backing array capacity, including a producer buffer and every
        // viewer's pending and pinned write even if they share an array.
        if (limits.Viewers is < 1 or > 256 || limits.Rows is < 1 or > 65536 ||
            limits.PayloadBytes is < 512 or > 4194304 || limits.WriteMs is < 1 or > 60000 ||
            limits.BufferBudget > 67108864 ||
            (2L * limits.Viewers + 1) * limits.PayloadBytes > limits.BufferBudget)
            throw new ArgumentOutOfRangeException(nameof(limits));
        this.limits = limits;
        this.clock = clock ?? TimeProvider.System;
    }

    internal Guid? Subscribe(string? key, bool reconnect, Selection? selected = null)
    {
        lock (gate)
        {
            if (stopped || viewers.Count >= limits.Viewers || key is { Length: 0 or > 128 }) return null;
            var id = Guid.NewGuid();
            viewers.Add(id, new(key, reconnect, selected));
            return id;
        }
    }

    internal bool Active(Guid id)
    {
        lock (gate) return viewers.TryGetValue(id, out var v) && !v.Closed;
    }

    // Never invoke viewer code on the producer. Retain capacity through a
    // canceled write until both the sink and its callbacks settle.
    private void Close(Guid id, Viewer v)
    {
        if (v.Closed) return;
        v.Closed = true;
        v.Pending = null;
        if (v.Writing) v.Cancellation = v.WriteSource!.CancelAsync();
        else Release(id, v);
    }

    private void Release(Guid id, Viewer v)
    {
        v.Telemetry?.Dispose();
        viewers.Remove(id);
        CheckDrain();
    }

    internal void Unsubscribe(Guid id)
    {
        lock (gate) if (viewers.TryGetValue(id, out var v)) Close(id, v);
    }

    // Called by a serialized host worker, never a Ledger publication callback.
    internal bool Produce(IDashboardReader reader, CancellationToken stop)
    {
        Guid[] audience;
        ulong next;
        lock (gate)
        {
            if (stopped || producing) return false;
            if (sequence == ulong.MaxValue) { Stop(); return false; }
            audience = viewers.Where(p => !p.Value.Closed).Select(p => p.Key).ToArray();
            if (audience.Length == 0) return false;
            next = sequence + 1;
            producing = true;
        }

        bool committed = false;
        try
        {
            stop.ThrowIfCancellationRequested();
            var display = reader.Capture();
            if (display is null || DashboardJson.Snapshot(display, activation, next, gap,
                limits.Rows, limits.PayloadBytes, stop) is not { } payload) return false;
            var rows = display.Rows.ToDictionary(row => row.Key, StringComparer.Ordinal);
            lock (gate)
            {
                stop.ThrowIfCancellationRequested();
                if (stopped) return false;
                origin ??= (display.HostRun, display.Feed);
                if (origin != (display.HostRun, display.Feed)) { Stop(); return false; }
                sequence = next;
                foreach (var id in audience)
                {
                    if (!viewers.TryGetValue(id, out var v) || v.Closed) continue;
                    if (v.Pending is not null || (v.Key is not null && !rows.ContainsKey(v.Key)))
                    {
                        Close(id, v);
                        continue;
                    }
                    // Resolve against this capture only, never an abbreviated digest or a prior window.
                    string? detail = null;
                    if (v.Selected is { } selected && v.Key is { } key &&
                        rows[key].Activity is { } activity && activity.Worker == selected.Worker)
                        detail = activity.Recent.FirstOrDefault(b => b.Position == selected.Position)?.Detail;
                    v.Pending = new(activation, display.HostRun, display.Feed, id, v.Key, next,
                        !v.Started, gap || v.Reconnect, payload)
                    {
                        Selected = v.Selected, Detail = detail,
                        Telemetry = v.Selected is null ? (v.Telemetry ??= new(reader, v.Key)) : null,
                        RegisteredPath = v.Selected is null && v.Key is { } target ? rows[target].RegisteredPath : null
                    };
                    v.Started = true;
                }
                committed = true;
                return true;
            }
        }
        finally
        {
            lock (gate)
            {
                if (!committed)
                {
                    gap = true;
                    foreach (var id in audience)
                        if (viewers.TryGetValue(id, out var v)) Close(id, v);
                }
                producing = false;
                CheckDrain();
            }
        }
    }

    internal bool IsSending(Frame frame)
    {
        lock (gate) return !stopped && frame.Activation == activation &&
            viewers.TryGetValue(frame.Subscription, out var v) && !v.Closed &&
            ReferenceEquals(v.Sending, frame);
    }

    // The sink borrows bytes until its Task settles. Check the exact frame
    // again at handoff and fence late completion at the receiver as well.
    internal async Task<bool> SendAsync(Guid id, Func<Frame, CancellationToken, Task> sink)
    {
        Viewer v;
        Frame frame;
        CancellationTokenSource source;
        lock (gate)
        {
            if (!viewers.TryGetValue(id, out var found) || found.Closed ||
                found.Writing || found.Pending is not { } pending) return false;
            v = found;
            frame = pending;
            source = v.WriteSource = new CancellationTokenSource();
            v.Sending = frame;
            v.Pending = null;
        }
        bool delivered = false;
        try
        {
            // The timer only requests closure of this exact write. It never
            // runs the sink's cancellation callbacks on the timer thread.
            await using var timer = clock.CreateTimer(_ =>
            {
                lock (gate)
                    if (ReferenceEquals(v.Sending, frame)) Close(id, v);
            }, null, TimeSpan.FromMilliseconds(limits.WriteMs), Timeout.InfiniteTimeSpan);
            if (!IsSending(frame)) return false;
            await sink(frame, source.Token).ConfigureAwait(false);
            delivered = true;
        }
        finally
        {
            Task? cancellation;
            lock (gate)
            {
                cancellation = v.Cancellation;
                if (cancellation is null)
                {
                    v.Sending = null;
                    v.WriteSource = null;
                    source.Dispose();
                    if (!delivered) Close(id, v);
                }
            }
            if (cancellation is not null)
            {
                // Inline sink completion may be inside a cancellation callback.
                // Await outside the lock and preserve any primary sink exception.
                delivered = false;
                bool failed = false;
                try { await cancellation.ConfigureAwait(false); }
                catch (Exception) { failed = true; }
                lock (gate)
                {
                    callbackFailed |= failed;
                    source.Dispose();
                    Release(id, v);
                }
            }
        }
        return delivered;
    }

    internal Task Stop()
    {
        lock (gate)
        {
            stopped = true;
            foreach (var (id, v) in viewers.ToArray()) Close(id, v);
            CheckDrain();
            return drained.Task;
        }
    }

    private void CheckDrain()
    {
        if (!stopped || producing || viewers.Count != 0) return;
        if (callbackFailed)
            drained.TrySetException(new InvalidOperationException("Dashboard cancellation callback failed."));
        else drained.TrySetResult();
    }
}
