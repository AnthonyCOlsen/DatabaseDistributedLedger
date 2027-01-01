using static UserDimensions.Ledger.DashboardControlCodec;

namespace UserDimensions.Ledger;

// Per capable service owner, independent of the web module lifetime.
// Admission transfers exclusive ownership of an already connected stream.
// On refusal the acceptor still owns it and must retire it before accepting again.
internal sealed class DashboardConnections(Func<Verb, CancellationToken, Task<Reply>> dispatch,
    Action? signalFailure = null, OptionalDispatch? optional = null)
{
    internal const int Limit = 8;
    private readonly object gate = new();
    private readonly CancellationTokenSource stop = new();
    private readonly TaskCompletionSource empty = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task<bool>? shutdown;
    private int active;
    private readonly TaskCompletionSource failure = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task CleanupFailed => failure.Task;

    private void Fence()
    {
        // The accept loop may itself be retiring a rejected connection.
        // Signal independently, outside the admission lock.
        lock (gate)
            if (!failure.TrySetResult()) return;
        signalFailure?.Invoke();
    }

    internal bool TryAdmit(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        lock (gate)
        {
            if (shutdown != null || CleanupFailed.IsCompleted || active >= Limit) return false;
            active++;
            _ = Task.Run(() => ServeAsync(stream));
            return true;
        }
    }

    private async Task ServeAsync(Stream stream)
    {
        var exchange = new DashboardControlStream(stream);
        try
        {
            try { await exchange.ServeAsync(dispatch, stop.Token, optional).ConfigureAwait(false); }
            catch (Exception) { Fence(); }
            // Observe drain before invoking even a synchronously blocking disposal.
            // Each fault closes admission independently. Both retain this slot.
            var callbacks = ObserveDrainAsync(exchange.CallbackCompletion);
            var drain = ObserveDrainAsync(exchange.Drain);
            try { await stream.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { Fence(); }
            await callbacks.ConfigureAwait(false);
            await drain.ConfigureAwait(false);
        }
        finally
        {
            lock (gate)
            {
                if (--active == 0 && shutdown != null) empty.TrySetResult();
            }
        }
    }

    private async Task ObserveDrainAsync(Task drain)
    {
        try { await drain.ConfigureAwait(false); }
        catch (Exception) { Fence(); }
    }

    // Caller bounds its wait and retains this task on timeout. Never join
    // synchronously from a cancellation, dispatch or accept callback.
    internal Task<bool> StopAsync()
    {
        lock (gate)
        {
            if (shutdown != null) return shutdown;
            if (active == 0) empty.TrySetResult();
            return shutdown = JoinAsync(stop.CancelAsync());
        }
    }

    private async Task<bool> JoinAsync(Task callbacks)
    {
        bool clean = true;
        try { await callbacks.ConfigureAwait(false); }
        catch (Exception) { clean = false; }
        await empty.Task.ConfigureAwait(false);
        stop.Dispose();
        return clean && !CleanupFailed.IsCompleted;
    }
}
