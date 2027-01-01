using Gate = UserDimensions.Ledger.MutationHost.McpReadExpectation.BoundOpen.ServiceGate;

namespace UserDimensions.Ledger;

internal sealed class McpCleanupFailure(Exception error) : Exception("MCP cleanup unresolved.", error);

internal sealed partial class MutationHost
{
    // Host-wide even across observation detach/reattach. Only used by MCP.
    private HashSet<string>? helperSlots;

    internal sealed partial class McpReadExpectation
    {
        // Each terminal outcome except Unknown certifies child exit only.
        // The slot additionally requires successful cleanup and joined monitors.
        internal enum Retirement { Unknown, Clean, Aborted, Nonzero, Timeout, ReleaseFailed, WaitFailed, CodeUnavailable }

        internal static bool Eligible(bool committed, Retirement outcome) =>
            committed && outcome == Retirement.Clean;

        // Launcher must return null ONLY for proved non-launch. Its retirement
        // task must close channels and confirm the owned process has exited.
        internal sealed record Child(Stream Identity, Stream Projection, McpModulePins Measured,
            Func<Task<Retirement>> RetireAndConfirm, Action<MutationRoutedProjectionRead>? ArmClose = null,
            Func<CancellationToken, Task>? Acknowledge = null);

        internal static async Task<bool> CompletePinned(HelperLifetime lifetime, Gate.PinnedRead read,
            McpModulePins measured, Func<CancellationToken, Task>? acknowledge)
        {
            if (!lifetime.Live || !read.Current(measured)) return false;
            if (acknowledge != null) await acknowledge(lifetime.Token).ConfigureAwait(false);
            return lifetime.Live && read.TryCommitDelivery(measured) && lifetime.Live;
        }

        internal static async Task<bool> RunHelperAsync(MutationHost host, McpObservationLease lease,
            McpObservationKey key, string trustedHelper, CancellationToken caller,
            Func<MutationDatabaseTarget, CancellationToken, Task<Child?>> launch,
            Func<MutationRoutedProjectionRead, CancellationToken, Task<bool>> execute)
        {
            MutationDatabaseTarget target;
            lock (host.gate)
            {
                var selection = Capture(host, lease, key, caller);
                if (selection == null) return false;
                target = selection.original.Target;
                host.helperSlots ??= new(Paths.Comparer);
                if (host.helperSlots.Count >= 2 || !host.helperSlots.Add(target.DatabasePath))
                    throw new LedgerException("BUSY", 5, "Embedded helper capacity unavailable.");
            }

            using var lifetime = new HelperLifetime(caller);
            Child? child = null;
            Gate.PinnedRead? read = null;
            bool committed = false;
            Retirement outcome;
            bool launchKnown = false, cleanupFailed = false;
            try
            {
                child = await launch(target, lifetime.Token).ConfigureAwait(false);
                launchKnown = true;
                if (child == null) return false;
                try
                {
                    read = await McpOpenWire.Serve(host, lease, key, trustedHelper, child.Measured, target,
                        child.Identity, child.Projection, lifetime, child.ArmClose).ConfigureAwait(false);
                }
                catch (LedgerException error) when (error.Code == "PROJECTOR_CONTEXT_UNAVAILABLE")
                {
                    // Refuse admission. The finally below must still confirm cleanup.
                    return false;
                }
                if (read == null || !lifetime.Live || !read.DuringExecution(child.Measured)) return false;
                // Buffer only. No external delivery before successful task return.
                if (!await execute(read.Grant, lifetime.Token).ConfigureAwait(false)) return false;
                committed = await CompletePinned(lifetime, read, child.Measured, child.Acknowledge).ConfigureAwait(false);
            }
            // A canceled launch without a confirmed outcome still owns its slot.
            catch (OperationCanceledException error) when (!launchKnown) { throw new McpCleanupFailure(error); }
            catch (McpCleanupFailure) { cleanupFailed = true; throw; }
            finally
            {
                var stopped = lifetime.StopAsync();
                var drained = read?.DrainAsync() ?? Task.CompletedTask;
                var exit = child == null ? Task.FromResult(Retirement.Aborted) :
                    Task.Run(child.RetireAndConfirm);
                // Retirement has its own deadline, independent of caller cancellation.
                try { await Task.WhenAll(stopped, drained, exit).ConfigureAwait(false); }
                catch (OperationCanceledException error) { throw new McpCleanupFailure(error); }
                outcome = exit.Result;
                if (!Enum.IsDefined(outcome) || outcome == Retirement.Unknown) throw new InvalidOperationException("Helper cleanup unconfirmed.");
                if (launchKnown && !cleanupFailed) lock (host.gate) host.helperSlots.Remove(target.DatabasePath);
            }
            return Eligible(committed, outcome);
        }
    }

    // Each channel is receive-idle after its final proof. Any byte, EOF or
    // read fault withdraws authority. Check task state even before continuations.
    internal sealed class HelperLifetime : IDisposable
    {
        private readonly CancellationTokenSource signal = new();
        private readonly CancellationTokenSource deadline;
        private readonly CancellationToken caller;
        private readonly Task timer;
        private readonly Stream?[] pipes = new Stream?[2];
        private readonly Task<int>?[] reads = new Task<int>?[2];
        private readonly Task?[] watchers = new Task?[2];
        private readonly Lazy<Task> cancel;
        private int stopping;
        internal HelperLifetime(CancellationToken caller)
        {
            this.caller = caller;
            cancel = new(() => signal.CancelAsync());
            deadline = CancellationTokenSource.CreateLinkedTokenSource(caller);
            timer = TimeoutAsync();
        }

        internal CancellationToken Token => signal.Token;
        internal bool Live => Volatile.Read(ref stopping) == 0 && !caller.IsCancellationRequested &&
            !Token.IsCancellationRequested && pipes.All(x => x is { CanRead: true }) && reads.All(x => x is { IsCompleted: false });

        private async Task TimeoutAsync()
        {
            try { await Task.Delay(TimeSpan.FromSeconds(15), deadline.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
            await cancel.Value.ConfigureAwait(false);
        }

        internal void Watch(Stream pipe, bool projection)
        {
            int i = projection ? 1 : 0;
            if (reads[i] != null) throw new InvalidOperationException();
#if UDDL_WIN_REGISTERED_WAL
            if (OperatingSystem.IsWindows() && pipe is McpDuplex channel)
                channel.OnClosing(() => { _ = cancel.Value; });
#endif
            pipes[i] = pipe;
            reads[i] = pipe.ReadAsync(new byte[1], Token).AsTask();
            watchers[i] = Observe(reads[i]!);
        }

        private async Task Observe(Task<int> read)
        {
            try { _ = await read.ConfigureAwait(false); }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException) { }
            finally { await cancel.Value.ConfigureAwait(false); }
        }

        internal async Task StopAsync()
        {
            Interlocked.Exchange(ref stopping, 1);
            deadline.Cancel();
            await Task.WhenAll(watchers.OfType<Task>().Append(timer).Append(cancel.Value)).ConfigureAwait(false);
        }

        public void Dispose()
        {
            deadline.Dispose();
            signal.Dispose();
        }
    }
}
