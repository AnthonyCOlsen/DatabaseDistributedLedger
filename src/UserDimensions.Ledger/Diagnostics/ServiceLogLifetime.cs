namespace UserDimensions.Ledger;

// One synchronous service startup/shutdown owner. A failed startup writer and
// its degraded replacement may both have outstanding cleanup. Never extend
// Complete's wait or treat release as evidence that a writer closed cleanly.
internal sealed class ServiceLogLifetime(IDisposable ownership) : IDisposable
{
    private Task pending = Task.CompletedTask;
    private bool released;

    internal void Complete(EventLogWriter writer)
    {
        try { writer.Complete(); }
        finally
        {
            // Complete may refuse a bounded wait or retire the caller while
            // an OS flush still holds the original segment and custody.
            var cleanup = writer.ShutdownCompletion;
            if (!cleanup.IsCompleted)
                pending = pending.IsCompleted ? cleanup : Task.WhenAll(pending, cleanup);
        }
    }

    public void Dispose()
    {
        if (released) return;
        released = true;
        if (pending.IsCompleted) ownership.Dispose();
        else _ = ReleaseAfterCleanup(pending, ownership);
    }

    private static async Task ReleaseAfterCleanup(Task cleanup, IDisposable ownership)
    {
        try { await cleanup.ConfigureAwait(false); }
        finally { ownership.Dispose(); }
    }
}
