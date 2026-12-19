using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// A native process keeps its application projector connection independently
// of SQLite handles. A failed managed open may still start reconstruction.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionApplicationWorker
{
    private const int MaxWorkers = 16;
    private static readonly object gate = new();
    private static readonly Dictionary<string, (MutationClientRoute Route, Task Task)> workers = new(StringComparer.Ordinal);
    internal enum Retry { Stop, Rediscover, Reconnect }

    internal static Retry AfterFailure(string code) => code switch
    {
        "SERVICE_RESPONSE_UNAVAILABLE" or "CALL_INTERRUPTED" or "CONTEXT_RETIRED" => Retry.Reconnect,
        "PROJECTION_CUT_CHANGED" or "REPLAY_IN_PROGRESS" or "PROJECTION_STAT_BUSY" or
        "PROJECTOR_NOT_INSTALLED" or "PROJECTOR_OWNERSHIP_UNRESOLVED" or
        "HISTORY_RECONCILIATION_REQUIRED" or "HISTORY_CHECKPOINT_UNKNOWN" or
        "REGISTRATION_RECOVERY_REQUIRED" or "CHECKPOINT_UNKNOWN" or
        "PROJECTION_RECOVERY_REQUIRED" or "REPLAY_RECOVERY_REQUIRED" or "PROJECTION_SQLITE_FAILED" or
        "IO_ERROR" or "DURABILITY_UNCERTAIN" or "RESOURCE_LIMIT" => Retry.Rediscover,
        _ when ProjectionReplayEntry.DeterministicBuildFailure(code) => Retry.Rediscover,
        _ => Retry.Stop
    };

    internal static void EnsureStarted(MutationDatabaseTarget target, string clientRoot, MutationClientRoute route)
    {
        string id = MutationCallBinding.TargetDigest(target);
        lock (gate)
        {
            if (workers.TryGetValue(id, out var existing) && !existing.Task.IsCompleted)
            {
                RequireOriginalRoute(existing.Route, route);
                return;
            }
            foreach (var done in workers.Where(item => item.Value.Task.IsCompleted).Select(item => item.Key).ToArray())
                workers.Remove(done);
            Errors.Require(workers.Count < MaxWorkers, "RESOURCE_LIMIT", 5, "Application projector context capacity exhausted.");
            workers.Add(id, (route, Task.Run(async () =>
            {
                try { await Run(target, clientRoot, route).ConfigureAwait(false); }
                catch (LedgerException e) { System.Diagnostics.Trace.TraceWarning("UDDL projector: " + e.Code); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
                { System.Diagnostics.Trace.TraceWarning("UDDL projector: original context is unavailable."); }
            })));
        }
    }

    internal static void RequireOriginalRoute(MutationClientRoute original, MutationClientRoute requested)
        => Errors.Require(original == requested ||
            (OperatingSystem.IsLinux() && original.Unix is { } left && requested.Unix is { } right && original.Disposable is null &&
             requested.Disposable is null && original.Principal == requested.Principal && left.SameRoute(right)), "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
            "The active application projector is bound to a different service route.");

    internal static bool IsRetryableLocalIo(IOException error)
        => error is FileNotFoundException or DirectoryNotFoundException || (error.HResult & 0xffff) is 32 or 33;

    private static async Task Run(MutationDatabaseTarget target, string clientRoot, MutationClientRoute route)
    {
        MutationClientConnection? connection = null;
        bool reauthenticate = true;
        bool reconnect = false;
        string? lastFailure = null;
        try
        {
            while (true)
            {
                try
                {
                    connection ??= MutationClientConnection.Open(target, clientRoot, route);
                    if (reconnect)
                    {
                        connection.Reconnect();
                        reconnect = false;
                        reauthenticate = true;
                    }
                    if (reauthenticate)
                    {
#if UDDL_WAL_TARGET_READER
                        var identity = await connection.SubscribeIdentity(Guid.NewGuid(), CancellationToken.None).ConfigureAwait(false);
#else
                        var identity = await connection.Identity(Guid.NewGuid(), CancellationToken.None).ConfigureAwait(false);
#endif
                        if (!identity.Retrieved || identity.Registration is null)
                            throw new LedgerException(identity.Retrieved ? "PROJECTOR_CONTEXT_UNAVAILABLE" : identity.Code, 4,
                                "The original application connection could not establish its database identity.");
                        reauthenticate = false;
                    }
#if UDDL_WAL_TARGET_READER
                    // Take the cursor before discovery. A concurrent notice
                    // must wake us even if it preceded the invocation reply.
                    var feed = connection.Feed ?? throw new LedgerException("SERVICE_RESPONSE_UNAVAILABLE", 4,
                        "The authenticated projection stream ended.");
                    long before = feed.Sequence;
#endif
                    var pending = await connection.DiscoverProjectionWork(CancellationToken.None).ConfigureAwait(false);
                    if (pending is { } replayId)
                    {
                        var claim = await connection.ClaimProjection(replayId, CancellationToken.None).ConfigureAwait(false);
                        if (claim.Drained)
                        {
                            _ = await connection.ExecuteProjection(replayId, CancellationToken.None).ConfigureAwait(false);
#if UDDL_WAL_TARGET_READER
                            // Reconcile any suffix and re-arm the service's age deadline.
                            lastFailure = null;
                            continue;
#endif
                        }
                    }
#if UDDL_WAL_TARGET_READER
                    try { _ = await feed.After(before, CancellationToken.None).ConfigureAwait(false); }
                    catch (IOException)
                    {
                        throw new LedgerException("SERVICE_RESPONSE_UNAVAILABLE", 4, "Projection subscription ended.");
                    }
#else
                    _ = await connection.WaitProjectionHint(CancellationToken.None).ConfigureAwait(false);
#endif
                    lastFailure = null;
                }
                catch (LedgerException e) when (AfterFailure(e.Code) != Retry.Stop)
                {
                    // Every retry re-discovers durable work. A broken frame
                    // requires fresh authentication on the original route.
                    reconnect |= AfterFailure(e.Code) == Retry.Reconnect;
                    await WaitAfterFailure(e.Code).ConfigureAwait(false);
                }
                catch (IOException e) when (IsRetryableLocalIo(e))
                {
                    // Stop the old context while original local files are unavailable.
                    // Reopening must verify the same identity and route again.
                    connection?.Dispose();
                    connection = null;
                    reconnect = false;
                    reauthenticate = true;
                    await WaitAfterFailure("PROJECTOR_CONTEXT_UNAVAILABLE").ConfigureAwait(false);
                }
            }
        }
        finally { connection?.Dispose(); }

        async Task WaitAfterFailure(string code)
        {
            if (lastFailure != code)
            {
                System.Diagnostics.Trace.TraceWarning("UDDL projector waiting: " + code);
                lastFailure = code;
            }
            await Task.Delay(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        }
    }
}
