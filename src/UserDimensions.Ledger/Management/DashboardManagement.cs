using System.Runtime.Versioning;
using System.Text.Json;
using static UserDimensions.Ledger.DashboardControlCodec;

namespace UserDimensions.Ledger;

// Issued by a trusted launcher to both ends. An invalid pairing stays
// unavailable, even when a normal host is simultaneously running.
internal sealed class DashboardLaunch
{
    internal DashboardEndpoint? Endpoint { get; }
    private readonly Guid? reservation;
    private readonly string? socket, hostLock;

    private DashboardLaunch(DashboardEndpoint? endpoint, Guid? reservation = null,
        string? socket = null, string? hostLock = null)
    {
        Endpoint = endpoint;
        this.reservation = reservation;
        this.socket = socket;
        this.hostLock = hostLock;
    }

    internal static DashboardLaunch Normal()
    {
#if !UDDL_WAL_PILOT
        if (OperatingSystem.IsWindows()) return new(DashboardEndpoint.WindowsNormal());
        if (OperatingSystem.IsLinux())
        {
            var service = LinuxMutationEndpoint.Installed();
            return LinuxNormal(service.SocketPath, service.HostLockPath);
        }
#endif
        return new(null);
    }

    internal static DashboardLaunch LinuxNormal(string serviceSocket, string ownerLock) =>
        new(DashboardEndpoint.LinuxNormal(serviceSocket, ownerLock), socket: serviceSocket, hostLock: ownerLock);

    internal static DashboardLaunch WindowsFixture(Guid expected, Guid reserved, Guid host) =>
        new(DashboardEndpoint.WindowsDisposable(expected, reserved, host), reserved);

    internal static DashboardLaunch LinuxFixture(string serviceSocket, string ownerLock,
        string expectedDirectory, string fixtureDirectory) =>
        new(DashboardEndpoint.LinuxDisposable(serviceSocket, ownerLock, expectedDirectory, fixtureDirectory),
            socket: serviceSocket, hostLock: ownerLock);

    internal DashboardEndpoint? ForWindows(Guid registry, Guid? disposable) =>
        socket == null && disposable == reservation && (!reservation.HasValue || registry == reservation)
            ? Endpoint : null;

    internal DashboardEndpoint? ForLinux(string serviceSocket, string ownerLock) =>
        socket == serviceSocket && hostLock == ownerLock ? Endpoint : null;
}

internal static class DashboardCommand
{
    internal static async Task<int> RunAsync(string[] args, TextWriter output, CancellationToken stop,
        Func<DashboardLaunch> select, Func<DashboardEndpoint, CancellationToken, Task<Stream>>? connect = null)
    {
        Verb? verb = args switch
        {
            ["service", "dashboard", "start"] => Verb.Start,
            ["service", "dashboard", "stop"] => Verb.Stop,
            ["service", "dashboard", "restart"] => Verb.Restart,
            ["service", "dashboard", "status"] => Verb.Status,
            _ => null
        };
        if (verb is null) return Unknown(output, 2, "INVALID_ARGUMENT", "Invalid dashboard command.");

        DashboardControlStream.Outcome outcome;
        try
        {
            stop.ThrowIfCancellationRequested();
            var endpoint = select().Endpoint;
            // The transport owns cancellation, late connections and final drain.
            // A stalled drain must not extend the finite caller's wait.
            var exchange = DashboardTransport.CallAsync(endpoint, verb.Value, stop, connect);
            outcome = await exchange.WaitAsync(TimeSpan.FromSeconds(16), stop).ConfigureAwait(false);
        }
        catch (TimeoutException) { outcome = new(null, true); }
        catch (Exception) { outcome = new(null); }
        if (outcome.Reply == null)
            return Unknown(output, outcome.ExitCode, outcome.TimedOut ? "TIMEOUT" : "CONTROL_UNAVAILABLE",
                "Dashboard state unknown.");
        var result = ResultEnvelope(verb.Value, outcome.Reply);
        output.WriteLine(result.GetRawText());
        return outcome.ExitCode;
    }

    private static int Unknown(TextWriter output, int exit, string code, string message)
    {
        output.WriteLine(JsonSerializer.Serialize(new
        {
            ok = false, data = (object?)null,
            error = new { code, message, retryable = false, details = new { state = "unknown" } }
        }));
        return exit;
    }
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class DashboardManagement(DashboardCoordinator owner)
{
    private int changing;

    // Called once by the service owner after a successful control bind.
    internal async Task InitializeAsync(CancellationToken stop)
    {
        if (!owner.HasSettings || Interlocked.CompareExchange(ref changing, 1, 0) != 0) return;
        try { await owner.StartAsync(stop, startup: true).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Volatile.Write(ref changing, 0); }
    }

    internal async Task<Reply> DispatchAsync(Verb command, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (command == Verb.Status) return new Success(owner.Observe());
        if (command is not (Verb.Start or Verb.Restart or Verb.Stop))
            return new Refusal(Error.Failed, owner.Observe().State);
        if (Interlocked.Exchange(ref changing, 1) != 0)
            return new Refusal(Error.Busy, owner.Observe().State);
        try
        {
            if (command is Verb.Stop or Verb.Restart)
            {
                token.ThrowIfCancellationRequested();
                var result = await owner.StopCommandAsync(token).ConfigureAwait(false);
                var observed = command == Verb.Stop && result == DashboardCoordinator.Result.Stopped
                    ? owner.ConfirmStopped() : owner.Observe();
                if (result != DashboardCoordinator.Result.Stopped)
                    return new Refusal(Error.CleanupIncomplete, observed.State);
                if (command == Verb.Stop)
                    return observed.State is DashboardState.Disabled or DashboardState.Stopped
                        ? new Success(observed) : new Refusal(Error.Failed, observed.State);
            }
            var prior = owner.Observe();
            if (prior.State == DashboardState.Running) return new Success(prior);
            token.ThrowIfCancellationRequested();
            var start = await owner.StartAsync(token).ConfigureAwait(false);
            var current = owner.Observe();
            if (start.Status == DashboardCoordinator.Result.Started && current.State == DashboardState.Running)
                return new Success(current);
            var error = start.CleanupIncomplete || current.Failure == DashboardFailure.CleanupIncomplete
                ? Error.CleanupIncomplete : start.Status == DashboardCoordinator.Result.Busy ? Error.Busy : Error.Failed;
            return new Refusal(error, current.State);
        }
        finally { Volatile.Write(ref changing, 0); }
    }
}
