using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int DashboardOwner()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        return CheckDashboardOwner();
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    private static int CheckDashboardOwner()
    {
        static void Check(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
        }

        using var host = new MutationHost([]);
        using var stop = new CancellationTokenSource();
        using var errors = new StringWriter();
        var module = new SyntheticDashboard();
        int factories = 0;
        var capability = new DashboardBootstrap((report, ready) =>
        {
            Interlocked.Increment(ref factories);
            return module.Bind(report, ready);
        }, TimeSpan.FromSeconds(10));
        var thread = Environment.CurrentManagedThreadId;
        DashboardCoordinator? retained = null;
        DashboardServiceOwner.Serve(host, capability, default, errors, scope =>
        {
            retained = scope.Coordinator;
            Check(Environment.CurrentManagedThreadId == thread, "owner moved");
        });
        Check(factories == 0 && retained!.StartAsync().GetAwaiter().GetResult().Status ==
            DashboardCoordinator.Result.Closed, "dormant scope started or escaped");

        DashboardServiceOwner.Serve(host, capability, stop.Token, errors, scope =>
        {
            var activation = scope.Coordinator.StartAsync().GetAwaiter().GetResult();
            Check(scope.Coordinator.IsActive(activation.Activation), "synthetic owner start");
            Task.Run(() => stop.Cancel()).GetAwaiter().GetResult();
            Check(!scope.Coordinator.IsActive(activation.Activation) && module.Reader.Capture() is null,
                "service cancellation missed");
            scope.SignalShutdown();
        });
        Check(Environment.CurrentManagedThreadId == thread && factories == 1 &&
            module.Stops == 1 && module.Disposals == 1, "double drain or thread switch");

        module = new();
        var primary = new IOException("synthetic endpoint failure");
        try
        {
            DashboardServiceOwner.Serve(host, capability, default, errors, scope =>
            {
                var activation = scope.Coordinator.StartAsync().GetAwaiter().GetResult();
                scope.SignalShutdown();
                Check(!scope.Coordinator.IsActive(activation.Activation) && module.Reader.Capture() is null,
                    "endpoint drain began before revocation");
                throw primary;
            });
            throw new InvalidOperationException("lost endpoint failure");
        }
        catch (IOException error) when (ReferenceEquals(error, primary)) { }
        Check(module.Disposals == 1 && errors.ToString().Length == 0, "endpoint cleanup");

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        DashboardServiceOwner.Serve(host, capability, cancelled.Token, errors, scope =>
            Check(scope.Coordinator.StartAsync().GetAwaiter().GetResult().Status ==
                DashboardCoordinator.Result.Closed, "pre-cancelled scope reopened"));
        Check(factories == 2, "unexpected module");

        foreach (var mode in new[] { "normal", "fault", "cancel", "late" })
        {
            using var signal = new CancellationTokenSource();
            var cancellation = new OperationCanceledException(signal.Token);
            using var diagnostic = new StringWriter();
            module = new() { DisposeGate = Task.FromException(new Exception("private")) };
            try
            {
                DashboardServiceOwner.Serve(host, capability, signal.Token, diagnostic, scope =>
                {
                    Check(scope.Coordinator.StartAsync().GetAwaiter().GetResult().Status ==
                        DashboardCoordinator.Result.Started, "fault fixture");
                    if (mode == "fault") throw primary;
                    if (mode == "cancel") signal.Cancel();
                    if (mode is "cancel" or "late") throw cancellation;
                });
                throw new Exception("false clean shutdown");
            }
            catch (IOException error) when (mode == "fault" && ReferenceEquals(error, primary)) { }
            catch (Exception error) when (mode != "fault")
            {
                // Simulate cancellation after Serve unwinds, before Windows classifies the exit.
                if (mode == "late")
                {
                    Check(!signal.IsCancellationRequested, "premature cancellation");
                    signal.Cancel();
                }
                if (error is OperationCanceledException && signal.IsCancellationRequested)
                {
                    Console.Error.WriteLine($"FAIL {mode} cancellation masked incomplete cleanup");
                    return 1;
                }
                Check(error is InvalidOperationException { Message: "Dashboard cleanup incomplete." } &&
                    ReferenceEquals(error.InnerException, mode == "normal" ? null : cancellation),
                    "cleanup failure or cancellation lost");
            }
            Check(diagnostic.ToString() == "Dashboard cleanup incomplete." + Environment.NewLine &&
                module.Disposals == 1 && module.Revoked, "uncertain cleanup receipt");
        }
        Console.WriteLine("PASS synthetic service owner, dormant injection, stop, endpoint failure and incomplete cleanup");
        return 0;
    }
}
