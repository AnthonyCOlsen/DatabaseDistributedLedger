using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Only the capable launcher supplies settings and a port-aware module factory.
internal sealed record DashboardBootstrap(Func<IDashboardActivation, Func<bool>, int, IDashboardModule> Factory,
    TimeSpan Budget, DashboardLaunch? Control, DashboardSettings? Settings)
{
    internal DashboardBootstrap(Func<IDashboardActivation, Func<bool>, IDashboardModule> factory,
        TimeSpan budget, DashboardLaunch? control = null)
        : this((activation, ready, _) => factory(activation, ready), budget, control, null) { }
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class DashboardServiceOwner
{
    private readonly Lazy<Task<DashboardCoordinator.Result>> shutdown;
    private readonly CancellationTokenSource controlStop = new();
    private readonly TimeSpan budget;
    // A timed-out caller cannot transfer this address to a second owner.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, DashboardServiceOwner>
        leased = new(StringComparer.Ordinal);
    private string? key;
    private Task<bool> control = Task.FromResult(true);
    internal DashboardCoordinator Coordinator { get; }

    private DashboardServiceOwner(MutationHost host, DashboardBootstrap bootstrap)
    {
        Coordinator = new(host, bootstrap);
        budget = bootstrap.Budget;
        shutdown = new(ShutdownAsync);
    }

    private async Task<DashboardCoordinator.Result> ShutdownAsync()
    {
        var stopping = Coordinator.ShutdownAsync();
        var cancel = controlStop.CancelAsync();
        await cancel.ConfigureAwait(false);
        return await stopping.ConfigureAwait(false);
    }

    // Called on the owning service thread while it holds the service namespace.
    // Failure disables only this optional capability.
    private void Open(DashboardEndpoint? address, TextWriter diagnostics,
        Func<DashboardEndpoint, DashboardTransport.IListener> bind)
    {
        try
        {
            if (address != null && !controlStop.IsCancellationRequested)
            {
                if (leased.TryAdd(address.Address, this))
                {
                    key = address.Address;
                    // Once leased, default to unresolved. Only a binder's
                    // explicit nonpublication or verified rollback can release it.
                    control = Task.FromResult(false);
                    DashboardTransport.IListener listener;
                    try { listener = bind(address); }
                    catch (Exception e) when (e is DashboardTransport.BindNotPublished or
                        DashboardTransport.BindRolledBack)
                    {
                        control = Task.FromResult(true);
                        Unavailable(diagnostics);
                        return;
                    }
                    control = Supervise(listener, diagnostics);
                    return;
                }
            }
        }
        catch (Exception) { }
        Unavailable(diagnostics);
    }

    private static void Unavailable(TextWriter diagnostics)
    {
        try { diagnostics.WriteLine("Dashboard control unavailable."); }
        catch (Exception) { }
    }

    private async Task<bool> Supervise(DashboardTransport.IListener listener, TextWriter diagnostics)
    {
        var management = new DashboardManagement(Coordinator);
        // Reserve startup before accepting changes. Status does not wait on file IO.
        var startup = management.InitializeAsync(controlStop.Token);
        int lost = 0;
        void Lost()
        {
            Interlocked.Exchange(ref lost, 1);
            SignalShutdown();
        }
        try
        {
            return await DashboardTransport.RunAsync(listener, management.DispatchAsync,
                controlStop.Token, Lost).ConfigureAwait(false);
        }
        finally
        {
            bool unexpected = Volatile.Read(ref lost) != 0 || !controlStop.IsCancellationRequested;
            SignalShutdown();
            if (unexpected) Unavailable(diagnostics);
            await startup.ConfigureAwait(false);
        }
    }

    // Only signal from cancellation or endpoint teardown. Never join on
    // a control callback. The coordinator closes admission before yielding.
    internal void SignalShutdown() => _ = shutdown.Value;

    // Keep the service owner on its original thread, including Windows lease
    // release. No Dashboard activation or module work on the startup path.
    internal static void Serve(MutationHost host, DashboardBootstrap bootstrap,
        CancellationToken stop, TextWriter diagnostics, Action<DashboardServiceOwner> endpoint,
        DashboardEndpoint? address = null, Func<DashboardEndpoint, DashboardTransport.IListener>? bind = null)
    {
        var owner = new DashboardServiceOwner(host, bootstrap);
        using var registration = stop.UnsafeRegister(static value =>
            ((DashboardServiceOwner)value!).SignalShutdown(), owner);
        if (bootstrap.Control != null) owner.Open(address, diagnostics, bind ?? DashboardTransport.Bind);
        try { endpoint(owner); }
        catch (Exception error)
        {
            // Windows dispatch treats cancellation as success. Do not let
            // that path hide an unresolved optional owner.
            if (!owner.Join(diagnostics) && error is OperationCanceledException)
                throw new InvalidOperationException("Dashboard cleanup incomplete.", error);
            throw;
        }
        if (!owner.Join(diagnostics))
            throw new InvalidOperationException("Dashboard cleanup incomplete.");
    }

    private async Task<bool> FinishAsync()
    {
        try
        {
            var ending = shutdown.Value;
            await Task.WhenAll((Task)ending, control).ConfigureAwait(false);
            controlStop.Dispose();
            if (ending.Result != DashboardCoordinator.Result.Stopped || !control.Result) return false;
            if (key != null) leased.TryRemove(key, out _);
            return true;
        }
        catch (Exception) { return false; }
    }

    private bool Join(TextWriter diagnostics)
    {
        try
        {
            if (FinishAsync().WaitAsync(budget).GetAwaiter().GetResult()) return true;
        }
        catch (Exception) { /* No module exception details in service output. */ }
        try { diagnostics.WriteLine("Dashboard cleanup incomplete."); }
        catch (Exception) { /* Preserve the endpoint failure even if reporting fails. */ }
        return false;
    }
}
