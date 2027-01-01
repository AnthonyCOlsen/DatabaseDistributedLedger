using System.Runtime.Versioning;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Separate Step 2 operational entry point. The finite accepted Step 1 command
// parser and return schema remain unchanged. This runs an explicitly provisioned
// host; installation and OS-account/storage provisioning are separate actions.
public static class LedgerServiceManagement
{
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop) =>
        RunCore(args, stdout, stderr, stop, null);

    // Only the optional executable supplies a factory. No web module is
    // constructed until a validated control request selects delivery.
    public static int RunDashboardHost(string[] args, TextWriter stdout, TextWriter stderr,
        CancellationToken stop, Func<IDashboardActivation, Func<bool>, int, IDashboardModule> factory,
        OptionalListeners? listeners = null)
    {
        ArgumentNullException.ThrowIfNull(factory);
        var selected = HostArguments(args);
        if (selected == null)
        {
            stderr.WriteLine("Expected service run|dispatch --registry ABS.");
            return 2;
        }
        return RunCore(selected, stdout, stderr, stop, factory, listeners);
    }

    // Reconstruct the two permitted forms. Never forward a caller-owned
    // mutable argument array to the wider service command parser.
    internal static string[]? HostArguments(string[] args) => args switch
    {
        ["service", "run", "--registry", var path] => ["service", "run", "--registry", path],
        ["service", "dispatch", "--registry", var path] => ["service", "dispatch", "--registry", path],
        _ => null
    };

    // A five-second stop and four-second start leave margin inside ten-second dispatch.
    internal static DashboardBootstrap? Capability(
        Func<IDashboardActivation, Func<bool>, int, IDashboardModule>? factory, DashboardLaunch launch, string registryPath,
        OptionalListeners? listeners = null) =>
        factory == null ? null : new(factory, TimeSpan.FromSeconds(4), launch, new DashboardSettings(registryPath))
            { Listeners = listeners };

    private static int RunCore(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop,
        Func<IDashboardActivation, Func<bool>, int, IDashboardModule>? factory, OptionalListeners? listeners = null)
    {
        if (args is ["service", "dashboard" or "mcp" or "telemetry", ..])
        {
            try { return DashboardCommand.RunAsync(args, stdout, stop, DashboardLaunch.Normal).GetAwaiter().GetResult(); }
            catch (Exception) { return 6; } // Never append a second receipt after an output failure.
        }
        FiniteCommandOutput? finiteOutput = null;
        try
        {
            if (args.Length > 1 && args[0] == "service" && args[1] is
                "request-discover" or "request-lookup" or "recovery-inspect" or "reset-prepare" or "reset-abandon" or "reset-activate" or "client-provision" or "provision" or "registry-publish")
                finiteOutput = new(stdout);
            if (args.Length > 1 && args[0] == "service" && args[1] is "request-discover" or "request-lookup")
            {
                if (!MutationClientPlatform.Supported)
                    throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Installed request observation requires a supported local transport.");
                return args[1] == "request-discover"
                    ? MutationClientAdministration.Discover(args, finiteOutput!, stderr, stop)
                    : MutationClientAdministration.Lookup(args, finiteOutput!, stderr, stop);
            }
            if (args.Length > 1 && args[0] == "service" && args[1] == "recovery-inspect")
            {
                if (!OperatingSystem.IsWindows())
                    throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Offline service recovery inspection requires Windows.");
                return MutationRecoveryInspection.Run(args, finiteOutput!, stderr, stop);
            }
            if (args.Length > 1 && args[0] == "service" && args[1] is "reset-prepare" or "reset-abandon" or "reset-activate")
            {
                if (!OperatingSystem.IsWindows())
                    throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Offline reset phases require the installed Windows service identity.");
                return MutationResetAdministration.Run(args, finiteOutput!, stderr, stop);
            }
            if (args.Length > 1 && args[0] == "service" && args[1] == "client-provision")
            {
                if (!MutationClientPlatform.Supported)
                    throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Client provisioning requires a supported local transport.");
                return MutationClientAdministration.Provision(args, finiteOutput!, stderr, stop);
            }
            if (args.Length > 1 && args[0] == "service" && args[1] is "provision" or "registry-publish")
            {
                if (!MutationClientPlatform.Supported)
                    throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "Service administration requires a supported local platform.");
                return MutationServiceAdministration.Run(args, finiteOutput!, stderr, stop);
            }
            Errors.Require(args.Length == 4 && args[0] == "service" && (args[1] is "run" or "dispatch" or "dispatch-provision") &&
                args[2] == "--registry", "INVALID_ARGUMENT", 2,
                "Use ledgerctl service run|dispatch|dispatch-provision --registry ABS.");
            if (OperatingSystem.IsLinux() && args[1] == "run")
            {
#if UDDL_WAL_PILOT
                // This test package can only host the disposable container target.
                // Keep the ordinary CLI, signal handler, IPC and registry checks.
                var cut = Environment.GetEnvironmentVariable("UDDL_TEST_CUT");
                Errors.Require(args[3] == "/work/case/host-state/registry.json" &&
                    cut is "before" or "after" or "recover" && LinuxServicePaths.EffectiveUid() != 0,
                    "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Private package scope mismatch.");
                PilotTrace.Restart = cut == "recover";
                if (!PilotTrace.Restart)
                    PilotTrace.Boundary = (phase, replay, stage) =>
                    {
                        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
                        if (phase != cut) return;
                        stdout.WriteLine($"HELD {Environment.ProcessId} {phase} {replay:D} {stage.Generation:D} {stage.Checkpoint:D}");
                        stdout.Flush();
                        using var hold = new ManualResetEventSlim();
                        hold.Wait(TimeSpan.FromSeconds(15), stop);
                        throw new IOException("Interruption controller did not stop the held worker.");
                    };
                RunLinux(args[3], new LinuxMutationEndpoint("/work/case/s", LinuxServicePaths.EffectiveUid(),
                    "/work/case/owner.lock"), stdout, stderr, stop);
#else
                var endpoint = LinuxMutationEndpoint.Installed();
                var linux = factory == null ? null : Capability(factory,
                    DashboardLaunch.LinuxNormal(endpoint.SocketPath, endpoint.HostLockPath), args[3], listeners);
                RunLinux(args[3], endpoint, stdout, stderr, stop, linux);
#endif
                return 0;
            }
            if (!OperatingSystem.IsWindows())
                throw new LedgerException("UNSUPPORTED_PLATFORM", 4, "The local service adapter currently requires Windows.");
            var windows = factory == null ? null : Capability(factory, DashboardLaunch.Normal(), args[3], listeners);
            if (args[1] is "dispatch" or "dispatch-provision")
                return WindowsLedgerService.Dispatch(args[3], stdout, stderr, stop, args[1] == "dispatch-provision", windows);
            RunWindows(args[3], stdout, stderr, stop, dashboard: windows);
            return 0;
        }
        catch (Exception e)
        {
            var failure = e as LedgerException;
            string code = failure?.Code ?? (e is IOException or UnauthorizedAccessException ? "IO_ERROR" : "INTERNAL_ERROR");
            // Do not echo registry content, credential bytes or private call data.
            string operation = args.Length > 1 && args[0] == "service" && args[1] is
                "request-discover" or "request-lookup" or "recovery-inspect" or "reset-prepare" or "reset-abandon" or "reset-activate" or "client-provision" or "provision" or
                "registry-publish" or "run" or "dispatch" or "dispatch-provision"
                    ? "service." + args[1] : "service.run";
            // A finite command owns its receipt. If its output (or subsequent
            // diagnostics) failed, do not append a contradictory second receipt
            // or imply that the operation was never attempted.
            if (finiteOutput?.Started != true)
                stdout.WriteLine(JsonSerializer.Serialize(new { ok = false, operation, code }));
            stderr.WriteLine(code + ": Service operation failed; existing request evidence is preserved.");
            return failure?.ExitCode ?? 6;
        }
    }

    // These finite command routes emit their single JSON receipt with WriteLine.
    // Mark the attempt before calling the supplied writer: a partial write is
    // already externally visible and cannot be retried as a fresh receipt.
    // This wrapper does not own or close the caller's stream.
    private sealed class FiniteCommandOutput(TextWriter inner) : TextWriter
    {
        internal bool Started { get; private set; }
        public override System.Text.Encoding Encoding => inner.Encoding;
        public override void WriteLine(string? value)
        {
            Started = true;
            inner.WriteLine(value);
        }
    }

    [SupportedOSPlatform("linux")]
    internal static void RunLinux(string registryPath, LinuxMutationEndpoint endpoint, TextWriter stdout, TextWriter stderr,
        CancellationToken stop, DashboardBootstrap? dashboard = null)
    {
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stop);
        using var termination = System.Runtime.InteropServices.PosixSignalRegistration.Create(
            System.Runtime.InteropServices.PosixSignal.SIGTERM, signal => { signal.Cancel = true; shutdown.Cancel(); });
        stop = shutdown.Token;
        stop.ThrowIfCancellationRequested();
        using var owner = new LinuxMutationEndpoint.ServiceOwner(endpoint);
        MutationRegistry registry;
        try{registry=MutationRegistry.Load(registryPath);}
        catch{try{stderr.WriteLine("EVENT_LOG_UNAVAILABLE");}catch{}throw;}
        using var eventLog = ServiceEventLog.TryOpen(registry,registryPath,stderr,owner.Logs);
        try
        {
        // Listener retirement precedes terminal logging. The same host
        // description stays locked through both writers' actual cleanup.
        using (var listener = owner.Bind())
        using (var host = registry.CreateHost())
        {
#if UDDL_REPLAY_TEST
            using var testHold = ReplayTestLaunch.Open();
            host.ReplayTest = testHold;
#endif
            host.EventLog=eventLog;
            bool degraded = !eventLog.StartupAvailable;
            try { if(eventLog.StartupAvailable)host.Activate().GetAwaiter().GetResult(); }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                degraded = true;
                stderr.WriteLine(EventDiagnostics.HasLoggingFailure(e)
                    ? "LOCATION_UNAVAILABLE: One or more configured contexts could not activate. EVENT_LOG_PERSISTENCE_FAILED"
                    : "LOCATION_UNAVAILABLE: One or more configured contexts could not activate.");
            }
            if(!eventLog.StartupAvailable)
                stdout.WriteLine(JsonSerializer.Serialize(new {ok=false,operation="service.host_created",
                    code="EVENT_LOG_PERSISTENCE_FAILED"}));
            else
            {
                eventLog.Emit("COMPONENT_READY",new{ready_scope="HOST"});
                stdout.WriteLine(JsonSerializer.Serialize(new {
                    ok = true, operation = "service.host_created", registry_id = registry.Id,
                    contexts = host.RegisteredContextCount, configured_contexts = registry.Databases.Count, degraded,
                    publication = "not_implied", projection = "not_implied"
                }));
            }
            if (dashboard is null)
                LinuxMutationEndpoint.Run(listener, host, stop).GetAwaiter().GetResult();
            else
                DashboardServiceOwner.Serve(host, dashboard, stop, stderr, scope =>
                    LinuxMutationEndpoint.Run(listener, host, stop, scope.SignalShutdown).GetAwaiter().GetResult(),
                    dashboard.Control?.ForLinux(endpoint.SocketPath, endpoint.HostLockPath),
                    registryPath: registryPath, registryId: registry.Id);
        }
        eventLog?.Emit("COMPONENT_STOPPED",new{reason="CLEAN_SHUTDOWN"});
        stdout.WriteLine(JsonSerializer.Serialize(new { ok = true, operation = "service.stopped", registry_id = registry.Id }));
        }
        catch(Exception error)
        {
            if(error is not OperationCanceledException || !stop.IsCancellationRequested)
            {
                try {eventLog.Emit("COMPONENT_FAILED",new{error=EventDiagnostics.Error(error)});}
                catch {try{stderr.WriteLine("EVENT_LOG_PERSISTENCE_FAILED");}catch{}}
            }
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void RunWindows(string registryPath, TextWriter stdout, TextWriter stderr, CancellationToken stop,
        Action? listening = null, Action? progress = null, bool installed = false, DashboardBootstrap? dashboard = null)
    {
        stop.ThrowIfCancellationRequested();
        MutationRegistry registry;
        try{registry=MutationRegistry.Load(registryPath);}
        catch{try{stderr.WriteLine("EVENT_LOG_UNAVAILABLE");}catch{}throw;}
        using var eventLog = ServiceEventLog.TryOpen(registry,registryPath,stderr);
        try
        {
        Errors.Require(!installed || registry.Disposable is null, "SERVICE_REGISTRY_INVALID", 4,
            "The installed service requires its normal host scope.");
        progress?.Invoke();
        // The mutex is acquired and released synchronously on this same thread.
        // The OS endpoint additionally requires FIRST_PIPE_INSTANCE and a protected
        // owner; neither global mutex availability nor a PID is producer permission.
        using (var lease = registry.AcquireHost())
        {
            if (registry.Disposable is not null) registry.RequireServiceIdentity();
            using var host = registry.CreateHost();
#if UDDL_REPLAY_TEST
            using var testHold = ReplayTestLaunch.Open(windowsForeground: !installed);
            host.ReplayTest = testHold;
#endif
            host.EventLog=eventLog;
            var server = new MutationPipeServer(host, registry.PipeName);
            // Reserve the exclusive endpoint before activating any context.
            // A conflicting pipe name must not trigger recovery or first use.
            using var listener = server.Bind();
            progress?.Invoke();
            bool degraded = !eventLog.StartupAvailable;
            try { if(eventLog.StartupAvailable)host.Activate().GetAwaiter().GetResult(); }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                // One unavailable independent location must not suppress healthy
                // contexts. A later proof-bound call can reacquire a stopped
                // location after confirmed cleanup; inactivity is not a permanent ban.
                degraded = true;
                stderr.WriteLine(EventDiagnostics.HasLoggingFailure(e)
                    ? "LOCATION_UNAVAILABLE: One or more configured contexts could not activate. EVENT_LOG_PERSISTENCE_FAILED"
                    : "LOCATION_UNAVAILABLE: One or more configured contexts could not activate.");
            }
            progress?.Invoke();
            if(!eventLog.StartupAvailable)
                stdout.WriteLine(JsonSerializer.Serialize(new {ok=false,operation="service.host_created",
                    code="EVENT_LOG_PERSISTENCE_FAILED"}));
            else
            {
                eventLog.Emit("COMPONENT_READY",new{ready_scope="HOST"});
                stdout.WriteLine(JsonSerializer.Serialize(new {
                    ok = true, operation = "service.host_created", registry_id = registry.Id,
                    contexts = host.RegisteredContextCount, configured_contexts = registry.Databases.Count, degraded,
                    publication = "not_implied", projection = "not_installed"
                }));
            }
            // Run drains in-flight calls before returning. Host disposal then retires
            // owners and releases all thread-affine keys/leases on their owner threads.
            if (dashboard is null)
                server.Run(listener, stop, listening).GetAwaiter().GetResult();
            else
                DashboardServiceOwner.Serve(host, dashboard, stop, stderr, scope =>
                    server.Run(listener, stop, listening, scope.SignalShutdown).GetAwaiter().GetResult(),
                    dashboard.Control?.ForWindows(registry.Id, registry.Disposable?.Id),
                    registryPath: registryPath, registryId: registry.Id);
        }
        // This terminal receipt follows pipe drain, context disposal and release
        // of the machine owner. A cleanup failure cannot announce a clean stop.
        eventLog?.Emit("COMPONENT_STOPPED",new{reason="CLEAN_SHUTDOWN"});
        stdout.WriteLine(JsonSerializer.Serialize(new { ok = true, operation = "service.stopped", registry_id = registry.Id }));
        }
        catch(Exception error)
        {
            if(error is not OperationCanceledException || !stop.IsCancellationRequested)
            {
                try {eventLog.Emit("COMPONENT_FAILED",new{error=EventDiagnostics.Error(error)});}
                catch {try{stderr.WriteLine("EVENT_LOG_PERSISTENCE_FAILED");}catch{}}
            }
            throw;
        }
    }
}
