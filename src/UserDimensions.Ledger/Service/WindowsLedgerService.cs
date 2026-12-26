using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// SCM lifecycle with an explicitly selected provisioning-only mode. It never
// installs a service or changes its account/ACLs. Normal dispatch never provisions.
// A trusted installer supplies immutable process arguments; ordinary application
// calls and per-start SCM arguments cannot select provisioning or change targets.
[SupportedOSPlatform("windows")]
internal sealed class WindowsLedgerService
{
    internal const string ServiceName = "UDDLLedgerService";
    private const uint OwnProcess = 0x10, Stopped = 1, StartPending = 2, StopPending = 3, Running = 4;
    private const uint AcceptStop = 1, AcceptShutdown = 4, SpecificError = 1066;
    private readonly string registry;
    private readonly bool provisionOnly;
    private readonly DashboardBootstrap? dashboard;
    private readonly TextWriter stdout, stderr;
    private readonly CancellationTokenSource stop;
    private readonly object gate = new();
    private readonly ServiceMain main;
    private readonly Handler handler;
    private IntPtr statusHandle;
    private ServiceStatus status = new() { ServiceType = OwnProcess, CurrentState = StartPending };
    private bool terminal;
    private int exitCode = 6, entered;

    private WindowsLedgerService(string registry, TextWriter stdout, TextWriter stderr, CancellationToken externalStop, bool provisionOnly,
        DashboardBootstrap? dashboard)
    {
        this.registry = registry; this.stdout = stdout; this.stderr = stderr;
        this.provisionOnly = provisionOnly;
        this.dashboard = provisionOnly ? null : dashboard;
        stop = CancellationTokenSource.CreateLinkedTokenSource(externalStop);
        main = Main;
        handler = Control;
    }

    internal static int Dispatch(string registry, TextWriter stdout, TextWriter stderr, CancellationToken externalStop, bool provisionOnly = false,
        DashboardBootstrap? dashboard = null)
    {
        var service = new WindowsLedgerService(registry, stdout, stderr, externalStop, provisionOnly, dashboard);
        try
        {
            // StartServiceCtrlDispatcher must be reached before slow registry,
            // credential or history work. All such work stays in ServiceMain.
            var table = new[] {
                new ServiceEntry { Name = ServiceName, Main = service.main },
                new ServiceEntry { Name = null, Main = null }
            };
            if (!StartServiceCtrlDispatcherW(table))
            {
                int error = Marshal.GetLastWin32Error();
                throw new LedgerException(error == 1063 ? "SERVICE_CONTROLLER_REQUIRED" : "SERVICE_DISPATCH_FAILED", 6,
                    "Windows service dispatch failed (" + error + ").");
            }
            GC.KeepAlive(service.main);
            GC.KeepAlive(service.handler);
            return service.exitCode;
        }
        finally { service.stop.Dispose(); }
    }

    private void Main(uint count, IntPtr arguments)
    {
        // This process hosts exactly one service. Do not retarget the immutable
        // process command line from per-start arguments supplied to the SCM.
        if (Interlocked.Exchange(ref entered, 1) != 0) return;
        try
        {
            statusHandle = RegisterServiceCtrlHandlerExW(ServiceName, handler, IntPtr.Zero);
            if (statusHandle == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            Report(StartPending);
            Errors.Require(count == 1 && arguments != IntPtr.Zero &&
                Marshal.PtrToStringUni(Marshal.ReadIntPtr(arguments)) == ServiceName,
                "INVALID_ARGUMENT", 2, "Unexpected service identity or per-start configuration override.");
            if (provisionOnly)
            {
                // One explicit location or automatic catalog setup, no endpoint and
                // no normal-host activation. Provisioning runs under the configured
                // service identity/profile, not the installer user's identity.
                exitCode = MutationServiceAdministration.Run(
                    ["service", "provision", "--registry", registry],
                    stdout, stderr, stop.Token, Progress, installed: true);
            }
            else
            {
                // An installed normal service cannot change role through its registry.
                LedgerServiceManagement.RunWindows(registry, stdout, stderr, stop.Token, Ready, Progress, installed: true, dashboard: dashboard);
                exitCode = 0;
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { exitCode = 0; }
        catch (Exception e)
        {
            exitCode = e is LedgerException le ? le.ExitCode : 6;
            // No private paths, request contents or credentials enter diagnostics.
            try { stderr.WriteLine("SERVICE_HOST_FAILED: Ledger Service terminated; original evidence remains preserved."); }
            catch { /* Diagnostics failure cannot skip terminal status/cleanup. */ }
        }
        finally
        {
            // Both routes dispose their owners before returning or throwing.
            // Set STOPPED once, after cleanup; no subsequent service operation.
            if (statusHandle != IntPtr.Zero)
            {
                try { Report(Stopped, exitCode); }
                catch { exitCode = 6; }
            }
        }
    }

    private void Ready()
    {
        lock (gate)
        {
            if (terminal || stop.IsCancellationRequested || status.CurrentState == StopPending) return;
            Report(Running);
        }
    }

    private void Progress()
    {
        lock (gate)
        {
            if (!terminal && status.CurrentState == StartPending) Report(StartPending);
        }
        // Called only after a concrete initialization stage completes. No timer
        // fabricates forward progress while initialization or shutdown is stuck.
    }

    private uint Control(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        bool signal = false;
        try
        {
            if (control == 4) return 0; // INTERROGATE: SCM already has current status.
            if (control is not (1 or 5)) return 120; // No pause/configuration mutation.
            lock (gate)
            {
                if (terminal || status.CurrentState == StopPending) return 0;
                if (status.CurrentState != Running) return 1061; // Cannot accept control.
                signal = true; // A status-report failure must still signal drain.
                Report(StopPending);
            }
            return 0;
        }
        catch { return 1064; } // Never throw across the unmanaged control callback.
        finally
        {
            // Cancellation can run completion callbacks. Do not hold the status
            // lock while waking owners that must report their final cleanup.
            if (signal) { try { stop.Cancel(); } catch { } }
        }
    }

    private void Report(uint state, int failure = 0)
    {
        lock (gate)
        {
            if (terminal) return;
            status.CurrentState = state;
            status.ControlsAccepted = state == Running ? AcceptStop | AcceptShutdown : 0;
            status.Win32ExitCode = failure == 0 ? 0 : SpecificError;
            status.ServiceSpecificExitCode = (uint)failure;
            status.WaitHint = state is StartPending or StopPending ? 120000u : 0;
            status.CheckPoint = state is StartPending or StopPending ? checked(status.CheckPoint + 1) : 0;
            if (state == Stopped) terminal = true;
            if (!SetServiceStatus(statusHandle, ref status))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMain(uint count, IntPtr arguments);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint Handler(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] internal string? Name;
        [MarshalAs(UnmanagedType.FunctionPtr)] internal ServiceMain? Main;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceEntry[] services);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string name, Handler handler, IntPtr context);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
}
