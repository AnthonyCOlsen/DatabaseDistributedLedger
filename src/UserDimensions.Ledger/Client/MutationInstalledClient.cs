using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

internal static class MutationClientPlatform
{
    [SupportedOSPlatformGuard("windows")]
    [SupportedOSPlatformGuard("linux")]
    internal static bool Supported => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();
}

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed record MutationClientRoute(MutationDisposableHost? Disposable = null, LinuxMutationEndpoint? Unix = null)
{
    internal MutationPipeClient Connect(MutationDatabaseTarget target, MutationDatabaseProofSigner signer)
    {
        if (OperatingSystem.IsLinux())
        {
            Errors.Require(Unix is not null && Disposable is null, "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                "The Linux client requires its provisioned Unix endpoint.");
            return new(target, signer, Unix!);
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (Disposable is { } disposable)
        {
            Errors.Require(MutationDisposableHost.Read() == disposable, "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                "The original disposable host trust has changed.");
            disposable.RequireClient(target);
        }
        return new(target, signer, Disposable?.PipeName ?? MutationPipeEndpoint.Default);
    }
}

// Read the installed SCM identity; neither pipe replies nor application-supplied
// environment variables select the service principal. This changes no SCM state.
// The installer/host administrator remains responsible for protecting service
// configuration against SERVICE_CHANGE_CONFIG/WRITE_DAC/WRITE_OWNER grants.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationInstalledClient
{
    private const uint ScManagerConnect = 1, ServiceQueryConfig = 1;
    private const int ErrorInsufficientBuffer = 122, MaxConfiguration = 64 * 1024;

    internal static MutationDatabaseTarget Target(string databasePath) => MutationOriginalIdentity.Target(databasePath);

    internal static string SpoolRoot(MutationDatabaseTarget target)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Errors.Require(!string.IsNullOrEmpty(local) && Path.IsPathFullyQualified(local),
            "CLIENT_CONFIGURATION_UNAVAILABLE", 4, "The current user's local recovery directory is unavailable.");
        // Target digest binds location as well as original instance/ledger/genesis.
        // Distinct destinations never share a client request namespace.
        return Paths.Absolute(Path.Combine(local, "UDDL", "ClientRequests",
            MutationCallBinding.TargetDigest(target)));
    }

    internal static MutationClientConnection Open(string databasePath)
    {
        var target = Target(databasePath);
        return Open(target, Resolve(target));
    }

    internal static MutationClientConnection Open(MutationDatabaseTarget target, MutationClientRoute route)
    {
        // First-use correlation precedes the native connection's Identity call.
        // No acceptance-capable traffic or SQL replay is used to set up a spool.
        MutationClientSetup.Ensure(target, route);
        return MutationClientConnection.Open(target, SpoolRoot(target), route);
    }

    internal static MutationClientRoute Resolve(MutationDatabaseTarget target)
        => ResolveIfInstalled(target) ?? throw Error("The Ledger Service is not installed.");

    internal static MutationClientRoute? ResolveIfInstalled(MutationDatabaseTarget target)
    {
        if (OperatingSystem.IsLinux())
        {
            if (!LinuxMutationEndpoint.ProfileDirectoryPresent()) return null;
            var endpoint = LinuxMutationEndpoint.Installed();
            var route = new MutationClientRoute(Unix: endpoint);
            MutationClientSetup.RequireOriginalRoute(target, route);
            return route;
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var selection = MutationPipeEndpoint.ReadSelection(target.DatabasePath);
        if (selection is not null && selection != MutationPipeEndpoint.Default)
        {
            var disposable = MutationDisposableHost.Require(selection);
            disposable.RequireClient(target);
            MutationClientSetup.RequireOriginalRoute(target, new(disposable));
            return new(disposable);
        }
        MutationClientSetup.RequireOriginalRoute(target, null);
        var reserved = MutationDisposableHost.Read();
        reserved?.RequireOutside(target.DatabasePath);
        reserved?.RequireOutside(target.InstanceRoot);
        // Validate the installed route, without resolving an expected pipe peer.
        if (InstalledAccount() is not null) return new();
        if (selection is not null) throw Error("The Ledger Service is not installed.");
        return null;
    }

    // Explicit read-only service inquiry. It verifies retained client routing
    // without repairing storage or creating an execution reference. Missing client F/diagnostics remain
    // unknown; only the authenticated retained service observation is returned.
    internal static async Task<MutationPipeReply> Inquire(MutationDatabaseTarget target, MutationClientRoute route,
        MutationCallOperation operation, Guid originalOrCorrelation, CancellationToken stop)
    {
        Errors.Require(operation is MutationCallOperation.Lookup or MutationCallOperation.Discover,
            "INVALID_ARGUMENT", 2, "Read-only inquiry supports only Lookup or Discover.");
        target = MutationCallBinding.Create(target, operation, originalOrCorrelation).Target;
        stop.ThrowIfCancellationRequested();
        MutationClientSetup.RequireOriginalRoute(target, route,
            operation == MutationCallOperation.Lookup ? originalOrCorrelation : null,
            requireSpool: route.Disposable is not null);
        using var identity = MutationClientConnection.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        using var pipe = route.Connect(target, signer);
        // No automatic Identity/Prepare/Resume, retry or fallback. In particular,
        // an unknown service location cannot be registered by this read-only path.
        return await (operation == MutationCallOperation.Lookup
            ? pipe.LookupRetained(originalOrCorrelation, stop)
            : pipe.Discover(originalOrCorrelation, stop)).ConfigureAwait(false);
    }

    [SupportedOSPlatform("windows")]
    internal static string ServicePrincipal()
        => ServicePrincipalIfInstalled() ?? throw Error("The Ledger Service is not installed.");

    // Only SCM's explicit nonexistent-service result means not installed.
    // Access denial, invalid configuration and other I/O remain unavailable.
    [SupportedOSPlatform("windows")]
    internal static string? ServicePrincipalIfInstalled()
    {
        var account = InstalledAccount();
        if (account is null) return null;
        try
        {
            if (account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)) return "S-1-5-18";
            if (account.StartsWith(@".\", StringComparison.Ordinal))
                account = Environment.MachineName + account[1..];
            // LocalService, NetworkService, virtual service accounts and explicitly
            // configured accounts resolve to their actual Windows SID.
            var sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
            return sid.Value;
        }
        catch (IdentityNotMappedException)
        {
            throw new LedgerException("SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Installed service account cannot be resolved.");
        }
    }

    [SupportedOSPlatform("windows")]
    internal static bool ServiceAbsentForStatus()
    {
        try { return InstalledAccount() is null; }
        catch (LedgerException e) when (e.Code == "SERVICE_CONFIGURATION_UNAVAILABLE")
        {
            // Inconclusive SCM inquiry means unknown, not absent. This advisory
            // observation must not invalidate an independently qualified identity.
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? InstalledAccount()
    {
        using var manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager.IsInvalid) throw Error("Cannot read installed service configuration.");
        using var service = OpenServiceW(manager, WindowsLedgerService.ServiceName, ServiceQueryConfig);
        if (service.IsInvalid)
        {
            if (Marshal.GetLastPInvokeError() == 1060) return null; // ERROR_SERVICE_DOES_NOT_EXIST
            throw Error("The Ledger Service configuration is unavailable.");
        }
        if (QueryServiceConfigW(service, IntPtr.Zero, 0, out uint bytes) ||
            Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer ||
            bytes < Marshal.SizeOf<ServiceConfiguration>() || bytes > MaxConfiguration)
            throw new LedgerException("SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Invalid installed service configuration size.");
        IntPtr buffer = Marshal.AllocHGlobal(checked((int)bytes));
        try
        {
            if (!QueryServiceConfigW(service, buffer, bytes, out uint needed) || needed > bytes)
                throw Error("Cannot read the complete installed service configuration.");
            var config = Marshal.PtrToStructure<ServiceConfiguration>(buffer);
            // Only an own-process service matches the installed host lifecycle.
            Errors.Require(config.ServiceType == 0x10, "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                "The installed Ledger Service must have its own service process.");
            long start = config.StartName.ToInt64() - buffer.ToInt64();
            Errors.Require(start >= 0 && start <= bytes - 2 && (start & 1) == 0,
                "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Invalid service account field.");
            int count = 0, maximum = checked(((int)bytes - (int)start) / 2);
            while (count < maximum && Marshal.ReadInt16(config.StartName, count * 2) != 0) count++;
            Errors.Require(count is > 0 and <= 256 && count < maximum,
                "SERVICE_CONFIGURATION_UNAVAILABLE", 4, "Unbounded service account field.");
            return Marshal.PtrToStringUni(config.StartName, count)!;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static LedgerException Error(string message)
        => new("SERVICE_CONFIGURATION_UNAVAILABLE", 4, message);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfiguration
    {
        internal uint ServiceType, StartType, ErrorControl;
        internal IntPtr BinaryPathName, LoadOrderGroup;
        internal uint TagId;
        internal IntPtr Dependencies, StartName, DisplayName;
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern ServiceHandle OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(ServiceHandle service, IntPtr buffer, uint size, out uint needed);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
