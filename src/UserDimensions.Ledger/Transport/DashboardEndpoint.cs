using System.Text;

namespace UserDimensions.Ledger;

// Pure derivation from a prevalidated, owner-selected launch context.
// No ambient profile discovery, caller-provided control address or fallback.
internal sealed class DashboardEndpoint
{
    internal string Address { get; }
    private DashboardEndpoint(string address) => Address = address;

    internal static DashboardEndpoint WindowsNormal() => new("uddl.dashboard.v1");

    internal static DashboardEndpoint? WindowsDisposable(Guid expected, Guid reservation, Guid hostScope) =>
        expected != Guid.Empty && expected == reservation && expected == hostScope
            ? new($"uddl.dashboard.test.{expected:N}.v1") : null;

    internal static DashboardEndpoint? LinuxNormal(string serviceSocket, string hostLock) =>
        Linux(serviceSocket, hostLock, "dashboard-v1.sock", null);

    // Both directories must be independently supplied from the same isolated
    // fixture namespace. Path equality alone cannot establish namespace ownership.
    internal static DashboardEndpoint? LinuxDisposable(string serviceSocket, string hostLock,
        string expectedDirectory, string fixtureDirectory) =>
        Absolute(expectedDirectory) && expectedDirectory == fixtureDirectory
            ? Linux(serviceSocket, hostLock, "dashboard-test-v1.sock", expectedDirectory) : null;

    private static DashboardEndpoint? Linux(string serviceSocket, string hostLock, string name, string? expected)
    {
        if (!Absolute(serviceSocket) || !Absolute(hostLock) || !Fits(serviceSocket) || serviceSocket == hostLock) return null;
        int split = serviceSocket.LastIndexOf('/');
        if (expected != null && expected != serviceSocket[..split]) return null;
        string path = serviceSocket[..(split + 1)] + name;
        return path == serviceSocket || path == hostLock || !Fits(path) ? null : new(path);
    }

    private static bool Absolute(string path) =>
        !string.IsNullOrEmpty(path) && path[0] == '/' && !path.Contains('\0') &&
        !path.EndsWith('/') && !path.Contains("//", StringComparison.Ordinal) &&
        path.Split('/').All(part => part is not ("." or ".."));

    private static bool Fits(string path)
    {
        try { return new UTF8Encoding(false, true).GetByteCount(path) <= 107; }
        catch (EncoderFallbackException) { return false; }
    }
}
