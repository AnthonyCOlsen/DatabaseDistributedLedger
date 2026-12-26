using UserDimensions.Ledger;
using Route = UserDimensions.Ledger.DashboardEndpoint;

internal static partial class Tests
{
    internal static int DashboardEndpointChecks()
    {
        int checks = 0;
        void Check(bool condition)
        {
            if (!condition) throw new InvalidOperationException($"Endpoint check {checks + 1}");
            checks++;
        }

        Guid expected = Guid.Parse("aaaa1234-1234-1234-1234-123456789abc");
        Guid other = Guid.Parse("bbbb1234-1234-1234-1234-123456789abc");
        Check(Route.WindowsNormal().Address == "uddl.dashboard.v1");
        Check(Route.WindowsDisposable(expected, expected, expected)?.Address ==
            "uddl.dashboard.test.aaaa1234123412341234123456789abc.v1");
        Check(Route.WindowsDisposable(default, default, default) == null);
        Check(Route.WindowsDisposable(expected, default, expected) == null);
        Check(Route.WindowsDisposable(expected, other, expected) == null);
        Check(Route.WindowsDisposable(expected, expected, other) == null);

        const string socket = "/run/example/service.sock", owner = "/run/example/owner.lock";
        const string normal = "/run/example/dashboard-v1.sock", directory = "/run/example";
        Check(Route.LinuxNormal(socket, owner)?.Address == normal);
        Check(Route.LinuxNormal(normal, owner) == null);
        Check(Route.LinuxNormal(socket, normal) == null);
        Check(Route.LinuxDisposable(socket, owner, directory, directory)?.Address ==
            "/run/example/dashboard-test-v1.sock");
        Check(Route.LinuxDisposable(socket, owner, "", "") == null);
        Check(Route.LinuxDisposable(socket, owner, directory, "/run/other") == null);
        Check(Route.LinuxDisposable(socket, owner, "/run/other", "/run/other") == null);
        Check(Route.LinuxDisposable("/run/example/dashboard-test-v1.sock", owner, directory, directory) == null);
        foreach (var invalid in new[] { "", "relative", "//host/path", "/a/../s", "/./s", "/dir/", "/x\0y", "/\ud800/s" })
            Check(Route.LinuxNormal(invalid, owner) == null);

        string exact = "/" + new string('x', 107 - "/dashboard-v1.sock".Length - 1);
        Check(Route.LinuxNormal(exact + "/s", owner)?.Address.Length == 107);
        Check(Route.LinuxNormal(exact + "a/s", owner) == null);
        Check(Route.LinuxNormal(exact[..^1] + "\u00e9/s", owner) == null);
        Console.WriteLine($"PASS {checks} synthetic Dashboard endpoint checks");
        return 0;
    }
}
