using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int DashboardLauncherChecks()
    {
        static void Need(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
        }
        foreach (var verb in new[] { "run", "dispatch" })
        {
            string[] input = ["service", verb, "--registry", "/fixture/config"];
            var selected = LedgerServiceManagement.HostArguments(input);
            input[1] = "dispatch-provision";
            Need(selected is ["service", var mode, "--registry", "/fixture/config"] && mode == verb,
                "host arguments changed");
        }
        string[][] rejected = [
            [], ["service", "run"], ["service", "dispatch-provision", "--registry", "/fixture/config"],
            ["service", "dashboard", "status"], ["service", "dashboard", "--registry", "/fixture/config"],
            ["service", "run", "--registry", "/fixture/config", "--extra"],
            ["service", "run", "--socket", "/fixture/config"], ["other", "run", "--registry", "/fixture/config"]
        ];
        foreach (var args in rejected)
            Need(LedgerServiceManagement.HostArguments(args) == null, "host accepted a wider command");

        var launch = DashboardLaunch.LinuxNormal("/fixture/service", "/fixture/owner");
        Need(LedgerServiceManagement.Capability(null, launch, "/fixture/config") == null, "core host acquired control");
        int factories = 0;
        var capability = LedgerServiceManagement.Capability((_, _, _) =>
        {
            factories++;
            throw new InvalidOperationException();
        }, launch, "/fixture/config");
        Need(capability?.Control == launch && factories == 0 && capability.Budget.TotalSeconds * 2 < 10,
            "factory invoked early or budget exceeded");
        Need(launch.ForLinux("/fixture/service", "/fixture/owner")?.Address == "/fixture/dashboard-v1.sock" &&
            launch.ForLinux("/fixture/other", "/fixture/owner") == null &&
            launch.ForLinux("/fixture/service", "/fixture/other") == null, "linux scope mismatch");
        if (OperatingSystem.IsWindows())
        {
            var normal = DashboardLaunch.Normal();
            var id = Guid.Parse("3484d501-a49b-45a8-a42a-c77d32601608");
            Need(normal.ForWindows(id, null)?.Address == "uddl.dashboard.v1" &&
                normal.ForWindows(id, id) == null, "normal Windows scope leaked");
        }
        Console.WriteLine("PASS synthetic host-only selection, dormant factory and normal route pairing");
        return 0;
    }
}
