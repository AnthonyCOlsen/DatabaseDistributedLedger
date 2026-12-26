using System.Text;
using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int DashboardSettingsChecks()
    {
        int checks = 0;
        void Require(bool value, string reason)
        {
            if (!value) throw new InvalidOperationException(reason);
            checks++;
        }

        string registry = Path.GetFullPath("fixture/registry.json");
        DashboardSettings.Snapshot? Parse(byte[] body) =>
            new DashboardSettings(registry, _ => new MemoryStream(body)).Startup;
        DashboardSettings.Snapshot? Json(string text) => Parse(Encoding.UTF8.GetBytes(text));

        Require(Json("{}") == new DashboardSettings.Snapshot(8787, false), "empty object");
        Require(Json("""{"port":1}""") == new DashboardSettings.Snapshot(1, false), "minimum");
        Require(Json("""{"port":65535,"autostart":true}""") == new DashboardSettings.Snapshot(65535, true), "maximum");
        Require(Json("""{"autostart":true}""") == new DashboardSettings.Snapshot(8787, true), "default port");
        foreach (string bad in new[] {
            "", "null", "[]", "true", "{", "{}{}", "{/*comment*/}", "{\"port\":2,}",
            "{\"port\":1,\"\\u0070ort\":2}", "{\"autostart\":true,\"autostart\":false}",
            "{\"PORT\":3}", "{\"address\":\"localhost\"}", "{\"port\":null}", "{\"port\":true}",
            "{\"port\":\"8787\"}", "{\"port\":0}", "{\"port\":-1}", "{\"port\":65536}",
            "{\"port\":1.0}", "{\"port\":1e2}", "{\"port\":9223372036854775808}",
            "{\"autostart\":null}", "{\"autostart\":\"true\"}", "{\"autostart\":1}"
        }) Require(Json(bad) == null, "invalid configuration");
        Require(Parse([0xff, 0x7b, 0x7d]) == null, "invalid UTF-8");
        Require(Parse([0xef, 0xbb, 0xbf, 0x7b, 0x7d]) == null, "BOM");
        Require(Json("{}".PadRight(DashboardSettings.MaxBytes)) != null, "exact limit");
        Require(Json("{}".PadRight(DashboardSettings.MaxBytes + 1)) == null, "over limit");

        int reads = 0;
        string? body = """{"autostart":true,"port":1234}""";
        var selection = new DashboardSettings(registry, name =>
        {
            Require(name == registry + ".dashboard.json", "registry companion path");
            reads++;
            return body == null ? null : new MemoryStream(Encoding.UTF8.GetBytes(body));
        });
        var initial = selection.Startup;
        body = """{"autostart":false,"port":4321}""";
        Require(initial is { Autostart: true, Port: 1234 } &&
            ReferenceEquals(initial, selection.Startup) && reads == 1, "coherent initial activation");
        Require(selection.ReadActivationPort() == 4321 && reads == 2, "new activation");
        body = """{"port":4321,"autostart":2}""";
        Require(selection.ReadActivationPort() == null, "reject partially invalid file");
        body = null;
        Require(selection.ReadActivationPort() == 8787 && reads == 4 && selection.Startup == initial,
            "deletion applies only on next activation");
        var denied = new DashboardSettings(registry, _ => throw new UnauthorizedAccessException());
        Require(denied.Startup == null && denied.ReadActivationPort() == null, "access refusal");
        Require(new DashboardSettings(registry, _ => throw new IOException()).Startup == null, "read failure");
        Require(new DashboardSettings("relative", _ => null).Startup == null, "relative registry");

        // Only synthetic documents in a unique test-owned directory.
        var root = Directory.CreateTempSubdirectory("uddl-dashboard-settings-");
        string file = Path.Combine(root.FullName, "registry.json.dashboard.json");
        try
        {
            var local = new DashboardSettings(Path.Combine(root.FullName, "registry.json"));
            Require(local.Startup == new DashboardSettings.Snapshot(8787, false) &&
                !Directory.EnumerateFileSystemEntries(root.FullName).Any(), "missing must not create");
            File.WriteAllText(file, """{"port":9091,"autostart":true}""");
            var bytes = File.ReadAllBytes(file);
            Require(local.ReadActivationPort() == 9091 && local.Startup is { Autostart: false } &&
                bytes.SequenceEqual(File.ReadAllBytes(file)), "read-only companion");
            var restarted = new DashboardSettings(Path.Combine(root.FullName, "registry.json"));
            Require(restarted.Startup is { Port: 9091, Autostart: true }, "next service startup");
            File.WriteAllText(file, "{");
            Require(local.ReadActivationPort() == null, "invalid must not default");
            File.WriteAllText(file, """{"port":9092}""");
            Require(local.ReadActivationPort() == 9092, "manual recovery");
        }
        finally
        {
            File.Delete(file);
            root.Delete();
        }
        Console.WriteLine($"PASS {checks} synthetic settings checks, isolated fixture removed");
        return 0;
    }
}
