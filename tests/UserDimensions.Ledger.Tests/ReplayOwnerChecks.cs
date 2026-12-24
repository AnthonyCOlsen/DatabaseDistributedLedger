#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using UserDimensions.Ledger;

// Read existing trust through the product itself. No host creation, lease,
// control-channel attachment, provisioning or registry write in this helper.
[SupportedOSPlatform("windows")]
internal static class ReplayOwnerChecks
{
    [DllImport("kernel32.dll")]
    static extern uint GetConsoleProcessList([Out] uint[] ids, uint capacity);
    [DllImport("kernel32.dll")]
    static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll")]
    static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidDataException();
    }

    static void ProbeConsole(int parent)
    {
        uint[] ids = new uint[128];
        uint count = GetConsoleProcessList(ids, (uint)ids.Length);
        Check(count > 1 && count <= ids.Length && parent > 0 && parent != Environment.ProcessId &&
            ids.Contains((uint)parent) && ids.Contains((uint)Environment.ProcessId));
        using var received = new ManualResetEventSlim();
        ConsoleCancelEventHandler handler = (_, e) => {
            e.Cancel = true;
            if (e.SpecialKey == ConsoleSpecialKey.ControlBreak) received.Set();
        };
        Console.CancelKeyPress += handler;
        try
        {
            Console.WriteLine($"READY {Environment.ProcessId}");
            Console.Out.Flush();
            Check(received.Wait(TimeSpan.FromSeconds(10)));
            Console.WriteLine($"BREAK {Environment.ProcessId}");
        }
        finally { Console.CancelKeyPress -= handler; }
    }

    // Native modules only. The supervisor independently requires CLR loading evidence.
    static void NativeSnapshot(int pid, string expected, string principal)
    {
        Check(pid > 0 && pid != Environment.ProcessId && Path.IsPathFullyQualified(expected));
        using var held = OpenProcess(0x00101000, false, pid); // synchronize + limited query
        Check(!held.IsInvalid && WaitForSingleObject(held, 0) == 258);
        using var process = Process.GetProcessById(pid);
        var image = process.MainModule!.FileName;
        Check(StringComparer.OrdinalIgnoreCase.Equals(image, expected));
        Check(OpenProcessToken(held, 8, out var token)); // TOKEN_QUERY
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            Check(identity.User?.Value == principal);
        var stamp = process.StartTime.ToUniversalTime().Ticks;
        string[] modules = process.Modules.Cast<ProcessModule>().Select(m => m.FileName).ToArray();
        Check(WaitForSingleObject(held, 0) == 258 && modules.Length > 0);
        Console.WriteLine(JsonSerializer.Serialize(new { pid, image, stamp, modules }));
    }

    internal static int Run(string[] args)
    {
        try
        {
            Check(Environment.Is64BitProcess && args.Length >= 6);
            var reservation = MutationDisposableHost.Require(args[1]);
            reservation.RequireService();
            Check(reservation.Id.ToString("D") == args[2]);
            var assembly = typeof(MutationRegistry).Assembly;
            string? pin = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
                .Single(a => a.Key == "UddlWindowsProjectorSha256").Value;
            Check(pin == args[3] && pin != new string('0', 64));
            string config = args[4];
            Check(Path.IsPathFullyQualified(config) && Path.GetFullPath(config) == config &&
                Path.GetFileName(config) == "uddl.test.config.json");
            using var file = ReplayTestConfig.OpenWindows(config);
            Check(file is not null && ReplayTestLaunch.Enabled(file));
            switch (args)
            {
                case [_, _, _, _, _, "reservation"]:
                    Console.WriteLine("RESERVED");
                    break;
                case [_, _, _, _, _, "route", var path, var database]:
                    Check(Path.IsPathFullyQualified(path) && Path.IsPathFullyQualified(database));
                    var registry = MutationRegistry.Load(path);
                    Check(registry.Disposable == reservation && registry.Databases.Count == 1 &&
                        registry.Databases[0].Target.DatabasePath == database &&
                        MutationPipeEndpoint.ReadSelection(database) == reservation.PipeName);
                    registry.RequireServiceIdentity();
                    Console.WriteLine("ROUTED");
                    break;
                case [_, _, _, _, _, "console", var parent]:
                    ProbeConsole(int.Parse(parent));
                    break;
                case [_, _, _, _, _, "actor", var pid, var expected]:
                    NativeSnapshot(int.Parse(pid), expected, reservation.Principal);
                    break;
                default: return 2;
            }
            return 0;
        }
        catch (Exception) { Console.Error.WriteLine("HOLD replay owner preflight"); return 1; }
    }
}
#endif
