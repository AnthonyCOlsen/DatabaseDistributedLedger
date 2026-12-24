#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using UserDimensions.Ledger;

// Private, one-machine test owner. No changes to an existing product namespace.
// The normal host mutex remains on this synchronous thread for the entire scope.
[SupportedOSPlatform("windows")]
internal static class ReplayReservation
{
    static string stage = "ADMISSION";
    static string predicate = "OPEN", reason = "REJECTED";
    static void Mark(string code) => predicate = code;
    const string Value = "DisposableHost";
    const string Normal = "machine-ledger-service-v1", Trial = "machine-ledger-disposable-v1";
    const uint View64 = 0x0100, ReadKey = 0x20019, CreateChild = 4, SetValue = 2, Delete = 0x10000;
    const int Missing = 2;
    static readonly string[] Areas = ["database", "registry", "service", "checkpoints"];

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int RegCreateKeyExW(SafeRegistryHandle parent, string name, uint reserved, IntPtr cls,
        uint options, uint rights, IntPtr defaults, out SafeRegistryHandle child, out uint disposition);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int RegOpenKeyExW(SafeRegistryHandle parent, string name, uint options, uint rights,
        out SafeRegistryHandle child);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int RegDeleteKeyExW(SafeRegistryHandle parent, string name, uint view, uint reserved);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool WaitNamedPipeW(string name, uint timeout);

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException();
    }

    static void Absent(RegistryKey parent, string leaf)
    {
        int rc = RegOpenKeyExW(parent.Handle, leaf, 0, View64 | ReadKey, out var handle);
        using (handle) Check(rc == Missing);
    }

    static RegistryKey Fresh(RegistryKey parent, string leaf, uint rights)
    {
        Absent(parent, leaf);
        // Volatile key with OS defaults. Never replace an existing key, set
        // descriptors, request backup/restore access or recurse into a tree.
        int rc = RegCreateKeyExW(parent.Handle, leaf, 0, IntPtr.Zero, 1, View64 | ReadKey | Delete | rights,
            IntPtr.Zero, out var handle, out uint created);
        if (rc != 0 || created != 1)
        {
            handle.Dispose();
            throw new InvalidOperationException();
        }
        return RegistryKey.FromHandle(handle, RegistryView.Registry64);
    }

    static void Empty(RegistryKey key) => Check(key.SubKeyCount == 0 && key.ValueCount == 0);

    static void RemoveEmpty(RegistryKey parent, string leaf, RegistryKey held)
    {
        Empty(held); // held original key, never a recursively opened replacement
        Check(RegDeleteKeyExW(parent.Handle, leaf, View64, 0) == 0);
        held.Dispose();
        Absent(parent, leaf);
    }

    static void NoHost(string pipe)
    {
        Check(MutationInstalledClient.ServicePrincipalIfInstalled() is null);
        foreach (var name in new[] { MutationPipeEndpoint.Default, pipe })
            Check(!WaitNamedPipeW(@"\\.\pipe\" + name, 1) && Marshal.GetLastPInvokeError() == Missing);
    }

    static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    static string[] Identities(string root)
    {
        MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
        MutationServiceStorage.ValidatePrivateRoot(Path.Combine(root, "registry"), requireProtected: true);
        var names = Directory.EnumerateFileSystemEntries(root).Select(Path.GetFileName);
        Check(names.Order().SequenceEqual(Areas.Order()));
        var ids = Areas.Select(a => Path.Combine(root, a)).Prepend(root)
            .Select(MutationDisposableHost.PhysicalDirectoryIdentity).ToArray();
        Check(ids.Distinct().Count() == ids.Length);
        return ids;
    }

    static void Runner(string root, string pin, string config)
    {
        string? Env(string name) => Environment.GetEnvironmentVariable(name);
        Check(Environment.Is64BitProcess && Console.IsInputRedirected && Console.IsOutputRedirected &&
            Env("GITHUB_ACTIONS") == "true" && Env("RUNNER_ENVIRONMENT") == "github-hosted" &&
            Env("GITHUB_REPOSITORY") == "AnthonyCOlsen/DatabaseDistributedLedger" &&
            Env("RUNNER_OS") == "Windows" && Env("RUNNER_ARCH") == "X64" &&
            Env("ImageOS") is "win25" or "win25-vs2026" && Env("GITHUB_EVENT_NAME") == "workflow_dispatch" &&
            Env("GITHUB_RUN_ATTEMPT") == "1" && Env("UDDL_REPLAY_RESERVATION") == "REVIEWED_DISPOSABLE_ONCE" &&
            Env("UDDL_TEST_RELEASE") is null && Env("UDDL_TEST_CONTROL") is null && Env("UDDL_TEST_CONFIG") is null);
        Check(Path.IsPathFullyQualified(root) && Path.GetFullPath(root) == root &&
            Path.GetDirectoryName(root) == Path.TrimEndingDirectorySeparator(Env("RUNNER_TEMP")!) &&
            Path.GetFileName(root) == $"uddl-replay-{Env("GITHUB_RUN_ID")}" &&
            ulong.TryParse(Env("GITHUB_RUN_ID"), out ulong run) && run > 0);
        Check(pin.Length == 64 && pin != new string('0', 64) &&
            typeof(MutationRegistry).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(a => a.Key == "UddlWindowsProjectorSha256").Value == pin);
        Check(Path.IsPathFullyQualified(config) && Path.GetFullPath(config) == config &&
            Path.GetFileName(config) == "uddl.test.config.json");
        stage = "CONFIG";
        using var file = ReplayTestConfig.OpenWindows(config, Mark);
        if (file is null) reason = "MISSING";
        Check(file is not null && ReplayTestLaunch.Enabled(file, Mark));
        stage = "FRESH_AREAS";
        foreach (var area in Areas) Check(!Directory.EnumerateFileSystemEntries(Path.Combine(root, area)).Any());
    }

    static string ReadFrame(Stopwatch clock, Stream input)
    {
        byte[] frame = new byte[128];
        for (int n = 0; n < frame.Length; ++n)
        {
            var remaining = TimeSpan.FromMinutes(35) - clock.Elapsed;
            Check(remaining > TimeSpan.Zero);
            int count = Task.Run(() => input.Read(frame, n, 1)).WaitAsync(remaining).GetAwaiter().GetResult();
            Check(count == 1);
            if (frame[n] == 10) return System.Text.Encoding.ASCII.GetString(frame, 0, n);
            Check(frame[n] is >= 32 and <= 126);
        }
        throw new InvalidDataException();
    }

    static void VerifyValue(RegistryKey product, RegistryKey service, byte[] bytes)
    {
        Check(product.ValueCount == 0 && product.GetSubKeyNames() is ["LedgerService"] &&
            service.SubKeyCount == 0 && service.GetValueNames() is [Value] &&
            service.GetValueKind(Value) == RegistryValueKind.Binary &&
            service.GetValue(Value) is byte[] actual && actual.SequenceEqual(bytes));
    }

    static void VerifyRoute(MutationDisposableHost profile, string digest)
    {
        var root = profile.Root;
        var registry = Path.Combine(root, "registry", "registry.json");
        var snapshot = MutationRegistry.Load(registry);
        Check(snapshot.Disposable == profile && snapshot.Databases.Count == 1);
        snapshot.RequireServiceIdentity();
        var row = snapshot.Databases.Single();
        Check(!row.AllowFirstSetup && row.Target.DatabasePath == Path.Combine(root, "database", "ABC.DLDB") &&
            row.Target.InstanceRoot == Path.Combine(root, "database", "ABC") &&
            row.ServiceRoot == Path.Combine(root, "service", "instance") &&
            row.CheckpointRoot == Path.Combine(root, "checkpoints", "instance") &&
            MutationPipeEndpoint.ReadSelection(row.Target.DatabasePath) == profile.PipeName &&
            Hash(Paths.ReadBounded(registry, 2 * 1024 * 1024)) == digest);
    }

    // No exception message, registry data or caller-supplied string is rendered.
    static void KeyFailure(MutationDisposableHost.KeyProbe probe, Exception error)
    {
        try
        {
            string kind = error switch
            {
                UnauthorizedAccessException => "ACCESS_DENIED",
                System.Security.SecurityException => "SECURITY",
                LedgerException or InvalidOperationException => "REJECTED",
                IOException => "IO",
                _ => "OTHER"
            };
            if (Enum.IsDefined(probe.Key) && Enum.IsDefined(probe.Step))
                Console.Error.WriteLine($"HOLD KEY {probe.Key} {probe.Step} {kind}");
        }
        catch { /* Preserve the primary exception. */ }
    }

    static void Own(string root)
    {
        var clock = Stopwatch.StartNew();
        stage = "PROTECTED_ROOTS";
        var ids = Identities(root);
        stage = "ACCOUNT_NTFS";
        var id = Guid.NewGuid();
        var pipe = "uddl-replay-" + id.ToString("N");
        string principal = MutationServiceStorage.ServicePrincipal();
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new {
            version = 1, scope_id = id, pipe_name = pipe, service_principal = principal, root
        });
        Check(bytes.Length is > 0 and <= 4096);
        var profile = MutationDisposableHost.Decode(bytes);
        Check(profile == new MutationDisposableHost(id, pipe, principal, root));
        stage = "REGISTRY_ACCESS";
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var software = machine.OpenSubKey("SOFTWARE",
            System.Security.AccessControl.RegistryRights.ReadKey |
            System.Security.AccessControl.RegistryRights.CreateSubKey) ?? throw new InvalidOperationException();
        stage = "HOST_VACANCY";
        using var normal = new IdentityLease(Normal);
        using var input = Console.OpenStandardInput();
        RegistryKey? product = null, service = null;
        bool writeStarted = false, written = false, exposed = false, stopped = false;
        string? registryPin = null;
        var keyProbe = new MutationDisposableHost.KeyProbe();
        try
        {
            using (new IdentityLease(Trial))
            {
                NoHost(pipe);
                stage = "FRESH_KEYS";
                Absent(software, "UDDL");
                product = Fresh(software, "UDDL", CreateChild);
                Empty(product);
                service = Fresh(product, "LedgerService", SetValue);
                Empty(service);
                // Read requires both existing key descriptors to pass product
                // policy even when the named value has not been written yet.
                stage = "KEY_PROTECTION";
                var existing = MutationDisposableHost.Read(keyProbe);
                keyProbe.At(MutationDisposableHost.KeyProbe.Role.SERVICE, MutationDisposableHost.KeyProbe.Point.PROFILE_ABSENT);
                Check(existing is null);
                keyProbe.At(MutationDisposableHost.KeyProbe.Point.NO_SUBKEYS);
                Check(service.SubKeyCount == 0);
                keyProbe.At(MutationDisposableHost.KeyProbe.Point.NO_VALUES);
                Check(service.ValueCount == 0);
                stage = "PROFILE_READBACK";
                writeStarted = true;
                service.SetValue(Value, bytes, RegistryValueKind.Binary);
                written = true;
                VerifyValue(product, service, bytes);
                profile.RequireService();
                Check(ids.SequenceEqual(Identities(root)));
                NoHost(pipe);
            }
            // Private inherited pipes only. Do not log the profile or SID.
            stage = "OWNER_CHANNEL";
            exposed = true;
            Console.WriteLine(JsonSerializer.Serialize(new {
                scope_id = id, pipe_name = pipe, service_principal = principal, profile_sha256 = Hash(bytes)
            }));
            Console.Out.Flush();
            string frame = ReadFrame(clock, input);
            if (frame.StartsWith($"BOUND {id:D} ", StringComparison.Ordinal))
            {
                stage = "ROUTE";
                registryPin = frame[43..];
                using (new IdentityLease(Trial))
                {
                    NoHost(pipe);
                    VerifyValue(product, service, bytes);
                    Check(ids.SequenceEqual(Identities(root)));
                    VerifyRoute(profile, registryPin);
                }
                Console.WriteLine($"VERIFIED {id:D}");
                Console.Out.Flush();
                stage = "STOP_BARRIER";
                frame = ReadFrame(clock, input);
            }
            // Only an explicit positive cleanup barrier. EOF, timeout or
            // ambiguous ownership must retain the scope for VM disposal.
            Check(frame == $"STOPPED {id:D}");
            stopped = true;
            stage = "CLEANUP";
        }
        catch (Exception primary)
        {
            Console.Error.WriteLine("HOLD PRIMARY " + stage);
            if (stage == "KEY_PROTECTION") KeyFailure(keyProbe, primary);
            throw;
        }
        finally
        {
            try
            {
                if (product is not null)
                {
                    Check(!exposed || stopped);
                    using var trial = new IdentityLease(Trial);
                    NoHost(pipe);
                    Check(ids.SequenceEqual(Identities(root)));
                    if (service is not null)
                    {
                        Check(!writeStarted || written);
                        if (written)
                        {
                            profile.RequireService();
                            if (registryPin is not null) VerifyRoute(profile, registryPin);
                            VerifyValue(product, service, bytes);
                            service.DeleteValue(Value, throwOnMissingValue: true);
                        }
                        RemoveEmpty(product, "LedgerService", service);
                    }
                    RemoveEmpty(software, "UDDL", product);
                    Check(MutationDisposableHost.Read() is null);
                }
            }
            catch
            {
                Console.Error.WriteLine("HOLD RESERVATION_CLEANUP");
                throw;
            }
            finally { service?.Dispose(); product?.Dispose(); }
            // Only reachable after both RemoveEmpty/Absent checks, final
            // profile absence and disposal. Never substitute for REMOVED.
            if (stage == "KEY_PROTECTION" && product != null && service != null && !writeStarted && !exposed)
            {
                try { Console.Error.WriteLine("VERIFIED KEY_PROTECTION KEYS_ABSENT"); }
                catch { /* The primary failure still wins. */ }
            }
        }
        Console.WriteLine($"REMOVED {id:D}");
        Console.Out.Flush();
    }

    internal static int Run(string[] args)
    {
        try
        {
            Check(args.Length == 4);
            Runner(args[1], args[2], args[3]);
            Own(args[1]);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("HOLD RESERVATION " + stage);
            if (stage == "CONFIG")
            {
                string category = ex switch
                {
                    UnauthorizedAccessException => "ACCESS_DENIED",
                    System.Security.SecurityException => "SECURITY",
                    JsonException => "JSON",
                    InvalidDataException => "REJECTED",
                    IOException => "IO",
                    InvalidOperationException => reason,
                    _ => "OTHER"
                };
                Console.Error.WriteLine($"HOLD CONFIG {predicate} {category}");
            }
            return 1;
        }
    }
}
#endif
