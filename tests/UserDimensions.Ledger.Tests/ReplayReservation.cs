#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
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
    const string Normal = "machine-ledger-service-v1", Trial = "machine-ledger-disposable-v1";
    const int Missing = 2;
    static readonly string[] Areas = ["database", "registry", "service", "checkpoints"];

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool CreateDirectoryW(string path, IntPtr security);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        FileMode creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref byte value, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool WaitNamedPipeW(string name, uint timeout);

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException();
    }

    // Keep both parent directories and the exact file pinned across both
    // foreground hosts. The shared UDDL directory is never removed.
    sealed class ReservationFile : IDisposable
    {
        readonly string path;
        readonly byte[] bytes;
        readonly string identity;
        readonly SafeFileHandle common, parent;
        readonly FileStream held;

        public ReservationFile(string path, byte[] bytes)
        {
            this.path = path;
            this.bytes = bytes;
            string directory = Path.GetDirectoryName(path)!;
            common = MutationDisposableHost.PinDirectory(Path.GetDirectoryName(directory)!);
            try
            {
                if (!Paths.ExistsOrRefuse(directory))
                    Check(CreateDirectoryW(directory, IntPtr.Zero)); // new leaf only, OS defaults
                parent = MutationDisposableHost.PinDirectory(directory);
                Check(!Paths.ExistsOrRefuse(path));
                stage = "PROFILE_PUBLISH";
                string temporary = Path.Combine(directory, ".uddl-" + Guid.NewGuid().ToString("N") + ".tmp");
                using var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                    FileShare.None, 4096, FileOptions.WriteThrough);
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
                // Keep a metadata handle to the original object through the move.
                // NTFS can tunnel creation times when a recently retired name
                // is reused, so take the published identity on that same handle.
                using var across = CreateFileW(temporary, 0, FileShare.ReadWrite | FileShare.Delete,
                    IntPtr.Zero, FileMode.Open, 0x00200000, IntPtr.Zero);
                Check(MutationDisposableHost.PhysicalFileIdentity(stream.SafeFileHandle) ==
                    MutationDisposableHost.PhysicalFileIdentity(across));
                stream.Dispose();
                // Both parents are pinned. A collision or uncertain move retains
                // evidence and never authorizes removing an existing destination.
                new DurableFiles().Move(temporary, path, replace: false);
                stage = "PROFILE_READBACK";
                identity = MutationDisposableHost.PhysicalFileIdentity(across);
                held = OpenOriginal(remove: false);
                Verify();
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        FileStream OpenOriginal(bool remove)
        {
            var handle = CreateFileW(path, remove ? 0x80010000u : 0x80000000u,
                remove ? FileShare.None : FileShare.Read, IntPtr.Zero, FileMode.Open, 0x00200000, IntPtr.Zero);
            try
            {
                Check(MutationDisposableHost.PhysicalFileIdentity(handle) == identity);
                var stream = new FileStream(handle, FileAccess.Read);
                Check(stream.Length == bytes.Length);
                var actual = new byte[bytes.Length];
                stream.ReadExactly(actual);
                Check(actual.AsSpan().SequenceEqual(bytes));
                return stream;
            }
            catch { handle.Dispose(); throw; }
        }

        public void Verify()
        {
            Check(MutationDisposableHost.PhysicalFileIdentity(held.SafeFileHandle) == identity &&
                MutationDisposableHost.PhysicalFileIdentity(path) == identity &&
                MutationDisposableHost.ReadProfileBytes(path) is { } raw && raw.AsSpan().SequenceEqual(bytes));
        }

        public void Remove()
        {
            Verify();
            held.Dispose();
            // Reacquire exclusively with DELETE, compare the original identity
            // and bytes again on that handle, and retire only that object.
            using (var original = OpenOriginal(remove: true))
            {
                byte delete = 1;
                Check(SetFileInformationByHandle(original.SafeFileHandle, 4, ref delete, 1));
            }
            Check(!Paths.ExistsOrRefuse(path));
        }

        public void Dispose()
        {
            held?.Dispose();
            parent?.Dispose();
            common.Dispose();
        }
    }

    // Offline, test-build only. Never resolve the machine profile, take host
    // leases, start actors or change permissions. Each path is synthetic.
    internal static int FileChecks()
    {
        var root = Directory.CreateTempSubdirectory("uddl-profile-").FullName;
        var folder = Path.Combine(root, "UDDL");
        string Leaf(string name) => Path.Combine(folder, name);
        var path = Leaf("disposable-host.json");
        var scope = Guid.NewGuid();
        const string sid = "S-1-5-21-12345-23456-34567-45678", pipe = "uddl-synthetic";
        byte[] bytes = StrictJson.Write(new { version = 1, scope_id = scope,
            pipe_name = pipe, service_principal = sid, root });
        var expected = new MutationDisposableHost(scope, pipe, sid, root);
        byte[]? Read(string file) => MutationDisposableHost.ReadProfileBytes(file);

        Tests.Check("absent directory and absent leaf do not provision a profile", () =>
        {
            Check(Read(path) is null && !Directory.Exists(folder));
            Directory.CreateDirectory(folder);
            Check(Read(path) is null && !File.Exists(path));
        });
        Tests.Check("missing known parent and invalid objects are not absence", () =>
        {
            void Reject(string file) => Tests.Throws("SERVICE_CONFIGURATION_UNAVAILABLE", () => Read(file));
            Reject(Path.Combine(root, "missing", "UDDL", "profile"));
            Reject(Directory.CreateDirectory(Leaf("wrong-type")).FullName);
            File.WriteAllBytes(Leaf("empty"), []);
            Reject(Leaf("empty"));
            File.WriteAllBytes(Leaf("oversize"), new byte[4097]);
            Reject(Leaf("oversize"));
            using var locked = new FileStream(Leaf("locked"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            locked.Write(bytes);
            Reject(locked.Name);
        });
        Tests.Check("exact 4096 byte profile and strict UTF-8 schema", () =>
        {
            var text = System.Text.Encoding.UTF8.GetString(bytes);
            byte[] Full(string value) => System.Text.Encoding.UTF8.GetBytes(value);
            File.WriteAllBytes(Leaf("limit"), Full(text + new string(' ', 4096 - bytes.Length)));
            Check(MutationDisposableHost.Decode(Read(Leaf("limit"))!) == expected);
            foreach (var bad in new[] { text.Replace("{", "{\"scope_id\":null,"),
                text.Replace("{", "{\"extra\":1,"), text.Replace(scope.ToString(), Guid.Empty.ToString()),
                text.Replace("\"version\":1", "\"version\":2"), text.Replace(pipe, MutationPipeEndpoint.Default),
                text.Replace(pipe, "remote/address"), text + "{}" })
            {
                try { MutationDisposableHost.Decode(Full(bad)); throw new InvalidOperationException(); }
                catch (LedgerException) { }
            }
            Tests.Throws("IDENTITY_MISMATCH", () => MutationDisposableHost.Decode([0xff]));
        });
        Tests.Check("held profile survives repeated opens, collision and scoped cleanup", () =>
        {
            var sibling = Leaf("unrelated");
            File.WriteAllBytes(sibling, [1, 2]);
            using var original = new ReservationFile(path, bytes);
            for (int i = 0; i < 2; i++)
            {
                original.Verify();
                Check(MutationDisposableHost.Decode(Read(path)!) == expected);
            }
            bool refused = false;
            try { using var collision = new ReservationFile(path, [1]); }
            catch (InvalidOperationException) { refused = true; }
            Check(refused);
            original.Remove();
            Check(Read(path) is null && File.ReadAllBytes(sibling).AsSpan().SequenceEqual(new byte[] { 1, 2 }));
        });
        Tests.Check("uncertain cleanup preserves the original file", () =>
        {
            using (var owned = new ReservationFile(path, bytes))
            using (var blocker = File.OpenRead(path))
            {
                bool refused = false;
                try { owned.Remove(); }
                catch (LedgerException) { refused = true; }
                Check(refused);
            }
            Check(Read(path)!.AsSpan().SequenceEqual(bytes));
        });
        return Tests.Finish();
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
        stage = "HOST_VACANCY";
        using var normal = new IdentityLease(Normal);
        using var input = Console.OpenStandardInput();
        ReservationFile? reservation = null;
        bool exposed = false, stopped = false;
        string? registryPin = null;
        try
        {
            using (new IdentityLease(Trial))
            {
                NoHost(pipe);
                stage = "PROFILE_VACANCY";
                Check(MutationDisposableHost.Read() is null);
                reservation = new ReservationFile(MutationDisposableHost.ProfilePath, bytes);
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
                    reservation.Verify();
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
        catch
        {
            Console.Error.WriteLine("HOLD PRIMARY " + stage);
            throw;
        }
        finally
        {
            try
            {
                if (reservation is not null)
                {
                    Check(!exposed || stopped);
                    using var trial = new IdentityLease(Trial);
                    NoHost(pipe);
                    Check(ids.SequenceEqual(Identities(root)));
                    profile.RequireService();
                    if (registryPin is not null) VerifyRoute(profile, registryPin);
                    reservation.Remove();
                    Check(MutationDisposableHost.Read() is null);
                }
            }
            catch
            {
                Console.Error.WriteLine("HOLD RESERVATION_CLEANUP");
                throw;
            }
            finally { reservation?.Dispose(); }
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
