// Private Windows hosted fixture only. Compile with the exact installer ReceiptNative
// declaration and the SAME-JOB UserDimensions.Ledger.dll. No service or ACL edits.
using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using UserDimensions.Ledger;

static class OfflineSetup
{
    const string Sid = "S-1-5-19";
    static string phase = "ADMISSION";
    static void Require(bool ok) { if (!ok) throw new InvalidOperationException(); }

    static JsonElement Call(bool service, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = service
            ? LedgerServiceManagement.Run(args, output, error, CancellationToken.None)
            : Management.Run(args, output, error);
        Require(exit == 0 && error.ToString().Length == 0);
        var result = JsonSerializer.Deserialize<JsonElement>(output.ToString());
        Require(result.GetProperty("ok").GetBoolean());
        return service ? result : result.GetProperty("data");
    }

    static void Fresh(string path)
    {
        // Only under the freshly allocated, protected fixture parent.
        Require(!Directory.Exists(path) && !File.Exists(path));
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (string principal in new[]{Sid, "S-1-5-18", "S-1-5-32-544"})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(principal),
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        var dir = new DirectoryInfo(path);
        dir.Create(acl);
        var actual = dir.GetAccessControl();
        Require(actual.AreAccessRulesProtected
            && (dir.Attributes & FileAttributes.ReparsePoint) == 0 && !dir.EnumerateFileSystemInfos().Any());
    }

    static void Provision(string root, Guid id)
    {
        using var current = WindowsIdentity.GetCurrent();
        Require(current.User?.Value == Sid);
        phase = "FRESH_ROOTS";
        foreach (var leaf in new[]{"state","data","service","checkpoints"})
            Fresh(Path.Combine(root, leaf));
        string support = Path.Combine(root, "data", "ABC");
        string storage = Path.Combine(root, "service", "instance");
        string checkpoint = Path.Combine(root, "checkpoints", "instance");
        string input = Path.Combine(root, "state", "input.json");
        string registry = Path.Combine(root, "state", "registry.json");
        phase = "INSTANCE";
        var identity = Call(false, "--instance-root", support, "instance", "init");
        Require(identity.GetProperty("durable").GetBoolean() && identity.GetProperty("instance_root").GetString() == support);
        phase = "GENESIS";
        var genesis = Call(false, "--instance-root", support, "ledger", "init");
        Require(genesis.GetProperty("binding_durable").GetBoolean() && genesis.GetProperty("durable").GetBoolean());
        string signer = identity.GetProperty("public_key_hex").GetString()!;
        Require(signer.Length == 64 && signer == genesis.GetProperty("ledger_id_hex").GetString());
        var target = new {database_path = support + ".DLDB", instance_root = support,
            instance_id = identity.GetProperty("instance_guid").GetGuid(), signer, ledger_id = signer,
            genesis_hash = genesis.GetProperty("genesis_sha512").GetString()};
        var source = new {format = "UDDL-SERVICE-REGISTRY", version = 1, registry_id = id,
            service_principal = Sid, databases = new[]{new {target, service_root = storage, checkpoint_root = checkpoint}}};
        phase = "REGISTRY_INPUT";
        using (var f = new FileStream(input, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(f, source);
            f.Flush(true);
        }
        phase = "PROVISION";
        var provision = Call(true, "service","provision","--registry",input);
        Require(provision.GetProperty("operation").GetString() == "service.provision" &&
            provision.GetProperty("registry_id").GetGuid() == id && provision.GetProperty("outcome").GetString() == "provisioned" &&
            provision.GetProperty("activation").GetString() == "not_started" && provision.GetProperty("publication").GetString() == "not_implied");
        phase = "REGISTRY_PUBLISH";
        var result = Call(true, "service","registry-publish","--input",input,"--output",registry);
        Require(result.GetProperty("operation").GetString() == "service.registry-publish" &&
            result.GetProperty("registry_id").GetGuid() == id && result.GetProperty("contexts").GetInt32() == 1 &&
            result.GetProperty("outcome").GetString() == "published_and_read_back" &&
            result.GetProperty("activation").GetString() == "not_started" && result.GetProperty("publication").GetString() == "not_implied" &&
            result.GetProperty("sha256").GetString() == Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(registry))).ToLowerInvariant());
        phase = "SERVICE_LOG";
        var host = JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(Path.Combine(root,"state","eventlog-host.v1.json")));
        var locations = host.GetProperty("locations");
        Require(host.GetProperty("registry_id").GetGuid() == id && host.GetProperty("service_principal").GetString() == Sid &&
            locations.GetArrayLength() == 1 && locations[0].GetProperty("location_id").GetGuid() != Guid.Empty &&
            locations[0].GetProperty("target_digest").GetString() == provision.GetProperty("target_digest").GetString());
        foreach (var leaf in new[]{"rotation.v1.json","allocation.lock"})
            Require(File.Exists(Path.Combine(root, "state", "eventlog", leaf)));
        // Only synthetic public identity, genesis binding and the read-back receipt.
        using var evidence = new FileStream(Path.Combine(root,"state","binding.json"),
            FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(evidence, new { identity, genesis, receipt = result });
        evidence.Flush(true);
    }

    public static int Main(string[] args)
    {
        try
        {
            Require(OperatingSystem.IsWindows() && Environment.Is64BitProcess && args.Length == 1 &&
                Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted" &&
                Environment.GetEnvironmentVariable("UDDL_TEST_RELEASE") == "REVIEWED_LOCAL_SERVICE_ONCE");
            var id = Guid.ParseExact(args[0],"N");
            string root = Path.Combine(Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory))!, "work");
            Require(id != Guid.Empty && Path.GetFileName(Path.GetDirectoryName(root)) == "UDDL-" + id.ToString("N") &&
                !Directory.EnumerateFileSystemEntries(root).Any());
            phase = "SERVICE_TOKEN";
            using var original = WindowsIdentity.GetCurrent();
            using var account = ReceiptNative.LocalServiceIdentity();
            Require(account.User?.Value == Sid);
            WindowsIdentity.RunImpersonated(account.AccessToken, () => Provision(root, id));
            using var restored = WindowsIdentity.GetCurrent();
            Require(restored.User == original.User);
            Console.WriteLine("OFFLINE_PROVISION_VERIFIED");
            return 0;
        }
        catch (Exception) { Console.Error.WriteLine("HOLD " + phase); return 1; }
    }
}
