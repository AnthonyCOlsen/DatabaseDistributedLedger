#if UDDL_WAL_TARGET_READER
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;
using static UserDimensions.Ledger.LegacyWalComparison;
using static UserDimensions.Ledger.LegacyWalComparison.Result;

internal static partial class WalMaintenanceTests
{
    // receipt.py encode() of the ordinary six-field Linux association.
    private const string LegacyAssociation = """{"receipt_utf8":"{\"schema_version\":1,\"installation_id\":\"00000002-0001-0001-0000-000000000000\",\"revision\":\"7\",\"deployment_directory\":\"/dépôt\",\"service_account\":{\"kind\":\"POSIX_UID\",\"value\":\"31\"},\"service_state_root\":\"/host/state\",\"eventlog_directory\":\"/host/state/eventlog\",\"configuration_id\":\"6fa65d5f2398083e34abe7cecff2686058131f15ce9d9c4c395ccd652ca1ed50\"}\n","receipt_sha256":"03f644140886a364ba7816b789e983c772c70d41522b816c9b37ebf4c6910eb0","launch":{"argv":["/usr/local/runtime/dotnet","/opt/previous/ledgerctl.dll","service","run","--registry","/host/state/operator.json"],"env":{"DOTNET_ROOT":"/usr/local/runtime","DOTNET_CLI_TELEMETRY_OPTOUT":"1","HOME":"/srv/ledger-home","PATH":"/usr/bin:/bin"},"uid":31,"gid":32,"registry_id":"00000003-0001-0001-0000-000000000000","effective_directories":[1,22,1,23]}}""" + "\n";

    internal static void LegacyChecks()
    {
        var (prior, original) = OriginalFixture();
        var b = prior.Binding;
        var epoch = new object();
        const string profile = """{"version":1,"service_uid":31,"socket_path":"/run/tenant/engine.sock"}""";
        var layout = new Location(prior.Deployment, prior.State, "/host/state/operator.json",
            "/usr/local/runtime/dotnet", "/opt/previous/ledgerctl.dll", "/srv/ledger-home",
            "/run/tenant/engine.sock", 31, 32, 1, 22, 1, 23);
        static string Hash(string text) => Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(text)));
        static Inventory Change(Inventory logs, Scope role, string text) => logs with
        {
            Files = logs.Files.Select(f => f.Kind == role ? f with { Sha256 = Hash(text) } : f).ToArray()
        };
        var logs = Change(original.Logs, Scope.LaunchAssociation, LegacyAssociation);
        var current = new LegacyWalComparison.Capture(epoch, layout, b.Generation, b.Checkpoint,
            "/dépôt/uddl-eventlog-installation.v1.json", Receipt, "/dépôt/.uddl-association-" + Configuration,
            LegacyAssociation, Binary.Utf8.GetString(original.Registry.Encode()), "/etc/uddl/service.json", "service profile", profile,
            new Inventory(logs.Files.Select(f => f with { }).ToArray(),
                logs.Writers.Select(w => w with { Receipt = w.Receipt.ToArray() }).ToArray(), 0));
        var pin = new Original(layout, b.Installation, prior.Revision, Configuration, b.Registry,
            b.Registration, b.Generation, b.Checkpoint, current.ProfileId, Hash(profile), logs);
        string Manifest(string digest) => Binary.Utf8.GetString(StrictJson.Write(new
            { format = "UDDL-PROJECTION-ENGINE", version = 1, sqlite_sha256 = digest }));
        var descriptor = Manifest(Hash("projector"));
        var package = new Package("/opt/successor", Hash("cli"), Hash("ledger"),
            Hash("reader"), Hash("projector"), Hash(descriptor));
        var next = new Candidate(epoch, package with { }, descriptor);

        void Check(string name, Result expected, Original? anchor, LegacyWalComparison.Capture? capture,
            Package? verified, Candidate? candidate)
        {
            byte[] Snapshot() => JsonSerializer.SerializeToUtf8Bytes(new { anchor, capture, verified, candidate });
            var before = Snapshot();
            var result = LegacyWalComparison.Inspect(epoch, anchor, capture, verified, candidate);
            Require(result == expected && before.AsSpan().SequenceEqual(Snapshot()));
            Console.WriteLine("PASS " + name);
        }
        void Reject(string name, LegacyWalComparison.Capture capture) =>
            Check(name, InvalidOriginal, pin, capture, package, next);
        // Also change the outer hashes to exercise inner semantic comparisons.
        void Changed(string label, Scope scope, string bytes, LegacyWalComparison.Capture capture)
        {
            Check(label, InvalidOriginal, pin with { Retained = Change(logs, scope, bytes) },
                capture with { Logs = Change(capture.Logs, scope, bytes) }, package, next);
        }
        void BadLink(string name, string text)
        {
            Require(text != LegacyAssociation);
            Changed(name, Scope.LaunchAssociation, text, current with { Association = text });
        }
        Check("ordinary six fields, operator paths, separate profile and successor", EvidenceMatches,
            pin, current, package, next);
        Check("no independent original", InvalidOriginal, null, current, package, next);
        Check("missing capture", InvalidOriginal, pin, null, package, next);
        Reject("prior capture interval", current with { Interval = new object() });
        Reject("relocated receipt", current with { ReceiptPath = "/copy/uddl-eventlog-installation.v1.json" });
        Reject("wrong association leaf", current with { AssociationPath = "/dépôt/.uddl-association-" + Hash("old") });
        Reject("unbound profile path", current with { ProfilePath = "/other/service.json" });
        Reject("same inventory reused", current with { Logs = logs });
        Reject("shared custody buffers", current with { Logs = current.Logs with { Writers = logs.Writers.ToArray() } });
        Reject("missing protected receipt", current with { Receipt = "" });
        Reject("missing association", current with { Association = "" });
        Reject("missing original registry", current with { Registry = "" });
        Reject("missing separate endpoint profile", current with { Profile = "" });
        Reject("profile replaced", current with { ProfileId = "other" });
        Reject("changed original socket", current with { Observed = layout with { Socket = "/run/new" } });
        Reject("stale generation", current with { Generation = Id(8) });
        Reject("stale checkpoint", current with { Checkpoint = Id(9) });
        Reject("state relocated", current with { Observed = layout with { State = "/other" } });
        Reject("original log directory replaced", current with { Observed = layout with { LogInode = 24 } });
        Reject("package change cannot excuse relocated original", current with
            { Observed = layout with { Cli = package.Root + "/managed/ledgerctl.dll" } });
        Check("stale installation revision", InvalidOriginal, pin with { Revision = 8 }, current, package, next);
        Check("unbound registry contents", InvalidOriginal, pin with { Retained = logs with
            { Files = logs.Files.Where(f => f.Kind != Scope.Registry).ToArray() } }, current, package, next);
        Check("unrelated service profile", InvalidOriginal, pin with { ProfileSha256 = Hash(profile.Replace("31","32")) },
            current with { Profile = profile.Replace("31","32") }, package, next);
        Changed("receipt cannot redirect log directory", Scope.InstallationReceipt,
            Receipt.Replace("/eventlog","/other"), current with { Receipt = Receipt.Replace("/eventlog","/other") });
        BadLink("receipt text differs", LegacyAssociation.Replace("/dépôt","/alias"));
        BadLink("linked digest differs", LegacyAssociation.Replace(Hash(Receipt),Hash("other")));
        BadLink("duplicate key", LegacyAssociation.Replace("\"uid\":31", "\"uid\":31,\"uid\":31"));
        BadLink("incorrect registry argv", LegacyAssociation.Replace("operator.json","registry.json"));
        BadLink("misbound environment", LegacyAssociation.Replace("/srv/ledger-home","/home/other"));
        BadLink("wrong service group", LegacyAssociation.Replace("\"gid\":32","\"gid\":33"));
        BadLink("changed directory identity", LegacyAssociation.Replace("1,23]","1,24]"));
        BadLink("incomplete launch", LegacyAssociation.Replace("\"gid\":32,",""));
        BadLink("invalid association JSON", "{\n");
        foreach (var field in new[] { "socket_path", "service_eventlog", "wal" })
            BadLink("not a legacy field " + field, LegacyAssociation.Replace("\"argv\":", "\"" + field + "\":{},\"argv\":"));
        var r = b.Registration;
        var t = r.Target;
        void Different(string label, MutationDatabaseRegistration row)
        {
            var raw = Binary.Utf8.GetString((original.Registry with { Databases = [row] }).Encode());
            Require(raw != current.Registry);
            Changed("unchanged registry UUID, different " + label, Scope.Registry, raw, current with { Registry = raw });
        }
        Different("service root", r with { ServiceRoot = "/other/service" });
        Different("checkpoint root", r with { CheckpointRoot = "/other/checkpoints" });
        Different("database", r with { Target = t with { DatabasePath = "/fixture/moved.DLDB" } });
        Different("support", r with { Target = t with { InstanceRoot = "/other" } });
        Different("instance", r with { Target = t with { InstanceId = Id(9) } });
        Different("signer", r with { Target = t with { Signer = new('d',64) } });
        Different("ledger", r with { Target = t with { LedgerId = new('e',64) } });
        Different("genesis", r with { Target = t with { GenesisHash = new('f',128) } });
        Reject("changed signed inventory", current with { Logs = Change(current.Logs, Scope.SignedHistory,"different") });
        Reject("pending obligation", current with { Logs = current.Logs with { UnsettledObligations = 1 } });
        Reject("unknown settlement", current with { Logs = current.Logs with { UnsettledObligations = null } });
        Reject("missing fork writer", current with { Logs = current.Logs with { Writers = [logs.Writers[0]] } });
        var open = logs with { Writers = [HealthOf(Scope.ServiceLog, Id(6),"HEALTHY"), logs.Writers[1]] };
        Check("healthy is not closed", InvalidOriginal, pin with { Retained = open },
            current with { Logs = new Inventory(current.Logs.Files,
                [HealthOf(Scope.ServiceLog, Id(6),"HEALTHY"), current.Logs.Writers[1]], 0) }, package, next);
        Check("old evidence precedes package", InvalidOriginal, pin, current with { Receipt = "" }, null, null);
        Check("no independent package", InvalidSuccessor, pin, current, null, next);
        Check("no measured package", InvalidSuccessor, pin, current, package, null);
        Check("stale candidate", InvalidSuccessor, pin, current, package, next with { Interval = new object() });
        void OtherPackage(string role, Package changed) =>
            Check("different successor " + role, InvalidSuccessor, pin, current, package, next with { Measured = changed });
        OtherPackage("CLI", package with { Cli = Hash("wrong") });
        OtherPackage("root", package with { Root = "/relocated" });
        OtherPackage("Ledger", package with { Ledger = Hash("wrong") });
        OtherPackage("projector", package with { Projector = Hash("wrong") });
        OtherPackage("reader", package with { Reader = Hash("wrong") });
        OtherPackage("descriptor", package with { Descriptor = Hash("wrong") });
        var mismatch = Manifest(package.Reader);
        var other = package with { Descriptor = Hash(mismatch) };
        Check("descriptor names reader", InvalidSuccessor, pin, current, other, new(epoch, other, mismatch));
        var reused = package with { Reader = package.Projector };
        Check("same library for both roles", InvalidSuccessor, pin, current, reused, new(epoch, reused, descriptor));
        Check("original and successor unchanged after refusals", EvidenceMatches, pin, current, package, next);
    }
}
#endif
