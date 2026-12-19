#if UDDL_WAL_TARGET_READER
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.WalMaintenanceProbe;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;
using Preflight = UserDimensions.Ledger.WalOfflinePreflight;

internal static partial class WalMaintenanceTests
{
    // Synthetic normal association encoded with build/installation/receipt.py.
    // The deployment name distinguishes UTF-8 length from character count.
    private const string Configuration = """6fa65d5f2398083e34abe7cecff2686058131f15ce9d9c4c395ccd652ca1ed50""";
    private const string LaunchDigest = """a8f806945c3e50c59921148140117c0281a209e7a26e0659202b50dd10372608""";
    private const string Receipt = """{"schema_version":1,"installation_id":"00000002-0001-0001-0000-000000000000","revision":"7","deployment_directory":"/dépôt","service_account":{"kind":"POSIX_UID","value":"31"},"service_state_root":"/host/state","eventlog_directory":"/host/state/eventlog","configuration_id":"6fa65d5f2398083e34abe7cecff2686058131f15ce9d9c4c395ccd652ca1ed50"}""" + "\n";
    private const string Launch = """{"argv":["/bin/dotnet","/pkg/managed/ledgerctl.dll","service","run","--registry","/host/state/registry.json"],"env":{"DOTNET_ROOT":"/bin","DOTNET_CLI_TELEMETRY_OPTOUT":"1","HOME":"/home/service","PATH":"/usr/bin:/bin"},"uid":31,"gid":32,"registry_id":"00000003-0001-0001-0000-000000000000","effective_directories":[1,22,1,23],"wal":{"modules":{"reader":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","projector":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"reader_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","stage_inode":24}}""" + "\n";
    private const string Association = """{"receipt_utf8":"{\"schema_version\":1,\"installation_id\":\"00000002-0001-0001-0000-000000000000\",\"revision\":\"7\",\"deployment_directory\":\"/dépôt\",\"service_account\":{\"kind\":\"POSIX_UID\",\"value\":\"31\"},\"service_state_root\":\"/host/state\",\"eventlog_directory\":\"/host/state/eventlog\",\"configuration_id\":\"6fa65d5f2398083e34abe7cecff2686058131f15ce9d9c4c395ccd652ca1ed50\"}\n","receipt_sha256":"03f644140886a364ba7816b789e983c772c70d41522b816c9b37ebf4c6910eb0","launch":{"argv":["/bin/dotnet","/pkg/managed/ledgerctl.dll","service","run","--registry","/host/state/registry.json"],"env":{"DOTNET_ROOT":"/bin","DOTNET_CLI_TELEMETRY_OPTOUT":"1","HOME":"/home/service","PATH":"/usr/bin:/bin"},"uid":31,"gid":32,"registry_id":"00000003-0001-0001-0000-000000000000","effective_directories":[1,22,1,23],"wal":{"modules":{"reader":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","projector":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"reader_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","stage_inode":24}}}""" + "\n";
    private sealed class Offline(Evidence evidence) : Actors(evidence), Preflight.IOffline
    {
        internal int Samples;
        internal int ReplaceAt;
        internal Attempt? Previous;
        internal string A = Association;
        internal string R = Receipt;
        internal string L = Launch;
        internal byte[] Registry = evidence.Registry.Encode();
        internal bool ReplaceAtStop, Reuse, LoseDuringSample;
        private Preflight.Snapshot? prior;

        public Preflight.Snapshot Sample()
        {
            Require(Live.Count == Expected.Length && Live.Values.Distinct().Count() == 1 && Reads == Samples);
            var owner = Live[Part.Deployment];
            ++Samples;
            if (LoseDuringSample) Live.Remove(Part.NormalHost);
            if (Reuse && prior is not null) return prior;
            return prior = new(Previous ?? owner,
                new("receipt", Binary.Utf8.GetBytes(R)),
                new(Samples == ReplaceAt ? "other" : "association", Binary.Utf8.GetBytes(A)),
                new("registry", Registry),
                Binary.Utf8.GetBytes(ReplaceAtStop && Samples == 2 ? L.Replace("/bin/dotnet","/other/dotnet") : L));
        }
    }

    private static (Preflight.Original, Evidence) OriginalFixture()
    {
        var target = new MutationDatabaseTarget("/fixture/db.DLDB", "/fixture/db", Id(1),
            new('a',64), new('b',64), new('c',128));
        var registration = new MutationDatabaseRegistration(target, "/host/service", "/host/checkpoints");
        var original = new Binding(Id(2), Configuration, Id(3), 31, registration, Id(4), Id(5),
            "deployment", "original host", "original fence");
        var pin = new Preflight.Original(original, 7, "/dépôt", "/host/state", "/host/state/registry.json", LaunchDigest);
        var registry = new MutationRegistry(Id(3), "uid:31", [registration]);
        static string Hash(byte[] bytes) => Binary.Hex(SHA256.HashData(bytes));
        var files = Enum.GetValues<Scope>().Select(s => s switch
        {
            Scope.InstallationReceipt => new Fingerprint(s, "receipt", Hash(Binary.Utf8.GetBytes(Receipt))),
            Scope.LaunchAssociation => new Fingerprint(s, "association", Hash(Binary.Utf8.GetBytes(Association))),
            Scope.Registry => new Fingerprint(s, "registry", Hash(registry.Encode())),
            _ => new Fingerprint(s, s.ToString(), Hash(Binary.Utf8.GetBytes(s.ToString())))
        }).ToArray();
        var retained = new Inventory(files, [HealthOf(Scope.ServiceLog, Id(6)), HealthOf(Scope.ForkLog, Id(7))], 0);
        var valid = new Evidence(original, registry, ProjectionReadFence.Identity(target), retained);

        return (pin, valid);
    }

    internal static void OfflineChecks()
    {
        var (pin, valid) = OriginalFixture();
        var original = pin.Binding;
        var registration = original.Registration;
        var target = registration.Target;
        var registry = valid.Registry;
        var retained = valid.Logs;
        var files = retained.Files;
        static string Hash(byte[] bytes) => Binary.Hex(SHA256.HashData(bytes));

        void Check(string label, Offline participants, Failure? failure, int samples,
            Preflight.Original? anchor = null, Inventory? prior = null, int? reads = null)
        {
            var snapshot = JsonSerializer.SerializeToUtf8Bytes(new { pin, retained, valid });
            var error = FailureOf(() => RehearseDeployment(anchor ?? pin, prior ?? retained, participants, default));
            Require((failure is null ? error is null : error is Refusal r && r.Reason == failure) &&
                participants.Live.Count == 0 && participants.Released.SequenceEqual(participants.Acquired.AsEnumerable().Reverse()) &&
                participants.Samples == samples && participants.Reads == (reads ?? (samples == 2 ? 1 : 0)) &&
                snapshot.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(new { pin, retained, valid })));
            Console.WriteLine("PASS " + label);
        }

        Check("pinned UTF-8 association, canonical registry, settled custody", new(valid), null, 2);
        foreach (var part in Expected)
            Check("no inference from matching evidence without " + part, new(valid) { Conflict = part }, Failure.Conflict, 0);
        Check("same inputs from a previous attempt", new(valid) { Previous = new Attempt(original) }, Failure.Lost, 1);
        Check("stale deployment at entry", new(valid) { ReplaceAt = 1 }, Failure.Binding, 1);
        Check("association replaced during inspection", new(valid) { ReplaceAt = 2 }, Failure.Binding, 2);
        Check("effective executable changed while stopped", new(valid) { ReplaceAtStop = true }, Failure.Binding, 2);
        Check("lost launch exclusion", new(valid) { Lose = Part.LaunchExclusion }, Failure.Lost, 1, reads: 1);
        Check("claim lost during sampling", new(valid) { LoseDuringSample = true }, Failure.Lost, 1);
        Check("reused sample object", new(valid) { Reuse = true }, Failure.Lost, 2);
        Check("wrong deployment", new(valid), Failure.Binding, 1, pin with { Deployment = "/other" });
        Check("wrong receipt revision", new(valid), Failure.Binding, 1, pin with { Revision = 8 });
        Check("unrelated launch anchor", new(valid), Failure.Binding, 1, pin with { LaunchSha256 = new('0',64) });
        Check("untrusted relative state", new(valid), Failure.Binding, 1, pin with { State = "/host/../state" });
        Check("wrong registry path", new(valid), Failure.Binding, 1, pin with { RegistryPath = "/host/state/sibling" });
        Check("no observed launch", new(valid) { L = "" }, Failure.Binding, 1);
        Check("truncated reader fence", new(valid with { PhysicalFence = valid.PhysicalFence[..^1] }), Failure.Fence, 1, reads: 1);
        Check("inherited pending ticket", new(valid with { Logs = retained with { UnsettledObligations = 1 } }), Failure.Custody, 1, reads: 1);
        Check("unclassified debt", new(valid with { Logs = retained with { UnsettledObligations = null } }), Failure.Custody, 1, reads: 1);
        Check("missing fork writer", new(valid with { Logs = retained with { Writers = [retained.Writers[0]] } }), Failure.Custody, 1, reads: 1);
        Check("changed checkpoint", new(valid with { Current = original with { Checkpoint = Id(9) } }), Failure.Binding, 1, reads: 1);

        void InvalidLaunch(string label, string changed)
        {
            // Repeat the same invalid launch in all three inputs to test the inner binding.
            var association = Association.Replace(Launch.TrimEnd(),changed.TrimEnd());
            Require(association != Association);
            var copy = retained with { Files = files.Select(f => f.Kind == Scope.LaunchAssociation
                ? f with { Sha256 = Hash(Binary.Utf8.GetBytes(association)) } : f).ToArray() };
            var source = new Offline(valid with { Logs = copy }) { A = association, L = changed };
            Check(label, source, Failure.Binding, 1, pin with { LaunchSha256 = Hash(Binary.Utf8.GetBytes(changed)) }, copy);
        }
        InvalidLaunch("unrelated principal", Launch.Replace("\"uid\":31","\"uid\":32"));
        InvalidLaunch("unrelated registry ID", Launch.Replace(Id(3).ToString("D"),Id(9).ToString("D")));
        InvalidLaunch("duplicate host directory", Launch.Replace("[1,22,1,23]","[1,22,1,22]"));
        InvalidLaunch("changed command", Launch.Replace("\"run\"","\"provision\""));
        InvalidLaunch("unbound environment", Launch.Replace("/usr/bin:/bin","/other"));
        InvalidLaunch("missing stage identity", Launch.Replace("stage_inode\":24","stage_inode\":0"));
        InvalidLaunch("matching writer and reader modules", Launch.Replace(new string('b',64),new string('a',64)));

        // Even if both inventories agree, malformed or unrelated bytes are not an original binding.
        void Corrupt(string label, Scope role, byte[] bytes)
        {
            var copy = retained with { Files = files.Select(f => f.Kind == role ? f with { Sha256 = Hash(bytes) } : f).ToArray() };
            var observed = new Offline(valid with { Logs = copy });
            if (role == Scope.InstallationReceipt) observed.R = Binary.Utf8.GetString(bytes);
            if (role == Scope.LaunchAssociation) observed.A = Binary.Utf8.GetString(bytes);
            if (role == Scope.Registry) observed.Registry = bytes;
            Check(label, observed, Failure.Binding, 1, prior: copy);
        }
        Corrupt("receipt with different service UID", Scope.InstallationReceipt, Binary.Utf8.GetBytes(Receipt.Replace("\"31\"","\"32\"")));
        Corrupt("receipt configuration mismatch", Scope.InstallationReceipt, Binary.Utf8.GetBytes(Receipt.Replace(Configuration,new string('e',64))));
        Corrupt("hollow association", Scope.LaunchAssociation, "{}\n"u8.ToArray());
        Corrupt("retained receipt mismatch", Scope.LaunchAssociation, Binary.Utf8.GetBytes(Association.Replace("/dépôt","/other")));
        Corrupt("retained digest mismatch", Scope.LaunchAssociation, Binary.Utf8.GetBytes(Association.Replace(Hash(Binary.Utf8.GetBytes(Receipt)),new string('f',64))));
        Corrupt("redirected association", Scope.LaunchAssociation, Binary.Utf8.GetBytes(Association.Replace("registry.json","other.json")));
        Corrupt("canonical encoding mismatch", Scope.Registry, [32, ..registry.Encode()]);
        Corrupt("unrelated registered signer", Scope.Registry, (registry with { Databases =
            [registration with { Target = target with { Signer = new('f',64) } }] }).Encode());
    }
}
#endif
