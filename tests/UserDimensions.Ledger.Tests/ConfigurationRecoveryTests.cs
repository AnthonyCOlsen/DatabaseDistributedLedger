using System.Runtime.Versioning;
using System.Text;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Opt-in component cases. No listener, transport, installed host or automatic retry.
    [SupportedOSPlatform("linux")]
    internal static void ConfigurationRecovery()
    {
        foreach (string scenario in new[] { "missing", "v1", "corrupt", "wrong-instance",
            "before-write", "after-flush", "before-rename", "after-rename", "after-publish" })
            Check("authenticated configuration " + scenario, () => ConfigurationCase(scenario));
    }

    [SupportedOSPlatform("linux")]
    private static void ConfigurationCase(string scenario)
    {
        const string delay = "projection_delay_seconds", timeout = "per_block_timeout_seconds";
        const string leaf = "instance.config.json";
        string root = Path.Combine(Scratch, "config-" + scenario);
        var files = new DurableFiles();
        Assert(!Directory.Exists(root));
        files.Directory(root);
        string db = Path.Combine(root, "db"), path = Path.Combine(db, leaf);
        string service = Path.Combine(root, "service"), witness = Path.Combine(root, "checkpoints");
        LedgerInstance.Initialize(db);
        SignedBlock genesis;
        using (var ledger = LedgerInstance.Open(db)) genesis = ledger.InitializeLedger();
        var target = MutationOriginalIdentity.Target(db + ".DLDB");
        using (var ledger = LedgerInstance.Open(db))
            MutationServiceStorage.Provision(ledger, service, witness, files, target: target);
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);

        // Independent API 12.1.1 writer-order oracle, including the final LF.
        byte[] Document(Guid id, ResourceLimits limits, long? seconds)
        {
            int format = seconds is null ? 1 : 2;
            string header = $"{{\"format\":\"UDDL-INSTANCE-CONFIG\",\"version\":{format},\"instance_guid\":\"{id:D}\",";
            string fields = FormattableString.Invariant($"\"limits\":{{\"max_raw_block_bytes\":{limits.MaxRawBlockBytes},") +
                FormattableString.Invariant($"\"max_decompressed_event_bytes\":{limits.MaxDecompressedEventBytes},") +
                FormattableString.Invariant($"\"max_inflight_import_bytes\":{limits.MaxInflightImportBytes},") +
                FormattableString.Invariant($"\"per_block_timeout_seconds\":{limits.PerBlockTimeoutSeconds}}}");
            string projection = seconds is null ? "" :
                FormattableString.Invariant($",\"projection\":{{\"projection_delay_seconds\":{seconds}}}");
            return Encoding.UTF8.GetBytes(header + fields + projection + "}\n");
        }
        void Exact(byte[]? expected) => Assert(expected is null ? !Paths.ExistsOrRefuse(path) :
            File.ReadAllBytes(path).SequenceEqual(expected), "unexpected configuration bytes");
        MutationService Open(DurableFiles? storage = null) => MutationService.Open(db, service, witness, storage, target);
        MutationRoutedConfiguration Call(MutationService owner, MutationConfigurationInput? input = null,
            MutationConfigurationInput? signed = null)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var id = Guid.NewGuid();
            var op = input is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure;
            var binding = MutationCallBinding.Create(target, op, id, configuration: signed ?? input);
            var proof = signer.Sign(challenges.Issue(binding), binding, signed ?? input);
            var result = owner.Configuration(challenges.Consume(binding, proof), id, input);
            Assert(result.Target == target && result.Correlation == id && result.ChangedName == input?.Name &&
                result.Durable == (input is null ? (bool?)null : true));
            return result;
        }
        void Observe(MutationService owner, ResourceLimits limits, long? version, long seconds,
            MutationConfigurationInput? input = null)
        {
            var result = Call(owner, input);
            Assert(result.Limits == limits && result.ConfigFileVersion == version && result.ProjectionDelaySeconds == seconds);
            Exact(version is null ? null : Document(target.InstanceId, limits, version == 1 ? null : seconds));
        }

        bool missing = scenario == "missing";
        var initial = missing ? new ResourceLimits() : new ResourceLimits(17000001, 68000002, 135000003, 73);
        long? version = missing ? null : 1;
        byte[]? original = scenario switch {
            "missing" => null,
            "corrupt" => Document(target.InstanceId, initial, 2592001),
            "wrong-instance" => Document(Guid.NewGuid(), initial, 0),
            _ => Document(target.InstanceId, initial, null)
        };
        if (original is not null) files.Publish(path, original);
        if (scenario is "corrupt" or "wrong-instance")
        {
            string error = scenario == "corrupt" ? "CONFIG_CORRUPT" : "CONFIG_IDENTITY_MISMATCH";
            using var owner = Open();
            Throws(error, () => Call(owner));
            Throws(error, () => Call(owner, new(delay, 0)));
            Exact(original);
        }
        else if (scenario is "missing" or "v1")
        {
            var next = initial with { PerBlockTimeoutSeconds = 74 };
            using (var owner = Open())
            {
                Observe(owner, initial, version, 60);
                Throws("DATABASE_PROOF_MISMATCH", () => Call(owner, new(delay, 1), new(delay, 0)));
                foreach (long invalid in new long[] { -1, 2592001 })
                    Throws("INVALID_ARGUMENT", () => Call(owner, new(delay, invalid)));
                Exact(original);
                Observe(owner, next, 2, 60, new(timeout, 74));
                Observe(owner, next, 2, 0, new(delay, 0));
                Observe(owner, next, 2, 2592000, new(delay, 2592000));
                next = next with { PerBlockTimeoutSeconds = 75 };
                Observe(owner, next, 2, 2592000, new(timeout, 75));
            }
            using var reopened = Open();
            Observe(reopened, next, 2, 2592000);
        }
        else
        {
            // Linux after-rename is after the parent flush. No callback splits those two operations.
            bool published = scenario is "after-rename" or "after-publish";
            bool staged = scenario is "after-flush" or "before-rename";
            var replacement = Document(target.InstanceId, initial, 0);
            int writes = 0, hits = 0;
            var interruption = new IOException("component configuration cut " + scenario);
            var storage = new DurableFiles(step => {
                if (step == "before-write:" + leaf) writes++;
                if (step == scenario + ":" + leaf && ++hits == 1) throw interruption;
            });
            using (var owner = Open(storage))
            {
                Observe(owner, initial, 1, 60);
                try { Call(owner, new(delay, 0)); throw new Exception("interrupted change returned success"); }
                catch (IOException error) when (ReferenceEquals(error, interruption)) { }
                Throws("CONFIG_PUBLICATION_UNCERTAIN", () => Call(owner));
            }
            Assert(writes == 1 && hits == 1);
            Exact(published ? replacement : original);
            string[] pending = Directory.GetFiles(db, ".uddl-*.tmp");
            Assert(pending.Length == (staged ? 1 : 0));
            if (staged) Assert(File.ReadAllBytes(pending.Single()).SequenceEqual(replacement));
            using var reopened = Open();
            Observe(reopened, initial, published ? 2 : 1, published ? 0 : 60);
            if (staged) Assert(File.ReadAllBytes(pending.Single()).SequenceEqual(replacement));
        }
        Assert(MutationOriginalIdentity.Target(target.DatabasePath) == target);
        string block = Directory.GetFiles(Path.Combine(db, "BLK"), "*.BLK", SearchOption.AllDirectories).Single();
        Assert(File.ReadAllBytes(block).SequenceEqual(genesis.Raw));
    }
}
