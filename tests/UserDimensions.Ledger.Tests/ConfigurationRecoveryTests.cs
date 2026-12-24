using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Opt-in component cases. No listener, transport, installed host or automatic retry.
    [SupportedOSPlatform("linux")]
    internal static void ConfigurationRecovery()
    {
        foreach (string scenario in new[] { "missing", "v1", "corrupt", "wrong-instance",
            "before-write", "after-flush", "before-rename", "after-rename", "after-publish",
            "cli", "lost-reply", "reset-v2", "bad-duplicate", "bad-unknown", "bad-missing",
            "bad-string", "bad-null", "bad-bool", "bad-fraction", "bad-exponent", "bad-overflow",
            "bad-version", "bad-encoding" })
            Check("authenticated configuration " + scenario, () => ConfigurationCase(scenario));
        Check("authenticated replay journal and status", () => ConfigurationCase("replay-control"));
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
        MutationRoutedConfiguration Invoke(MutationService owner, MutationConfigurationInput? input,
            MutationConfigurationInput? signed, Guid id)
        {
            using var challenges = new MutationAuthenticatedCall.Challenges();
            var op = input is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure;
            var binding = MutationCallBinding.Create(target, op, id, configuration: signed ?? input);
            var proof = signer.Sign(challenges.Issue(binding), binding, signed ?? input);
            return owner.Configuration(challenges.Consume(binding, proof), id, input);
        }
        MutationRoutedConfiguration Call(MutationService owner, MutationConfigurationInput? input = null,
            MutationConfigurationInput? signed = null)
        {
            var id = Guid.NewGuid();
            var result = Invoke(owner, input, signed, id);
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

        var manifest = new InstanceManifest(target.InstanceId, target.Signer, new LedgerBinding(target.LedgerId, target.GenesisHash));
        void ReplayControl()
        {
            Guid id = Guid.NewGuid(), correlation = Guid.NewGuid();
            var call = MutationCallBinding.Create(target, MutationCallOperation.RequestReplay, correlation, replayId: id);
            using var challenges = new MutationAuthenticatedCall.Challenges();
            MutationDatabaseProof Proof() => signer.Sign(challenges.Issue(call), call, replayId: id);
            var signedCall = Proof();
            var wire = MutationPipeProtocol.EncodeCall(call, null, signedCall, replayId: id);
            var decoded = MutationPipeProtocol.Decode(wire);
            Assert(decoded.ReplayId == id && decoded.Request == correlation && decoded.Target == target);
            string text = Encoding.UTF8.GetString(wire);
            Throws("UNSUPPORTED_VERSION", () => MutationPipeProtocol.Decode(Encoding.UTF8.GetBytes(
                text.Replace("\"version\":1", "\"version\":2", StringComparison.Ordinal))));
            Throws("INVALID_ARGUMENT", () => MutationPipeProtocol.Decode(Encoding.UTF8.GetBytes(
                text.Replace(id.ToString("D"), "bad", StringComparison.Ordinal))));
            var other = target with { InstanceId = Guid.NewGuid() };
            Throws("DATABASE_PROOF_MISMATCH", () => challenges.Consume(call with { Target = other }, Proof()));
            Throws("DATABASE_PROOF_MISMATCH", () => challenges.Consume(call with { Request = Guid.NewGuid() }, Proof()));
            Throws("DATABASE_PROOF_INVALID", () => challenges.Consume(call, Proof() with { Signature = "" }));
            var journalPath = Path.Combine(service, "projection-replay.v1.json");
            Assert(!Paths.ExistsOrRefuse(journalPath));

            using (var admission = Open())
            {
                var accepted = admission.Replay(challenges.Consume(call, signedCall), call.Operation, correlation, id);
                Assert(accepted.Target == target && accepted.Correlation == correlation && accepted.RequestDurable == true &&
                    accepted.Disposition == "admitted" && accepted.Replay.ReplayId == id && accepted.Replay.State == "pending");
            }
            // Exercise the real journal terminal transition. No projector execution is simulated as a receipt.
            const string failure = "PROJECTION_SCHEMA_UNSUPPORTED";
            ProjectionReplayEntry terminal;
            byte[] frozen;
            using (var credential = MutationCredential.Open(service, manifest))
            using (var checkpoints = new MutationCheckpoints(witness, manifest, credential.Key, files))
            {
                var journal = new ProjectionReplayJournal(service, target, checkpoints, files);
                journal.RequirePending(id);
                journal.MarkStarted(id);
                terminal = journal.End(id, null, failureCode: failure);
                Assert(terminal is { State: "failed", FailureCode: failure, Generation: null, CompletedUtcMs: not null });
                frozen = File.ReadAllBytes(journalPath);
                try { journal.Admit(id, true, "missing_database", null); throw new Exception("replay conflict accepted"); }
                catch (LedgerException e) when (e.Code == "REPLAY_ID_CONFLICT" && e.ExitCode == 4) { }
                Throws("REPLAY_ID_CONFLICT", () => journal.End(id, Guid.NewGuid()));
                Assert(journal.Admit(id, false, null, _ => throw new Exception("reexecuted")) == (terminal, true));
                Assert(journal.End(id, null, failureCode: failure) == terminal);
                Assert(journal.Observe(id) == (terminal, terminal, (Guid?)null));
            }

            // No installed route here. Local CLI must not equate unavailable ownership with an absent ID.
            var local = Cli(db, "status", "--replay-id", id.ToString("D"));
            var lookup = local.Json.GetProperty("data").GetProperty("replay_lookup");
            Assert(local.Exit == 0 && local.Json.GetProperty("ok").GetBoolean() &&
                lookup.GetProperty("result").GetString() == "unknown" && lookup.GetProperty("replay").ValueKind == JsonValueKind.Null);
            using var owner = Open();
            var result = owner.Replay(challenges.Consume(call, Proof()), call.Operation, correlation, id);
            Assert(result == new MutationRoutedReplay(target, correlation, terminal, "existing", true));
            Assert(MutationService.FreshProjectionRefusal(result.Replay, true) == "REPLAY_FAILED");
            MutationPipeReply Envelope(MutationRoutedReplay data) => MutationPipeProtocol.DecodeReply(
                JsonSerializer.SerializeToUtf8Bytes(new { version = 1, request_id = correlation,
                    operation = (int)call.Operation, binding = MutationPipeProtocol.ReplyBinding(decoded),
                    ok = true, data, error = (object?)null }), call, false);
            _ = Envelope(result);
            Throws("SERVICE_RESPONSE_INVALID", () => Envelope(result with { Target = other }));
            MutationRoutedReplay Parse(MutationRoutedReplay value) => MutationPipeResults.Replay(
                JsonSerializer.SerializeToElement(value), target, correlation, id, true);
            Assert(Parse(result) == result);
            Throws("SERVICE_RESPONSE_INVALID", () => Parse(result with { Correlation = Guid.NewGuid() }));
            Throws("SERVICE_RESPONSE_INVALID", () => Parse(result with { Disposition = "admitted" }));
            Throws("SERVICE_RESPONSE_INVALID", () => Parse(result with { Replay = terminal with { Generation = Guid.NewGuid() } }));

            foreach (var query in new[] { id, Guid.NewGuid() })
            {
                var request = Guid.NewGuid();
                var read = MutationCallBinding.Create(target, MutationCallOperation.ReadReplay, request, replayId: query);
                var proof = signer.Sign(challenges.Issue(read), read, replayId: query);
                var status = owner.Status(challenges.Consume(read, proof), request, query);
                var json = JsonSerializer.SerializeToElement(status);
                Assert(MutationPipeResults.Status(json, target, request, query) == status);
                Throws("SERVICE_RESPONSE_INVALID", () => MutationPipeResults.Status(json, target, Guid.NewGuid(), query));
                Assert(status.ReplayRecoveryCode is null && status.LatestReplay == terminal &&
                    status.SelectedReplay == (query == id ? terminal : null) && status.LastCompletedGeneration is null &&
                    status.Projection is { State: "failed", ReadGateReason: "REPLAY_FAILED",
                        ReconstructionRequired: true, Checkpoint: null });
            }
            Assert(File.ReadAllBytes(journalPath).SequenceEqual(frozen));
        }

        bool missing = scenario == "missing";
        var initial = missing ? new ResourceLimits() : new ResourceLimits(17000001, 68000002, 135000003, 73);
        long? version = missing ? null : 1;
        byte[]? original = scenario switch {
            "missing" => null,
            "cli" or "reset-v2" => Document(target.InstanceId, initial, 137),
            "corrupt" => Document(target.InstanceId, initial, 2592001),
            "wrong-instance" => Document(Guid.NewGuid(), initial, 0),
            _ => Document(target.InstanceId, initial, null)
        };
        bool malformed = scenario.StartsWith("bad-", StringComparison.Ordinal);
        if (malformed)
        {
            const string field = "\"projection_delay_seconds\":137";
            string valid = Encoding.UTF8.GetString(Document(target.InstanceId, initial, 137));
            string invalid = scenario switch {
                "bad-duplicate" => valid.Replace(field, field + "," + field, StringComparison.Ordinal),
                "bad-unknown" => valid.Replace(field, field + ",\"other\":1", StringComparison.Ordinal),
                "bad-missing" => valid.Replace(field, "", StringComparison.Ordinal),
                "bad-version" => valid.Replace("\"version\":2", "\"version\":3", StringComparison.Ordinal),
                "bad-encoding" => valid,
                _ => valid.Replace(field, "\"projection_delay_seconds\":" + (scenario switch {
                    "bad-string" => "\"137\"", "bad-null" => "null", "bad-bool" => "true",
                    "bad-fraction" => "1.5", "bad-exponent" => "1e2", "bad-overflow" => "9223372036854775808",
                    _ => throw new Exception("unrecognized malformed case")
                }), StringComparison.Ordinal)
            };
            original = Encoding.UTF8.GetBytes(invalid);
            if (scenario == "bad-encoding") original[valid.IndexOf("UDDL", StringComparison.Ordinal)] = 0xff;
            Assert(!original.SequenceEqual(Encoding.UTF8.GetBytes(valid)));
        }
        if (original is not null) files.Publish(path, original);
        if (scenario == "cli")
        {
            string[][] invalid = [
                ["--name", delay], ["--value", "1"], ["--name", "other", "--value", "1"],
                ["--name", delay, "--value", "1", "--value", "2"],
                ["--name", delay, "--value", "1", "--other", "2"]
            ];
            foreach (var args in invalid.Concat(new[] { "true", "null", "\"1\"", "1.5", "1e2", "9223372036854775808", "\u0661" }
                .Select(value => new[] { "--name", delay, "--value", value })))
            {
                var result = Cli(db, ["config", "set", .. args]);
                Assert(result.Exit == 2 && !result.Json.GetProperty("ok").GetBoolean() &&
                    result.Json.GetProperty("error").GetProperty("code").GetString() == "INVALID_ARGUMENT");
                Exact(original);
                Assert(Directory.GetFiles(db, ".uddl-*.tmp").Length == 0);
            }
        }
        else if (scenario == "lost-reply")
        {
            int writes = 0;
            var storage = new DurableFiles(step => { if (step == "before-write:" + leaf) writes++; });
            using (var owner = Open(storage)) _ = Invoke(owner, new(delay, 137), null, Guid.NewGuid());
            // No resend. The authenticated get establishes current settings only.
            using var reopened = Open(storage);
            Observe(reopened, initial, 2, 137);
            Assert(writes == 1);
        }
        else if (scenario == "reset-v2")
        {
            using var credential = MutationCredential.Open(service, manifest);
            using var checkpoints = new MutationCheckpoints(witness, manifest, credential.Key, files);
            using var mapping = new MutationResetMapping(service, manifest, target, credential.Key, checkpoints, files);
            var reset = Guid.NewGuid();
            mapping.Stage(reset);
            var staged = mapping.RequireStagedBinding();
            Assert(staged.Reset == reset && staged.Replacement != target.InstanceId);
            using var snapshot = new MutationResetOriginal(new MutationDatabaseRegistration(target, service, witness),
                manifest, staged, credential.Key, checkpoints, files);
            snapshot.Retain(initial, default);
            var retained = snapshot.RequireRetainedConfiguration();
            Assert(retained == new LedgerInstance.InstanceConfiguration(initial, 137, 2));
            Assert(snapshot.CopyRetainedConfiguration().SequenceEqual(original!));
            var first = mapping.MaterializeReplacementFiles(retained, default);
            Assert(first.State == "EXACT_REPLACEMENT_FILES_PERSISTED");
            string replacement = Path.Combine(service, "reset-replacement-v1", leaf);
            Assert(File.ReadAllBytes(replacement).SequenceEqual(Document(staged.Replacement, initial, 137)));
            Throws("RESET_ALREADY_MAPPED", () => mapping.Stage(Guid.NewGuid()));
            Throws("RESET_ORIGINAL_CONFLICT", () => snapshot.Retain(initial with { PerBlockTimeoutSeconds = 74 }, default));
            Throws("RESET_REPLACEMENT_UNRESOLVED", () => mapping.MaterializeReplacementFiles(
                retained with { ProjectionDelaySeconds = 138 }, default));
            var again = mapping.MaterializeReplacementFiles(retained, default);
            Assert(mapping.RequireStagedBinding() == staged && first.State == again.State && first.Files.SequenceEqual(again.Files));
            Assert(snapshot.CopyRetainedConfiguration().SequenceEqual(original!));
            Exact(original);
        }
        else if (scenario == "replay-control")
        {
            ReplayControl();
            Exact(original);
        }
        else if (malformed || scenario is "corrupt" or "wrong-instance")
        {
            string error = scenario == "wrong-instance" ? "CONFIG_IDENTITY_MISMATCH" : "CONFIG_CORRUPT";
            int writes = 0;
            using var owner = Open(new DurableFiles(step => { if (step == "before-write:" + leaf) writes++; }));
            Throws(error, () => Call(owner));
            Exact(original);
            Throws(error, () => Call(owner, new(delay, 0)));
            Assert(writes == 0);
            Exact(original);
            Assert(Directory.GetFiles(db, ".uddl-*.tmp").Length == 0);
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
