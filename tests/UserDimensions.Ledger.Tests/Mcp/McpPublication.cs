#if UDDL_WIN_REGISTERED_WAL
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class McpFunctional
{
    private readonly record struct IntentDigest(Guid Request, string Manifest, string Payload);

    private static IntentDigest Observe(MutationDatabaseTarget target, Guid request, out FrozenIntent intent)
    {
        string intents = Path.Combine(MutationInstalledClient.SpoolRoot(target), "intents");
        string slot = Path.Combine(intents, request.ToString("N"));
        MutationServiceStorage.ValidatePrivateRoot(slot);
        byte[] manifest = Paths.ReadBounded(Path.Combine(slot, "manifest"), FrozenIntent.MaxManifestBytes);
        byte[] payload = Paths.ReadBounded(Path.Combine(slot, "payload"), FrozenIntent.MaxTotal);
        intent = FrozenIntent.Restore(manifest, payload, new(target.InstanceId, target.Signer,
            new(target.LedgerId, target.GenesisHash)));
        Require(intent.Request == request &&
            new FrozenIntentStore(intents, new()).Observe(intent) == FrozenReadiness.ObservedExact, "frozen intent");
        return new(request, Convert.ToHexString(SHA256.HashData(manifest)), Convert.ToHexString(SHA256.HashData(payload)));
    }

    private static IEnumerable<JsonElement> Records(string directory)
    {
        foreach (string file in Directory.EnumerateFiles(directory, "*.jsonl"))
        {
            Paths.Safe(file);
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] snapshot = new byte[checked((int)stream.Length)];
            stream.ReadExactly(snapshot);
            int from = 0;
            for (int i = 0; i < snapshot.Length; i++)
            {
                if (snapshot[i] != '\n') continue;
                using var doc = JsonDocument.Parse(snapshot.AsMemory(from, i - from));
                yield return doc.RootElement.Clone();
                from = i + 1;
            }
            Require(from == snapshot.Length, "complete log record");
        }
    }

    private static IntentDigest Publication(EventDiagnosticContext log, MutationDatabaseTarget target,
        Dictionary<Guid, SignedBlock> prior, Dictionary<Guid, SignedBlock> cut)
    {
        static string? S(JsonElement r, string name) => r.GetProperty(name).GetString();
        static Guid G(JsonElement r, string name) => r.GetProperty(name).GetGuid();
        static string? Kind(JsonElement r) => S(r, "event");
        static JsonElement Details(JsonElement r) => r.GetProperty("details");

        log.Check();
        var ids = cut.Keys.Except(prior.Keys).ToHashSet();
        Require(Prefix(prior, cut) && ids.Count > 0, "signed append");
        var records = Records(log.Root).Where(r => Kind(r) is "PUBLICATION_DURABLE" or "PUBLICATION_ACK_SENT").ToArray();
        Guid request = records.Where(r => Kind(r) == "PUBLICATION_DURABLE" && ids.Contains(G(Details(r), "event_guid")))
            .Select(r => G(r, "request_id")).Distinct().Single();
        var digest = Observe(target, request, out var intent);
        Require(request != Guid.Empty && intent.Count == ids.Count, "request coverage");
        var manifest = new Dictionary<int, Guid>();
        for (int i = 0; i < intent.Count; i++)
        {
            var frozen = intent.EventAt(i);
            var block = cut[frozen.BlockId];
            Require(ids.Contains(block.Id) && frozen.Body.SequenceEqual(block.EventBytes), "signed event bytes");
            manifest.Add(i + 1, block.Id);
        }
        Require(ids.SetEquals(manifest.Values), "manifest ordinals");
        string total = ids.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        bool Matches(JsonElement r) => G(r, "database_id") == target.InstanceId &&
            G(r, "location_id") == log.Correlation.LocationId && G(r, "record_id") != Guid.Empty;
        var remote = records.Where(r => G(r, "request_id") == request).ToArray();
        Require(remote.All(r => Matches(r) && S(r, "sink") == "SERVICE" && S(r, "component") == "LEDGER_SERVICE" &&
            G(r, "writer_id") == log.Writer.WriterId), "service correlation");
        var durable = remote.Where(r => Kind(r) == "PUBLICATION_DURABLE").Select(Details).ToArray();
        Require(durable.All(d => S(d, "required_count") == total && S(d, "ack_id") == null &&
            d.GetProperty("coverage_first").ValueKind == JsonValueKind.Null &&
            d.GetProperty("coverage_last").ValueKind == JsonValueKind.Null &&
            manifest[d.GetProperty("ordinal").GetInt32()] == G(d, "event_guid")) &&
            ids.SetEquals(durable.Select(d => G(d, "event_guid"))), "durable signed coverage");

        var forkLog = Records(Path.Combine(target.InstanceRoot, "eventlog")).Where(r => Kind(r) is
            "COMMIT_STARTED" or "MUTATION_FROZEN" or "PUBLICATION_ACK_RECEIVED" or
            "COMMIT_FINISHED" or "COMMIT_RETURN_OVERRIDDEN").ToArray();
        var freeze = forkLog.Single(r => Kind(r) == "MUTATION_FROZEN" && G(r, "request_id") == request);
        Guid attempt = G(freeze, "attempt_id"), writer = G(freeze, "writer_id"), connection = G(freeze, "connection_id");
        Require(attempt != Guid.Empty && writer != Guid.Empty && writer != log.Writer.WriterId &&
            connection != Guid.Empty && S(Details(freeze), "required_count") == total, "fork identity");
        var local = forkLog.Where(r => S(r, "attempt_id") == attempt.ToString("D"))
            .OrderBy(r => long.Parse(r.GetProperty("sequence").ToString(), System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        Require(local.Length >= 4 && local.All(r => Matches(r) && G(r, "writer_id") == writer &&
            G(r, "connection_id") == connection && S(r, "component") == "SQLITE_FORK" && S(r, "sink") == "DATABASE") &&
            local.Skip(1).All(r => G(r, "request_id") == request) && Kind(local[0]) == "COMMIT_STARTED" &&
            S(Details(local[0]), "boundary") == "EXPLICIT_COMMIT" && Kind(local[1]) == "MUTATION_FROZEN" &&
            Kind(local[^1]) == "COMMIT_FINISHED" && local[2..^1].All(r => Kind(r) == "PUBLICATION_ACK_RECEIVED"),
            "native attempt order");
        var end = Details(local[^1]);
        Require(S(end, "boundary") == "EXPLICIT_COMMIT" && S(end, "result") == "SUCCESS" &&
            S(end, "terminal_reason") == "COMPLETED" && S(end, "publication_state") == "COMPLETE" &&
            S(end, "durable_count") == total && S(end, "required_count") == total && S(end, "acknowledged_count") == total &&
            end.GetProperty("native_primary").GetInt32() is 0 or 101 &&
            end.GetProperty("native_primary").GetInt32() == end.GetProperty("native_extended").GetInt32(), "native COMMIT");

        Dictionary<Guid, HashSet<(int, int)>> Ranges(IEnumerable<JsonElement> entries)
        {
            var ranges = new Dictionary<Guid, HashSet<(int, int)>>();
            foreach (var d in entries.Select(Details))
            {
                int lo = d.GetProperty("coverage_first").GetInt32(), hi = d.GetProperty("coverage_last").GetInt32();
                Guid ack = G(d, "ack_id");
                Require(ack != Guid.Empty && S(d, "required_count") == total && 1 <= lo && lo <= hi && hi <= ids.Count,
                    "ACK bounds");
                Require(lo == hi ? d.GetProperty("ordinal").GetInt32() == lo && G(d, "event_guid") == manifest[lo]
                    : d.GetProperty("ordinal").ValueKind == JsonValueKind.Null && S(d, "event_guid") == null, "ACK event");
                if (!ranges.TryGetValue(ack, out var set)) ranges.Add(ack, set = []);
                Require(set.All(x => x == (lo, hi) || x.Item2 + 1 < lo || hi + 1 < x.Item1), "ACK range overlap");
                set.Add((lo, hi));
            }
            return ranges;
        }
        var sent = Ranges(remote.Where(r => Kind(r) == "PUBLICATION_ACK_SENT" && S(r, "attempt_id") == attempt.ToString("D")));
        var received = Ranges(local[2..^1]);
        Require(received.All(pair => sent[pair.Key].SetEquals(pair.Value)) &&
            received.Values.SelectMany(set => set).SelectMany(x => Enumerable.Range(x.Item1, x.Item2 - x.Item1 + 1))
                .ToHashSet().SetEquals(manifest.Keys), "matching ACK coverage");
        Guid last = G(Details(local[^2]), "ack_id");
        Require(G(end, "last_ack_id") == last, "last ACK");
        var first = end.GetProperty("last_ack_coverage_first");
        var final = end.GetProperty("last_ack_coverage_last");
        Require(received[last].Count == 1 ? received[last].Single() == (first.GetInt32(), final.GetInt32()) :
            first.ValueKind == JsonValueKind.Null && final.ValueKind == JsonValueKind.Null, "terminal ACK range");
        log.Check();
        return digest;
    }
}
#endif
