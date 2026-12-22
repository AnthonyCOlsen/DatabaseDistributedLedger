using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Installation runs only under the offline machine/location/reset owner and a
// durable pending activation witness. It cannot itself publish an active route.
// Every retry uses the same retained bytes; unknown artifacts are preserved.
[SupportedOSPlatform("windows")]
internal static class MutationResetInstallation
{
    private static bool Temporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.AsSpan(6, 32), "N", out var id) &&
           id != Guid.Empty && name.Substring(6, 32) == id.ToString("N");

    private static void PrivateDirectory(string root, DurableFiles files)
    {
        if (MutationServiceStorage.ExistsOrRefuse(root))
        {
            // A crash after directory creation but before ACL finalization can
            // leave inherited protection from the trusted parent. Establish
            // existing owner/restrictive access FIRST, then finish the same
            // private-root setup; never repair an untrusted root's permissions.
            MutationServiceStorage.ValidatePrivateRoot(root);
        }
        MutationServiceStorage.CreatePrivateRoot(root, files);
        MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
    }

    // Validate the COMPLETE finite directory before writing any of its files.
    // A torn/unrecognized temporary is not silently removed or reused.
    private static void EnsurePrivateFiles(string root, IReadOnlyDictionary<string, byte[]> expected,
        string[] directories, DurableFiles files, CancellationToken stop)
    {
        MutationServiceStorage.ValidatePrivateRoot(root);
        var sources = new Dictionary<string, string>(StringComparer.Ordinal);
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(++count <= expected.Count * 2 + directories.Length,
                "RESET_INSTALLATION_UNRESOLVED", 4, "Unexpected replacement storage inventory.");
            string name = Path.GetFileName(path);
            if (directories.Contains(name, StringComparer.Ordinal))
            {
                MutationServiceStorage.ValidatePrivateRoot(path);
                continue;
            }
            MutationServiceStorage.ValidatePrivateFile(path);
            string? logical = expected.ContainsKey(name) ? name :
                name.StartsWith(".confirm-", StringComparison.Ordinal) && expected.ContainsKey(name[9..]) ? name[9..] : null;
            Errors.Require(logical is not null || Temporary(name), "RESET_INSTALLATION_UNRESOLVED", 4,
                "Unrecognized replacement storage artifact must be preserved.");
            var bytes = Paths.ReadBounded(path, expected.Values.Max(b => b.Length));
            if (logical is null)
            {
                var matches = expected.Where(p => p.Value.AsSpan().SequenceEqual(bytes)).Select(p => p.Key).ToArray();
                Errors.Require(matches.Length == 1, "RESET_INSTALLATION_UNRESOLVED", 4,
                    "Replacement temporary has no unique exact retained component.");
                logical = matches[0];
            }
            Errors.Require(expected[logical].AsSpan().SequenceEqual(bytes) && sources.TryAdd(logical, path),
                "RESET_INSTALLATION_UNRESOLVED", 4, "Conflicting or duplicate replacement component.");
        }
        foreach (var pair in expected)
        {
            stop.ThrowIfCancellationRequested();
            var destination = Path.Combine(root, pair.Key);
            if (!sources.TryGetValue(pair.Key, out var source))
            {
                if (pair.Key == MutationCredential.FileName) files.PublishPrivateCredential(destination, pair.Value);
                else files.Publish(destination, pair.Value);
            }
            else if (Path.GetFileName(source) == pair.Key || Path.GetFileName(source) == ".confirm-" + pair.Key)
                files.ConfirmNamespace(destination, pair.Value);
            else { files.Confirm(source, pair.Value); files.Move(source, destination); }
            Errors.Require(Paths.ReadBounded(destination, pair.Value.Length).AsSpan().SequenceEqual(pair.Value),
                "RESET_INSTALLATION_UNRESOLVED", 4, "Replacement component readback differs.");
        }
    }

    internal static void InitializeRecovery(MutationResetActivation.Prepared prepared, AuthorizationSnapshot accountedHistory,
        DurableFiles files, CancellationToken stop)
    {
        Errors.Require(prepared.Witness.Committed?.Version == 0 && prepared.Witness.Pending?.Version == 1,
            "RESET_INSTALLATION_UNRESOLVED", 4, "Recovery installation requires a pending exact activation.");
        var registration = prepared.Registration;
        var c = prepared.Components;
        stop.ThrowIfCancellationRequested();
        PrivateDirectory(registration.ServiceRoot, files);
        PrivateDirectory(registration.CheckpointRoot, files);
        string[] children = ["requests", "registrations", "history"];
        EnsurePrivateFiles(registration.ServiceRoot, new Dictionary<string, byte[]> {
            [MutationCredential.FileName] = c["journal-credential"]
        }, children, files, stop);
        EnsurePrivateFiles(registration.CheckpointRoot, new Dictionary<string, byte[]> {
            ["identity"] = c["checkpoint-identity"]
        }, children, files, stop);
        foreach (var name in children)
        {
            files.Directory(Path.Combine(registration.ServiceRoot, name));
            files.Directory(Path.Combine(registration.CheckpointRoot, name));
        }
        // No normal owner could legitimately have admitted requests into this
        // still-unactivated generation. Preserve and refuse any such contents.
        foreach (var parent in new[] { registration.ServiceRoot, registration.CheckpointRoot })
            foreach (var name in new[] { "requests", "registrations" })
            {
                var child = Path.Combine(parent, name);
                MutationServiceStorage.ValidatePrivateRoot(child);
                Errors.Require(!Directory.EnumerateFileSystemEntries(child).Any(),
                    "RESET_INSTALLATION_UNRESOLVED", 4, "Unactivated generation contains unexplained request/registration state.");
            }
        var historyRoot = Path.Combine(registration.ServiceRoot, "history");
        files.Directory(Path.Combine(historyRoot, "candidates"));
        Errors.Require(!Directory.EnumerateFileSystemEntries(Path.Combine(historyRoot, "candidates")).Any(),
            "RESET_INSTALLATION_UNRESOLVED", 4, "Unactivated generation contains a signed candidate.");
        using var credential = MutationCredential.Open(registration.ServiceRoot, prepared.Replacement);
        using var checkpoints = new MutationCheckpoints(registration.CheckpointRoot, prepared.Replacement, credential.Key, files);
        var initial = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(c["history-state"])));
        var view = checkpoints.Read(MutationCheckpointKind.History, prepared.Replacement.InstanceId);
        Errors.Require(checkpoints.Identities(MutationCheckpointKind.History).All(id => id == prepared.Replacement.InstanceId),
            "RESET_INSTALLATION_UNRESOLVED", 4, "Replacement history contains another identity.");
        if (view.Committed is null)
        {
            Errors.Require(view.Pending is null || view.Pending == initial,
                "RESET_INSTALLATION_UNRESOLVED", 4, "Replacement initial history differs.");
            checkpoints.Stage(MutationCheckpointKind.History, prepared.Replacement.InstanceId, initial);
            EnsurePrivateFiles(historyRoot, new Dictionary<string, byte[]> { ["state"] = c["history-state"] },
                ["candidates"], files, stop);
            checkpoints.Commit(MutationCheckpointKind.History, prepared.Replacement.InstanceId, initial);
        }
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.History, prepared.Replacement.InstanceId) == initial,
            "RESET_INSTALLATION_UNRESOLVED", 4, "Replacement history lost its original activation binding.");
        // Later authenticated history may have arrived before a retry. Preserve
        // the old cut and reconcile only a verified superset; never reset its head.
        using var history = new MutationHistory(historyRoot, prepared.Replacement, credential.Key, files, checkpoints);
        history.Reconcile(accountedHistory);
        history.Verify(accountedHistory);
    }

    // Only explicitly replaceable active identity/configuration files. Signed
    // history, official SQLite storage and old recovery records are never touched.
    internal static void InstallActiveFiles(MutationDatabaseRegistration original,
        MutationResetActivation.Prepared prepared, byte[] originalConfiguration,
        DurableFiles files, CancellationToken stop)
    {
        Errors.Require(prepared.Witness.Committed?.Version == 0 && prepared.Witness.Pending?.Version == 1,
            "RESET_INSTALLATION_UNRESOLVED", 4, "Active-file installation requires a pending exact activation.");
        var expected = new Dictionary<string, byte[]>(StringComparer.Ordinal) {
            ["signing-key.v1.json"] = prepared.Components["signing-key"],
            ["instance.config.json"] = prepared.Components["configuration"],
            ["instance.identity.json"] = prepared.Components["manifest"],
            ["mutation-service." + MutationCallBinding.TargetDigest(prepared.Registration.Target) + ".binding.v2.json"]
                = prepared.Components["service-binding"]
        };
        var root = original.Target.InstanceRoot;
        Paths.Safe(root);
        var temporaries = new Dictionary<string, string>(StringComparer.Ordinal);
        int count = 0;
        // Other support files are retained. Every temporary is accounted before
        // any replacement so a prior incomplete unrelated write cannot disappear.
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(++count <= 256, "RESOURCE_LIMIT", 5, "Instance support inventory exceeds its activation bound.");
            var name = Path.GetFileName(path);
            if (!name.StartsWith(".uddl-", StringComparison.Ordinal)) continue;
            Errors.Require(Temporary(name), "RESET_INSTALLATION_UNRESOLVED", 4, "Unknown instance temporary.");
            var bytes = Paths.ReadBounded(path, 8192);
            var matches = expected.Where(p => p.Value.AsSpan().SequenceEqual(bytes)).Select(p => p.Key).ToArray();
            Errors.Require(matches.Length == 1 && temporaries.TryAdd(matches[0], path),
                "RESET_INSTALLATION_UNRESOLVED", 4, "Instance temporary differs from exact activation components.");
        }
        var sources = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var pair in expected)
        {
            var path = MutationServiceStorage.ConfirmationSourceOrRefuse(Path.Combine(root, pair.Key));
            if (!MutationServiceStorage.ExistsOrRefuse(path)) { sources.Add(pair.Key, null); continue; }
            var bytes = Paths.ReadBounded(path, 8192);
            if (!bytes.AsSpan().SequenceEqual(pair.Value))
            {
                bool old = pair.Key switch {
                    "instance.identity.json" => InstanceManifest.Decode(bytes) ==
                        new InstanceManifest(original.Target.InstanceId, original.Target.Signer,
                            new(original.Target.LedgerId, original.Target.GenesisHash)),
                    "instance.config.json" => originalConfiguration.Length != 0 && bytes.AsSpan().SequenceEqual(originalConfiguration),
                    "signing-key.v1.json" => OriginalKey(bytes, original.Target),
                    _ => false
                };
                Errors.Require(old, "RESET_INSTALLATION_UNRESOLVED", 4, "Active component belongs to neither original nor retained replacement.");
            }
            sources.Add(pair.Key, path);
        }
        // Check duplicate final/temporary combinations for ALL components before
        // the first active replacement, rather than discovering a later conflict
        // only after changing an earlier file.
        foreach (var pair in expected)
            if (sources[pair.Key] is { } present &&
                Paths.ReadBounded(present, 8192).AsSpan().SequenceEqual(pair.Value))
                Errors.Require(!temporaries.ContainsKey(pair.Key), "RESET_INSTALLATION_UNRESOLVED", 4,
                    "Duplicate replacement temporary must be preserved.");
        foreach (var pair in expected)
        {
            stop.ThrowIfCancellationRequested();
            var final = Path.Combine(root, pair.Key);
            var source = sources[pair.Key];
            if (source is not null && Paths.ReadBounded(source, 8192).AsSpan().SequenceEqual(pair.Value))
            {
                Errors.Require(!temporaries.ContainsKey(pair.Key), "RESET_INSTALLATION_UNRESOLVED", 4,
                    "Duplicate replacement temporary must be preserved.");
                files.ConfirmNamespace(final, pair.Value);
                continue;
            }
            if (source is not null && source != final)
            {
                // Restore only the observed original confirmation name before
                // its authorized replacement; preserve its bytes across this cut.
                var originalBytes = Paths.ReadBounded(source, 8192);
                files.ConfirmNamespace(final, originalBytes);
            }
            if (temporaries.TryGetValue(pair.Key, out var temporary))
            {
                files.Confirm(temporary, pair.Value);
                files.Move(temporary, final, replace: source is not null);
            }
            else files.Publish(final, pair.Value, replace: source is not null);
            Errors.Require(Paths.ReadBounded(final, pair.Value.Length).AsSpan().SequenceEqual(pair.Value),
                "RESET_INSTALLATION_UNRESOLVED", 4, "Active replacement readback differs.");
        }
    }

    private static bool OriginalKey(byte[] bytes, MutationDatabaseTarget original)
    {
        using var key = SigningIdentity.Decode(bytes);
        return key.InstanceId == original.InstanceId && Binary.Hex(key.PublicKey) == original.Signer;
    }
}

