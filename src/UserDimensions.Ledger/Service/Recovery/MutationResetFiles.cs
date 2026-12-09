using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private replacement files derived ONLY from the confirmed original reset
// mapping and configuration snapshot. This is not active-instance installation.
// Missing copies can be rematerialized exactly; no key or credential is minted.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationResetFiles
{
    internal sealed record FileDigest(string Name, int Bytes, string Sha256);
    internal sealed record Observation(string State, IReadOnlyList<FileDigest> Files);
    private sealed record Existing(string Path, bool Canonical);

    private static bool Temporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
           name.EndsWith(".tmp", StringComparison.Ordinal) &&
           Guid.TryParseExact(name.AsSpan(6, 32), "N", out var id) &&
           id != Guid.Empty && name.Substring(6, 32) == id.ToString("N");

    private static Dictionary<string, Existing> Inventory(string root, IReadOnlyDictionary<string, byte[]> expected)
    {
        Paths.Safe(root);
        Errors.Require(expected.Count == 3 && expected.Keys.All(name =>
            name is "signing-key.v1.json" or "instance.config.json" or "instance.identity.json") &&
            expected.Values.All(bytes => bytes.Length is > 0 and <= 4096),
            "RESET_REPLACEMENT_INVALID", 4, "Exact bounded replacement components are required.");
        var entries = new Dictionary<string, Existing>(StringComparer.Ordinal);
        if (!MutationServiceStorage.ExistsOrRefuse(root)) return entries;
        MutationServiceStorage.ValidatePrivateRoot(root);
        bool temporaryObserved = false;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(entries.Count < 3, "RESET_REPLACEMENT_UNRESOLVED", 4,
                "Excess replacement staging artifacts must be preserved.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            var bytes = Paths.ReadBounded(path, 4096);
            bool canonical = expected.ContainsKey(name);
            if (name.StartsWith(".confirm-", StringComparison.Ordinal)) name = name[9..];
            else if (Temporary(name))
            {
                Errors.Require(!temporaryObserved, "RESET_REPLACEMENT_UNRESOLVED", 4,
                    "Multiple replacement temporaries must be preserved.");
                temporaryObserved = true;
                var matches = expected.Where(pair => pair.Value.AsSpan().SequenceEqual(bytes)).ToArray();
                Errors.Require(matches.Length == 1, "RESET_REPLACEMENT_UNRESOLVED", 4,
                    "Replacement temporary does not identify one exact original component.");
                name = matches[0].Key;
            }
            Errors.Require(expected.TryGetValue(name, out var original) &&
                bytes.AsSpan().SequenceEqual(original) && entries.TryAdd(name, new(path, canonical)),
                "RESET_REPLACEMENT_UNRESOLVED", 4,
                "Unknown, conflicting or duplicate replacement staging bytes must be preserved.");
        }
        return entries;
    }

    internal static Observation Inspect(string root, IReadOnlyDictionary<string, byte[]> expected)
    {
        var entries = Inventory(root, expected);
        var fingerprints = expected.Where(pair => entries.ContainsKey(pair.Key))
            .Select(pair => new FileDigest(pair.Key, pair.Value.Length, Binary.Hex(SHA256.HashData(pair.Value))))
            .ToArray();
        return new(entries.Count == expected.Count && entries.Values.All(entry => entry.Canonical)
            ? "EXACT_REPLACEMENT_FILES_OBSERVED" : "REPLACEMENT_FILES_INCOMPLETE",
            Array.AsReadOnly(fingerprints));
    }

    internal static Observation Materialize(string root, IReadOnlyDictionary<string, byte[]> expected,
        DurableFiles files, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        // Validate the WHOLE retained inventory before any write. The offline
        // owner excludes cooperating writers through this entire operation.
        var entries = Inventory(root, expected);
        files.Directory(root);
        foreach (var pair in expected)
        {
            stop.ThrowIfCancellationRequested();
            var final = Path.Combine(root, pair.Key);
            if (!entries.TryGetValue(pair.Key, out var entry))
                files.Publish(final, pair.Value); // only exact already retained source bytes
            else if (!entry.Canonical && Temporary(Path.GetFileName(entry.Path)))
            {
                files.Confirm(entry.Path, pair.Value);
                files.Move(entry.Path, final);
            }
            // This also completes an interrupted .confirm- component. File flush,
            // namespace confirmation and exact readback precede the phase result.
            files.ConfirmNamespace(final, pair.Value);
        }
        stop.ThrowIfCancellationRequested();
        var observed = Inspect(root, expected);
        Errors.Require(observed.State == "EXACT_REPLACEMENT_FILES_OBSERVED",
            "RESET_REPLACEMENT_UNRESOLVED", 4, "Replacement component readback remains incomplete.");
        return observed with { State = "EXACT_REPLACEMENT_FILES_PERSISTED" };
    }
}
