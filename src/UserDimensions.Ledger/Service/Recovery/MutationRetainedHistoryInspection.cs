namespace UserDimensions.Ledger;

// Strict, bounded, read-only inspection of canonical retained originals. This
// accounts known temporary bytes only through the original custody callback.
// Unknown artifacts block; ordinary inspection never includes temporaries in replay.
// The explicit genesis-recovery view may include only the pinned original genesis
// prospectively; its caller must verify the independent committed history before effects.
internal static class MutationRetainedHistoryInspection
{
    private const int MaxBlocks = 32768;
    private const int MaxEntries = MaxBlocks * 4 + 1;

    internal sealed record Observation(AuthorizationSnapshot Snapshot, int TemporaryOriginals, string? GenesisSource = null);

    internal static Observation Read(string root, InstanceManifest original, CancellationToken stop,
        Action<SignedBlock> inspectTemporary)
        => ReadCore(root, original, stop, inspectTemporary, false);

    // The offline owner establishes these original limits from current original
    // configuration or its confirmed reset snapshot. Do not reread replacement
    // configuration while accounting the original identity's retained history.
    internal static Observation ReadOwnedOriginal(string root, InstanceManifest original,
        ResourceLimits originalLimits, CancellationToken stop, Action<SignedBlock> inspectTemporary)
        => ReadCore(root, original, stop, inspectTemporary, false, originalLimits);

    internal static Observation ReadForGenesisRecovery(string root, InstanceManifest original, CancellationToken stop)
        => ReadCore(root, original, stop, _ => throw new LedgerException("RECOVERY_REQUIRED", 4,
            "Other unfinished originals require their original request/import recovery."), true);

    private static Observation ReadCore(string root, InstanceManifest original, CancellationToken stop,
        Action<SignedBlock> inspectTemporary, bool prospectiveGenesis, ResourceLimits? originalLimits = null)
    {
        Errors.Require(original.Binding is not null, "IDENTITY_MISMATCH", 4,
            "Recovery inspection requires the original full genesis binding.");
        var limits = originalLimits ?? LedgerInstance.ReadRecoveryLimits(root, original.InstanceId);
        LedgerInstance.ValidateLimits(limits);
        var directory = Path.Combine(root, "BLK");
        Paths.Safe(directory);
        Errors.Require(Directory.Exists(directory), "LEDGER_HISTORY_INCOMPLETE", 4,
            "Original pinned signed history is missing.");
        ArgumentNullException.ThrowIfNull(inspectTemporary);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        int temporaries = 0;
        string? genesisSource = null;
        var identities = new HashSet<Guid>();
        var blocks = new List<SignedBlock>();
        var hashes = new HashSet<string>(StringComparer.Ordinal);
        int entries = 0;
        long resident = 0;
        Visit(directory, 0);
        Errors.Require(blocks.Any(b => b.IsGenesis && b.Hash == original.Binding!.GenesisHash &&
            b.LedgerId == original.Binding.LedgerId), "LEDGER_HISTORY_INCOMPLETE", 4,
            "The exact original signed genesis is missing.");
        stop.ThrowIfCancellationRequested();
        CheckBudget();
        var snapshot = AuthorizationReplay.Evaluate(blocks, original.Binding);
        CheckBudget();
        return new(snapshot, temporaries, genesisSource);

        void CheckBudget()
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Retained artifact inspection exceeded its time bound.");
        }

        void Visit(string current, int depth)
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(current))
            {
                CheckBudget();
                Errors.Require(++entries <= MaxEntries, "RESOURCE_LIMIT", 5,
                    "Retained-history inspection exceeds its entry bound.");
                Paths.Safe(path);
                if (Directory.Exists(path))
                {
                    Errors.Require(depth < 3, "RECOVERY_REQUIRED", 4,
                        "Unexpected retained-history directory depth; preserve artifacts.");
                    Visit(path, depth + 1);
                    continue;
                }
                var name = Path.GetFileName(path);
                bool temporary = name.StartsWith(".uddl-", StringComparison.Ordinal);
                bool confirmation = name.StartsWith(".confirm-", StringComparison.Ordinal);
                bool unfinished = temporary || confirmation;
                if (temporary)
                    Errors.Require(name.Length == 42 && name.EndsWith(".tmp", StringComparison.Ordinal) &&
                        Guid.TryParseExact(name.AsSpan(6, 32), "N", out var allocation) &&
                        allocation != Guid.Empty && allocation.ToString("N") == name.Substring(6, 32),
                        "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4, "Unrecognized original temporary name.");
                bool archive = path.EndsWith(".XBLK", StringComparison.Ordinal);
                Errors.Require(temporary || archive || path.EndsWith(".BLK", StringComparison.Ordinal),
                    "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
                    "Unexplained retained-history artifact; preserve it for recovery accounting.");
                Errors.Require(blocks.Count < MaxBlocks, "RESOURCE_LIMIT", 5,
                    "Retained-history inspection exceeds its block bound.");
                var length = new FileInfo(path).Length;
                limits.CheckRaw(length);
                Errors.Require(resident + length * 8 <= limits.MaxInflightImportBytes,
                    "RESOURCE_LIMIT", 5, "Retained-history inspection exceeds configured memory.");
                var block = BlockCodec.Parse(Paths.ReadBounded(path,
                    Math.Min(limits.MaxRawBlockBytes, limits.MaxInflightImportBytes / 4)), limits);
                Errors.Require(block.LedgerId == original.Binding!.LedgerId, "LEDGER_IDENTITY_MISMATCH", 4,
                    "Retained artifact belongs to another ledger; preserve it for accounting.");
                CheckBudget();
                Errors.Require(resident + length * 8 + block.EventBytes.LongLength * 4 <=
                    limits.MaxInflightImportBytes, "RESOURCE_LIMIT", 5,
                    "Decoded original artifact exceeds the inspection memory bound.");
                Errors.Require(identities.Add(block.Id), "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
                    "Multiple final/archive/temporary artifacts claim the same GUID; preserve all.");
                var expected = LedgerInstance.RetainedBlockPath(root, block, archive);
                if (unfinished)
                {
                    Errors.Require(++temporaries <= 128, "RESOURCE_LIMIT", 5,
                        "Original temporary inventory exceeds its bound.");
                    var expectedTemporary = confirmation ?
                        Path.Combine(Path.GetDirectoryName(expected)!, ".confirm-" + Path.GetFileName(expected)) :
                        Path.Combine(Path.GetDirectoryName(expected)!, name);
                    Errors.Require(string.Equals(path, expectedTemporary, OperatingSystem.IsWindows() ?
                        StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal),
                        "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
                        "Original temporary is outside its exact canonical destination directory.");
                    if (!(prospectiveGenesis && block.IsGenesis))
                    {
                        inspectTemporary(block);
                        CheckBudget();
                        // Signature/custody is not durable publication.
                        continue;
                    }
                    Errors.Require(!archive && block.Hash == original.Binding.GenesisHash,
                        "GENESIS_CONFLICT", 4, "Unfinished genesis differs from the full original pin.");
                    // Included ONLY in a prospective restore comparison, never
                    // exposed as a retained publication or generic replay grant.
                }
                Errors.Require(unfinished || string.Equals(path, expected, OperatingSystem.IsWindows() ?
                    StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal),
                    "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
                    "Retained artifact is not an exact canonical original; no temporary is promoted.");
                Errors.Require(hashes.Add(block.Hash), "SIGNED_ARTIFACT_ACCOUNTING_REQUIRED", 4,
                    "Duplicate retained originals require explicit accounting.");
                resident += length * 8 + block.EventBytes.LongLength * 4;
                Errors.Require(resident <= limits.MaxInflightImportBytes, "RESOURCE_LIMIT", 5,
                    "Decoded retained history exceeds configured memory.");
                if (prospectiveGenesis && block.IsGenesis)
                {
                    Errors.Require(!archive && block.Hash == original.Binding.GenesisHash,
                        "GENESIS_CONFLICT", 4, "Recovery cannot restore an archived or conflicting genesis.");
                    genesisSource = path;
                }
                blocks.Add(block);
            }
        }
    }
}
