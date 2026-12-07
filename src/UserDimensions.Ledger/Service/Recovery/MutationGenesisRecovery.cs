using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal sealed record MutationRoutedGenesis(MutationDatabaseTarget Target, Guid Correlation, byte[] Bytes);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    // Existing explicit original-genesis recovery, under the acquired service
    // owner. This never creates a genesis, trust binding, request or signature.
    internal MutationRoutedGenesis RecoverGenesis(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        bool changing = false;
        try
        {
            RequireCall(call, MutationCallOperation.RecoverGenesis, correlation);
            var captured = MutationRetainedHistoryInspection.ReadForGenesisRecovery(
                ledger.Root, ledger.Manifest, CancellationToken.None);
            // The prospective set must already be the exact independently
            // committed history. Missing state, pending heads or other missing
            // originals cannot be repaired by restoring just this genesis.
            history.Verify(captured.Snapshot);
            history.VerifySharedCandidates(captured.Snapshot, ledger.Limits);
            var original = captured.Snapshot.Blocks.Single(b => b.Block.IsGenesis).Block;
            changing = true;
            ChangingSharedHistory(); // invalidate cached observations before any namespace effect
            ledger.CompleteManagedGenesisRecovery(captured.GenesisSource!, original.Raw);
            var completed = MutationRetainedHistoryInspection.Read(ledger.Root, ledger.Manifest,
                CancellationToken.None, _ => throw new LedgerException("RECOVERY_REQUIRED", 4,
                    "Unfinished unrelated signed originals require their own recovery."));
            history.Verify(completed.Snapshot);
            history.VerifySharedCandidates(completed.Snapshot, ledger.Limits);
            historyUncertain = false;
            return new(databaseTarget, correlation, original.Raw.ToArray());
        }
        catch { if (changing) historyUncertain = true; throw; }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    // Only the service owner can call this after exact committed-history
    // verification. Never reclassifies other history or replaces a trust pin.
    [SupportedOSPlatform("windows")]
    internal void CompleteManagedGenesisRecovery(string source, byte[] raw)
    {
        RequireLocalOwnership();
        Errors.Require(managedServiceOwner, "SERVICE_OPERATION_REQUIRED", 4,
            "Registered genesis namespace completion requires the service-owned ledger handle.");
        var binding = Bound();
        var original = BlockCodec.Parse(raw, Limits);
        Errors.Require(raw.Length == 227 && original.IsGenesis &&
            original.LedgerId == binding.LedgerId && original.Hash == binding.GenesisHash,
            "GENESIS_CONFLICT", 4, "Recovery requires the exact originally pinned signed genesis.");
        var destination = BlockPath(original, false);
        var directory = Path.GetDirectoryName(destination)!;
        var name = Path.GetFileName(source);
        bool canonical = source.Equals(destination, StringComparison.OrdinalIgnoreCase);
        bool confirmation = source.Equals(Path.Combine(directory, ".confirm-" + Path.GetFileName(destination)),
            StringComparison.OrdinalIgnoreCase);
        bool temporary = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
            name.EndsWith(".tmp", StringComparison.Ordinal) &&
            Guid.TryParseExact(name.AsSpan(6, 32), "N", out var allocation) && allocation != Guid.Empty &&
            name.Substring(6, 32) == allocation.ToString("N") &&
            Path.GetDirectoryName(source)!.Equals(directory, StringComparison.OrdinalIgnoreCase);
        Errors.Require(canonical || confirmation || temporary, "RECOVERY_REQUIRED", 4,
            "Original genesis is not at its exact retained or unfinished destination.");
        Paths.Safe(source); Paths.Safe(destination);
        Errors.Require(Paths.ReadBounded(source, 227).AsSpan().SequenceEqual(raw),
            "GENESIS_CONFLICT", 4, "Original genesis changed after recovery observation.");
        Errors.Require(canonical || !MutationServiceStorage.ExistsOrRefuse(destination),
            "RECOVERY_REQUIRED", 4, "Final and unfinished genesis coexist; preserve both.");
        if (temporary)
        {
            files.Confirm(source, raw);
            files.Move(source, destination);
        }
        files.ConfirmNamespace(destination, raw);
        Errors.Require(Paths.ReadBounded(destination, 227).AsSpan().SequenceEqual(raw),
            "DURABILITY_UNCERTAIN", 6, "Original genesis namespace/readback is unconfirmed.");
    }
}

