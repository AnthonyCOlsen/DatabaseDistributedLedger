namespace UserDimensions.Ledger;

public sealed partial class LedgerInstance
{
    // Service-private recovery for an authenticated incoming-history candidate,
    // never a fresh signature or a SQL request's P/A transition. Historical
    // authority is required; the local database need not itself be a master.
    internal BlockDisposition CompleteMutationImport(byte[] raw,
        Action<AuthorizationSnapshot, SignedBlock> beforePersistence)
    {
        var binding = Bound();
        var candidate = BlockCodec.Parse(raw.ToArray(), Limits);
        Errors.Require(!candidate.IsGenesis && candidate.LedgerId == binding.LedgerId,
            "LEDGER_IDENTITY_MISMATCH", 4, "Import recovery requires an original non-genesis block in this ledger.");
        var inventory = Inventory(allowMutationConfirmation: true);
        var originals = inventory.Where(x => x.Block.Id == candidate.Id).ToArray();
        Errors.Require(originals.Length <= 1 && originals.All(x => x.Block.Hash == candidate.Hash &&
            x.Block.Raw.AsSpan().SequenceEqual(candidate.Raw)), "BLOCK_GUID_CONFLICT", 4,
            "Import recovery conflicts with retained original bytes.");
        foreach (var item in inventory)
            Errors.Require(item.Path.Equals(BlockPath(item.Block, false), StringComparison.OrdinalIgnoreCase) ||
                item.Path.Equals(BlockPath(item.Block, true), StringComparison.OrdinalIgnoreCase) ||
                item.Block.Id == candidate.Id, "RECOVERY_REQUIRED", 4,
                "Another original has an interrupted namespace confirmation.");

        var known = KnownMutationHistory(inventory);
        Errors.Require(!known.Any(b => b.Id == candidate.Id && (b.Hash != candidate.Hash ||
            !b.Raw.AsSpan().SequenceEqual(candidate.Raw))), "BLOCK_GUID_CONFLICT", 4,
            "Shared history contains a conflicting original.");
        var prospective = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block).Append(candidate), binding);
        RequireIncomingAuthority(prospective.Blocks.Single(x => x.Block.Hash == candidate.Hash));
        RequireIncomingAuthority(AuthorizationReplay.Evaluate(known.Append(candidate), binding)
            .Blocks.Single(x => x.Block.Hash == candidate.Hash));

        var temporary = FindCompleteMutationTemporary(candidate, inventory);
        Errors.Require(originals.Length == 0 || temporary is null, "RECOVERY_REQUIRED", 4,
            "Final and temporary originals coexist; preserve both for diagnosis.");

        // Correlated history/checkpoint evidence is staged before every effect.
        beforePersistence(prospective, candidate);
        if (originals.Length == 0)
        {
            var destination = BlockPath(candidate, false);
            if (temporary is null) files.Publish(destination, candidate.Raw);
            else { files.Confirm(temporary, candidate.Raw); files.Move(temporary, destination); }
            inventory.Add((candidate, destination));
        }
        var classified = Reclassify(inventory);
        var active = BlockPath(candidate, false);
        files.ConfirmNamespace(active, candidate.Raw);
        Errors.Require(Paths.ReadBounded(active, candidate.Raw.Length).AsSpan().SequenceEqual(candidate.Raw),
            "DURABILITY_UNCERTAIN", 6, "Recovered import failed exact namespace/readback confirmation.");
        return classified.Blocks.Single(x => x.Block.Hash == candidate.Hash);
    }
}
