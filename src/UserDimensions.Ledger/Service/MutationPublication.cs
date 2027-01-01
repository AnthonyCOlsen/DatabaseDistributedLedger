namespace UserDimensions.Ledger;

public sealed partial class LedgerInstance
{
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    internal ReplayTestHold? CustodyObserver { get; set; }
#endif
    private Func<SignedBlock, bool>? mutationConfirmationEvidence;
    private Func<IReadOnlyList<SignedBlock>, IReadOnlyList<SignedBlock>>? mutationKnownHistory;

    internal void BindMutationSharedHistory(Func<IReadOnlyList<SignedBlock>, IReadOnlyList<SignedBlock>> known)
    {
        ArgumentNullException.ThrowIfNull(known);
        if (mutationKnownHistory is not null) throw new InvalidOperationException("Shared history is already bound.");
        mutationKnownHistory = known;
    }

    private IReadOnlyList<SignedBlock> KnownMutationHistory(List<(SignedBlock Block, string Path)> local)
    {
        var blocks = local.Select(x => x.Block).ToArray();
        return mutationKnownHistory?.Invoke(blocks) ?? blocks;
    }

    // Installed once by the exclusive managed owner after its journal and history
    // verifier exist. It is not a public authorization or projector capability.
    internal void BindMutationConfirmationEvidence(Func<SignedBlock, bool> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        if (mutationConfirmationEvidence is not null)
            throw new InvalidOperationException("Mutation recovery verifier is already bound.");
        mutationConfirmationEvidence = verify;
    }
    // The mutation service exclusively owns this instance on its ledger thread.
    // In particular no import/reclassification may interleave this decision and
    // publication. These methods grant no public projector or signing capability.
    // Shared absence/authority cannot be inferred while an unexplained physical
    // publication artifact remains. The owning request may still complete its
    // exact original through the separate recovery path; nothing is deleted.
    internal void RequireSettledMutationArtifacts()
    {
        int count = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var pending = new Stack<string>();
        pending.Push(Path.Combine(Root, "BLK"));
        while (pending.TryPop(out var directory))
        {
            Paths.Safe(directory);
            foreach (var path in Directory.EnumerateFileSystemEntries(directory))
            {
                Errors.Require(++count <= 65536 && watch.Elapsed.TotalSeconds <= Limits.PerBlockTimeoutSeconds,
                    "RESOURCE_LIMIT", 5, "Shared publication-artifact observation exceeds its count/time bound.");
                Paths.Safe(path);
                if (Directory.Exists(path)) { pending.Push(path); continue; }
                Errors.Require(path.EndsWith(".BLK", StringComparison.Ordinal) || path.EndsWith(".XBLK", StringComparison.Ordinal),
                    "SHARED_PUBLICATION_UNRESOLVED", 4,
                    "Temporary or unexplained ledger storage prevents shared absence/authority inference.");
            }
        }
    }

    // Complete physical accounting before an existing signed artifact receives
    // any namespace effect. The service owns the original identity/history while
    // this bounded read runs; the inventory was already authenticated. A second
    // scan cannot silently skip unknown files or unrelated signed temporaries.
    // This is not an absence/durability proof outside that owned operation.
    private string? FindCompleteMutationTemporary(SignedBlock candidate,
        List<(SignedBlock Block, string Path)> inventory)
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var remaining = inventory.Select(x => x.Path).ToHashSet(comparer);
        Errors.Require(remaining.Count == inventory.Count, "RECOVERY_REQUIRED", 4,
            "Retained original inventory contains duplicate paths.");
        var destinationDirectory = Path.GetDirectoryName(BlockPath(candidate, false))!;
        string? temporary = null;
        int count = 0;
        long bytes = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var pending = new Stack<string>();
        pending.Push(Path.Combine(Root, "BLK"));
        while (pending.TryPop(out var directory))
        {
            Paths.Safe(directory);
            foreach (var path in Directory.EnumerateFileSystemEntries(directory))
            {
                Errors.Require(++count <= 65536 && watch.Elapsed.TotalSeconds <= Limits.PerBlockTimeoutSeconds,
                    "RESOURCE_LIMIT", 5, "Original artifact recovery exceeds its count/time bound.");
                Paths.Safe(path);
                if (Directory.Exists(path)) { pending.Push(path); continue; }
                if (remaining.Remove(path)) continue;
                var name = Path.GetFileName(path);
                Errors.Require(name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                    name.EndsWith(".tmp", StringComparison.Ordinal) &&
                    Guid.TryParseExact(name.AsSpan(6, 32), "N", out var allocation) &&
                    allocation != Guid.Empty && allocation.ToString("N") == name.Substring(6, 32) &&
                    comparer.Equals(Path.GetDirectoryName(path), destinationDirectory),
                    "RECOVERY_REQUIRED", 4, "Unexplained original artifact must be preserved.");
                var contents = Paths.ReadBounded(path, Math.Min(Limits.MaxRawBlockBytes, Limits.MaxInflightImportBytes / 8));
                bytes = checked(bytes + contents.LongLength);
                Errors.Require(bytes <= Limits.MaxInflightImportBytes / 8, "RESOURCE_LIMIT", 5,
                    "Original temporary bytes exceed the recovery bound.");
                // Framing/hash/signature checks precede exact byte comparison.
                // A valid but unrelated original still leaves shared accounting
                // unresolved; no caller may ignore it to complete another event.
                var block = BlockCodec.Parse(contents, Limits);
                Errors.Require(block.LedgerId == candidate.LedgerId && block.Id == candidate.Id &&
                    block.Hash == candidate.Hash && block.Raw.AsSpan().SequenceEqual(candidate.Raw) &&
                    temporary is null, "RECOVERY_REQUIRED", 4,
                    "Temporary original evidence is unrelated, conflicting or ambiguous.");
                temporary = path;
            }
        }
        Errors.Require(remaining.Count == 0, "RECOVERY_REQUIRED", 4,
            "Retained original inventory changed during recovery.");
        Errors.Require(watch.Elapsed.TotalSeconds <= Limits.PerBlockTimeoutSeconds, "RESOURCE_LIMIT", 5,
            "Original artifact recovery exceeded its time bound.");
        return temporary;
    }

    internal void RequireMutationAuthority()
    {
        var binding = Bound();
        var snapshot = AuthorizationReplay.Evaluate(KnownMutationHistory(Inventory()), binding);
        Errors.Require(snapshot.AuthorizedKeys.Contains(PublicKey), "NOT_AUTHORIZED", 4,
            "The original local identity is not a master in the known canonical ledger history.");
    }

    internal BlockDisposition? ObserveMutationOriginal(Guid blockId, byte[] exactBody)
    {
        var binding = Bound();
        var inventory = Inventory(allowMutationConfirmation: true);
        return ObserveMutationOriginal(blockId, exactBody, binding, inventory,
            () => AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding));
    }

    // One uninterrupted, read-only receipt sequence on the exclusive owner.
    // Keep shared authority fresh per receipt. Only the owner-backed history
    // source can receive retained arrays without invalidating this local view.
    internal void VerifyPublicationOriginals(FrozenIntent intent, IReadOnlyList<MutationRecordedPublication> receipts)
        => VerifyPublicationOriginals(intent, receipts, "Authenticated publication receipt does not match its retained original.");

    internal void VerifyTerminalOriginals(FrozenIntent intent, IReadOnlyList<MutationRecordedPublication> receipts)
        => VerifyPublicationOriginals(intent, receipts, "Terminal evidence differs from its retained signed original.");

    private void VerifyPublicationOriginals(FrozenIntent intent, IReadOnlyList<MutationRecordedPublication> receipts,
        string mismatchMessage)
    {
        List<(SignedBlock Block, string Path)>? inventory = null;
        foreach (var receipt in receipts)
        {
            var frozen = intent.EventAt(receipt.Position);
            var binding = Bound();
            var current = inventory ??= Inventory(allowMutationConfirmation: true);
            var original = ObserveMutationOriginal(frozen.BlockId, frozen.Body, binding, current,
                () => AuthorizationReplay.Evaluate(KnownMutationHistory(current), binding));
            Errors.Require(receipt.Block == frozen.BlockId && original?.Block.Hash == receipt.Hash,
                "REQUEST_HISTORY_INCOMPLETE", 4, mismatchMessage);
            if (mutationKnownHistory is not null && !ownerHistorySource) inventory = null;
        }
    }

    // The exclusive ledger worker invokes this only for one read-only observation.
    // Neither the verified inventory nor its authorization view escapes this call.
    // The visitor must remain read-only; publication, import and recovery use fresh
    // observations on each side of their transitions, never this view.
    internal void ObserveMutationOriginals(FrozenIntent intent, Action<int, BlockDisposition?> observe,
        Action<Guid>? beforeLocal = null)
        => ObserveMutationOriginals(intent, observe, beforeLocal, null);

    // Stack-local to one exclusive ObserveCore. Local history and shared authority
    // remain distinct. Never retain this inventory across a storage transition.
    internal readonly ref struct RetainedObservation(LedgerInstance owner)
    {
        private readonly LedgerInstance ledger = owner;
        private readonly InstanceManifest manifest = owner.Manifest;
        private readonly ResourceLimits limits = owner.Limits;
        private readonly bool owned = owner.HasOwnerOnlyHistory;
        private readonly List<(SignedBlock Block, string Path)> inventory =
            owner.Inventory(allowMutationConfirmation: owner.mutationConfirmationEvidence is not null);

        internal bool CanReusePrivateParses(LedgerInstance current) =>
            ReferenceEquals(ledger, current) && owned && current.HasOwnerOnlyHistory &&
                manifest == current.Manifest && limits == current.Limits &&
                !inventory.Any(entry => Path.GetFileName(entry.Path).StartsWith(".confirm-", StringComparison.OrdinalIgnoreCase));

        // Only ObserveCore passes its still-private view, before Visit. Re-read every
        // file and reuse only exact ordered matches. Never carry authority forward.
        internal List<(SignedBlock Block, string Path)> ReadProjectionInventory(LedgerInstance current)
        {
            var previous = CanReusePrivateParses(current)
                ? new ProjectionInventoryView(inventory, null, limits, manifest.Binding) : null;
            return current.Inventory(allowMutationConfirmation: current.mutationConfirmationEvidence is not null,
                previous: previous);
        }

        internal AuthorizationSnapshot EvaluateLocal() =>
            AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), ledger.Manifest.Binding);

        internal void Visit(FrozenIntent intent, Action<int, BlockDisposition?> observe, bool refresh = false)
            => ledger.ObserveMutationOriginals(intent, observe, null, refresh ? null : inventory);
    }

    private void ObserveMutationOriginals(FrozenIntent intent, Action<int, BlockDisposition?> observe,
        Action<Guid>? beforeLocal, List<(SignedBlock Block, string Path)>? inventory)
    {
        LedgerBinding? binding = null;
        AuthorizationSnapshot? authorization = null;
        for (int i = 0; i < intent.Count; i++)
        {
            var e = intent.EventAt(i);
            // Fresh Prepare must check this event's shared location before local
            // evidence, including the first inventory read. Keep the view in this call.
            beforeLocal?.Invoke(e.BlockId);
            binding ??= Bound();
            inventory ??= Inventory(allowMutationConfirmation: true);
            AuthorizationSnapshot Authorized() =>
                authorization ??= AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding);
            // Visit in original order so receipt/compression errors retain their
            // precedence over a later event's original-evidence error.
            observe(i, ObserveMutationOriginal(e.BlockId, e.Body, binding, inventory, Authorized));
        }
    }

    private BlockDisposition? ObserveMutationOriginal(Guid blockId, byte[] exactBody, LedgerBinding binding,
        List<(SignedBlock Block, string Path)> inventory, Func<AuthorizationSnapshot> authorized)
    {
        var matches = inventory.Where(x => x.Block.Id == blockId && x.Block.LedgerId == binding.LedgerId).ToArray();
        if (matches.Length == 0)
        {
            // ExistingPublication also examines signed temporary evidence. It must
            // refuse a new signature when an original artifact is unresolved.
            _ = ExistingPublication(blockId, exactBody, inventory);
            return null;
        }
        Errors.Require(matches.Select(x => x.Block.Hash).Distinct().Count() == 1,
            "BLOCK_GUID_CONFLICT", 4, "Conflicting original block identity.");
        var original = matches[0].Block;
        Errors.Require(!original.IsGenesis && Binary.Hex(original.Signer) == PublicKey &&
            original.EventBytes.AsSpan().SequenceEqual(exactBody), "BLOCK_GUID_CONFLICT", 4,
            "Retained original differs from the frozen event or signing identity.");
        // This is authenticated retained-byte evidence, not a new durability receipt.
        // Archive classification does not mean missing work and never permits re-signing.
        return authorized().Blocks.Single(x => x.Block.Hash == original.Hash);
    }

    // Attempt-byte egress is read-only and must not implicitly repair archive
    // placement. Canonical replay status alone does not prove an active namespace.
    internal byte[] ReadActiveMutationOriginal(Guid blockId, byte[] exactBody, string expectedHash)
    {
        var binding = Bound();
        var inventory = Inventory();
        var matches = inventory.Where(x => x.Block.Id == blockId && x.Block.LedgerId == binding.LedgerId).ToArray();
        Errors.Require(matches.Length == 1, "RECOVERY_REQUIRED", 4,
            "Published original has missing or duplicate namespace evidence.");
        var (block, path) = matches[0];
        Errors.Require(block.Hash == expectedHash && !block.IsGenesis && Binary.Hex(block.Signer) == PublicKey &&
            block.EventBytes.AsSpan().SequenceEqual(exactBody), "BLOCK_GUID_CONFLICT", 4,
            "Active original differs from its exact request receipt.");
        Errors.Require(path.Equals(BlockPath(block, false), StringComparison.OrdinalIgnoreCase), "BLOCK_ARCHIVED", 4,
            "Original is not in its canonical active namespace; byte retrieval does not reclassify it.");
        var disposition = AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding).Blocks.Single(x => x.Block.Hash == block.Hash);
        Errors.Require(disposition.Status == "retained" && disposition.Authorization == "authorized", "BLOCK_ARCHIVED", 4,
            "Original is not currently eligible for active-byte retrieval.");
        return block.Raw.ToArray();
    }

    internal AuthorizationSnapshot ValidateMutationImport(byte[] raw)
    {
        var binding = Bound();
        var incoming = BlockCodec.Parse(raw, Limits);
        Errors.Require(incoming.LedgerId == binding.LedgerId, "LEDGER_IDENTITY_MISMATCH", 4, "Incoming history belongs to another ledger.");
        Errors.Require(!incoming.IsGenesis || incoming.Hash == binding.GenesisHash, "GENESIS_CONFLICT", 4, "Incoming genesis differs from the original pin.");
        var inventory = Inventory();
        Errors.Require(!inventory.Any(x => x.Block.Id == incoming.Id && x.Block.Hash != incoming.Hash),
            "BLOCK_GUID_CONFLICT", 4, "Incoming history conflicts with an existing block identity.");
        var known = KnownMutationHistory(inventory);
        Errors.Require(!known.Any(b => b.Id == incoming.Id && b.Hash != incoming.Hash), "BLOCK_GUID_CONFLICT", 4,
            "Incoming history conflicts with a known original at another location.");
        var shared = AuthorizationReplay.Evaluate(known.Append(incoming), binding);
        var prospective = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block).Append(incoming), binding);
        if (!inventory.Any(x => x.Block.Hash == incoming.Hash))
        {
            RequireIncomingAuthority(prospective.Blocks.Single(x => x.Block.Hash == incoming.Hash));
            RequireIncomingAuthority(shared.Blocks.Single(x => x.Block.Hash == incoming.Hash));
        }
        // The local witness records only local bytes, never another location's receipt.
        return prospective;
    }
    // Complete an authenticated private original without producing a signature.
    // The caller has confirmed A and its exact request/position binding. Existing
    // finals require a new exact namespace confirmation, never duplicate Import
    // or file presence as a substitute for the missing publication receipt.
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal BlockDisposition CompleteMutationCandidate(MutationDatabaseTarget target, byte[] raw,
        int position, Guid blockId, byte[] exactBody,
        string? prerequisiteHash, Func<AuthorizationSnapshot, SignedBlock, MutationJournal.Acceptance> beforePersistence, bool compress = false)
    {
        var binding = Bound();
        var candidate = BlockCodec.Parse(raw.ToArray(), Limits);
        Errors.Require(!candidate.IsGenesis && candidate.Id == blockId && candidate.LedgerId == binding.LedgerId &&
            Binary.Hex(candidate.Signer) == PublicKey && candidate.Compression == (compress ? 1 : 0) && candidate.EventBytes.AsSpan().SequenceEqual(exactBody),
            "BLOCK_GUID_CONFLICT", 4, "Signed original does not match the frozen event and original identity.");
        _ = MutationPublicationValidation.Validate(Manifest, blockId, exactBody, allowAuthority: true);
        var inventory = Inventory(allowMutationConfirmation: true);
        var originals = inventory.Where(x => x.Block.Id == blockId).ToArray();
        Errors.Require(originals.Length <= 1 && originals.All(x => x.Block.Hash == candidate.Hash &&
            x.Block.Raw.AsSpan().SequenceEqual(candidate.Raw)), "BLOCK_GUID_CONFLICT", 4,
            "Retained original differs or has ambiguous namespace evidence.");
        // Do not touch archived history. An unrelated interrupted confirmation
        // must be reconciled by its own request before new namespace effects.
        foreach (var entry in inventory)
            Errors.Require(entry.Path.Equals(BlockPath(entry.Block, false), StringComparison.OrdinalIgnoreCase) ||
                entry.Path.Equals(BlockPath(entry.Block, true), StringComparison.OrdinalIgnoreCase) ||
                entry.Block.Id == blockId, "RECOVERY_REQUIRED", 4,
                "Another request has an interrupted publication confirmation.");
        var known = KnownMutationHistory(inventory);
        Errors.Require(!known.Any(b => b.Id == blockId && (b.Hash != candidate.Hash ||
            !b.Raw.AsSpan().SequenceEqual(candidate.Raw))), "BLOCK_GUID_CONFLICT", 4,
            "Shared history conflicts with the exact signed original.");
        var shared = AuthorizationReplay.Evaluate(known, binding);
        Errors.Require(shared.AuthorizedKeys.Contains(PublicKey), "NOT_AUTHORIZED", 4,
            "Known shared canonical history does not authorize original completion.");
        RequireIncomingAuthority(AuthorizationReplay.Evaluate(known.Append(candidate), binding).Blocks.Single(b => b.Block.Hash == candidate.Hash));
        var current = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), binding);
        if (originals.Length == 1)
        {
            var disposition = current.Blocks.Single(x => x.Block.Hash == candidate.Hash);
            Errors.Require(!originals[0].Path.EndsWith(".XBLK", StringComparison.Ordinal) &&
                disposition.Status == "retained" && disposition.Authorization == "authorized",
                "BLOCK_ARCHIVED", 4, "Archived or currently inapplicable originals are preserved without namespace changes.");
        }
        Errors.Require(current.AuthorizedKeys.Contains(PublicKey), "NOT_AUTHORIZED", 4,
            "Original identity is not currently authorized to complete its signed artifact.");
        var prospective = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block).Append(candidate), binding);
        RequireIncomingAuthority(prospective.Blocks.Single(x => x.Block.Hash == candidate.Hash));
        if (prerequisiteHash is not null)
        {
            var previous = current.Blocks.SingleOrDefault(x => x.Block.Hash == prerequisiteHash && x.Status == "retained" && x.Authorization == "authorized");
            var sharedPrevious = shared.Blocks.SingleOrDefault(x => x.Block.Hash == prerequisiteHash &&
                x.Status == "retained" && x.Authorization == "authorized");
            Errors.Require(previous is not null && sharedPrevious is not null &&
                (previous.Block.Timestamp < candidate.Timestamp || (previous.Block.Timestamp == candidate.Timestamp &&
                 (Binary.CompareGuid(previous.Block.Id, candidate.Id) < 0 || (previous.Block.Id == candidate.Id &&
                  previous.Block.Signer.AsSpan().SequenceCompareTo(candidate.Signer) < 0)))),
                "DEPENDENCY_UNRESOLVED", 4, "The exact original does not follow its durable applicable prerequisite.");
        }
        var temporary = FindCompleteMutationTemporary(candidate, inventory);
        // This records the exact prospective set and retains the original bytes
        // before any final namespace effect. No clock is sampled and no key signs.
        Errors.Require(originals.Length == 0 || temporary is null, "RECOVERY_REQUIRED", 4,
            "Final and temporary original coexist; preserve both for diagnosis.");
        var acceptance = beforePersistence(prospective, candidate);
        // Completing existing bytes is not a new signature, but it still needs
        // the original request's confirmed A and no execution-retirement fence.
        acceptance.RequireEvent(Manifest, Root, target, position, blockId, candidate.EventBytes, compress);
        if (originals.Length == 1)
        {
            // This obtains a new receipt for the original location, not a claim
            // about an unobserved past rename. Both legs preserve exact bytes;
            // authenticated custody permits restart from the intermediate name.
            files.ConfirmNamespace(BlockPath(candidate, false), candidate.Raw);
            return AuthorizationReplay.Evaluate(Inventory().Select(x => x.Block), binding)
                .Blocks.Single(x => x.Block.Hash == candidate.Hash);
        }
        if (temporary is null) return Import(candidate.Raw, out _);
        files.Confirm(temporary, candidate.Raw);
        var destination = BlockPath(candidate, false);
        files.Move(temporary, destination); // no overwrite; qualified namespace receipt
        Errors.Require(Paths.ReadBounded(destination, candidate.Raw.Length).AsSpan().SequenceEqual(candidate.Raw),
            "DURABILITY_UNCERTAIN", 6, "Completed original failed exact readback.");
        inventory.Add((candidate, destination));
        return Reclassify(inventory).Blocks.Single(x => x.Block.Hash == candidate.Hash);
    }
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal BlockDisposition PublishMutationEvent(MutationDatabaseTarget target, MutationJournal.Acceptance acceptance, int position,
        Guid blockId, byte[] exactBody, string? prerequisiteHash,
        Action<AuthorizationSnapshot, SignedBlock, string> beforePersistence, out bool publicationStarted, out bool duplicate, bool compress = false)
    {
        publicationStarted = false;
        var binding = Bound();
        CheckPublicationSize(exactBody);
        // Existing LZMA2 encoding emits at most three framing bytes per 32 KiB
        // uncompressed chunk plus dictionary/end bytes. Bound before signing.
        long encodedBound = exactBody.LongLength + (compress ? 3 * ((exactBody.LongLength + 32767) / 32768) + 2 : 0);
        Errors.Require(encodedBound + 227 + 96 <= Limits.MaxInflightImportBytes / 8 &&
            encodedBound + 227 <= Math.Min(Limits.MaxRawBlockBytes, MutationLimits.MaxSignedCandidateBytes),
            "RESOURCE_LIMIT", 5, "Signed candidate and recovery envelope exceed the bounded recovery reader.");
        exactBody = exactBody.ToArray();
        var parsed = MutationPublicationValidation.Validate(Manifest, blockId, exactBody, allowAuthority: true);
        Errors.Require(blockId != Guid.Empty, "BAD_EVENT", 2, "A frozen block identity is required.");
        var inventory = Inventory();
        Errors.Require(!inventory.Any(x => x.Block.Id == blockId), "ORIGINAL_REQUIRES_RECONCILIATION", 4,
            "Retained originals must be reconciled before fresh signing.");
        _ = ExistingPublication(blockId, exactBody, inventory); // includes temporary-artifact guard
        var known = KnownMutationHistory(inventory);
        Errors.Require(!known.Any(b => b.Id == blockId), "ORIGINAL_REQUIRES_RECONCILIATION", 4,
            "Known history at another location already owns this event GUID.");
        var shared = AuthorizationReplay.Evaluate(known, binding);
        // Shared replay stays first. Reuse only this full-history result for identical
        // owner-controlled inputs. Signing-position replay follows acceptance below.
        var current = HasOwnerOnlyHistory && SameProjectionInputs(inventory, known)
            ? shared : AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), binding);
        Errors.Require(current.AuthorizedKeys.Contains(PublicKey) && shared.AuthorizedKeys.Contains(PublicKey), "NOT_AUTHORIZED", 4,
            "The original identity is not a canonical master in local and known shared history.");
        // Recheck the exact F/P/A before sampling signing UTC. The service owns
        // this journal and ledger for the whole turn; no queued writer interleaves.
        acceptance.RequireEvent(Manifest, Root, target, position, blockId, exactBody, compress);
        long utc = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        bool Before(SignedBlock block) => block.Timestamp < utc ||
            (block.Timestamp == utc && (Binary.CompareGuid(block.Id, blockId) < 0 ||
                (block.Id == blockId && block.Signer.AsSpan().SequenceCompareTo(identity.PublicKey) < 0)));
        if (prerequisiteHash is not null)
        {
            var prerequisite = current.Blocks.SingleOrDefault(x => x.Block.Hash == prerequisiteHash &&
                x.Status == "retained" && x.Authorization == "authorized");
            var sharedPrerequisite = shared.Blocks.SingleOrDefault(x => x.Block.Hash == prerequisiteHash &&
                x.Status == "retained" && x.Authorization == "authorized");
            Errors.Require(prerequisite is not null && sharedPrerequisite is not null, "DEPENDENCY_UNRESOLVED", 4,
                "The exact publication prerequisite is absent or ineligible in authenticated local/shared history.");
            Errors.Require(Before(prerequisite!.Block), "SIGNING_ORDER_BLOCKED", 4,
                "Actual signing UTC does not yet order this event after its prerequisite.");
        }
        var atPosition = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block).Where(Before), binding);
        // Both prefixes use the already sampled signing UTC and the same ordering predicate.
        var sharedAtPosition = (mutationKnownHistory is null || ownerHistorySource) && SameProjectionInputs(inventory, known)
            ? atPosition : AuthorizationReplay.Evaluate(known.Where(Before), binding);
        Errors.Require(atPosition.AuthorizedKeys.Contains(PublicKey) && sharedAtPosition.AuthorizedKeys.Contains(PublicKey), "AUTHORITY_UNRESOLVED", 4,
            "Master authority is not established at the actual signing position in local and known shared history.");
        // Consent is checked at the real signing UTC, not at preparation time.
        // No new signature is made for expired consent or a revoked countersigner.
        MutationPublicationValidation.BeforeSignature(parsed, utc, current, shared, atPosition, sharedAtPosition);
        files.Checkpoint("mutation-before-sign");
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
        CustodyObserver?.Signing(acceptance.Request, blockId, position);
#endif
        var raw = identity.CreateBlock(binding.LedgerId, blockId, utc, exactBody, compress);
        var candidate = BlockCodec.Parse(raw, Limits);
        var prospective = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block).Append(candidate), binding);
        var candidateDigest = candidate.Hash;
        var disposition = prospective
            .Blocks.Single(x => x.Block.Hash == candidateDigest);
        RequireIncomingAuthority(disposition);
        publicationStarted = true;
        beforePersistence(prospective, candidate, candidateDigest);
        return Import(raw, out duplicate);
    }
}
