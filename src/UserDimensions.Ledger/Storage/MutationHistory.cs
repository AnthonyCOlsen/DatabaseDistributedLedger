using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal static class MutationLimits { internal const int MaxSignedCandidateBytes = 16 * 1024 * 1024; }

// Witnesses known signed history, including archived grants/revocations. This
// records knowledge, not a new claim that observed block files were durably
// published by the current call. Exact publication receipts remain separate.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed class MutationHistory : IDisposable
{
    private const int MaxBlocks = 32768, MaxBytes = 76 + MaxBlocks * 64;
    internal const int MaxCandidateBytes = MutationLimits.MaxSignedCandidateBytes;
    internal sealed record Candidate(Guid Request, int Position, SignedBlock Block);
    private readonly string root;
    private readonly InstanceManifest original;
    private readonly byte[] key, binding;
    private readonly DurableFiles files;
    private readonly MutationCheckpoints checkpoints;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private bool disposed;
    private string StatePath => Path.Combine(root, "state");

    internal MutationHistory(string root, InstanceManifest original, ReadOnlySpan<byte> credential,
        DurableFiles files, MutationCheckpoints checkpoints)
    {
        this.root = Paths.Absolute(root);
        MutationServiceStorage.ValidatePrivateRoot(this.root);
        if (credential.Length != 32 || original.Binding is null) throw new ArgumentException("Original history binding is required.");
        this.original = original;
        binding = SHA256.HashData(original.Encode());
        this.files = files;
        this.checkpoints = checkpoints;
        key = credential.ToArray();
    }
    private void CheckOwner()
    {
        if (ownerThread != Environment.CurrentManagedThreadId) throw new InvalidOperationException("History owner thread required.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }
    private byte[] Capture(AuthorizationSnapshot snapshot)
    {
        CheckOwner();
        var hashes = snapshot.Blocks.Select(x => x.Block.Hash).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        Errors.Require(hashes.Length is > 0 and <= MaxBlocks && snapshot.Blocks.All(x => x.Block.LedgerId == original.Binding!.LedgerId) &&
            hashes.Contains(original.Binding!.GenesisHash, StringComparer.Ordinal), "RECOVERY_REQUIRED", 4,
            "Bounded authenticated history with the original genesis is required.");
        return CaptureHashes(hashes);
    }

    internal static byte[] EncodeInitial(InstanceManifest original, ReadOnlySpan<byte> credential,
        AuthorizationSnapshot snapshot)
    {
        Errors.Require(credential.Length == 32 && original.Binding is not null &&
            snapshot.Blocks.All(b => b.Block.LedgerId == original.Binding.LedgerId),
            "RESET_ACTIVATION_CONFLICT", 4, "Initial replacement history requires the exact ledger binding.");
        var hashes = snapshot.Blocks.Select(b => b.Block.Hash).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        Errors.Require(hashes.Contains(original.Binding!.GenesisHash, StringComparer.Ordinal),
            "LEDGER_HISTORY_INCOMPLETE", 4, "Initial replacement history requires its original genesis.");
        return EncodeHashes(SHA256.HashData(original.Encode()), credential, hashes);
    }

    private byte[] CaptureHashes(string[] hashes) => EncodeHashes(binding, key, hashes);

    private static byte[] EncodeHashes(ReadOnlySpan<byte> binding, ReadOnlySpan<byte> key, string[] hashes)
    {
        Errors.Require(hashes.Length is > 0 and <= MaxBlocks, "RESOURCE_LIMIT", 5, "History hash-set bound exceeded.");
        var bytes = new byte[76 + hashes.Length * 64];
        "UDDLMHS1"u8.CopyTo(bytes);
        binding.CopyTo(bytes.AsSpan(8, 32));
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(40), hashes.Length);
        for (int i = 0; i < hashes.Length; i++) StrictJson.Hex(hashes[i], 64).CopyTo(bytes, 44 + 64 * i);
        HMACSHA256.HashData(key, bytes.AsSpan(..^32), bytes.AsSpan(^32));
        return bytes;
    }
    private byte[] ReadStateFile(string path)
    {
        MutationServiceStorage.ValidatePrivateFile(path);
        var bytes = Paths.ReadBounded(path, MaxBytes);
        if (bytes.Length < 140 || !bytes.AsSpan(0, 8).SequenceEqual("UDDLMHS1"u8) ||
            !bytes.AsSpan(8, 32).SequenceEqual(binding) ||
            !CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32), HMACSHA256.HashData(key, bytes.AsSpan(..^32))))
            throw new InvalidDataException("Untrusted history-state framing or identity.");
        int count = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(40));
        if (count is < 1 or > MaxBlocks || bytes.Length != 76 + count * 64) throw new InvalidDataException("Invalid history-state bound.");
        for (int i = 1; i < count; i++)
            if (bytes.AsSpan(44 + (i - 1) * 64, 64).SequenceCompareTo(bytes.AsSpan(44 + i * 64, 64)) >= 0)
                throw new InvalidDataException("Noncanonical history hash inventory.");
        return bytes;
    }

    private (string Path, byte[] Bytes)? StateTemporary()
    {
        CheckOwner();
        MutationServiceStorage.ValidatePrivateRoot(root);
        (string Path, byte[] Bytes)? temporary = null;
        int count = 0;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Errors.Require(++count <= 4, "HISTORY_CHECKPOINT_UNKNOWN", 4, "History-state inventory exceeds its bound.");
            var name = Path.GetFileName(path);
            if (name is "state" or ".confirm-state") continue;
            if (name == "candidates") { MutationServiceStorage.ValidatePrivateRoot(path); continue; }
            bool recognized = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                name.EndsWith(".tmp", StringComparison.Ordinal) &&
                Guid.TryParseExact(name.Substring(6, 32), "N", out var id) && id != Guid.Empty &&
                name.Substring(6, 32) == id.ToString("N");
            Errors.Require(recognized && temporary is null, "HISTORY_CHECKPOINT_UNKNOWN", 4,
                "Unexplained or multiple history-state artifacts require diagnosis.");
            temporary = (path, ReadStateFile(path));
        }
        return temporary;
    }

    private byte[] ReadLocal()
    {
        var temporary = StateTemporary();
        var bytes = ReadStateFile(MutationServiceStorage.ConfirmationSourceOrRefuse(StatePath));
        if (temporary is { } tail)
        {
            var witness = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
            Errors.Require(witness.Committed is not null && witness.Pending?.Digest == Digest(tail.Bytes) &&
                (witness.Committed.Digest == Digest(bytes) || witness.Pending.Digest == Digest(bytes)),
                "HISTORY_CHECKPOINT_UNKNOWN", 4, "Temporary history state lacks its exact existing baseline and pending witness.");
        }
        return bytes;
    }
    private static string Digest(byte[] bytes) => Binary.Hex(SHA256.HashData(bytes));
    private static HashSet<string> Hashes(byte[] bytes)
        => Enumerable.Range(0, BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(40)))
            .Select(i => Binary.Hex(bytes.AsSpan(44 + i * 64, 64))).ToHashSet(StringComparer.Ordinal);

    // Read-only custody for an incoming-history namespace confirmation. This
    // proves neither SQL acceptance nor destination publication durability.
    internal bool HasImportedConfirmationCustody(SignedBlock block)
    {
        CheckOwner();
        if (block.IsGenesis || block.LedgerId != original.Binding!.LedgerId) return false;
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        if (view.Committed is null || (view.Committed.Digest != Digest(local) && view.Pending?.Digest != Digest(local))) return false;
        var hashes = Hashes(local);
        if (!hashes.Contains(original.Binding.GenesisHash)) return false;
        if (view.Pending is null) return hashes.Contains(block.Hash) && view.Committed.Digest == Digest(local);
        hashes.Add(block.Hash);
        return view.Pending.Digest == Digest(CaptureHashes(hashes.Order(StringComparer.Ordinal).ToArray()));
    }

    internal void Initialize(AuthorizationSnapshot snapshot)
    {
        var bytes = Capture(snapshot);
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        // Existing temporary or confirmation bytes are prior state, never first setup.
        // Establish absence before reserving an independent initialization checkpoint.
        var source = MutationServiceStorage.ConfirmationSourceOrRefuse(StatePath);
        Errors.Require(view.Committed is null && view.Pending is null &&
            !MutationServiceStorage.ExistsOrRefuse(source) && StateTemporary() is null,
            "RECOVERY_REQUIRED", 4, "History witness initialization requires new explicitly provisioned state.");
        var value = new MutationCheckpointValue(0, Digest(bytes));
        checkpoints.Stage(MutationCheckpointKind.History, original.InstanceId, value);
        files.Publish(StatePath, bytes);
        Errors.Require(ReadLocal().AsSpan().SequenceEqual(bytes), "DURABILITY_UNCERTAIN", 6, "History state readback failed.");
        checkpoints.Commit(MutationCheckpointKind.History, original.InstanceId, value);
    }

    // An inactive generation keeps its known history checkpoint. It is not
    // rewritten to the active generation's larger cut and supplies no receipt.
    internal void RequireKnownSubset(AuthorizationSnapshot snapshot)
    {
        var observed = Capture(snapshot);
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(view.Pending is null && view.Committed?.Digest == Digest(local) &&
            Hashes(local).IsSubsetOf(Hashes(observed)),
            "GENERATION_HISTORY_UNRESOLVED", 4,
            "Retained-generation history is missing or uncertain; restore original authenticated evidence.");
    }

    internal void Verify(AuthorizationSnapshot snapshot)
    {
        var expected = Capture(snapshot);
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(view.Pending is null && view.Committed?.Digest == Digest(local) && local.AsSpan().SequenceEqual(expected),
            "HISTORY_CHECKPOINT_UNKNOWN", 4, "Known authority/history is missing, restored, changed or has an unresolved transition.");
    }

    // Startup may finish only an exact pending set, or learn a strict superset of
    // independently authenticated retained history. It cannot forget an old hash.
    internal void Reconcile(AuthorizationSnapshot snapshot)
    {
        var observed = Capture(snapshot);
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(view.Committed is not null && (view.Committed.Digest == Digest(local) || view.Pending?.Digest == Digest(local)),
            "HISTORY_CHECKPOINT_UNKNOWN", 4, "The local history witness differs from independent committed or pending evidence.");
        Errors.Require(Hashes(local).IsSubsetOf(Hashes(observed)), "LEDGER_HISTORY_INCOMPLETE", 4,
            "Previously known signed history is missing; restore exact originals before authority evaluation.");
        if (view.Pending is not null)
        {
            Errors.Require(view.Pending.Digest == Digest(observed), "HISTORY_CHECKPOINT_UNKNOWN", 4,
                "An interrupted history transition is not present in full.");
            Complete(snapshot);
        }
        else if (!local.AsSpan().SequenceEqual(observed))
        {
            Stage(snapshot);
            Complete(snapshot);
        }
    }

    internal void StagePublication(AuthorizationSnapshot prospective, SignedBlock block, Guid request, int position, ResourceLimits? limits = null, bool retainUnchangedCandidate = false)
    {
        CheckOwner();
        if (block.Raw.Length > MaxCandidateBytes || !prospective.Blocks.Any(x => x.Block.Hash == block.Hash) ||
            (request == Guid.Empty ? position != -1 : position < 0 || position >= FrozenIntent.MaxEvents))
            throw new ArgumentException("Invalid bounded candidate binding.");
        if (!retainUnchangedCandidate && Capture(prospective).AsSpan().SequenceEqual(ReadLocal())) { Stage(prospective); return; }
        var packet = new byte[96 + block.Raw.Length];
        "UDDLMSC1"u8.CopyTo(packet);
        binding.CopyTo(packet, 8);
        request.TryWriteBytes(packet.AsSpan(40, 16), true, out _);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(56), position);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(60), block.Raw.Length);
        block.Raw.CopyTo(packet, 64);
        HMACSHA256.HashData(key, packet.AsSpan(..^32), packet.AsSpan(^32));
        var directory = Path.Combine(root, "candidates");
        MutationServiceStorage.ValidatePrivateRoot(directory);
        var inventory = InspectCandidates(block.Id, limits ?? new());
        var target = Path.Combine(directory, block.Id.ToString("N") + ".candidate");
        if (inventory.Match is { } retained)
        {
            Errors.Require(retained.Packet.AsSpan().SequenceEqual(packet),
                "BLOCK_GUID_CONFLICT", 4, "Recoverable signed candidate has a different request binding or bytes.");
            if (retained.Temporary)
            {
                files.Confirm(retained.Path, packet);
                files.Move(retained.Path, target); // Preserve the exact artifact, without replacement.
            }
            else files.ConfirmNamespace(target, packet);
        }
        else
        {
            Errors.Require(inventory.Count < MaxBlocks, "RESOURCE_LIMIT", 5, "Recoverable candidate capacity exhausted.");
            files.Publish(target, packet);
        }
        Errors.Require(Paths.ReadBounded(target, MaxCandidateBytes + 96).AsSpan().SequenceEqual(packet),
            "DURABILITY_UNCERTAIN", 6, "Exact signed candidate readback failed.");
        // Only after exact signed bytes are recoverable may the witness depend on
        // their hash. Private retention is NOT final block publication.
        Stage(prospective);
    }

    private sealed record CandidateArtifact(string Path, byte[] Packet, Candidate Value, bool Temporary);

    private CandidateArtifact ReadCandidateArtifact(string path, ResourceLimits limits, bool temporary, SignedBlock? retained = null)
    {
        MutationServiceStorage.ValidatePrivateFile(path);
        var bytes = Paths.ReadBounded(path, Math.Min(MaxCandidateBytes + 96, limits.MaxInflightImportBytes / 8));
        if (bytes.Length < 96 || !bytes.AsSpan(0, 8).SequenceEqual("UDDLMSC1"u8) || !bytes.AsSpan(8, 32).SequenceEqual(binding) ||
            !CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32), HMACSHA256.HashData(key, bytes.AsSpan(..^32))))
            throw new InvalidDataException("Untrusted signed candidate envelope.");
        var request = new Guid(bytes.AsSpan(40, 16), true);
        int position = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(56));
        int length = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(60));
        if (length != bytes.Length - 96 || (request == Guid.Empty ? position != -1 : position < 0 || position >= FrozenIntent.MaxEvents))
            throw new InvalidDataException("Invalid signed candidate binding.");
        // Only a canonical final in the current owned capture can supply a parse.
        // The envelope, request and all identity checks still apply independently.
        var payload = bytes.AsSpan(64, length);
        var block = retained is not null && payload.SequenceEqual(retained.Raw)
            ? retained : BlockCodec.Parse(payload.ToArray(), limits);
        Errors.Require(block.LedgerId == original.Binding!.LedgerId &&
            (request == Guid.Empty || (!block.IsGenesis && Binary.Hex(block.Signer) == original.PublicKey &&
                block.Event?.Kind is >= 1 and <= 3 or >= 0x10 and <= 0x16)),
            "IDENTITY_MISMATCH", 4, "Candidate signed identity differs from its authenticated envelope.");
        return new(path, bytes, new(request, position, block), temporary);
    }

    // A temporary name never supplies identity. Authenticate its complete private
    // envelope and exact signed block, then correlate the embedded GUID. Scan all
    // temporary artifacts within explicit file/byte/time bounds; partial or
    // conflicting evidence prevents fresh signing and is never deleted here.
    private (int Count, CandidateArtifact? Match) InspectCandidates(Guid blockId, ResourceLimits limits,
        Action<CandidateArtifact>? inspectAll = null, IReadOnlyDictionary<Guid, SignedBlock>? verified = null)
    {
        CheckOwner();
        var directory = Path.Combine(root, "candidates");
        MutationServiceStorage.ValidatePrivateRoot(directory);
        var ids = new HashSet<Guid>();
        CandidateArtifact? match = null;
        int count = 0, temporaryCount = 0;
        long temporaryBytes = 0, inspectedBytes = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (var path in Directory.EnumerateFileSystemEntries(directory))
        {
            Errors.Require(++count <= MaxBlocks && watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Candidate inventory exceeds its bounded recovery scan.");
            MutationServiceStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            bool temporary = name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
                name.EndsWith(".tmp", StringComparison.Ordinal) &&
                Guid.TryParseExact(name.Substring(6, 32), "N", out var temporaryId) && temporaryId != Guid.Empty &&
                name.Substring(6, 32) == temporaryId.ToString("N");
            CandidateArtifact? artifact = null;
            Guid id;
            if (temporary)
            {
                Errors.Require(++temporaryCount <= FrozenIntent.MaxEvents, "RESOURCE_LIMIT", 5,
                    "Too many interrupted signed candidates for bounded recovery.");
                artifact = ReadCandidateArtifact(path, limits, true);
                temporaryBytes = checked(temporaryBytes + artifact.Packet.Length);
                Errors.Require(temporaryBytes <= limits.MaxInflightImportBytes / 8 &&
                    watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds, "RESOURCE_LIMIT", 5,
                    "Signed temporary recovery exceeds its byte/time budget.");
                id = artifact.Value.Block.Id;
            }
            else
            {
                bool confirming = name.StartsWith(".confirm-", StringComparison.Ordinal);
                if (confirming) name = name[9..];
                Errors.Require(name.EndsWith(".candidate", StringComparison.Ordinal) &&
                    Guid.TryParseExact(name[..^10], "N", out id) && id != Guid.Empty &&
                    name == id.ToString("N") + ".candidate", "REQUEST_RECOVERY_REQUIRED", 4,
                    "Unexplained candidate artifact; preserve it without a replacement signature.");
                // Avoid parsing every historical final candidate on every read.
                // Any final used as evidence is authenticated before it is returned.
                id = Guid.ParseExact(name[..^10], "N");
                if (id == blockId || inspectAll is not null)
                    artifact = ReadCandidateArtifact(path, limits, false, confirming ? null : verified?.GetValueOrDefault(id));
            }
            Errors.Require(ids.Add(id), "BLOCK_GUID_CONFLICT", 4,
                "Multiple final/temporary candidates claim one GUID; preserve all originals.");
            if (inspectAll is not null)
            {
                Errors.Require(artifact is not null && artifact.Value.Block.Id == id, "IDENTITY_MISMATCH", 4,
                    "Candidate path differs from its authenticated signed identity.");
                inspectedBytes = checked(inspectedBytes + artifact!.Packet.Length);
                Errors.Require(inspectedBytes <= limits.MaxInflightImportBytes && watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                    "RESOURCE_LIMIT", 5, "Complete signed-candidate observation exceeds its byte/time bound.");
                inspectAll(artifact);
            }
            if (id == blockId)
            {
                Errors.Require(artifact is not null && artifact.Value.Block.Id == blockId,
                    "IDENTITY_MISMATCH", 4, "Candidate path differs from its exact signed identity.");
                match = artifact;
            }
        }
        return (count, match);
    }


    // Find one complete retained incoming-history artifact that accounts exactly
    // for the pending history transition (or a pre-checkpoint candidate). No
    // promotion occurs here; ambiguity/torn evidence stays preserved and blocked.
    internal Candidate? FindPendingImport(ResourceLimits limits)
    {
        CheckOwner();
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(view.Committed is not null &&
            (view.Committed.Digest == Digest(local) || view.Pending?.Digest == Digest(local)),
            "HISTORY_CHECKPOINT_UNKNOWN", 4, "Incoming recovery lacks an independently confirmed history baseline.");
        var hashes = Hashes(local);
        Candidate? match = null;
        _ = InspectCandidates(Guid.Empty, limits, artifact => {
            var candidate = artifact.Value;
            if (candidate.Request != Guid.Empty || candidate.Block.IsGenesis) return;
            if (view.Pending is null && hashes.Contains(candidate.Block.Hash)) return;
            var prospective = hashes.Append(candidate.Block.Hash).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            if (view.Pending is not null && view.Pending.Digest != Digest(CaptureHashes(prospective))) return;
            Errors.Require(match is null, "HISTORY_CHECKPOINT_UNKNOWN", 4,
                "More than one incoming artifact could own recovery; preserve them for exact reconciliation.");
            match = candidate;
        });
        return match;
    }

    // No caller-supplied snapshot. Only the local inventory can supply parses,
    // and no confirmation callback may have observed its mutable block arrays.
    internal void VerifyWritableHistory(LedgerInstance ledger, MutationRetainedGenerations retainedGenerations)
    {
        var retained = new LedgerInstance.RetainedObservation(ledger);
        var snapshot = retained.EvaluateLocal();
        Verify(snapshot);
        retainedGenerations.VerifyKnownHistory(snapshot);
        _ = retainedGenerations.CaptureClaims();
        ledger.RequireSettledMutationArtifacts();
        VerifySharedCandidates(snapshot, ledger.Limits,
            ledger.Manifest == original && retained.CanReusePrivateParses(ledger));
    }

    // Keep the snapshot private until verification completes. Arbitrary callers
    // of VerifySharedCandidates may have mutated the arrays or changed limits.
    internal IReadOnlyList<SignedBlock> CaptureVerifiedProjection(LedgerInstance ledger,
        MutationRetainedGenerations retainedGenerations, LedgerInstance.RetainedObservation retained = default)
    {
        var limits = ledger.Limits;
        bool owned = ledger.HasOwnerOnlyHistory && ledger.Manifest == original;
        var captured = ledger.CaptureSettledProjectionHistory(this, retained);
        Verify(captured.Local);
        retainedGenerations.VerifyKnownHistory(captured.Local);
        VerifySharedCandidates(captured.Local, ledger.Limits,
            owned && ledger.HasOwnerOnlyHistory && ledger.Manifest == original && limits == ledger.Limits);
        return captured.Active;
    }

    internal void VerifySharedCandidates(AuthorizationSnapshot snapshot, ResourceLimits limits)
        => VerifySharedCandidates(snapshot, limits, false);

    private void VerifySharedCandidates(AuthorizationSnapshot snapshot, ResourceLimits limits, bool reuse)
    {
        var retained = snapshot.Blocks.ToDictionary(b => b.Block.Id, b => b.Block);
        _ = InspectCandidates(Guid.Empty, limits, artifact => {
            var candidate = artifact.Value.Block;
            Errors.Require(retained.TryGetValue(candidate.Id, out var original) && original.Hash == candidate.Hash &&
                original.Raw.AsSpan().SequenceEqual(candidate.Raw), "SHARED_PUBLICATION_UNRESOLVED", 4,
                "A privately retained original is not accounted for in the complete known local history.");
        }, reuse ? retained : null);
    }

    // Observe the existing authenticated inventory without retaining all packet
    // bytes or making any namespace/checkpoint change. A confirmation name still
    // denotes unfinished storage, even when its envelope is complete.
    internal void ObserveCandidates(ResourceLimits limits, CancellationToken stop,
        Action<Candidate, bool> observe)
    {
        ArgumentNullException.ThrowIfNull(observe);
        stop.ThrowIfCancellationRequested();
        var watch = System.Diagnostics.Stopwatch.StartNew();
        _ = InspectCandidates(Guid.Empty, limits, artifact => {
            stop.ThrowIfCancellationRequested();
            observe(artifact.Value, artifact.Temporary ||
                Path.GetFileName(artifact.Path).StartsWith(".confirm-", StringComparison.Ordinal));
            Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Candidate correlation exceeds its bounded observation time.");
        });
        stop.ThrowIfCancellationRequested();
    }

    internal Candidate? ReadCandidate(Guid blockId, ResourceLimits limits)
        => InspectCandidates(blockId, limits).Match?.Value;
    internal void ReserveCapacity(int transitions, AuthorizationSnapshot? imported = null)
    {
        CheckOwner();
        if (transitions < 1) throw new ArgumentOutOfRangeException(nameof(transitions));
        var local = ReadLocal();
        var witness = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(witness.Pending is null && witness.Committed?.Digest == Digest(local),
            "HISTORY_CHECKPOINT_UNKNOWN", 4, "Capacity cannot be reserved against unconfirmed history.");
        // An exact already-accounted-for import does not grow either inventory.
        // It still follows the ordinary authentication, classification and
        // confirmation path; this comparison is not a publication receipt.
        // Preparation never supplies this argument or gains an exemption.
        if (imported is not null && Capture(imported).AsSpan().SequenceEqual(local)) return;
        // The caller includes existing publication obligations and its separate
        // authority allowance. Check the bounded hash inventory as well as the
        // append journal, before accepting more work. This does not reclaim or
        // forget history, and is not a signing/publication receipt.
        int retained = BinaryPrimitives.ReadInt32LittleEndian(local.AsSpan(40));
        Errors.Require((long)retained + transitions <= MaxBlocks, "RESOURCE_LIMIT", 5,
            "History capacity must preserve promised publication and authority-processing space.");
        checkpoints.RequireTransitionCapacityCount(MutationCheckpointKind.History, original.InstanceId, transitions);
    }

    internal void Stage(AuthorizationSnapshot prospective)
    {
        var next = Capture(prospective);
        var local = ReadLocal();
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        Errors.Require(view.Committed is not null && (view.Committed.Digest == Digest(local) || view.Pending?.Digest == Digest(local)),
            "HISTORY_CHECKPOINT_UNKNOWN", 4, "History transition lacks its independently confirmed baseline.");
        Errors.Require(Hashes(local).IsSubsetOf(Hashes(next)), "LEDGER_HISTORY_INCOMPLETE", 4,
            "History transition would forget known signed bytes.");
        if (view.Pending is null && next.AsSpan().SequenceEqual(local)) return;
        var target = new MutationCheckpointValue(view.Pending?.Version ?? checked(view.Committed!.Version + 1), Digest(next));
        checkpoints.Stage(MutationCheckpointKind.History, original.InstanceId, target);
    }
    internal void Complete(AuthorizationSnapshot snapshot)
    {
        var bytes = Capture(snapshot);
        var view = checkpoints.Read(MutationCheckpointKind.History, original.InstanceId);
        if (view.Pending is null)
        {
            Verify(snapshot);
            checkpoints.ConfirmObserved(MutationCheckpointKind.History, original.InstanceId);
            return;
        }
        Errors.Require(view.Pending.Digest == Digest(bytes), "HISTORY_CHECKPOINT_UNKNOWN", 4,
            "Observed history differs from the exact pending transition.");
        var local = ReadLocal();
        var temporary = StateTemporary();
        if (temporary is { } tail)
        {
            Errors.Require(tail.Bytes.AsSpan().SequenceEqual(bytes), "HISTORY_CHECKPOINT_UNKNOWN", 4,
                "History temporary differs from the exact authenticated pending set.");
            if (MutationServiceStorage.ConfirmationSourceOrRefuse(StatePath) != StatePath) files.ConfirmNamespace(StatePath, local);
            files.Confirm(tail.Path, bytes);
            files.Move(tail.Path, StatePath, replace: true); // Exact pending state, preserving all signed originals.
        }
        else if (local.AsSpan().SequenceEqual(bytes)) files.ConfirmNamespace(StatePath, bytes);
        else
        {
            if (MutationServiceStorage.ConfirmationSourceOrRefuse(StatePath) != StatePath) files.ConfirmNamespace(StatePath, local);
            files.Publish(StatePath, bytes, replace: true);
        }
        Errors.Require(ReadLocal().AsSpan().SequenceEqual(bytes), "DURABILITY_UNCERTAIN", 6, "History-state readback failed.");
        checkpoints.Commit(MutationCheckpointKind.History, original.InstanceId, view.Pending);
    }
    public void Dispose()
    {
        if (ownerThread != Environment.CurrentManagedThreadId) throw new InvalidOperationException("Dispose history on owner thread.");
        if (disposed) return;
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}
