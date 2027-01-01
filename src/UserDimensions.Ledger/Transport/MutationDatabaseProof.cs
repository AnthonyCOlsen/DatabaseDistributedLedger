using System.Security.Cryptography;
using System.Text;

namespace UserDimensions.Ledger;

internal enum MutationCallOperation : byte { Identity = 1, Prepare = 2, Lookup = 3, Resume = 4, ReadEvent = 5, Reopen = 6, Discover = 7, Cancel = 8, ReadBarrier = 9, Route = 10, PreparePublication = 11, CreateConsent = 12, RecoverConsent = 13, HistoricalPublication = 14, Status = 15, ImportHistory = 16, ClassifyHistory = 17, ReadConfiguration = 18, Configure = 19, ReadHistory = 20, RecoverGenesis = 21, RequestReplay = 22, ReadReplay = 23, ProjectionHistory = 24, ClaimProjection = 25, WaitProjectionHint = 26, DiscoverProjectionWork = 27, AcquireProjectionRead = 28, ReleaseProjectionRead = 29, ExecuteProjection = 30 }

// Private managed protocol, separate from signed Protocol 1.03. Transport must
// first establish a local peer. These objects never authenticate a remote socket
// or turn a caller-supplied principal into an OS observation.
internal sealed record MutationCallBinding(MutationDatabaseTarget Target, MutationCallOperation Operation,
    Guid Request, int Position, string ContentHash)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public EventCallCorrelation? Diagnostic { get; init; }
    // This distinct authenticated position prevents a legacy peer from
    // returning an ordinary lease that would be mistaken for a subscription.
#if UDDL_WAL_TARGET_READER
#if UDDL_WAL_PILOT
#error Companion and registered WAL reader builds are mutually exclusive.
#endif
    // A closed-image grant or pilot reply must never authorize a live WAL read.
    internal const int SubscribePinned = 3;
    internal const int ReaderSubscription = 4;
#else
    internal const int SubscribePinned = 2;
    internal const int ReaderSubscription = SubscribePinned;
#endif
    internal static bool IsSubscription(int position) => position == SubscribePinned || IsCheckpointSubscription(position);
    internal static bool IsCheckpointSubscription(int position) =>
#if UDDL_WAL_TARGET_READER
        position == ReaderSubscription;
#else
        false;
#endif
    internal const int FenceFirstOpen = 0;
    internal const int UnpinnedOpenDiagnostic = 1;

    internal static MutationCallBinding Create(MutationDatabaseTarget target, MutationCallOperation operation,
        Guid request, FrozenIntent? intent = null, int position = -1, MutationConsentInput? consent = null,
        MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null,
        Guid? replayId = null, Guid? projectionGeneration = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(target.DatabasePath);
        ArgumentNullException.ThrowIfNull(target.InstanceRoot);
        Errors.Require(
            target.DatabasePath.Length is > 0 and <= 32000 && target.InstanceRoot.Length is > 0 and <= 32000 &&
            Path.IsPathFullyQualified(target.DatabasePath) && Path.IsPathFullyQualified(target.InstanceRoot),
            "INVALID_ARGUMENT", 2, "Every call requires an explicit absolute database and support-folder binding.");
        Errors.Require(ManagedDatabaseName.Exact(target.DatabasePath), "SERVICE_BINDING_MISMATCH", 4, "Invalid managed database filename.");
        target = target with { DatabasePath = Paths.Absolute(target.DatabasePath), InstanceRoot = Paths.Absolute(target.InstanceRoot) };
        // An explicit target must still follow the accepted adjacent basename
        // association. A valid key from another folder cannot retarget this file.
        var support = Path.Combine(Path.GetDirectoryName(target.DatabasePath)!,
            Path.GetFileNameWithoutExtension(target.DatabasePath));
        Errors.Require(ManagedDatabaseName.MatchesEntry(target.DatabasePath) &&
            target.InstanceRoot.Equals(support, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal),
            "SERVICE_BINDING_MISMATCH", 4, "Database path and adjacent support basename differ.");
        Errors.Require(target.InstanceId != Guid.Empty && request != Guid.Empty && Enum.IsDefined(operation),
            "INVALID_ARGUMENT", 2, "Missing call identity or unsupported operation.");
        _ = StrictJson.Hex(target.Signer, 32);
        _ = StrictJson.Hex(target.LedgerId, 32);
        _ = StrictJson.Hex(target.GenesisHash, 64);
        Errors.Require(operation switch
        {
            MutationCallOperation.ReadEvent => position is >= 0 and < FrozenIntent.MaxEvents,
            MutationCallOperation.AcquireProjectionRead => position == -1 || IsSubscription(position) || (position is FenceFirstOpen or UnpinnedOpenDiagnostic &&
                projectionGeneration is null),
            _ => position == -1
        },
            "INVALID_ARGUMENT", 2, "Unexpected or out-of-bounds event position.");
        string digest = new('0', 64);
        if (operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.HistoricalPublication or MutationCallOperation.Cancel || ((operation is MutationCallOperation.Resume or MutationCallOperation.Lookup) && intent is not null))
        {
            ArgumentNullException.ThrowIfNull(intent);
            Errors.Require(intent.Request == request, "REQUEST_CONFLICT", 4, "Call and frozen request differ.");
            digest = ContentDigest(intent);
        }
        else Errors.Require(intent is null, "INVALID_ARGUMENT", 2, "This operation has no frozen payload.");
        if (operation is MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent)
        {
            ArgumentNullException.ThrowIfNull(consent);
            digest = consent.Digest(target);
        }
        else Errors.Require(consent is null, "INVALID_ARGUMENT", 2, "Unexpected consent roles.");
        if (operation is MutationCallOperation.ImportHistory or MutationCallOperation.ClassifyHistory or MutationCallOperation.ReadHistory)
        {
            ArgumentNullException.ThrowIfNull(historyInput);
            Errors.Require(historyInput.IsImport == (operation == MutationCallOperation.ImportHistory) &&
                historyInput.IsExport == (operation == MutationCallOperation.ReadHistory) &&
                (!historyInput.IsImport || (request == historyInput.BlockId && historyInput.LedgerId == target.LedgerId)),
                "REQUEST_CONFLICT", 4, "History call differs from its exact input or original ledger.");
            digest = historyInput.Digest;
        }
        else Errors.Require(historyInput is null, "INVALID_ARGUMENT", 2, "Unexpected history input.");
        if (operation == MutationCallOperation.Configure)
        {
            ArgumentNullException.ThrowIfNull(configuration);
            digest = configuration.Digest;
        }
        else Errors.Require(configuration is null, "INVALID_ARGUMENT", 2, "Unexpected configuration input.");
        if (operation is MutationCallOperation.RequestReplay or MutationCallOperation.ReadReplay or MutationCallOperation.ClaimProjection or MutationCallOperation.ExecuteProjection)
        {
            Errors.Require(replayId is { } id && id != Guid.Empty && id != request,
                "INVALID_ARGUMENT", 2, "Replay ID must be nonzero and distinct from call correlation.");
            digest = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(
                "UDDL-LOCAL-REPLAY-v1:" + replayId!.Value.ToString("D"))));
        }
        else Errors.Require(replayId is null, "INVALID_ARGUMENT", 2, "Unexpected replay selector.");
        if (operation is MutationCallOperation.AcquireProjectionRead or MutationCallOperation.ReleaseProjectionRead)
        {
            Errors.Require(projectionGeneration != Guid.Empty &&
                (operation == MutationCallOperation.AcquireProjectionRead || projectionGeneration is not null),
                "INVALID_ARGUMENT", 2, "Projection read operation requires a valid generation selector.");
            digest = Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(
                "UDDL-PROJECTION-READ-v1:" + projectionGeneration?.ToString("D"))));
        }
        else Errors.Require(projectionGeneration is null, "INVALID_ARGUMENT", 2, "Unexpected projection generation.");
        return new(target, operation, request, position, digest);
    }

    internal static string ContentDigest(FrozenIntent intent)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("UDDL-CALL-CONTENT-v1"u8);
        // Lookup may carry the original payload for exact reservation recovery.
        // Every result binds frozen content independently of its request identifier.
        hash.AppendData(intent.ManifestCopy());
        hash.AppendData(intent.PayloadCopy());
        return Binary.Hex(hash.GetHashAndReset());
    }

    internal bool Matches(MutationCallBinding other)
        => SameTarget(Target, other.Target) && Operation == other.Operation && Request == other.Request &&
           Position == other.Position && ContentHash == other.ContentHash;

    internal static bool SameTarget(MutationDatabaseTarget a, MutationDatabaseTarget b)
        => a.DatabasePath.Equals(b.DatabasePath, StringComparison.Ordinal) &&
           a.InstanceRoot.Equals(b.InstanceRoot, StringComparison.Ordinal) &&
           a.InstanceId == b.InstanceId && a.Signer == b.Signer && a.LedgerId == b.LedgerId && a.GenesisHash == b.GenesisHash;

    internal static string TargetDigest(MutationDatabaseTarget target)
    {
        using var s = new MemoryStream();
        using var w = new BinaryWriter(s, Binary.Utf8, true);
        w.Write("UDDL-DATABASE-BINDING-v1"u8);
        WriteTarget(w, target);
        return Binary.Hex(SHA256.HashData(s.ToArray()));
    }

    internal static void WriteTarget(BinaryWriter w, MutationDatabaseTarget target)
    {
        // Bind the exact normalized registered spelling. Until an alias is verified,
        // alternate spellings fail closed; a lexical match is not an alias proof.
        w.Write(target.DatabasePath);
        w.Write(target.InstanceRoot);
        w.Write(Binary.GuidBytes(target.InstanceId));
        w.Write(StrictJson.Hex(target.Signer, 32));
        w.Write(StrictJson.Hex(target.LedgerId, 32));
        w.Write(StrictJson.Hex(target.GenesisHash, 64));
    }
}

internal sealed record MutationDatabaseChallenge(Guid Connection, Guid Id, string Nonce, MutationCallBinding Call)
{
    internal byte[] Message()
    {
        Errors.Require(Connection != Guid.Empty && Id != Guid.Empty, "INVALID_ARGUMENT", 2, "Invalid challenge identity.");
        var nonce = StrictJson.Hex(Nonce, 32);
        var hash = StrictJson.Hex(Call.ContentHash, 32);
        using var s = new MemoryStream();
        using var w = new BinaryWriter(s, new UTF8Encoding(false, true), true);
        w.Write("UDDL-DATABASE-AUTH-v1"u8);
        w.Write(Binary.GuidBytes(Connection)); w.Write(Binary.GuidBytes(Id)); w.Write(nonce);
        MutationCallBinding.WriteTarget(w, Call.Target);
        w.Write((byte)Call.Operation); w.Write(Binary.GuidBytes(Call.Request));
        w.Write(Call.Position); w.Write(hash);
        Call.Diagnostic?.Write(w);
        return s.ToArray();
    }
}
internal sealed record MutationDatabaseProof(Guid ChallengeId, string Signature);

// Returned only after consuming a live challenge and verifying the exact call.
// Never deserialize this type from IPC; it is an in-process verification result.
internal sealed class MutationAuthenticatedCall
{
    internal MutationCallBinding Binding { get; }
    internal EventDiagnosticContext? Diagnostic { get; set; }
    private MutationAuthenticatedCall(MutationCallBinding binding) => Binding = binding;

    internal sealed class Challenges : IDisposable
    {
        private const int MaxPending = 4;
        private const long LifetimeMilliseconds = 60000;
        private readonly object gate = new();
        private readonly Guid connection = Guid.NewGuid();
        private readonly Dictionary<Guid, (MutationDatabaseChallenge Challenge, long Issued)> pending = new();
        private bool closed;

        internal MutationDatabaseChallenge Issue(MutationCallBinding call)
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(closed, this);
                long now = Environment.TickCount64;
                foreach (var id in pending.Where(x => now - x.Value.Issued >= LifetimeMilliseconds).Select(x => x.Key).ToArray())
                    pending.Remove(id);
                Errors.Require(pending.Count < MaxPending, "RESOURCE_LIMIT", 5, "Too many outstanding connection challenges.");
                var challenge = new MutationDatabaseChallenge(connection, Guid.NewGuid(), Binary.Hex(RandomNumberGenerator.GetBytes(32)), call);
                pending.Add(challenge.Id, (challenge, now));
                return challenge;
            }
        }
        internal MutationAuthenticatedCall Consume(MutationCallBinding actual, MutationDatabaseProof proof)
        {
            ArgumentNullException.ThrowIfNull(proof);
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(closed, this);
                Errors.Require(pending.Remove(proof.ChallengeId, out var entry), "DATABASE_PROOF_REQUIRED", 4,
                    "Proof has no live single-use challenge on this connection.");
                // Consumption precedes verification: even invalid attempts cannot
                // replay the challenge. A new challenge never creates a new request.
                Errors.Require(Environment.TickCount64 - entry.Issued < LifetimeMilliseconds &&
                    entry.Challenge.Call.Matches(actual) && entry.Challenge.Call.Diagnostic == actual.Diagnostic, "DATABASE_PROOF_MISMATCH", 4,
                    "Challenge expired or does not bind this exact operation, request, content and target.");
                Errors.Require(proof.Signature is { Length: 128 } && Signing.Verify(StrictJson.Hex(actual.Target.Signer, 32),
                    entry.Challenge.Message(), StrictJson.Hex(proof.Signature!, 64)),
                    "DATABASE_PROOF_INVALID", 4, "Database-key possession was not established.");
                return new MutationAuthenticatedCall(actual);
            }
        }
        public void Dispose()
        {
            lock (gate) { closed = true; pending.Clear(); }
        }
    }
}

// The adapter gets a narrow signing operation, not a caller-selected message
// signing API. It reconstructs the domain-separated message from typed fields and
// independently checks the intended call. Its owner retains/disposes the key.
// No seed is returned, logged or transmitted.
internal sealed class MutationDatabaseProofSigner(SigningIdentity identity, MutationDatabaseTarget original)
{
    internal MutationDatabaseProof Sign(MutationDatabaseChallenge challenge, MutationCallBinding intended,
        MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null,
        MutationHistoryInput? historyInput = null)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        ArgumentNullException.ThrowIfNull(intended);
        Errors.Require(MutationCallBinding.SameTarget(original, intended.Target) &&
            identity.InstanceId == original.InstanceId && Binary.Hex(identity.PublicKey) == original.Signer &&
            challenge.Call.Matches(intended) && challenge.Call.Diagnostic == intended.Diagnostic, "DATABASE_PROOF_MISMATCH", 4,
            "Challenge differs from the adapter's original database and intended operation.");
        // Rebuild validated fields rather than sign arbitrary bytes from a peer.
        bool contentOperation = intended.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume or
            MutationCallOperation.Lookup or MutationCallOperation.Cancel or MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent or MutationCallOperation.HistoricalPublication;
        // Replay IDs, read generations and configuration values contribute to the
        // signed content hash. Recompute it from the caller's original typed inputs.
        var validated = MutationCallBinding.Create(intended.Target,
            contentOperation ? MutationCallOperation.Lookup : intended.Operation,
            intended.Request, position: intended.Position, configuration: configuration, replayId: replayId,
            projectionGeneration: projectionGeneration, historyInput: historyInput);
        // The typed call already captured the exact frozen content digest. Lookup
        // can carry that payload, and Cancel always does. Rebuilding either as a
        // payloadless call would sign a different challenge (or reject it locally).
        // Retained-only Lookup/Resume keep their explicit zero-content binding.
        if (contentOperation)
            validated = validated with { Operation = intended.Operation, ContentHash = intended.ContentHash };
        _ = StrictJson.Hex(validated.ContentHash, 32);
        Errors.Require(validated.Matches(intended), "DATABASE_PROOF_MISMATCH", 4,
            "Reconstructed authentication proof differs from the intended call.");
        validated = validated with { Diagnostic = intended.Diagnostic };
        return new(challenge.Id, Binary.Hex(identity.Sign((challenge with { Call = validated }).Message())));
    }
}
