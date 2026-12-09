using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Per-request private service artifacts. Neither record is a ledger publication
// or SQL P/A. Signed consent is released only after exact namespace confirmation
// and its independent checkpoint. All uncertain/partial artifacts are preserved.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationConsentStore : IDisposable
{
    private const int IntentSize = 168, ResultSize = 317, MaxRequests = 1024;
    private readonly string root;
    private readonly MutationDatabaseTarget target;
    private readonly byte[] key;
    private readonly MutationCheckpoints checkpoints;
    private readonly DurableFiles files;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private bool disposed;
    private sealed record Artifact(string Path, byte[] Bytes);

    internal MutationConsentStore(string serviceRoot, MutationDatabaseTarget target,
        ReadOnlySpan<byte> credential, MutationCheckpoints checkpoints, DurableFiles files)
    {
        if (credential.Length != 32) throw new ArgumentException("Invalid service credential.");
        MutationServiceStorage.ValidatePrivateRoot(serviceRoot, requireProtected: true);
        root = Path.Combine(serviceRoot, "consents-v1");
        this.target = target; this.checkpoints = checkpoints; this.files = files;
        key = credential.ToArray();
    }

    private void CheckOwner()
    {
        if (ownerThread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Consent storage requires its service owner.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }

    private HashSet<Guid> Inventory(Action? checkBudget = null)
    {
        Paths.Safe(root);
        var ids = new HashSet<Guid>();
        if (!MutationServiceStorage.ExistsOrRefuse(root)) return ids;
        MutationServiceStorage.ValidatePrivateRoot(root);
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            checkBudget?.Invoke();
            var name = Path.GetFileName(path);
            Errors.Require(ids.Count < MaxRequests && Guid.TryParseExact(name, "N", out var id) &&
                id != Guid.Empty && name == id.ToString("N") && ids.Add(id),
                "CONSENT_RECOVERY_REQUIRED", 4, "Unexplained or excessive consent request inventory.");
            MutationServiceStorage.ValidatePrivateRoot(path);
        }
        return ids;
    }

    private byte[] Packet(string magic, Guid request, byte[] payload)
    {
        using var stream = new MemoryStream();
        stream.Write(Binary.Utf8.GetBytes(magic));
        stream.Write(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32));
        stream.Write(Binary.GuidBytes(request));
        stream.Write(payload);
        var body = stream.ToArray();
        return body.Concat(HMACSHA256.HashData(key, body)).ToArray();
    }

    private static bool Temporary(string name)
        => name.Length == 42 && name.StartsWith(".uddl-", StringComparison.Ordinal) &&
            name.EndsWith(".tmp", StringComparison.Ordinal) &&
            Guid.TryParseExact(name.AsSpan(6, 32), "N", out var id) &&
            id != Guid.Empty && name.Substring(6, 32) == id.ToString("N");

    private (Artifact? Intent, Artifact? Result) ReadArtifacts(Guid request, string slot, MutationConsentInput? input)
    {
        Artifact? intent = null, result = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            MutationServiceStorage.ValidatePrivateFile(path);
            var bytes = Paths.ReadBounded(path, ResultSize);
            Errors.Require(bytes.Length is IntentSize or ResultSize &&
                bytes.AsSpan(8, 32).SequenceEqual(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32)) &&
                bytes.AsSpan(40, 16).SequenceEqual(Binary.GuidBytes(request)) &&
                CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32), HMACSHA256.HashData(key, bytes.AsSpan(..^32))),
                "CONSENT_RECOVERY_REQUIRED", 4, "Consent artifact authentication or binding is incomplete.");
            var name = Path.GetFileName(path);
            if (bytes.AsSpan(0, 8).SequenceEqual("UDDLCNI1"u8))
            {
                Errors.Require(intent is null && bytes.Length == IntentSize &&
                    (name is "intent" or ".confirm-intent" || Temporary(name)) &&
                    new Guid(bytes.AsSpan(56, 16), true) != Guid.Empty &&
                    (input is null || bytes.AsSpan(72, 64).SequenceEqual(input.Encode(target))),
                    "CONSENT_CONFLICT", 4, "Consent intent differs or has conflicting artifacts.");
                _ = MutationConsentInput.Decode(target, bytes.AsSpan(72, 64).ToArray());
                intent = new(path, bytes);
            }
            else
            {
                Errors.Require(result is null && bytes.Length == ResultSize &&
                    bytes.AsSpan(0, 8).SequenceEqual("UDDLCNR1"u8) &&
                    (name is "result" or ".confirm-result" || Temporary(name)),
                    "CONSENT_RECOVERY_REQUIRED", 4, "Unexplained or conflicting signed consent artifact.");
                var consent = RevocationConsent.Parse(bytes.AsSpan(56, 229).ToArray());
                Errors.Require(consent.LedgerId == target.LedgerId &&
                    Binary.Hex(consent.Countersigner) == target.Signer, "CONSENT_CONFLICT", 4,
                    "Signed consent differs from the original database identity.");
                input?.RequireResult(target, consent);
                result = new(path, bytes);
            }
        }
        return (intent, result);
    }

    private void Confirm(string destination, Artifact artifact)
    {
        if (Temporary(Path.GetFileName(artifact.Path)))
        {
            Errors.Require(!MutationServiceStorage.ExistsOrRefuse(destination) &&
                !MutationServiceStorage.ExistsOrRefuse(Path.Combine(Path.GetDirectoryName(destination)!, ".confirm-" + Path.GetFileName(destination))),
                "CONSENT_CONFLICT", 4, "A different namespace artifact already owns this consent.");
            files.Confirm(artifact.Path, artifact.Bytes);
            files.Move(artifact.Path, destination);
        }
        else files.ConfirmNamespace(destination, artifact.Bytes);
        Errors.Require(Paths.ReadBounded(destination, ResultSize).AsSpan().SequenceEqual(artifact.Bytes),
            "CONSENT_DURABILITY_UNCERTAIN", 6, "Consent namespace confirmation lacks exact readback.");
    }

    private static MutationCheckpointValue Value(ulong version, byte[] bytes)
        => new(version, Binary.Hex(SHA256.HashData(bytes)));

    internal RevocationConsent Obtain(Guid request, MutationConsentInput input, bool recoverOnly,
        Func<Guid, RevocationConsent> create, Action<RevocationConsent> validateOriginal)
    {
        CheckOwner();
        Errors.Require(request != Guid.Empty, "INVALID_ARGUMENT", 2, "Consent correlation is required.");
        _ = input.Encode(target);
        // Explicit reset retires this request only, not its key or location.
        // Pending/missing/conflicting fences fail closed before any signature,
        // namespace completion or new consent intent. Issued bytes are retained.
        var retirement = ReadResetFence(request);
        Errors.Require(retirement is null,
            retirement?.Confirmed == true ? "CONSENT_RESET_FENCED" : "CONSENT_RESET_UNCONFIRMED", 4,
            "This consent request has confirmed or pending reset fencing; preserve and reconcile its original artifacts.");
        var ids = Inventory();
        var witnesses = checkpoints.ConsentIdentities();
        var view = checkpoints.ReadConsent(request);
        var slot = Path.Combine(root, request.ToString("N"));
        Artifact? intent = null, result = null;
        if (ids.Contains(request)) (intent, result) = ReadArtifacts(request, slot, input);
        if (intent is null)
        {
            Errors.Require(!recoverOnly && !ids.Contains(request) && !witnesses.Contains(request) &&
                view.Committed is null && view.Pending is null && result is null,
                "CONSENT_RECOVERY_REQUIRED", 4,
                "Missing original consent intent cannot be replaced or inferred from absent result bytes.");
            Errors.Require(ids.Union(witnesses).Count() < MaxRequests, "RESOURCE_LIMIT", 5,
                "Retained consent request capacity is exhausted.");
            // The independent pending witness precedes local intent publication.
            // A missing intent after this point blocks; it never generates another
            // block GUID. No signature is authorized until preparation commits.
            var block = Guid.NewGuid();
            var bytes = Packet("UDDLCNI1", request, Binary.GuidBytes(block).Concat(input.Encode(target)).ToArray());
            checkpoints.StageConsent(request, Value(0, bytes));
            files.Directory(root);
            files.Directory(slot);
            files.Publish(Path.Combine(slot, "intent"), bytes);
            (intent, result) = ReadArtifacts(request, slot, input);
            view = checkpoints.ReadConsent(request);
        }
        Errors.Require(intent is not null, "CONSENT_RECOVERY_REQUIRED", 4, "Original consent intent is unavailable.");
        var prepared = Value(0, intent!.Bytes);
        if (view.Committed is null)
        {
            Errors.Require(result is null && view.Pending == prepared,
                "CONSENT_RECOVERY_REQUIRED", 4, "Consent preparation witness is inconsistent.");
            Confirm(Path.Combine(slot, "intent"), intent);
            checkpoints.StageConsent(request, prepared);
            checkpoints.Commit(MutationCheckpointKind.Consent, request, prepared);
        }
        else
        {
            Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.Consent, request) == prepared,
                "CONSENT_CONFLICT", 4, "Independent original consent intent differs.");
            Confirm(Path.Combine(slot, "intent"), intent);
        }
        view = checkpoints.ReadConsent(request);
        var blockId = new Guid(intent.Bytes.AsSpan(56, 16), true);
        if (result is null)
        {
            Errors.Require(view.Committed == prepared && view.Pending is null,
                "CONSENT_RECOVERY_REQUIRED", 4,
                "An uncertain or missing previously confirmed signed result cannot be replaced.");
            var consent = create(blockId); // Actual UTC/current authority, under the same service owner.
            input.RequireResult(target, consent);
            Errors.Require(consent.BlockId == blockId, "CONSENT_CONFLICT", 4, "Consent changed the original block GUID.");
            var bytes = Packet("UDDLCNR1", request, consent.Encode());
            files.Publish(Path.Combine(slot, "result"), bytes);
            (_, result) = ReadArtifacts(request, slot, input);
        }
        Errors.Require(result is not null, "CONSENT_RECOVERY_REQUIRED", 4, "Signed consent is unavailable.");
        var original = RevocationConsent.Parse(result!.Bytes.AsSpan(56, 229).ToArray());
        Errors.Require(original.BlockId == blockId, "CONSENT_CONFLICT", 4, "Signed consent differs from its original intent.");
        validateOriginal(original);
        var completed = Value(1, result.Bytes);
        Errors.Require((view.Committed == prepared && (view.Pending is null || view.Pending == completed)) ||
            (view.Committed == completed && view.Pending is null), "CONSENT_RECOVERY_REQUIRED", 4,
            "Signed consent disagrees with independent freshness evidence.");
        Confirm(Path.Combine(slot, "result"), result);
        checkpoints.StageConsent(request, completed);
        checkpoints.Commit(MutationCheckpointKind.Consent, request, completed);
        return original; // Original bytes and time; no expiry refresh or new signature.
    }

    internal sealed record InspectionRow(Guid Request, string Code, bool Read,
        bool IntentCheckpointConfirmed = false, bool SignedArtifactObserved = false,
        bool ResultCheckpointConfirmed = false, bool UnfinishedNamespace = false,
        Guid? ReservedBlock = null, string? IntentDigest = null, string? SignedDigest = null,
        long? SigningTimestamp = null, string? OuterSigner = null, string? RevokedSigner = null,
        bool ResetFenceObserved = false, bool ResetFenceConfirmed = false);
    internal sealed record Inspection(string Code, bool Read, IReadOnlyList<InspectionRow> Requests);

    // Requires the existing exclusive service owner, or the same offline
    // machine/root/identity/service ownership as request inspection. Reads only:
    // no Confirm, Stage, Commit, creation or signing.
    // Even a confirmed result cannot prove whether a caller received the consent
    // or another master subsequently published a block using it.
    internal Inspection Inspect(ResourceLimits limits, CancellationToken stop)
    {
        CheckOwner();
        var watch = System.Diagnostics.Stopwatch.StartNew();
        CheckBudget();
        var local = Inventory(CheckBudget);
        var ids = new HashSet<Guid>(local);
        foreach (var id in checkpoints.ConsentIdentities())
        {
            CheckBudget();
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequests, "RESOURCE_LIMIT", 5,
                "Combined consent and independent witness inventory exceeds its bound.");
            ids.Add(id);
        }
        foreach (var id in ResetIdentities(CheckBudget))
        {
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequests, "RESOURCE_LIMIT", 5,
                "Combined consent/reset inventory exceeds its bound.");
            ids.Add(id);
        }
        var rows = new List<InspectionRow>(ids.Count);
        foreach (var id in ids.Order())
        {
            CheckBudget();
            try
            {
                var view = checkpoints.ReadConsent(id);
                Errors.Require(local.Contains(id), "CONSENT_RECOVERY_REQUIRED", 4,
                    "Independent consent witness has no local original artifacts.");
                var (intent, result) = ReadArtifacts(id, Path.Combine(root, id.ToString("N")), null);
                Errors.Require(intent is not null, "CONSENT_RECOVERY_REQUIRED", 4,
                    "Original consent intent is unavailable; no replacement is permitted.");
                var retirement = ReadResetFence(id);
                var prepared = Value(0, intent!.Bytes);
                var initial = checkpoints.ReadInitial(MutationCheckpointKind.Consent, id);
                bool initialMatches = initial == prepared;
                bool preparationConfirmed = initialMatches && view.Committed is not null;
                bool unfinished = Path.GetFileName(intent.Path) != "intent";
                var reserved = new Guid(intent.Bytes.AsSpan(56, 16), true);
                var input = MutationConsentInput.Decode(target, intent.Bytes.AsSpan(72, 64).ToArray());
                if (result is null)
                {
                    Errors.Require((view.Committed is null && view.Pending == prepared && initialMatches) ||
                        (view.Committed == prepared && view.Pending is null && preparationConfirmed),
                        "CONSENT_RECOVERY_REQUIRED", 4,
                        "Missing signed result conflicts with original consent checkpoint evidence.");
                    rows.Add(new(id, "CONSENT_INTENT_OBSERVED", true, preparationConfirmed,
                        UnfinishedNamespace: unfinished, ReservedBlock: reserved, IntentDigest: prepared.Digest,
                        OuterSigner: input.OuterSigner, RevokedSigner: input.RevokedSigner));
                }
                else
                {
                    var consent = RevocationConsent.Parse(result.Bytes.AsSpan(56, 229).ToArray());
                    input.RequireResult(target, consent);
                    Errors.Require(consent.BlockId == new Guid(intent.Bytes.AsSpan(56, 16), true),
                        "CONSENT_CONFLICT", 4, "Signed consent changed its originally reserved block GUID.");
                    var completed = Value(1, result.Bytes);
                    Errors.Require(preparationConfirmed &&
                        ((view.Committed == prepared && (view.Pending is null || view.Pending == completed)) ||
                         (view.Committed == completed && view.Pending is null)),
                        "CONSENT_RECOVERY_REQUIRED", 4,
                        "Signed consent lacks matching original preparation and result evidence.");
                    unfinished |= Path.GetFileName(result.Path) != "result";
                    rows.Add(new(id, "SIGNED_CONSENT_OBSERVED", true, true, true,
                        view.Committed == completed && view.Pending is null, unfinished,
                        reserved, prepared.Digest, Binary.Hex(SHA512.HashData(result.Bytes.AsSpan(56, 229))),
                        consent.Timestamp, input.OuterSigner, input.RevokedSigner));
                }
                rows[^1] = rows[^1] with { ResetFenceObserved = retirement is not null,
                    ResetFenceConfirmed = retirement?.Confirmed == true };
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                rows.Add(new(id, e is LedgerException le ? le.Code : "CONSENT_EVIDENCE_UNAVAILABLE", false));
            }
        }
        CheckBudget();
        return new("CONSENT_CORRESPONDENCE_OBSERVED", rows.All(row => row.Read), rows.AsReadOnly());

        void CheckBudget()
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Consent inspection exceeded its time bound.");
        }
    }
    public void Dispose()
    {
        CheckOwner();
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }
}