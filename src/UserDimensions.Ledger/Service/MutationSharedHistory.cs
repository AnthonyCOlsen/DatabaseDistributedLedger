using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Authenticated known history shared by the one local ledger owner. A retained
// byte snapshot is not a durability receipt at any other destination. No signer,
// key, service credential or publication operation is exposed here.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationSharedHistory
{
    private const long MaxHistoryBytes = 128L * 1024 * 1024;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly Dictionary<string, Member> members = new(Paths.Comparer);
    private readonly LedgerBinding binding;
    internal bool HasOtherLocations => members.Count > 1;

    internal MutationSharedHistory(IEnumerable<MutationDatabaseTarget> targets)
    {
        var registered = targets.ToArray();
        Errors.Require(registered.Length is > 0 and <= 64, "SERVICE_BINDING_MISMATCH", 4, "Invalid shared history membership.");
        binding = new(registered[0].LedgerId, registered[0].GenesisHash);
        foreach (var target in registered) Register(target);
    }

    internal void Register(MutationDatabaseTarget target)
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Shared history requires its ledger owner thread.");
        Errors.Require(target.LedgerId == binding.LedgerId && target.GenesisHash == binding.GenesisHash,
            "SERVICE_BINDING_MISMATCH", 4, "A history owner must preserve one exact ledger and full genesis.");
        if (members.TryGetValue(target.DatabasePath, out var member))
        {
            if (member.Target == target) return;
            Errors.Require(member.Service is null && member.Target.InstanceRoot == target.InstanceRoot,
                "CONTEXT_RELEASE_UNCERTAIN", 4, "Prior generation still owns this history index.");
            member.Target = target;
            member.Trusted = false; // Preserve known originals across the generation change.
            return;
        }
        Errors.Require(members.Count < 64, "RESOURCE_LIMIT", 5, "Shared history membership is full.");
        members.Add(target.DatabasePath, new Member(target));
    }

    private Member Find(MutationService service)
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Shared history requires its ledger owner thread.");
        var target = service.SharedTarget;
        if (!members.TryGetValue(target.DatabasePath, out var member) || member.Target != target)
            throw new InvalidOperationException("Service is not registered in this history group.");
        return member;
    }

    internal void RevalidateReaders()
    {
        foreach (var member in members.Values) member.Service?.RevalidateReaders();
    }

    internal void Attach(MutationService service)
    {
        var member = Find(service);
        if (member.Service is not null) throw new InvalidOperationException("History location already has an owner.");
        RevalidateReaders();
        member.Service = service;
        member.Trusted = false;
        Refresh(service);
    }

    internal void Refresh(MutationService service)
    {
        var member = Find(service);
        if (!ReferenceEquals(member.Service, service)) throw new InvalidOperationException("History owner changed.");
        // Keep the first location's authenticated knowledge before it can go
        // inactive. Later membership must not turn a clean local outage into
        // missing shared knowledge merely because it once had no peers here.
        // Unknown/dirty transitions still invalidate this cache; no new receipt
        // or restored-state guarantee is derived from retaining the snapshot.
        TryRefresh(member);
    }

    private void TryRefresh(Member member)
    {
        if (member.Service is not { } service) return;
        bool previousSafetyEstablished = member.Trusted && member.Version == service.SharedHistoryVersion;
        if (previousSafetyEstablished && member.ObservationVersion == service.SharedHistoryObservationVersion) return;
        member.Trusted = false;
        try
        {
            var blocks = service.CaptureSharedHistory();
            long bytes = blocks.Sum(b => checked(b.Raw.LongLength * 8 + b.EventBytes.LongLength * 4 + 256));
            Errors.Require(bytes + members.Values.Where(m => !ReferenceEquals(m, member)).Sum(m => m.Bytes) <= MaxHistoryBytes,
                "RESOURCE_LIMIT", 5, "Shared authenticated history exceeds its bounded working set.");
            if (member.Blocks is not null)
            {
                var hashes = blocks.Select(b => b.Hash).ToHashSet(StringComparer.Ordinal);
                Errors.Require(member.Blocks.All(b => hashes.Contains(b.Hash)), "SHARED_HISTORY_ROLLBACK", 4,
                    "Reopen cannot forget previously known authenticated originals.");
            }
            member.Blocks = blocks;
            member.Bytes = bytes;
            member.Version = service.SharedHistoryVersion;
            member.ObservationVersion = service.SharedHistoryObservationVersion;
            member.Trusted = true;
            member.Error = null;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            member.Error = e is LedgerException ledgerError ? ledgerError.Code : "SHARED_HISTORY_UNAVAILABLE";
            // An exact copy of already-known bytes adds no new shared authority,
            // request or GUID fact. Preserve the previous authenticated knowledge
            // while the copy's local namespace/checkpoint remains unresolved.
            // A novel import/signature or unverified reopen never gets this fallback.
            member.Trusted = previousSafetyEstablished;
            if (previousSafetyEstablished) member.ObservationVersion = service.SharedHistoryObservationVersion;
        }
    }

    internal void Detach(MutationService service)
    {
        var member = Find(service);
        if (!ReferenceEquals(member.Service, service)) return;
        if (member.Version != service.SharedHistoryVersion) member.Trusted = false;
        member.Service = null;
    }

    private IEnumerable<Member> Others(MutationService service)
    {
        var origin = Find(service);
        foreach (var member in members.Values)
        {
            if (ReferenceEquals(member, origin)) continue;
            TryRefresh(member);
            Errors.Require(member.Trusted && member.Blocks is not null, "SHARED_HISTORY_UNRESOLVED", 4,
                "Dependent canonical history is unestablished; a different location does not establish independence.");
            yield return member;
        }
    }

    internal IReadOnlyList<SignedBlock> Known(MutationService service, IReadOnlyList<SignedBlock> local)
    {
        var known = local.ToList();
        foreach (var other in Others(service)) known.AddRange(other.Blocks!);
        return known.DistinctBy(b => b.Hash).ToArray();
    }

    internal bool IsKnownElsewhere(MutationService service, SignedBlock candidate)
    {
        bool found = false;
        foreach (var member in Others(service))
            foreach (var block in member.Blocks!.Where(b => b.Id == candidate.Id))
            {
                Errors.Require(block.Hash == candidate.Hash && block.Raw.AsSpan().SequenceEqual(candidate.Raw),
                    "BLOCK_GUID_CONFLICT", 4, "Incoming recovery differs from a known original at another location.");
                found = true;
            }
        return found;
    }

    internal void RequireNoOtherOriginal(MutationService service, Guid block)
    {
        foreach (var other in Others(service))
            Errors.Require(!other.Blocks!.Any(b => b.Id == block), "ORIGINAL_REQUIRES_RECONCILIATION", 4,
                "An original already exists at another location; never claim absence or create a second signature.");
    }

    // This is maintenance selection, not an originating COMMIT condition. The
    // destination still verifies the bytes through its normal authenticated import
    // path. A local copy failure never rewrites another request's publication result.
    internal byte[]? NextMaintenance(MutationService service)
    {
        var origin = Find(service);
        if (members.Count == 1) return null;
        TryRefresh(origin);
        Errors.Require(origin.Trusted && origin.Blocks is not null, "SHARED_HISTORY_UNRESOLVED", 4,
            "Location history is not ready for independent maintenance.");
        var known = Known(service, origin.Blocks!);
        var snapshot = AuthorizationReplay.Evaluate(known, binding);
        var present = origin.Blocks!.Select(b => b.Hash).ToHashSet(StringComparer.Ordinal);
        var missing = SignedBlock.Ordered(snapshot.Blocks
            .Where(b => b.Status == "retained" && b.Authorization == "authorized" && !present.Contains(b.Block.Hash))
            .Select(b => b.Block)).ToArray();
        // Missing authority prerequisites take precedence over relational data.
        var next = missing.FirstOrDefault(b => b.IsGenesis || b.Event?.Kind is 0x20 or 0x21) ?? missing.FirstOrDefault();
        if (next is null) return null;
        Errors.Require(next.Raw.Length <= MutationLimits.MaxSignedCandidateBytes, "RESOURCE_LIMIT", 5,
            "Maintenance original exceeds the bounded existing import route.");
        return next.Raw.ToArray();
    }

    private sealed class Member(MutationDatabaseTarget target)
    {
        internal MutationDatabaseTarget Target = target;
        internal MutationService? Service;
        internal SignedBlock[]? Blocks;
        internal bool Trusted;
        internal long Version, ObservationVersion, Bytes;
        internal string? Error;
    }
}
