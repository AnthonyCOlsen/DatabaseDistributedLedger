using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Ownership metadata only. This cannot prove P, A, publication, authority or
// durability, and never exports payloads or credentials.
internal sealed record MutationRequestClaim(Guid Request, Guid Business, MutationRegistration Registration,
    string ContentHash, IReadOnlyList<Guid> Blocks, bool IsCancellation = false, bool CancellationConfirmed = false);

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationSharedOwnership
{
    private const long MaxIndexBytes = 128L * 1024 * 1024;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly Dictionary<string, Member> members = new(Paths.Comparer);

    internal MutationSharedOwnership(IEnumerable<MutationDatabaseTarget> targets)
    {
        foreach (var target in targets) Register(target);
    }

    internal void Register(MutationDatabaseTarget target)
    {
        CheckOwner();
        if (members.TryGetValue(target.DatabasePath, out var member))
        {
            if (member.Target == target) return;
            Errors.Require(member.Service is null && member.Target.LedgerId == target.LedgerId &&
                member.Target.GenesisHash == target.GenesisHash && member.Target.InstanceRoot == target.InstanceRoot,
                "CONTEXT_RELEASE_UNCERTAIN", 4, "Prior generation still owns this request index.");
            member.Target = target;
            member.Trusted = false; // Keep old claims: the new capture must include them.
            return;
        }
        Errors.Require(members.Count < 64, "RESOURCE_LIMIT", 5, "Shared ownership membership is full.");
        // Unknown until the original persisted request inventory has been read.
        // Existing members keep all previously established claims.
        members.Add(target.DatabasePath, new Member(target));
    }

    private void CheckOwner()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Shared facts require their ledger owner thread.");
    }

    private Member Find(MutationService service)
    {
        CheckOwner();
        var target = service.SharedTarget;
        if (!members.TryGetValue(target.DatabasePath, out var member) || member.Target != target)
            throw new InvalidOperationException("Service is not registered in this dependency group.");
        return member;
    }

    internal void Attach(MutationService service)
    {
        var member = Find(service);
        if (member.Service is not null) throw new InvalidOperationException("Location already has a live shared owner.");
        member.Service = service;
        member.Trusted = false; // Reopen must verify its actual persisted evidence.
        Refresh(service);
    }

    internal void Refresh(MutationService service)
    {
        var member = Find(service);
        if (!ReferenceEquals(member.Service, service)) throw new InvalidOperationException("Shared owner changed.");
        // Capture even the first location while its owner is live. A second
        // location can join after this one stops; deferring until then would
        // discard facts already available under the original owner. The version
        // fast path avoids recapturing an unchanged inventory on every turn.
        TryRefresh(member);
    }

    private void TryRefresh(Member member)
    {
        if (member.Service is not { } service) return;
        if (member.Trusted && member.Version == service.SharedRequestVersion) return;
        member.Trusted = false;
        try
        {
            var captured = service.CaptureSharedRequests();
            var next = captured.ToDictionary(c => c.Request);
            long bytes = captured.Sum(c => 256L + c.Blocks.Count * 16L);
            Errors.Require(bytes + members.Values.Where(m => !ReferenceEquals(m, member)).Sum(m => m.Bytes) <= MaxIndexBytes,
                "RESOURCE_LIMIT", 5, "Shared request ownership exceeds its bounded memory.");
            if (member.Claims is not null)
                foreach (var prior in member.Claims)
                    Errors.Require(next.TryGetValue(prior.Request, out var current) && SameClaim(prior, current),
                        "SHARED_REQUEST_ROLLBACK", 4, "Reopened state cannot forget or reassign retained request ownership.");
            member.Claims = captured;
            member.Bytes = bytes;
            member.Version = service.SharedRequestVersion;
            member.Trusted = true;
            member.Error = null;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            member.Error = e is LedgerException ledgerError ? ledgerError.Code : "SHARED_REQUEST_UNAVAILABLE";
            // Preserve the previous metadata, but never use an old snapshot after
            // a possible ownership-changing effect or an unverified reopen.
        }
    }

    private static bool SameClaim(MutationRequestClaim a, MutationRequestClaim b)
        => a.Request == b.Request && a.Business == b.Business && a.Registration == b.Registration &&
           a.ContentHash == b.ContentHash && a.Blocks.SequenceEqual(b.Blocks) && a.IsCancellation == b.IsCancellation &&
           (!a.CancellationConfirmed || b.CancellationConfirmed);

    internal void Detach(MutationService service)
    {
        var member = Find(service);
        if (!ReferenceEquals(member.Service, service)) return;
        if (member.Version != service.SharedRequestVersion) member.Trusted = false;
        member.Service = null;
        // A known clean location-local failure does not erase shared facts.
        // A dirty/unobserved transition remains unknown until exact reopen repair.
    }

    internal void RequireOriginalDestination(MutationService service, FrozenIntent intent)
        => RequireOriginalDestination(service, intent.Request, intent.Business,
            Enumerable.Range(0, intent.Count).Select(i => intent.EventAt(i).BlockId));

    internal void RequireCancellationDestination(MutationService service, MutationCancellationRead cancellation)
        => RequireOriginalDestination(service, cancellation.Request, cancellation.Business, cancellation.Blocks);

    private void RequireOriginalDestination(MutationService service, Guid request, Guid business, IEnumerable<Guid> blockIds)
    {
        var origin = Find(service);
        if (members.Count == 1) return;
        var blocks = blockIds.ToHashSet();
        foreach (var member in members.Values)
        {
            if (ReferenceEquals(member, origin)) continue;
            TryRefresh(member);
            Errors.Require(member.Trusted && member.Claims is not null, "SHARED_REQUEST_UNRESOLVED", 4,
                "A dependent location has unestablished request/GUID ownership; reconcile its original evidence.");
            foreach (var prior in member.Claims!)
            {
                Errors.Require(prior.Request != request, "REQUEST_DESTINATION_CONFLICT", 4,
                    "This request belongs to another original location; do not retarget or resubmit it.");
                Errors.Require(prior.Registration.Application != origin.Target.InstanceId || prior.Business != business ||
                    (prior.IsCancellation && prior.CancellationConfirmed),
                    "REQUEST_CONFLICT", 4, "This database identity already owns that business operation at another location.");
                Errors.Require(!prior.Blocks.Any(blocks.Contains), "REQUEST_CONFLICT", 4,
                    "An event GUID is reserved by another location's original request or disposition.");
            }
        }
    }

    private sealed class Member(MutationDatabaseTarget target)
    {
        internal MutationDatabaseTarget Target = target;
        internal MutationService? Service;
        internal MutationRequestClaim[]? Claims;
        internal bool Trusted;
        internal long Version, Bytes;
        internal string? Error;
    }
}
