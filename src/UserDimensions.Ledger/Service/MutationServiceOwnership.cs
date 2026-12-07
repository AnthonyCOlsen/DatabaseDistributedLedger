using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    private MutationSharedOwnership? sharedOwnership;
    private long sharedRequestVersion;
    internal MutationDatabaseTarget SharedTarget => databaseTarget;
    internal long SharedRequestVersion => sharedRequestVersion;

    internal void BindSharedOwnership(MutationSharedOwnership ownership)
    {
        if (Environment.CurrentManagedThreadId != ownerThread || entered || sharedOwnership is not null)
            throw new InvalidOperationException("Bind shared ownership once on the idle acquiring thread.");
        sharedOwnership = ownership;
        ownership.Attach(this);
    }

    // Increment before the first effect that can reserve/reassign request or
    // event ownership. Failure cannot leave another location using an old index.
    private void ChangingRequestOwnership()
        => sharedRequestVersion = checked(sharedRequestVersion + 1);

    internal MutationRequestClaim[] CaptureSharedRequests()
    {
        Enter();
        try
        {
            ValidateOriginalTarget(ledger, databaseTarget);
            MutationServiceStorage.ValidateBinding(ledger, serviceRoot, checkpointRoot, databaseTarget);
            var permission = DatabaseBinding();
            var canceled = new Dictionary<Guid, MutationCancellationRead>();
            var requests = InventoryRequests(canceled);
            var claims = new List<MutationRequestClaim>(requests.Count + canceled.Count);
            foreach (var pair in requests)
            {
                SamePermission(pair.Value.Registration, permission);
                var intent = pair.Value;
                claims.Add(new(intent.Request, intent.Business, intent.Registration,
                    intent.FrozenContentHash,
                    Array.AsReadOnly(Enumerable.Range(0, intent.Count).Select(intent.BlockAt).ToArray())));
            }
            foreach (var pair in canceled)
            {
                SamePermission(pair.Value.Registration, permission);
                claims.Add(new(pair.Key, pair.Value.Business, pair.Value.Registration, pair.Value.FrozenContentHash,
                    Array.AsReadOnly(pair.Value.Blocks.ToArray()), IsCancellation: true, CancellationConfirmed: pair.Value.Confirmed));
            }
            claims.AddRange(retainedGenerations.CaptureClaims());
            Errors.Require(claims.Select(c => c.Request).Distinct().Count() == claims.Count &&
                claims.SelectMany(c => c.Blocks).Distinct().Count() == claims.Sum(c => c.Blocks.Count),
                "REQUEST_CONFLICT", 4, "Active and retained generations have conflicting request/event ownership.");
            return claims.ToArray();
        }
        finally { entered = false; }
    }
}
