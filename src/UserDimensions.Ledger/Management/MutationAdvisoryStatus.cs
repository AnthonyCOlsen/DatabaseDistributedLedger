using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// A finite advisory observation of the acquired original context. No event bytes,
// request custody, publication receipt or reusable signing permission is returned.
internal sealed record MutationRoutedStatus(MutationDatabaseTarget Target, Guid Correlation,
    bool Authorized, int RetainedCount, int PendingCount, int QuarantinedCount);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedStatus Status(MutationAuthenticatedCall call, Guid correlation)
    {
        Enter();
        try
        {
            RequireCall(call, MutationCallOperation.Status, correlation);
            _ = DatabaseBinding();
            RequireHistoryFacts();
            ledger.RequireSettledMutationArtifacts();
            var observed = ledger.CaptureManagedStatus();
            history.Verify(observed.Local);
            history.VerifySharedCandidates(observed.Local, ledger.Limits);
            return new(databaseTarget, correlation, observed.Authorized,
                observed.Local.Blocks.Count,
                observed.Local.Blocks.Count(x => x.Status == "pending"),
                observed.Local.Blocks.Count(x => x.Status == "quarantined"));
        }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    internal MutationRoutedStatus? ReadServiceStatus()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (serviceTarget is null) return null;
        if (!MutationClientPlatform.Supported)
            throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4,
                "Registered advisory status requires its installed service.");
        return MutationLegacyRouting.Status(serviceTarget);
    }

    internal (AuthorizationSnapshot Local, bool Authorized) CaptureManagedStatus()
    {
        var binding = Bound();
        var inventory = Inventory();
        var local = AuthorizationReplay.Evaluate(inventory.Select(x => x.Block), binding);
        var shared = AuthorizationReplay.Evaluate(KnownMutationHistory(inventory), binding);
        // Current authority is checked again by every new signing operation.
        // This read does not reclassify names or resolve pending request custody.
        return (local, local.AuthorizedKeys.Contains(PublicKey) && shared.AuthorizedKeys.Contains(PublicKey));
    }
}
