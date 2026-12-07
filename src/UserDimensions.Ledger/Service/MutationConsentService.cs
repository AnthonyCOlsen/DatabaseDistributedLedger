using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal byte[] CountersignConsent(MutationAuthenticatedCall call, Guid request,
        MutationConsentInput input, bool recoverOnly)
    {
        Enter();
        try
        {
            RequireCall(call, recoverOnly ? MutationCallOperation.RecoverConsent : MutationCallOperation.CreateConsent,
                request, consent: input);
            var permission = DatabaseBinding();
            retainedGenerations.RequireConsentRequest(request);
            using var store = new MutationConsentStore(serviceRoot, databaseTarget, credential.Key, checkpoints, serviceFiles);
            var result = store.Obtain(request, input, recoverOnly,
                block => {
                    // A revocation consent is a new service signature, not an
                    // already-authenticated incoming block. Unresolved producer
                    // binding cannot borrow the ingestion exemption.
                    SamePermission(permission, DatabaseBinding());
                    RequireWritableFacts();
                    ledger.RequireSettledMutationArtifacts();
                    history.VerifySharedCandidates(ledger.EvaluateRetained(), ledger.Limits);
                    return ledger.CreateManagedConsent(block, input);
                },
                original => {
                    RequireHistoryFacts();
                    ledger.ValidateManagedConsent(original);
                });
            return result.Encode();
        }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    // Only the owned service reaches this method. The public compatibility API
    // does not lend its client proof key for direct countersigning.
    internal RevocationConsent CreateManagedConsent(Guid block, MutationConsentInput input)
    {
        var binding = Bound();
        var target = new MutationDatabaseTarget(Root + ".DLDB", Root, Manifest.InstanceId, PublicKey,
            binding.LedgerId, binding.GenesisHash);
        _ = input.Encode(target);
        long time = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var outer = StrictJson.Hex(input.OuterSigner, 32);
        var revoked = StrictJson.Hex(input.RevokedSigner, 32);
        RequireConsentAuthority(block, time, outer, requireCurrent: true);
        var message = Signing.RevocationIntent(binding.LedgerId, block, time, outer, revoked, identity.PublicKey);
        return new(binding.LedgerId, block, time, outer, revoked, identity.PublicKey, identity.Sign(message));
    }

    internal void ValidateManagedConsent(RevocationConsent original)
    {
        var binding = Bound();
        _ = RevocationConsent.Parse(original.Encode());
        Errors.Require(original.LedgerId == binding.LedgerId && Binary.Hex(original.Countersigner) == PublicKey,
            "CONSENT_CONFLICT", 4, "Retained consent differs from the original signing identity.");
        // Returning retained bytes neither refreshes their timestamp nor creates
        // fresh signing authority. Final block publication checks expiry/current
        // authority independently at its own actual signing time.
        RequireConsentAuthority(original.BlockId, original.Timestamp, original.OuterSigner, requireCurrent: false);
    }

    private void RequireConsentAuthority(Guid block, long time, byte[] outer, bool requireCurrent)
    {
        var binding = Bound();
        var local = Inventory();
        var known = KnownMutationHistory(local);
        string outerKey = Binary.Hex(outer);
        bool Before(SignedBlock b) => b.Timestamp < time ||
            (b.Timestamp == time && (Binary.CompareGuid(b.Id, block) < 0 ||
                (b.Id == block && b.Signer.AsSpan().SequenceCompareTo(outer) < 0)));
        foreach (var history in new[] { local.Select(e => e.Block).ToArray(), known.ToArray() })
        {
            if (requireCurrent)
            {
                var current = AuthorizationReplay.Evaluate(history, binding);
                Errors.Require(current.AuthorizedKeys.Contains(PublicKey) && current.AuthorizedKeys.Contains(outerKey),
                    "NOT_AUTHORIZED", 4, "Both consenting identities must be current canonical masters.");
                Errors.Require(!history.Any(b => b.Id == block), "BLOCK_GUID_CONFLICT", 4,
                    "Retained history already owns the reserved consent block GUID.");
            }
            var prefix = AuthorizationReplay.Evaluate(history.Where(Before), binding);
            Errors.Require(prefix.AuthorizedKeys.Contains(PublicKey) && prefix.AuthorizedKeys.Contains(outerKey),
                "NOT_AUTHORIZED", 4, "Consent authority is unestablished at its original position in local/shared history.");
        }
    }
}