using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private management request, not an event or a SQL frozen intent. The service
// generates the consent block GUID and signing UTC; callers supply only roles.
internal sealed record MutationConsentInput(string OuterSigner, string RevokedSigner)
{
    internal byte[] Encode(MutationDatabaseTarget target)
    {
        var outer = StrictJson.Hex(OuterSigner, 32);
        var revoked = StrictJson.Hex(RevokedSigner, 32);
        Errors.Require(OuterSigner != target.Signer &&
            (RevokedSigner == target.Signer || RevokedSigner == OuterSigner),
            "BAD_EVENT", 2, "Consent requires distinct masters and revocation of one consenting signer.");
        return outer.Concat(revoked).ToArray();
    }

    internal string Digest(MutationDatabaseTarget target)
        => Binary.Hex(SHA256.HashData("UDDL-CONSENT-CALL-v1"u8.ToArray().Concat(Encode(target)).ToArray()));

    internal static MutationConsentInput Decode(MutationDatabaseTarget target, byte[] bytes)
    {
        Errors.Require(bytes.Length == 64, "BAD_EVENT", 2, "Consent role input must be exactly 64 bytes.");
        var input = new MutationConsentInput(Binary.Hex(bytes.AsSpan(0, 32)), Binary.Hex(bytes.AsSpan(32)));
        _ = input.Encode(target);
        return input;
    }

    internal void RequireResult(MutationDatabaseTarget target, RevocationConsent result)
        => Errors.Require(result.LedgerId == target.LedgerId &&
            Binary.Hex(result.Countersigner) == target.Signer &&
            Binary.Hex(result.OuterSigner) == OuterSigner && Binary.Hex(result.Target) == RevokedSigner,
            "CONSENT_CONFLICT", 4, "Signed consent differs from the original ledger and signer roles.");
}
internal sealed record MutationRoutedConsent(MutationDatabaseTarget Target, Guid Request, byte[] Consent);