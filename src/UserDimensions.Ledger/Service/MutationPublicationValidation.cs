namespace UserDimensions.Ledger;

// Admission differs by call purpose; signed Protocol 1.03 remains unchanged.
// A confirmed journal reservation binds the exact event, including consent bytes.
// Recovering it never grants SQL the ability to construct an authority event.
internal static class MutationPublicationValidation
{
    internal static LedgerEvent Validate(InstanceManifest original, Guid block, byte[] body, bool allowAuthority)
    {
        Errors.Require(block != Guid.Empty && original.Binding is not null, "BAD_EVENT", 2,
            "Publication requires the original block identity and ledger binding.");
        var e = EventCodec.Decode(body);
        Errors.Require(e.Kind is >= 1 and <= 3 or >= 0x10 and <= 0x16 ||
            (allowAuthority && e.Kind is 0x20 or 0x21), "BAD_EVENT", 2,
            "Ordinary SQL requests cannot grant or revoke master authority.");
        if (e.Kind == 0x21)
        {
            // Parsing authenticates consent and exact block/ledger/signer roles.
            var consent = new RevocationConsent(original.Binding!.LedgerId, block, e.ConsentTimestamp,
                StrictJson.Hex(original.PublicKey, 32), e.PublicKey!, e.Countersigner!, e.Countersignature!);
            _ = RevocationConsent.Parse(consent.Encode());
        }
        return e;
    }

    internal static void BeforeSignature(LedgerEvent e, long utc, AuthorizationSnapshot current,
        AuthorizationSnapshot shared, AuthorizationSnapshot atPosition, AuthorizationSnapshot sharedAtPosition)
    {
        if (e.Kind != 0x21) return;
        RevocationConsent.CheckInterval(utc, e.ConsentTimestamp);
        string counter = Binary.Hex(e.Countersigner!);
        Errors.Require(current.AuthorizedKeys.Contains(counter) && shared.AuthorizedKeys.Contains(counter) &&
            atPosition.AuthorizedKeys.Contains(counter) && sharedAtPosition.AuthorizedKeys.Contains(counter),
            "NOT_AUTHORIZED", 4, "The consent countersigner is not authorized in local and known shared history.");
    }
}
