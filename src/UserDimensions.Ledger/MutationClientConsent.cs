namespace UserDimensions.Ledger;

internal sealed partial class MutationClientSpool
{
    // A consent reference is distinct from a frozen SQL/publication request.
    // The target-bound owner index precedes every effect-capable transport call.
    internal ConsentLease Consent(Guid request, MutationConsentInput input, bool recoverOnly)
    {
        ValidateRoot();
        var owner = Acquire(request, out bool allocated);
        try
        {
            byte[] expected = "UDDLCCI1"u8.ToArray()
                .Concat(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32))
                .Concat(Binary.GuidBytes(request)).Concat(input.Encode(target)).ToArray();
            var directory = Path.Combine(root, "consents");
            var slot = Path.Combine(directory, request.ToString("N"));
            Paths.Safe(slot);
            bool exists = MutationServiceStorage.ExistsOrRefuse(slot);
            if (!exists)
            {
                Errors.Require(allocated && !recoverOnly, "CLIENT_CORRELATION_INVALID", 4,
                    "Missing original consent input cannot become a new request.");
                files.Directory(directory);
                files.Directory(slot);
                files.Publish(Path.Combine(slot, "input"), expected);
            }
            MutationServiceStorage.ValidatePrivateRoot(directory);
            MutationServiceStorage.ValidatePrivateRoot(slot);
            int count = 0;
            foreach (var path in Directory.EnumerateFileSystemEntries(slot))
            {
                Errors.Require(++count <= 2 && Path.GetFileName(path) is "input" or "sent",
                    "CLIENT_CORRELATION_INVALID", 4, "Incomplete or unexplained consent correlation is retained.");
                MutationServiceStorage.ValidatePrivateFile(path);
                Errors.Require(Paths.ReadBounded(path, 120).AsSpan().SequenceEqual(expected),
                    "CONSENT_CONFLICT", 4, "Consent correlation differs from the original exact input.");
            }
            Errors.Require(Paths.ReadBounded(Path.Combine(slot, "input"), 120).AsSpan().SequenceEqual(expected),
                "CLIENT_CORRELATION_INVALID", 4, "Exact original consent input is unavailable.");
            return new(this, owner, request, input, slot, expected, allocated && !recoverOnly);
        }
        catch { owner.Dispose(); throw; }
    }

    internal sealed class ConsentLease : IDisposable
    {
        private readonly MutationClientSpool spool;
        private readonly FileStream owner;
        private readonly string slot;
        private readonly byte[] expected;
        private bool fresh, disposed;
        internal Guid Request { get; }
        internal MutationConsentInput Input { get; }
        internal bool CanInitialize => fresh && !disposed;

        internal ConsentLease(MutationClientSpool spool, FileStream owner, Guid request,
            MutationConsentInput input, string slot, byte[] expected, bool fresh)
        {
            this.spool = spool; this.owner = owner; Request = request;
            Input = input; this.slot = slot; this.expected = expected; this.fresh = fresh;
        }

        internal void BeforeTransmission(MutationCallBinding call)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Errors.Require(call.Request == Request && MutationCallBinding.SameTarget(call.Target, spool.target) &&
                call.ContentHash == Input.Digest(spool.target) &&
                (call.Operation == MutationCallOperation.RecoverConsent ||
                    (call.Operation == MutationCallOperation.CreateConsent && fresh)),
                "CLIENT_CORRELATION_INVALID", 4, "Consent transport does not match its live original reference.");
            fresh = false; // Failed persistence never grants another first send.
            spool.ValidateRoot();
            spool.files.ConfirmNamespace(Path.Combine(slot, "input"), expected);
            var sent = Path.Combine(slot, "sent");
            if (MutationServiceStorage.ExistsOrRefuse(sent))
                spool.files.ConfirmNamespace(sent, expected);
            else spool.files.Publish(sent, expected);
            Errors.Require(Paths.ReadBounded(sent, 120).AsSpan().SequenceEqual(expected),
                "CLIENT_CORRELATION_INVALID", 4, "Consent send intent lacks exact readback.");
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            owner.Dispose();
        }
    }
}
