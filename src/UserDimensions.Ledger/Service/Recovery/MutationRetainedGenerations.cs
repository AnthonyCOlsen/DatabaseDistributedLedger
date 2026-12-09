using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Read-only ownership/history dependencies from other retained generations of
// this SAME location. No inactive key is opened and no request is retargeted,
// accepted, reconciled, signed, completed or abandoned by this view.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class MutationRetainedGenerations : IDisposable
{
    private readonly int thread = Environment.CurrentManagedThreadId;
    private readonly List<Member> members = new(MutationGenerationLimits.MaxGenerations - 1);
    private bool disposed;

    private sealed class Member : IDisposable
    {
        internal readonly MutationDatabaseRegistration Registration;
        internal readonly IdentityLease Lease;
        internal readonly MutationCredential Credential;
        internal readonly MutationCheckpoints Checkpoints;
        internal readonly MutationJournal Journal;
        internal readonly MutationHistory History;
        internal Member(MutationDatabaseRegistration registration, DurableFiles files)
        {
            Registration = registration;
            var original = new InstanceManifest(registration.Target.InstanceId, registration.Target.Signer,
                new(registration.Target.LedgerId, registration.Target.GenesisHash));
            Lease = new("mutation-service:" + Paths.LeaseName(registration.ServiceRoot));
            try
            {
                MutationServiceStorage.ValidateRecoveryBinding(original, registration);
                Credential = MutationCredential.Open(registration.ServiceRoot, original);
                try
                {
                    Checkpoints = new(registration.CheckpointRoot, original, Credential.Key, files);
                    try
                    {
                        Journal = new(Path.Combine(registration.ServiceRoot, "requests"), original, Credential.Key, files, Checkpoints);
                        try { History = new(Path.Combine(registration.ServiceRoot, "history"), original, Credential.Key, files, Checkpoints); }
                        catch { Journal.Dispose(); throw; }
                    }
                    catch { Checkpoints.Dispose(); throw; }
                }
                catch { Credential.Dispose(); throw; }
            }
            catch { Lease.Dispose(); throw; }
        }
        public void Dispose()
        {
            try { History.Dispose(); }
            finally { try { Journal.Dispose(); }
                finally { try { Checkpoints.Dispose(); }
                    finally { try { Credential.Dispose(); } finally { Lease.Dispose(); } } } }
        }
    }

    internal MutationRetainedGenerations(MutationDatabaseRegistration registration, DurableFiles files)
    {
        var retained = registration.RecoveryGenerations ?? Array.Empty<MutationDatabaseRegistration>();
        Errors.Require(retained.Count < MutationResetRoutes.MaxGenerations,
            "RESOURCE_LIMIT", 5, "Retained generation dependency bound exceeded.");
        try
        {
            foreach (var entry in retained)
            {
                Errors.Require(entry.Target.DatabasePath == registration.Target.DatabasePath &&
                    entry.Target.InstanceRoot == registration.Target.InstanceRoot &&
                    entry.Target.LedgerId == registration.Target.LedgerId &&
                    entry.Target.GenesisHash == registration.Target.GenesisHash &&
                    entry.Target.InstanceId != registration.Target.InstanceId,
                    "RESET_ROUTE_UNRESOLVED", 4, "Retained generation differs from its original location/ledger.");
                members.Add(new(entry, files));
            }
        }
        catch (Exception acquisition)
        {
            try { Dispose(); }
            catch (Exception cleanup) { throw new AggregateException(
                "Retained generation acquisition and release failed.", acquisition, cleanup); }
            throw;
        }
    }

    private void CheckOwner()
    {
        if (thread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Retained generations require their acquiring thread.");
        ObjectDisposedException.ThrowIf(disposed, this);
    }

    internal void VerifyKnownHistory(AuthorizationSnapshot snapshot)
    {
        CheckOwner();
        foreach (var member in members) member.History.RequireKnownSubset(snapshot);
    }

    internal MutationRequestClaim[] CaptureClaims()
    {
        CheckOwner();
        var claims = new List<MutationRequestClaim>();
        var requests = new HashSet<Guid>();
        var blocks = new HashSet<Guid>();
        long bytes = 0;
        foreach (var member in members)
        {
            var target = member.Registration.Target;
            var root = Path.Combine(member.Registration.ServiceRoot, "requests");
            MutationServiceStorage.ValidatePrivateRoot(root);
            var observed = new HashSet<Guid>();
            long encodedBytes = 0;
            foreach (var path in Directory.EnumerateFileSystemEntries(root))
            {
                var name = Path.GetFileName(path);
                Errors.Require(observed.Count < MutationJournal.MaxRequestSlots && Directory.Exists(path) &&
                    Guid.TryParseExact(name, "N", out var candidate) && candidate != Guid.Empty &&
                    name == candidate.ToString("N"), "REQUEST_RECOVERY_REQUIRED", 4,
                    "Retained generation has an unexplained or excessive request allocation.");
                var id = Guid.ParseExact(name, "N");
                Errors.Require(observed.Add(id), "REQUEST_CONFLICT", 4, "Duplicate retained request.");
                var cancellation = member.Journal.ReadCancellation(id);
                MutationRequestClaim claim;
                if (cancellation is not null)
                    claim = new(id, cancellation.Business, cancellation.Registration, cancellation.FrozenContentHash,
                        Array.AsReadOnly(cancellation.Blocks.ToArray()), true, cancellation.Confirmed);
                else
                {
                    var intent = member.Journal.ReadIntent(id);
                    encodedBytes = checked(encodedBytes + intent.EncodedSize);
                    Errors.Require(encodedBytes <= 8L * 1024 * 1024, "RESOURCE_LIMIT", 5,
                        "Retained generation request index exceeds the existing bounded encoded-input budget.");
                    claim = new(id, intent.Business, intent.Registration, intent.FrozenContentHash,
                        Array.AsReadOnly(Enumerable.Range(0, intent.Count).Select(intent.BlockAt).ToArray()));
                }
                Errors.Require(claim.Registration.Application == target.InstanceId &&
                    claim.Registration.Principal == "UDDL-DATABASE-KEY-v1" &&
                    claim.Registration.ImageHash == MutationCallBinding.TargetDigest(target) && claim.Registration.Epoch > 0,
                    "REQUEST_BINDING_UNESTABLISHED", 4, "Retained request lost its original destination/registration binding.");
                bytes = checked(bytes + 256L + claim.Blocks.Count * 16L);
                Errors.Require(bytes <= 128L * 1024 * 1024, "RESOURCE_LIMIT", 5, "Retained request index bound exceeded.");
                Errors.Require(requests.Add(id) && claim.Blocks.All(blocks.Add),
                    "REQUEST_CONFLICT", 4, "Different retained generations claim one request/event identity.");
                claims.Add(claim);
            }
            foreach (var id in member.Checkpoints.Identities(MutationCheckpointKind.Request))
                Errors.Require(observed.Contains(id), "REQUEST_RECOVERY_REQUIRED", 4,
                    "Retained request witness has no corresponding exact request; unknown ownership blocks new work.");
            // Missing independently fenced/abandoned payload must not release GUIDs.
            foreach (var id in member.Checkpoints.ResetRequestIdentities().Concat(member.Checkpoints.ResetAbandonmentIdentities()))
                Errors.Require(observed.Contains(id), "REQUEST_RECOVERY_REQUIRED", 4, "Retired original request ownership is missing.");
        }
        return claims.ToArray();
    }

    internal void RequireDestination(MutationDatabaseTarget active, Guid request, Guid business, IEnumerable<Guid> eventIds)
    {
        var events = eventIds.ToHashSet();
        foreach (var claim in CaptureClaims())
        {
            Errors.Require(claim.Request != request, "REQUEST_DESTINATION_CONFLICT", 4,
                "This request belongs to a different original generation; use its original recovery evidence.");
            Errors.Require(claim.Registration.Application != active.InstanceId || claim.Business != business ||
                (claim.IsCancellation && claim.CancellationConfirmed), "REQUEST_CONFLICT", 4,
                "The original database identity already owns this business operation.");
            Errors.Require(!claim.Blocks.Any(events.Contains), "REQUEST_CONFLICT", 4,
                "An event GUID belongs to a retained original generation.");
        }
    }

    internal void RequireConsentRequest(Guid request)
    {
        CheckOwner();
        foreach (var member in members)
        {
            Errors.Require(!member.Checkpoints.ConsentIdentities().Contains(request) &&
                !member.Checkpoints.ResetConsentIdentities().Contains(request),
                "CONSENT_DESTINATION_CONFLICT", 4,
                "This consent request belongs to a retained original generation; do not countersign a replacement.");
            var root = Path.Combine(member.Registration.ServiceRoot, "consents-v1");
            if (!MutationServiceStorage.ExistsOrRefuse(root)) continue;
            MutationServiceStorage.ValidatePrivateRoot(root);
            int count = 0;
            foreach (var path in Directory.EnumerateFileSystemEntries(root))
            {
                var name = Path.GetFileName(path);
                Errors.Require(++count <= 1024 && Directory.Exists(path) &&
                    Guid.TryParseExact(name, "N", out var id) && id != Guid.Empty && name == id.ToString("N"),
                    "CONSENT_RECOVERY_REQUIRED", 4, "Retained consent inventory is unestablished.");
                Errors.Require(name != request.ToString("N"), "CONSENT_DESTINATION_CONFLICT", 4,
                    "The original consent correlation remains bound to its original generation.");
            }
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        CheckOwner();
        disposed = true;
        List<Exception>? errors = null;
        for (int i = members.Count - 1; i >= 0; i--)
            try { members[i].Dispose(); } catch (Exception e) { (errors ??= new()).Add(e); }
        members.Clear();
        if (errors is not null) throw new AggregateException("Retained generation release failed.", errors);
    }
}

