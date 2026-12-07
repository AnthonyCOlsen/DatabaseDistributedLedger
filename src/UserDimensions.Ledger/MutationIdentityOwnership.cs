namespace UserDimensions.Ledger;

// Only the service's owning thread may borrow a registered original identity.
// A borrow does not acquire a second named mutex or expose a signing capability.
// The underlying lease stays held until every location is closed and the owner
// itself is disposed, including intervals between location stop and reopen.
internal sealed class MutationIdentityOwnership : IDisposable
{
    private const int MaxLocations = 64;
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly Dictionary<Guid, MutationDatabaseTarget> registered = new();
    private readonly Dictionary<string, MutationDatabaseTarget> locations = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<Guid, Entry> active = new();
    private bool disposed;

    internal MutationIdentityOwnership(IEnumerable<MutationDatabaseTarget> targets)
    {
        ArgumentNullException.ThrowIfNull(targets);
        foreach (var target in targets) Register(target);
        Errors.Require(locations.Count != 0, "SERVICE_BINDING_MISMATCH", 4, "Identity ownership requires a registered location.");
    }

    // The existing ledger owner installs a new member before any scheduler turn
    // can open it. Re-registering the same target retains the original lease and
    // borrowers. A validated generation can replace a drained location only;
    // the prior identity lease remains held while the ledger group lives.
    internal void Register(MutationDatabaseTarget target)
    {
        CheckThread();
        ObjectDisposedException.ThrowIf(disposed, this);
        if (locations.TryGetValue(target.InstanceRoot, out var location))
        {
            if (location == target) return;
            Errors.Require(location.DatabasePath == target.DatabasePath &&
                location.LedgerId == target.LedgerId && location.GenesisHash == target.GenesisHash &&
                (!active.TryGetValue(location.InstanceId, out var previous) || !previous.Locations.Contains(location.DatabasePath)),
                "CONTEXT_RELEASE_UNCERTAIN", 4, "Prior generation still owns this location or changes its ledger.");
        }
        Errors.Require((locations.ContainsKey(target.InstanceRoot) || locations.Count < MaxLocations) &&
            (registered.ContainsKey(target.InstanceId) || registered.Count < MaxLocations * MutationGenerationLimits.MaxGenerations) &&
            target.InstanceId != Guid.Empty,
            "SERVICE_BINDING_MISMATCH", 4, "Invalid bounded identity ownership registration.");
        _ = StrictJson.Hex(target.Signer, 32);
        _ = StrictJson.Hex(target.LedgerId, 32);
        _ = StrictJson.Hex(target.GenesisHash, 64);
        if (registered.TryGetValue(target.InstanceId, out var prior))
            Errors.Require(SameIdentity(prior, target), "IDENTITY_MISMATCH", 4,
                "Locations sharing an instance identity must bind the same signer and full genesis.");
        else registered.Add(target.InstanceId, target);
        locations[target.InstanceRoot] = target;
    }

    private static bool SameIdentity(MutationDatabaseTarget a, MutationDatabaseTarget b)
        => a.InstanceId == b.InstanceId && a.Signer == b.Signer &&
           a.LedgerId == b.LedgerId && a.GenesisHash == b.GenesisHash;

    // LedgerInstance calls this only after decoding and matching the original
    // manifest/key. This registration alone is never proof that a key is present.
    internal IDisposable Acquire(InstanceManifest manifest, string root)
    {
        CheckThread();
        ObjectDisposedException.ThrowIf(disposed, this);
        Errors.Require(locations.TryGetValue(root, out var expected) && expected.InstanceId == manifest.InstanceId &&
            registered.ContainsKey(manifest.InstanceId) && manifest.PublicKey == expected.Signer && manifest.Binding is not null &&
            manifest.Binding.LedgerId == expected.LedgerId &&
            manifest.Binding.GenesisHash == expected.GenesisHash,
            "IDENTITY_MISMATCH", 4, "Opened identity differs from its service ownership registration.");
        if (!active.TryGetValue(manifest.InstanceId, out var entry))
        {
            entry = new Entry(manifest);
            try
            {
                active.Add(manifest.InstanceId, entry);
            }
            catch { entry.Dispose(); throw; }
        }
        Errors.Require(entry.Borrowers < MaxLocations, "RESOURCE_LIMIT", 5, "Identity borrow capacity exceeded.");
        var location = expected!.DatabasePath;
        var existing = entry.Locations.FirstOrDefault();
        var borrow = new Borrow(this, entry, location);
        Errors.Require(entry.Locations.Add(location), "DUPLICATE_INSTANCE", 4, "This database location already owns an identity borrow.");
        entry.Borrowers++;
        try
        {
            if (existing is not null)
                System.Diagnostics.Trace.TraceWarning("UDDL same-identity location {0} joined coordinated ownership with {1}.", location, existing);
            return borrow;
        }
        catch { borrow.Dispose(); throw; }
    }

    private void CheckThread()
    {
        if (Environment.CurrentManagedThreadId != ownerThread)
            throw new InvalidOperationException("Use service identity ownership only on its acquiring thread.");
    }

    public void Dispose()
    {
        CheckThread();
        if (disposed) return;
        if (active.Values.Any(entry => entry.Borrowers != 0))
            throw new InvalidOperationException("Close every location before releasing shared identity ownership.");
        disposed = true;
        List<Exception>? failures = null;
        foreach (var entry in active.Values)
        {
            try { entry.Dispose(); }
            catch (Exception e) { (failures ??= new()).Add(e); }
        }
        if (failures is not null) throw new AggregateException("Shared identity ownership did not fully release.", failures);
        active.Clear();
    }

    internal static IdentityLease AcquireSigner(string signer) => new("ledger-signer:" + signer);

    private sealed class Entry : IDisposable
    {
        private readonly IdentityLease identity;
        private readonly IdentityLease signer;
        internal int Borrowers;
        internal readonly HashSet<string> Locations = new(StringComparer.OrdinalIgnoreCase);

        internal Entry(InstanceManifest manifest)
        {
            identity = new IdentityLease("identity:" + manifest.InstanceId.ToString("D"));
            try { signer = AcquireSigner(manifest.PublicKey); }
            catch { identity.Dispose(); throw; }
        }

        public void Dispose()
        {
            try { signer.Dispose(); }
            finally { identity.Dispose(); }
        }
    }

    private sealed class Borrow(MutationIdentityOwnership owner, Entry entry, string location) : IDisposable
    {
        private bool released;
        public void Dispose()
        {
            owner.CheckThread();
            if (released) return;
            if (entry.Borrowers <= 0 || !entry.Locations.Remove(location))
                throw new InvalidOperationException("Identity ownership accounting is inconsistent.");
            entry.Borrowers--;
            released = true;
        }
    }
}
