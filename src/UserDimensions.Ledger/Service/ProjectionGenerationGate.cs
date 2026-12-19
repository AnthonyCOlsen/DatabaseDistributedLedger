namespace UserDimensions.Ledger;

// One gate per owned database location. A caller holds admission through the
// last use of its image. The gate starts closed even if an image exists on disk.
internal sealed class ProjectionGenerationGate
{
    private readonly object gate = new();
    private Guid current;
    private string? imageHash;
    private int users;
    private int pinnedSnapshots;
    private Rebuild? pending;
    private bool failed;
    private bool advancing;

#if UDDL_WAL_TARGET_READER
    internal bool CanAdvanceWal
    {
        get { lock (gate) return !advancing && pending is null && current != Guid.Empty && users == pinnedSnapshots; }
    }
#endif

    internal bool Drained
    {
        get { lock (gate) return users == 0; }
    }

    internal void RestoreCheckpoint(Guid generation, string hash)
    {
        lock (gate)
        {
            Errors.Require(!advancing && users == 0 && pending is null, "REPLAY_IN_PROGRESS", 4,
                "The recovered checkpoint cannot replace an image still in use.");
            _ = StrictJson.Hex(hash, 64);
            current = generation;
            imageHash = hash;
            failed = false;
        }
    }

    internal void Advance(Guid generation, string expectedImage, Func<string> install)
        => AdvanceCore(generation, expectedImage, install, wal: false);

    // Only an in-place SQLite WAL commit may overlap verified, pinned read
    // transactions. File replacement and legacy admissions always drain.
    internal void AdvanceWal(Guid generation, string expectedImage, Func<string> commit)
        => AdvanceCore(generation, expectedImage, commit, wal: true);

    private void AdvanceCore(Guid generation, string expectedImage, Func<string> install, bool wal)
    {
        lock (gate)
        {
            Errors.Require(!advancing && pending is null && generation != Guid.Empty && current == generation &&
                imageHash == expectedImage, "PROJECTION_CUT_CHANGED", 4,
                "Ordinary projection no longer owns the expected generation and checkpoint image.");
            Errors.Require(users == 0 || (wal && users == pinnedSnapshots),
                "REPLAY_IN_PROGRESS", 4, "The prior projection checkpoint still has active readers.");
            imageHash = null;current = Guid.Empty;advancing=true;
        }
        try
        {
            // Physical publication and its error diagnostics must not hold the
            // generation monitor. The target-local owner keeps new access closed.
            var installedHash = install();
            _ = StrictJson.Hex(installedHash, 64);
            lock(gate){imageHash=installedHash;current=generation;}
        }
        finally {lock(gate)advancing=false;}
    }

    internal Admission Enter(Guid? openedGeneration = null)
        => EnterCore(openedGeneration, null);

#if UDDL_WAL_TARGET_READER
    internal void BindWalSnapshot(ProjectionReadiness.Subscription subscription, Guid generation,
        string digest, Action unregister, CancellationToken owner)
    {
        var grant = EnterWalSnapshot(generation, digest);
        try
        {
            subscription.Bind(() =>
            {
                try { unregister(); }
                finally { grant.Dispose(); }
            }, owner);
            // Register can run the cancellation callback synchronously.
            Errors.Require(!subscription.Closed, "REPLAY_IN_PROGRESS", 4, "The projector withdrew during registration.");
        }
        catch { grant.Dispose(); throw; }
    }
#endif

    // Reserve the exact view under the writer gate. The receiver still
    // needs the physical fence and must prove its SQLite snapshot matches.
    internal Admission EnterWalSnapshot(Guid generation, string verifiedDigest)
    {
        Errors.Require(!string.IsNullOrEmpty(verifiedDigest), "PROJECTION_GENERATION_UNCONFIRMED", 4,
            "The read transaction has no verified projection digest.");
        _ = StrictJson.Hex(verifiedDigest, 64);
        return EnterCore(generation, verifiedDigest);
    }

    private Admission EnterCore(Guid? openedGeneration, string? verifiedDigest)
    {
        lock (gate)
        {
            if (openedGeneration is { } previous && (previous == Guid.Empty || previous != current))
                throw new LedgerException("REPLAY_REOPEN_REQUIRED", 4, "The connection belongs to a retired projection.");
            if (current == Guid.Empty)
                throw new LedgerException(failed ? "REPLAY_FAILED" : "REPLAY_IN_PROGRESS", 4,
                    "A consistent projection is unavailable.");
            if (verifiedDigest is not null)
                Errors.Require(verifiedDigest == imageHash, "PROJECTION_CUT_CHANGED", 4,
                    "The projection changed before the read transaction was pinned.");
            var admission = new Admission(this, current, imageHash, verifiedDigest is not null);
            users = checked(users + 1);
            if (verifiedDigest is not null) pinnedSnapshots++;
            return admission;
        }
    }

    internal Rebuild StartRebuild(Guid? installedGeneration = null)
    {
        lock (gate)
        {
            Errors.Require(!advancing && pending is null, "REPLAY_IN_PROGRESS", 4, "The projection already has a reconstruction owner.");
            Errors.Require(installedGeneration != Guid.Empty, "PROJECTION_GENERATION_UNCONFIRMED", 4,
                "A restored generation must be nonzero.");
            var rebuild = new Rebuild(installedGeneration ?? Guid.NewGuid());
            current = Guid.Empty;
            imageHash = null;
            pending = rebuild;
            failed = false;
            if (users == 0) rebuild.Drained.TrySetResult();
            return rebuild;
        }
    }

    // Only the owner calls Activate after proving the installed image and its
    // transaction-coupled checkpoint. A completed drain alone never opens access.
    internal void Activate(Rebuild rebuild, Guid installedGeneration, string? installedImageHash = null)
    {
        lock (gate)
        {
            Errors.Require(ReferenceEquals(pending, rebuild) && installedGeneration == rebuild.Generation &&
                users == 0 && rebuild.WhenDrained.IsCompletedSuccessfully,
                "PROJECTION_GENERATION_UNCONFIRMED", 4, "The reconstructed generation is not ready for admission.");
            pending = null;
            current = installedGeneration;
            imageHash = installedImageHash;
        }
    }

    internal void Fail(Rebuild rebuild)
    {
        lock (gate)
        {
            Errors.Require(ReferenceEquals(pending, rebuild) && users == 0,
                "PROJECTION_GENERATION_UNCONFIRMED", 4, "Drain the retiring generation before ending reconstruction.");
            pending = null;
            failed = true;
        }
    }

    private void Leave(bool pinned)
    {
        lock (gate)
        {
            if (pinned) pinnedSnapshots--;
            if (--users == 0) pending?.Drained.TrySetResult();
        }
    }

    internal sealed class Rebuild(Guid generation)
    {
        internal readonly TaskCompletionSource Drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Guid Generation { get; } = generation;
        internal Task WhenDrained => Drained.Task;
    }

    internal sealed class Admission(ProjectionGenerationGate owner, Guid generation, string? imageHash, bool pinned) : IDisposable
    {
        private ProjectionGenerationGate? gate = owner;
        internal Guid Generation { get; } = generation;
        internal string? ImageHash { get; } = imageHash;
        public void Dispose() => Interlocked.Exchange(ref gate, null)?.Leave(pinned);
    }
}
