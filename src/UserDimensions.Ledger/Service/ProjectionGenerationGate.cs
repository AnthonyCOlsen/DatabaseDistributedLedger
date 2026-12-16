namespace UserDimensions.Ledger;

// One gate per owned database location. A caller holds admission through the
// last use of its image. The gate starts closed even if an image exists on disk.
internal sealed class ProjectionGenerationGate
{
    private readonly object gate = new();
    private Guid current;
    private string? imageHash;
    private int users;
    private Rebuild? pending;
    private bool failed;
    private bool advancing;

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
    {
        lock (gate)
        {
            Errors.Require(!advancing && pending is null && generation != Guid.Empty && current == generation &&
                imageHash == expectedImage, "PROJECTION_CUT_CHANGED", 4,
                "Ordinary projection no longer owns the expected generation and checkpoint image.");
            Errors.Require(users == 0, "REPLAY_IN_PROGRESS", 4, "The prior projection checkpoint still has active readers.");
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
    {
        lock (gate)
        {
            if (openedGeneration is { } previous && (previous == Guid.Empty || previous != current))
                throw new LedgerException("REPLAY_REOPEN_REQUIRED", 4, "The connection belongs to a retired projection.");
            if (current == Guid.Empty)
                throw new LedgerException(failed ? "REPLAY_FAILED" : "REPLAY_IN_PROGRESS", 4,
                    "A consistent projection is unavailable.");
            var admission = new Admission(this, current, imageHash);
            users = checked(users + 1);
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

    private void Leave()
    {
        lock (gate)
        {
            if (--users == 0) pending?.Drained.TrySetResult();
        }
    }

    internal sealed class Rebuild(Guid generation)
    {
        internal readonly TaskCompletionSource Drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Guid Generation { get; } = generation;
        internal Task WhenDrained => Drained.Task;
    }

    internal sealed class Admission(ProjectionGenerationGate owner, Guid generation, string? imageHash) : IDisposable
    {
        private ProjectionGenerationGate? gate = owner;
        internal Guid Generation { get; } = generation;
        internal string? ImageHash { get; } = imageHash;
        public void Dispose() => Interlocked.Exchange(ref gate, null)?.Leave();
    }
}
