using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int ProjectionObservations()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        static void Require(bool condition, string detail)
        {
            if (!condition) throw new InvalidOperationException(detail);
        }

        static Guid Id(int value) => new(value, 0, 0, new byte[8]);
        static MutationDatabaseRegistration Row(string label) => new(
            new($"{label}/ABC.DLDB", $"{label}/ABC", Id(1), new string('a', 64),
                new string('b', 64), new string('c', 128)), $"{label}/service", $"{label}/points");
        var north = Row("North");
        var south = Row("South");
        static MutationRoutedStatus Sample(MutationDatabaseRegistration row, string state,
            string? reason, int generation, int checkpoint, int count, int? completed = null) =>
            new(row.Target, Id(2), true, 0, 0, 0, 0, 9007199254740993, null, null,
                completed.HasValue ? Id(completed.Value) : null, null,
                new(state, reason, "unknown", null, new(Id(checkpoint), Id(generation), "history", count),
                    null, 3, null, null, null, 2, 1));

        using var host = new MutationHost([]);
        var original = new MutationHost.Context(north, host);
        var sibling = new MutationHost.Context(south, host);
        var owner = original;
        var publisher = new RegistrationView.Publisher(Id(11), Id(12));
        var view = publisher.View;
        void Publish() => publisher.Publish([north, south], DateTimeOffset.UnixEpoch,
            (registration, selection, worker) =>
                OperatingSystem.IsWindows() || OperatingSystem.IsLinux()
                    ? (ReferenceEquals(registration, north) ? owner : sibling).AttachProjectionSamples(selection, worker)
                    : null);
        Publish();
        var catalog = view.Current!;
        var n = publisher.SelectionFor(north)!.Value;
        var s = publisher.SelectionFor(south)!.Value;
        var slot = original.AttachProjectionSamples(n, 1)!;
        Require(view.LastProjection(catalog, n) is null, "invented initial progress");
        original.ObserveProjection(slot.BeginPublication(), Sample(south, "ready", null, 20, 21, 1));
        Require(view.LastProjection(catalog, n) is null, "foreign target accepted");
        original.ObserveProjection(slot.BeginPublication(), Sample(north, "ready", null, 10, 11, 3));
        var first = view.LastProjection(catalog, n)!.Historical;
        Require(first.ObservedUtcMs == 9007199254740993 && first.Checkpoint?.AppliedEventCount == 3 &&
            first.PendingByAge == 3 && first.PendingDependencies == 2 && first.PendingAuthorization == 1,
            "lost exact counts or observation time");
        slot.Observe(Sample(north, "ready", null, 10, 12, 6));
        var appended = view.LastProjection(catalog, n)!.Historical;
        Require(appended.Revision > first.Revision && appended.Checkpoint?.Generation == first.Checkpoint?.Generation &&
            appended.Checkpoint?.AppliedEventCount == 6 && appended.Checkpoint.Id == Id(12) && first.Checkpoint?.Id == Id(11) &&
            first.Checkpoint?.AppliedEventCount == 3, "append changed old sample");

        sibling.AttachProjectionSamples(s, 2)!.Observe(Sample(south, "ready", null, 20, 21, 0));
        var independent = view.LastProjection(catalog, s)!.Historical;
        Require(independent.Checkpoint?.AppliedEventCount == 0, "measured zero lost");
        foreach (var (state, reason) in new[] {
            ("rebuilding", "REPLAY_IN_PROGRESS"), ("failed", "REPLAY_FAILED"),
            ("unavailable", "PROJECTOR_UNAVAILABLE"), ("reconciling", "RECOVERY_REQUIRED") })
        {
            // Deliberately carry a stale checkpoint across a closed gate.
            slot.Observe(Sample(north, state, reason, 10, 12, 6, 10));
            var blocked = view.LastProjection(catalog, n)!.Historical;
            Require(blocked.Checkpoint is null && blocked.LastCompletedGeneration == Id(10) &&
                blocked.State == state && blocked.ReadGateReason == reason, "closed gate leaked current image");
        }
        slot.Observe(Sample(north, "ready", null, 30, 31, 6, 30));
        var replayed = view.LastProjection(catalog, n)!.Historical;
        Require(replayed.Selection == first.Selection && replayed.Worker == first.Worker &&
            replayed.Checkpoint?.Generation == Id(30), "replay changed registration");

        var coordinator = new ProjectionReconstruction(north.Target);
        var application = new ProjectionApplicationContext();
        var progress = new ProjectionStagingWriter.VerifiedProgress(Id(30), Id(31),
            new string('a', 128), new string('b', 128), 0, new Dictionary<Guid, string>(), 0);
        var sample = Sample(north, "ready", null, 30, 31, 6);
        sample = sample with { Projection = sample.Projection with {
            PendingByAge = null, PendingAuthorization = null, PendingDependencies = null } };
        Require(view.LastProjection(catalog, n)!.Freshness == ProjectionFreshness.Unknown,
            "untracked sample has freshness");
        var initial = coordinator.TrackSample()!;
        coordinator.RestoreVerified(application, progress);
        Require(initial.Changed && coordinator.Observe().Ready, "restore transition missed");
        slot.Observe(sample, coordinator.TrackSample());
        var observed = view.LastProjection(catalog, n)!;
        Require(observed.Freshness == ProjectionFreshness.ObservedOnly &&
            observed.Historical is { PendingByAge: null, PendingAuthorization: null, PendingDependencies: null },
            "nullable categories or observation label");
        IDashboardObservations reader = new DashboardObservations(view);
        var beforeDrain = reader.Capture()!;
        using (coordinator.BeginDrain())
        {
            var duringDrain = reader.Capture()!;
            var earlier = beforeDrain.Rows.Single(row => row.Selection == n).LastObservation!;
            var later = duringDrain.Rows.Single(row => row.Selection == n).LastObservation!;
            Require(beforeDrain.MembershipRevision == duringDrain.MembershipRevision &&
                earlier.Freshness == ProjectionFreshness.ObservedOnly &&
                later.Freshness == ProjectionFreshness.Invalidated &&
                ReferenceEquals(earlier.Historical, later.Historical),
                "snapshot missed freshness change without a new sample");
            var stale = view.LastProjection(catalog, n)!;
            Require(stale.Freshness == ProjectionFreshness.Invalidated &&
                ReferenceEquals(stale.Historical, observed.Historical) && !coordinator.Observe().Ready,
                "drain failed to invalidate history");
        }
        Require(coordinator.Observe().Ready && view.LastProjection(catalog, n)!.Freshness ==
            ProjectionFreshness.Invalidated, "drain end refreshed an old sample");
        var pending = slot.BeginPublication();
        var beforeDisconnect = coordinator.TrackSample();
        application.Disconnect();
        pending.Complete(sample, beforeDisconnect);
        Require(!coordinator.Observe().Ready &&
            view.LastProjection(catalog, n)!.Freshness == ProjectionFreshness.Invalidated,
            "disconnect racing completion lost");

        var replay = new ProjectionReconstruction(north.Target);
        slot.Observe(sample, replay.TrackSample());
        replay.FenceForReplay();
        Require(view.LastProjection(catalog, n)!.Freshness == ProjectionFreshness.Invalidated,
            "replay fence missed");
        slot.Observe(sample, replay.TrackSample());
        replay.RequireReconciliation();
        Require(view.LastProjection(catalog, n)!.Freshness == ProjectionFreshness.Invalidated,
            "reconciliation missed");
        var delayed = slot.BeginPublication();
        original.Stop().GetAwaiter().GetResult();
        delayed.Complete(sample, null);
        Require(view.LastProjection(catalog, n) is null && original.AttachProjectionSamples(n, 3) is null,
            "retired worker remained visible");
        owner = new MutationHost.Context(original.Registration, host);
        Publish();
        Require(!view.IsCurrent(catalog) && publisher.SelectionFor(north) == n, "reopen lost membership");
        var next = view.Current!;
        var replacement = owner.AttachProjectionSamples(n, 3)!;
        owner.ObserveProjection(replacement.BeginPublication(), Sample(north, "ready", null, 30, 32, 9));
        original.ObserveProjection(slot.BeginPublication(), Sample(north, "ready", null, 10, 11, 3));
        slot.Observe(Sample(north, "ready", null, 10, 11, 3));
        var fresh = view.LastProjection(next, n)!.Historical;
        Require(fresh.Worker != first.Worker && fresh.Checkpoint?.Id == Id(32) && slot.Last is null &&
            view.LastProjection(catalog, n) is null && ReferenceEquals(independent, view.LastProjection(next, s)?.Historical),
            "late worker, stale catalog or sibling interference");
        owner.DetachProjectionSamples();
        var restarted = owner.AttachProjectionSamples(n with { Feed = Id(99) }, 1)!;
        owner.ObserveProjection(replacement.BeginPublication(), Sample(north, "ready", null, 10, 11, 3));
        Require(restarted.Last is null && replacement.Last is null && view.LastProjection(next, n) is null,
            "sample crossed feed restart");
        owner.Stop().GetAwaiter().GetResult();
        sibling.Stop().GetAwaiter().GetResult();
        publisher.Close();
        Require(view.LastProjection(next, s) is null, "closed feed visible");
        // Start both sides together. Check every signal only after both threads finish.
        var races = Enumerable.Range(0, 4096)
            .Select(_ => (Context: new ProjectionApplicationContext(), Signal: new ProjectionChange()))
            .ToArray();
        using var start = new Barrier(2);
        var disconnect = new Thread(() =>
        {
            foreach (var race in races)
            {
                start.SignalAndWait();
                race.Context.Disconnect();
            }
        });
        disconnect.Start();
        foreach (var race in races)
        {
            start.SignalAndWait();
            race.Context.Watch(race.Signal);
        }
        disconnect.Join();
        foreach (var race in races)
            Require(race.Signal.Changed, "concurrent disconnect missed registration");
        Console.WriteLine("PASS concurrent Watch and Disconnect (4096 pairs)");

        Console.WriteLine("PASS passive projection samples, closed gates, append, replay and worker replacement");
        return 0;
    }
}
