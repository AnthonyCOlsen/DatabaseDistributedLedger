using UserDimensions.Ledger;

internal static partial class Tests
{
    internal static int RegistrationObservations()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;

        static void Require(bool condition, string reason)
        {
            if (!condition) throw new InvalidOperationException(reason);
        }

        // No files, keys, processes, workers or endpoints are provisioned.
        var root = Path.GetFullPath("synthetic-registration-observations");
        Require(!Directory.Exists(root) && !File.Exists(root), "fixture root occupied");
        var instance = Guid.Parse("abcd1234-1111-2222-3333-444444444444");
        MutationDatabaseRegistration Row(string label)
        {
            var folder = Path.Combine(root, label);
            return new(new(Path.Combine(folder, "ABC.DLDB"), Path.Combine(folder, "ABC"),
                instance, new string('a', 64), new string('b', 64), new string('c', 128)),
                Path.Combine(folder, "service"), Path.Combine(folder, "checkpoints"));
        }

        var north = Row("North");
        var south = Row("South");
        var alias = north with { Target = north.Target with {
            DatabasePath = Path.Combine(root, "North", ".", "ABC.DLDB") } };
        try
        {
            using var duplicate = new MutationHost([north, alias]);
            throw new InvalidOperationException("duplicate alias accepted");
        }
        catch (LedgerException e) when (e.Code == "SERVICE_BINDING_MISMATCH") { }

        DashboardAttachment active;
        using (var host = new MutationHost([north, south]))
        {
            var initialAttachment = host.TryAttachDashboard()!;
            var initialReader = initialAttachment.Reader;
            var snapshot = initialReader.Capture()!;
            Require(host.TryAttachDashboard() is null && snapshot.Rows.Length == 2 &&
                snapshot.Rows.All(row => row.LastObservation is null) &&
                snapshot.Rows[0].Selection != snapshot.Rows[1].Selection, "attachment ownership or initial rows");
            host.StopRegistrationObservations();
            active = host.TryAttachDashboard()!;
            initialAttachment.Dispose();
            initialAttachment.Dispose();
            var next = active.Reader.Capture()!;
            Require(initialReader.Capture() is null && next.HostRun == snapshot.HostRun &&
                next.Feed != snapshot.Feed && next.Rows.All(row => row.Selection.Feed == next.Feed),
                "late release crossed feed lifetime");
            active.Dispose();
            Require(active.Reader.Capture() is null, "disposed attachment retained membership");
            active = host.TryAttachDashboard()!;
        }
        Require(active.Reader.Capture() is null, "shutdown retained dashboard feed");
        active.Dispose();

        RegistrationView detached;
        RegistrationSnapshot previous;
        using (var host = new MutationHost([north, south]))
        {
            Require(host.RegisteredContextCount == 2, "disabled membership");
            var view = host.StartRegistrationObservations();
            Require(ReferenceEquals(view, host.StartRegistrationObservations()), "shared source");
            previous = view.Current!;
            Require(previous.Revision == 1 && previous.Registrations.Length == 2 &&
                previous.Registrations.Distinct().Count() == 2, "shared identity merged locations");
            for (int i = 0; i < 1000; i++)
                Require(ReferenceEquals(previous, view.Current), "refresh rebuilt snapshot");

            host.Retire(north.Target).GetAwaiter().GetResult();
            Require(view.IsCurrent(previous), "retiring a worker removed registration");
            host.StopRegistrationObservations();
            Require(view.Current is null && !view.IsCurrent(previous), "detached feed still current");
            detached = host.StartRegistrationObservations();
            var current = detached.Current!;
            Require(current.HostRun == previous.HostRun && current.Feed != previous.Feed &&
                !current.Registrations.Intersect(previous.Registrations).Any(), "restart reused selection");
        }
        Require(detached.Current is null, "host shutdown left active view");
        using (var restarted = new MutationHost([north]))
            Require(restarted.StartRegistrationObservations().Current!.HostRun != previous.HostRun,
                "reused host lifetime");

        // Exercise the membership publisher directly without provisioning an
        // authenticated catalog or initiating a database operation.
        var publisher = new RegistrationView.Publisher(instance, Guid.Parse("00000000-0000-0000-0000-000000000001"));
        var source = publisher.View;
        var time = DateTimeOffset.UnixEpoch;
        MutationDatabaseRegistration[] rows = [north, south];
        publisher.Publish(rows, time);
        var first = source.Current!;
        var oldNorth = first.Registrations[0];
        var originalSouth = first.Registrations[1];
        Require(publisher.SelectionFor(north) == oldNorth &&
            publisher.SelectionFor(south) == originalSouth, "owner association");
        rows[0] = north with { };
        publisher.Publish(rows, time);
        var changed = source.Current!;
        Require(!source.IsCurrent(first) && changed.Revision > first.Revision &&
            first.Registrations[0] == oldNorth && changed.Registrations[0] != oldNorth &&
            changed.Registrations[1] == originalSouth, "equal replacement or stale snapshot");
        Require(publisher.SelectionFor(north) is null &&
            publisher.SelectionFor(rows[0]) == changed.Registrations[0], "late owner rebound");
        publisher.Publish([south], time);
        Require(source.Current!.Registrations.SequenceEqual([originalSouth]), "wrong withdrawal");
        publisher.Publish([south, north], time);
        Require(!source.Current!.Registrations.Contains(oldNorth), "resurrected selection");

        using var captured = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var reader = Task.Run(() =>
        {
            var held = source.Current!;
            captured.Set();
            Require(release.Wait(TimeSpan.FromSeconds(10)), "producer blocked");
            Require(held.Registrations.Length == 2 && !source.IsCurrent(held), "held snapshot changed");
        });
        try
        {
            Require(captured.Wait(TimeSpan.FromSeconds(10)), "no reader");
            publisher.Publish(Enumerable.Range(0, 64).Select(i => Row($"R{i}")), time);
            var full = source.Current!;
            Require(full.Registrations.Length == 64 && full.Registrations.Distinct().Count() == 64 &&
                !source.IsCurrent(changed), "independent reader or capacity");
            publisher.Publish(Enumerable.Range(0, 65).Select(i => Row($"R{i}")), time);
            Require(source.Current is null, "incomplete view presented as current");
        }
        finally { release.Set(); }
        reader.GetAwaiter().GetResult();
        publisher.Publish([north], time);
        Require(source.Current is null && !Directory.Exists(root), "closed feed or fixture side effect");
        Console.WriteLine("PASS passive registration membership, lifetime, revision, isolation and bounds");
        return 0;
    }
}
