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

        foreach (bool dashboardFirst in new[] { true, false })
        foreach (bool dashboardLeaves in new[] { true, false })
        {
            using var host = new MutationHost([north, south]);
            var dashboard = dashboardFirst ? host.TryAttachDashboard()! : null;
            var mcp = host.TryAttachMcp()!;
            var original = mcp.Capture()!;
            dashboard ??= host.TryAttachDashboard()!;
            var borrowed = dashboard.Reader;
            var key = new McpObservationKey(mcp.Activation, original.Registrations.First());
            Require(host.TryAttachMcp() is null && host.TryAttachDashboard() is null &&
                ReferenceEquals(original, mcp.Capture()) && mcp.IsMember(key) &&
                borrowed.Capture()!.Rows.Any(row => row.Selection == key.Registration), "shared feed");
            if (dashboardLeaves)
            {
                dashboard.Dispose();
                var next = host.TryAttachDashboard()!;
                dashboard.Dispose();
                Require(borrowed.Capture() is null && mcp.IsMember(key) &&
                    next.Reader.Capture()!.Feed == original.Feed, "dashboard turnover");
                next.Dispose();
                mcp.Dispose();
            }
            else
            {
                mcp.Dispose();
                var next = host.TryAttachMcp()!;
                mcp.Dispose();
                Require(mcp.Capture() is null && !mcp.IsMember(key) && !next.IsMember(key) &&
                    next.IsMember(key with { Activation = next.Activation }) &&
                    borrowed.Capture()!.Feed == original.Feed, "MCP turnover");
                next.Dispose();
                dashboard.Dispose();
            }
            using var fresh = host.TryAttachMcp()!;
            Require(fresh.Capture()!.Feed != original.Feed &&
                !fresh.IsMember(key with { Activation = fresh.Activation }), "last release");
        }

        McpObservationKey prior;
        McpObservationLease activeMcp;
        using (var host = new MutationHost([north]))
        {
            var firstJoin = Task.Run(host.TryAttachMcp);
            var second = Task.Run(host.TryAttachMcp);
            var display = Task.Run(host.TryAttachDashboard);
            Require(Task.WaitAll([firstJoin, second, display], TimeSpan.FromSeconds(5)), "attach stalled");
            var winner = new[] { firstJoin.Result, second.Result }.Single(item => item != null)!;
            prior = new(winner.Activation, winner.Capture()!.Registrations.Single());
            Require(display.Result!.Reader.Capture()!.Feed == prior.Registration.Feed, "concurrent join");
            host.StopRegistrationObservations();
            activeMcp = host.TryAttachMcp()!;
            winner.Dispose();
            display.Result.Dispose();
            Require(activeMcp.Capture() != null && winner.Capture() is null &&
                display.Result.Reader.Capture() is null, "late release after reset");
        }
        Require(activeMcp.Capture() is null, "MCP after shutdown");
        using (var restarted = new MutationHost([north]))
        using (var lease = restarted.TryAttachMcp()!)
        {
            var current = lease.Capture()!.Registrations.Single();
            Require(current.Ordinal == prior.Registration.Ordinal && current.HostRun != prior.Registration.HostRun &&
                !lease.IsMember(prior) && !lease.IsMember(new(lease.Activation,
                    current with { HostRun = prior.Registration.HostRun })) &&
                lease.IsMember(new(lease.Activation, current)), "registration serial reused after restart");
        }

        var changing = new RegistrationView.Publisher(Guid.NewGuid(), Guid.NewGuid());
        using (var lease = new McpObservationLease(changing.View, _ => { }))
        {
            changing.Publish([north], DateTimeOffset.UnixEpoch);
            var key = new McpObservationKey(lease.Activation, lease.Capture()!.Registrations.Single());
            changing.Publish([north, south], DateTimeOffset.UnixEpoch);
            Require(lease.IsMember(key) && lease.Capture()!.Registrations.Length == 2, "unrelated join");
            changing.Publish([north with { }, south], DateTimeOffset.UnixEpoch);
            Require(!lease.IsMember(key), "value-equal replacement");
        }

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
