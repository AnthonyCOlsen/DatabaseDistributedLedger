using UserDimensions.Ledger;

internal static partial class Tests
{
    private sealed class DisplaySource(Func<DashboardSnapshot?> capture) : IDashboardObservations
    {
        public DashboardSnapshot? Capture() => capture();
    }

    // No filesystem or host. Exercise the publisher, immutable handoff and
    // external-facing display reader with registration spellings only.
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void DashboardFilenameLabels()
    {
        static void Require(bool ok)
        {
            if (!ok) throw new InvalidOperationException("registration label or selection mismatch");
        }
        static MutationDatabaseRegistration Row(string path) =>
            new(new(path, "private", Guid.Empty, "", "same ledger", ""), "", "");
        static DashboardDisplayRow[] Show(params string[] paths)
        {
            var publisher = new RegistrationView.Publisher(Guid.NewGuid(), Guid.NewGuid());
            publisher.Publish(paths.Select(Row), DateTimeOffset.UnixEpoch);
            return new DashboardReader(new DashboardObservations(publisher.View)).Capture()!.Rows.ToArray();
        }
        static void Expect(string[] paths, params string[] expected) =>
            Require(Show(paths).Select(r => r.Label).SequenceEqual(expected));

        string prefix = OperatingSystem.IsWindows() ? "C:/undisclosed/" : "/undisclosed/";
        var north = Row(prefix + "A/North/ABC.DLDB");
        var south = Row(prefix + "B/South/ABC.DLDB");
        var other = Row(prefix + "C/North/ABC.DLDB");
        var source = new RegistrationView.Publisher(Guid.NewGuid(), Guid.NewGuid());
        var reader = new DashboardReader(new DashboardObservations(source.View));
        DashboardDisplay Publish(params MutationDatabaseRegistration[] items)
        {
            source.Publish(items, DateTimeOffset.UnixEpoch);
            return reader.Capture()!;
        }

        var initial = Publish(north);
        var first = initial.Rows.Single();
        Require(first.Label == "ABC" && first.Key == $"{initial.HostRun:N}/{initial.Feed:N}/1");
        var pair = Publish(south, north);
        Require(pair.Rows[0].Label == "South/ABC" && pair.Rows[1].Label == "North/ABC" &&
            pair.Rows[1].Key == first.Key);
        var three = Publish(north, south, other);
        Require(three.Rows.Select(r => r.Label).SequenceEqual(["A/North/ABC", "South/ABC", "C/North/ABC"]) &&
            three.Rows[0].Key == first.Key && three.Rows[1].Key == pair.Rows[0].Key);
        var alone = Publish(north).Rows.Single();
        Require(alone.Label == "ABC" && alone.Key == first.Key);
        var replacement = Publish(north with { }).Rows.Single();
        Require(replacement.Label == "ABC" && replacement.Key != first.Key &&
            pair.Rows[1].Label == "North/ABC" && three.Rows[0].Label == "A/North/ABC");

        // Re-labeling an active registration must not reset its worker or move
        // observations to the sibling. A real worker change still carries a gap.
        var live = new RegistrationView.Publisher(Guid.NewGuid(), Guid.NewGuid());
        var display = new DashboardReader(new DashboardObservations(live.View));
        var a = Row(prefix + "North/A&B.DLDB");
        var b = Row(prefix + "South/A&B.DLDB");
        ProjectionSamples? owner = null;
        live.Publish([a], DateTimeOffset.UnixEpoch, (_, k, w) => owner = new ProjectionSamples(k, w));
        var before = display.Capture()!.Rows.Single();
        var blocks = owner!.Blocks;
        var block = new SignedBlock(new string('a', 64), Guid.NewGuid(), 10, new byte[32], 0,
            new LedgerEvent(1), [], new byte[228]);
        blocks.Published(blocks.Validated(block.Id, block.Hash), block, block.Hash, false);
        live.Publish([b, a], DateTimeOffset.UnixEpoch, (r, k, w) =>
            ReferenceEquals(r, a) ? owner : new ProjectionSamples(k, w));
        var tied = display.Capture()!;
        Require(before.Label == "A&B" && tied.Rows[0].Label == "South/A&B" &&
            tied.Rows[0].Activity is { Gap: false, Recent.Length: 0 } &&
            tied.Rows[1].Label == "North/A&B" && tied.Rows[1].Key == before.Key &&
            tied.Rows[1].Activity is { Gap: false, Recent.Length: 1 } kept &&
            kept.Worker == before.Activity!.Worker &&
            kept.Recent[0].Reference == block.Hash[..8] + ".." + block.Hash[^8..]);
        var payload = UDDL.DashboardHost.DashboardJson.Snapshot(tied, Guid.NewGuid(), 1, false,
            64, 520192, CancellationToken.None) ?? throw new InvalidOperationException("label encoding");
        using var json = System.Text.Json.JsonDocument.Parse(payload);
        var wire = json.RootElement.GetProperty("rows")[1];
        Require(wire.GetProperty("label").GetString() == "North/A&B" &&
            wire.GetProperty("key").GetString() == before.Key &&
            wire.GetProperty("activity").GetProperty("recent").GetArrayLength() == 1 &&
            !json.RootElement.GetRawText().Contains("undisclosed", StringComparison.Ordinal));
        live.Publish([a], DateTimeOffset.UnixEpoch, (_, _, _) => owner);
        var reduced = display.Capture()!.Rows.Single();
        Require(reduced.Label == "A&B" && reduced.Key == before.Key &&
            reduced.Activity is { Gap: false, Recent.Length: 1 });
        owner!.Retire();
        live.Publish([a], DateTimeOffset.UnixEpoch, (_, k, w) => new ProjectionSamples(k, w));
        var restarted = display.Capture()!.Rows.Single();
        Require(restarted.Key == before.Key && restarted.Label == "A&B" &&
            restarted.Activity is { Gap: true, Recent.Length: 0 } fresh &&
            fresh.Worker != before.Activity!.Worker);
        live.Close();
        Require(display.Capture() is null);

        Expect([prefix + "sales.2026.DLDB", prefix + "name.DLDB.DLDB", prefix + "A&B.DLDB"],
            "sales.2026", "name.DLDB", "A&B");
        if (OperatingSystem.IsWindows())
        {
            Expect([@"C:\Secret\North\ABC.DLDB", "D:/Private/South/abc.DLDB"], "North/ABC", "South/abc");
            Expect([@"C:\North\ABC.DLDB", "D:/north/abc.DLDB"], "C:/North/ABC", "D:/north/abc");
            Expect([@"\\Host\One\Sales.DLDB", @"\\Host\Two\sales.DLDB"],
                "//Host/One/Sales", "//Host/Two/sales");
        }
        else
        {
            Expect(["/N/ABC.DLDB", "/S/abc.DLDB", @"/N/A\B.DLDB", "/other/<tag>.DLDB"],
                "ABC", "abc", @"A\B", "<tag>");
            Expect(["/ABC.DLDB", "/Folder/ABC.DLDB"], "/ABC", "Folder/ABC");
        }

        // An unsafe or unrenderable name never authorizes an invalid target.
        var limit = new string('x', 128);
        Expect([prefix + limit + ".DLDB", prefix + limit + "x.DLDB"], limit, "Registration 2");
        Expect([prefix + "N/" + limit + ".DLDB", prefix + "S/" + limit + ".DLDB"],
            "Registration 1", "Registration 2");
        Expect([prefix + ".DLDB", prefix + "bad.dldb", prefix + "line\nbreak.DLDB", prefix + "a\u202eb.DLDB",
                prefix + "Registration 1.DLDB", prefix + "Registration 1 (2).DLDB"],
            "Registration 1 (3)", "Registration 2", "Registration 3", "Registration 4",
            "Registration 1", "Registration 1 (2)");
        Expect([prefix + "bad.DlDb", prefix + "missing", prefix + "bad\uD800.DLDB",
                prefix + "a  b.DLDB", prefix + "x.DLDB"],
            "Registration 1", "Registration 2", "Registration 3", "Registration 4", "x");
        // One side overflows but the remaining registration needs no parent.
        var longStem = new string('z', 126);
        Expect([prefix + "N/" + longStem + ".DLDB", prefix + "Long/" + longStem + ".DLDB"],
            longStem, "Registration 2");
        var root = OperatingSystem.IsWindows() ? "C:/" : "/";
        Expect([prefix + "bad\u202e/ABC.DLDB", root + "ABC.DLDB"], "Registration 1", "ABC");
        // Only the North tie grows to an unsafe grandparent. Both survivors
        // need a folder, but neither needs a grandparent.
        Expect([prefix + "safe/North/ABC.DLDB", prefix + "bad\u202e/North/ABC.DLDB",
                prefix + "South/ABC.DLDB"], "North/ABC", "Registration 2", "South/ABC");
        // Both siblings fall back. The sole displayable stem wins even if it
        // is itself a generated fallback name.
        Expect([prefix + "bad\u202e/Registration 1.DLDB", prefix + "bad\n/Registration 1.DLDB",
                prefix + "North/Registration 1.DLDB"],
            "Registration 1 (2)", "Registration 2", "Registration 1");
        Expect([prefix + "Choose a registration.DLDB"], "Choose a registration");
        var full = Show(Enumerable.Range(0, MutationHost.MaxContexts)
            .Select(i => prefix + i + "/ABC.DLDB").ToArray());
        Require(full.Select(r => r.Label).Distinct(Paths.Comparer).Count() == MutationHost.MaxContexts);
    }

    internal static int DashboardDisplayChecks()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }

        DashboardFilenameLabels();
        const long wide = 9007199254740993;
        var id = new RegistrationSelection(new Guid(1, 0, 0, new byte[8]), new Guid(2, 0, 0, new byte[8]), wide);
        var empty = new DashboardSnapshot(id.HostRun, id.Feed, wide, DateTimeOffset.UnixEpoch, []);
        var sample = new ProjectionSample(id, 1, wide, wide, "ready", null, "private",
            new(Guid.Empty, Guid.Empty, "private", 6), null, null, null, null, null, null);
        DashboardSnapshot Frame(ProjectionFreshness freshness) =>
            empty with { Rows = [new(id, new(sample, freshness))] };
        DashboardSnapshot? frame = empty;
        IDashboardReader reader = new DashboardReader(new DisplaySource(() => frame));
        Check(reader.Capture() is { Rows.Length: 0 }, "observed zero");
        frame = null;
        Check(reader.Capture() is null, "unavailable");
        frame = Frame(ProjectionFreshness.ObservedOnly);
        var earlier = reader.Capture()!;
        frame = Frame(ProjectionFreshness.Invalidated);
        var later = reader.Capture()!;
        Check(earlier.MembershipRevision == "9007199254740993" &&
            earlier.Rows.Single().History is { Revision: "9007199254740993", AppliedEventCount: "6",
                Freshness: DashboardFreshness.Historical } &&
            later.Rows.Single().History is { Revision: "9007199254740993",
                Freshness: DashboardFreshness.Invalidated }, "precision or freshness");
        static System.Text.Json.JsonElement Wire(DashboardDisplay display)
        {
            var bytes = UDDL.DashboardHost.DashboardJson.Snapshot(display, Guid.NewGuid(), 1, false,
                64, 520192, CancellationToken.None) ?? throw new InvalidOperationException("projection encoding");
            using var json = System.Text.Json.JsonDocument.Parse(bytes);
            return json.RootElement.GetProperty("rows")[0].Clone();
        }
        var generation = Guid.NewGuid();
        var checkpoint = Guid.NewGuid();
        sample = sample with { Availability = "available", PendingByAge = 0, PendingAuthorization = 2,
            Checkpoint = new(checkpoint, generation, "private", 6) };
        frame = Frame(ProjectionFreshness.ObservedOnly);
        var ready = Wire(reader.Capture()!);
        var projection = ready.GetProperty("projection");
        Check(projection.GetProperty("generation").GetGuid() == generation &&
            projection.GetProperty("checkpoint").GetGuid() == checkpoint &&
            projection.GetProperty("age").GetString() == "0" &&
            projection.GetProperty("authority").GetString() == "2" &&
            projection.GetProperty("dependency").ValueKind == System.Text.Json.JsonValueKind.Null &&
            !ready.GetRawText().Contains("private", StringComparison.Ordinal), "sampled fields");
        frame = Frame(ProjectionFreshness.Invalidated);
        Check(Wire(reader.Capture()!).GetProperty("freshness").GetString() == "invalidated", "stale sample");
        // One exact local event. Membership in the evaluated cut alone is insufficient.
        var original = new SignedBlock(new string('a', 64), Guid.NewGuid(), 1000,
            new byte[32], 0, new LedgerEvent(1), [1], [1, 2, 3]);
        var key = (original.Id, original.Hash);
        var window = new BlockWindow(id, 1, false, 1001, 0,
            [new(1, original.Id, original.Hash, 1, 240, 1000, 1000, 1001)], []);
        var progress = new ProjectionStagingWriter.VerifiedProgress(generation, checkpoint, "image", "private",
            1000, new Dictionary<Guid, string> { [original.Id] = original.Hash }, 0,
            new Dictionary<Guid, int>(), null, new HashSet<Guid>(), new HashSet<Guid>(),
            new HashSet<Guid>(), new HashSet<Guid>());
        var ages = new Dictionary<(Guid, string), bool> { [key] = false };
        string? Effect(ProjectionStagingWriter.VerifiedProgress cut,
            ProjectionFreshness freshness = ProjectionFreshness.ObservedOnly)
        {
            var observation = sample with { Effects = ProjectionEffects.Capture(window, cut, ages) };
            frame = empty with { Rows = [new(id, new(observation, freshness), window)] };
            var item = Wire(reader.Capture()!).GetProperty("activity").GetProperty("recent")[0];
            return item.TryGetProperty("effect", out var effect) ? effect.GetString() : null;
        }
        var held = new HashSet<Guid> { original.Id };
        var partialCut = progress with { OmissionCounts = new Dictionary<Guid, int> { [original.Id] = 1 } };
        Check(Effect(progress) == "applied" && Effect(partialCut) is null &&
            Effect(partialCut with { FullyOmitted = held }) == "omitted" &&
            Effect(progress with { Deferred = held }) == "pending", "exact dispositions");
        Check(Effect(progress with { FullyOmitted = null }) is null &&
            Effect(progress with { SchemaConflicts = held }) is null &&
            Effect(progress with { ValueConflicts = held }) is null &&
            Effect(progress with { Applied = new Dictionary<Guid, string> { [original.Id] = "other" } }) is null &&
            Effect(progress with { Generation = Guid.NewGuid() }) is null &&
            Effect(progress with { Checkpoint = Guid.NewGuid() }) is null &&
            Effect(progress, ProjectionFreshness.Invalidated) is null, "ambiguous or stale effect");
        var notEvaluated = progress with { Applied = new Dictionary<Guid, string>() };
        Check(Effect(notEvaluated) is null, "missing original");
        _ = ProjectionSchedule.Observe([original], notEvaluated, 1001, 60, ages);
        Check(Effect(notEvaluated) == "pending", "exact age hold");

        // Even a previous checkpoint cannot be displayed as progress for a closed gate.
        sample = sample with { State = "rebuilding", ReadGateReason = "REPLAY_IN_PROGRESS",
            LastCompletedGeneration = generation, PendingByAge = null };
        frame = Frame(ProjectionFreshness.ObservedOnly);
        var blocked = Wire(reader.Capture()!);
        Check(Effect(progress) is null, "closed gate effect");
        Check(blocked.GetProperty("projection").GetProperty("reason").GetString() == "REPLAY_IN_PROGRESS" &&
            blocked.GetProperty("historicalApplied").GetString() is null &&
            blocked.GetProperty("projection").GetProperty("generation").GetString() is null &&
            blocked.GetProperty("projection").GetProperty("checkpoint").GetString() is null, "closed gate");
        frame = Frame(ProjectionFreshness.Unknown);
        Check(reader.Capture()!.Rows.Single().History!.AppliedEventCount is null &&
            !Wire(reader.Capture()!).TryGetProperty("projection", out _), "untracked sample");
        frame = empty with { Feed = Guid.Empty, Rows = frame.Rows };
        Check(reader.Capture() is null, "foreign feed");

        using var entered = new ManualResetEventSlim();
        using var resume = new ManualResetEventSlim();
        var borrowed = new DashboardReader(new DisplaySource(() =>
        {
            entered.Set();
            if (!resume.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException();
            return empty;
        }));
        var pending = Task.Run(borrowed.Capture);
        try
        {
            Check(entered.Wait(TimeSpan.FromSeconds(10)), "capture not entered");
            borrowed.Revoke();
        }
        finally { resume.Set(); }
        Check(pending.GetAwaiter().GetResult() is null && borrowed.Capture() is null, "late result escaped");
        Console.WriteLine("PASS display capture, lifetime, precision, freshness and revocation");
        return 0;
    }
}
