using UserDimensions.Ledger;

internal static partial class Tests
{
    private sealed class DisplaySource(Func<DashboardSnapshot?> capture) : IDashboardObservations
    {
        public DashboardSnapshot? Capture() => capture();
    }

    internal static int DashboardDisplayChecks()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }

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
        frame = Frame(ProjectionFreshness.Unknown);
        Check(reader.Capture()!.Rows.Single().History!.AppliedEventCount is null, "untracked count");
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
