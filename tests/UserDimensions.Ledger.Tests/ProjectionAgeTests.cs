using System.Runtime.Versioning;
using UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionAgeTests
{
    // Only the scheduler sees this synthetic time and already-ordered input.
    internal static void Run()
    {
#if UDDL_WIN_REGISTERED_WAL
        if (OperatingSystem.IsWindows())
        {
            CheckDetachedOwner();
            CheckWakeSchedule();
        }
#endif
        const long signed = 1700000000000;
        var block = new SignedBlock(new string('a', 64), Guid.NewGuid(), signed,
            new byte[32], 0, new LedgerEvent(1), [1], [1, 2, 3]);
        var empty = new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(), Guid.NewGuid(),
            new string('b', 128), new string('c', 128), signed - 1, new Dictionary<Guid, string>(), 0);
        var applied = empty with { Applied = new Dictionary<Guid, string> { [block.Id] = block.Hash },
            CutoffUtcMs = signed };

        foreach (long seconds in new long[] { 0, 60, 2592000 })
        {
            foreach (int delta in new[] { -1, 0, 1 })
            {
                long now = checked(signed + seconds * 1000 + delta);
                var result = ProjectionSchedule.Observe([block], empty, now, seconds);
                if (result.CutoffUtcMs != signed + delta || result.PendingByAge != (delta < 0 ? 1 : 0) ||
                    result.Required != (delta < 0 ? ProjectionSchedule.Work.None : ProjectionSchedule.Work.Append))
                    throw new InvalidOperationException($"Eligibility at delay {seconds}, offset {delta}");
            }
            var retained = ProjectionSchedule.Observe([block], applied, signed - 1, seconds);
            if (retained.Required != ProjectionSchedule.Work.None || retained.PendingByAge != 0)
                throw new InvalidOperationException("Previously applied original lost eligibility");
        }
        Console.WriteLine("PASS projection age boundaries and retained originals");
    }

#if UDDL_WIN_REGISTERED_WAL
    private static void Check(bool ok, string label)
    {
        if (!ok) throw new InvalidOperationException(label);
    }

    private static void CheckDetachedOwner()
    {
        var target = new MutationDatabaseTarget("synthetic.DLDB", "synthetic", Guid.NewGuid(), new string('a', 64), new string('b', 64), new string('c', 128));
        var prior = new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(), Guid.NewGuid(), new string('d', 128), new string('e', 128), 0, new Dictionary<Guid, string>(), 0);
        var original = new ProjectionApplicationContext();
        var next = new ProjectionApplicationContext();
        var gate = new ProjectionReconstruction(target);
        Check(!gate.DetachedWalOwner(next, prior), "cold owner");
        gate.RestoreVerified(original, prior);
        Check(!gate.DetachedWalOwner(next, prior), "live owner");
        original.Disconnect();
        Check(!gate.Observe().Ready && gate.DetachedWalOwner(next, prior), "detached exact progress");
        Check(!gate.DetachedWalOwner(next, prior with { }), "other progress object");
        Check(!gate.DetachedWalOwner(original, prior), "disconnected claimant");
        using (gate.BeginDrain(recovering: true))
        {
            Check(!gate.DetachedWalOwner(next, prior), "drain outstanding");
            gate.RestoreAppend(next, prior, true);
        }
        Check(gate.Observe().Ready && gate.OwnsCheckpoint(next), "same-generation restoration");
        next.Disconnect();
        gate.RequireReconciliation();
        Check(!gate.DetachedWalOwner(new(), prior), "unresolved recovery");
    }

    private static void CheckWakeSchedule()
    {
        int wakes = 0;
        var hints = new ProjectionAdvisory { Notify = () => wakes++ };
        var pulse = hints.ObserveNext();
        hints.ObservedDelayMs = 60000;
        hints.SignalLaterEvent(1000, 1001);
        hints.SignalLaterEvent(24000, 24001);
        hints.Tick(31001);
        Check(wakes == 0 && pulse.IsCompletedSuccessfully, "no premature duplex RPC through publication, legacy pulse retained");
        hints.Tick(60999);
        Check(wakes == 0, "age pending");
        hints.Tick(61000);
        Check(wakes == 1, "wake at earliest inclusive eligibility");
        hints.Tick(61001);
        Check(wakes == 1, "no duplicate wake");
        hints.ObservedDelayMs = 60000;
        hints.SignalLaterEvent(70000, 70001);
        hints.Signal();
        Check(wakes == 2, "immediate configuration or recovery signal");
        hints.SignalLaterEvent(71000, 71000);
        Check(wakes == 3, "stale delay discarded");
        hints.ObservedDelayMs = 60000;
        hints.SignalLaterEvent(1000, 61000);
        Check(wakes == 4, "already eligible");
        hints.ObservedDelayMs = 0;
        hints.SignalLaterEvent(70000, 70000);
        Check(wakes == 5, "zero delay");
        hints.ObservedDelayMs = 60000;
        hints.Schedule(75000);
        hints.SignalLaterEvent(72000, 72000);
        hints.Tick(75000);
        Check(wakes == 6, "earlier pending work not postponed");
    }
#endif
}
