using System.Runtime.Versioning;
using UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionAgeTests
{
    // Only the scheduler sees this synthetic time and already-ordered input.
    internal static void Run()
    {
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
}
