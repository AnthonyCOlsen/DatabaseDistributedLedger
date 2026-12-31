using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class ProjectionSchedule
{
    internal enum Work { None, Append, Reconstruct }
    internal sealed record Evaluation(Work Required, int PendingByAge, long CutoffUtcMs);

    internal static bool MatchesFiniteCut(IReadOnlyList<SignedBlock> active, ProjectionReplayPlan plan,
        IReadOnlySet<string>? prior, long? observedCutoffUtcMs = null)
    {
        long cutoff = observedCutoffUtcMs ?? plan.CutoffUtcMs;
        var eligible = active.Where(block => block.Event is { Kind: < 0x20 } &&
            (block.Timestamp <= cutoff || prior?.Contains(block.Hash) == true));
        // A canonical suffix is backlog. A changed or missing original,
        // including a newly inserted earlier block, invalidates the cut.
        return eligible.Take(plan.EventIds.Count).Select(block => (block.Id, block.Hash))
            .SequenceEqual(plan.OrderedOriginals());
    }

    // The input has already been verified and canonically ordered by the owner.
    // Exact previous originals keep their age eligibility but must still appear
    // in the current retained cohort.
    internal static Evaluation Observe(IReadOnlyList<SignedBlock> active,
        ProjectionStagingWriter.VerifiedProgress previous, long nowUtcMs, long delaySeconds,
        Dictionary<(Guid, string), bool>? recentAgeHolds = null)
    {
        LedgerInstance.ValidateProjectionDelay(delaySeconds);
        var cutoff = checked(nowUtcMs - delaySeconds * 1000);
        var eligible = new List<KeyValuePair<Guid, string>>();
        int pending = 0;
        foreach (var block in active)
        {
            if (block.Event is not { Kind: < 0x20 }) continue;
            var digest = block.Hash;
            if (block.Timestamp <= cutoff || previous.Applied.GetValueOrDefault(block.Id) == digest)
                eligible.Add(KeyValuePair.Create(block.Id, digest));
            else
            {
                pending++;
                // Annotate only the owner's existing bounded recent window.
                if (recentAgeHolds?.ContainsKey((block.Id, digest)) == true)
                    recentAgeHolds[(block.Id, digest)] = true;
            }
        }
        var required = !eligible.Take(previous.Applied.Count).SequenceEqual(previous.Applied)
            ? Work.Reconstruct : eligible.Count > previous.Applied.Count ? Work.Append : Work.None;
        return new(required, pending, cutoff);
    }
}
