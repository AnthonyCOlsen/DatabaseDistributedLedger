using System.Collections.Immutable;

namespace UserDimensions.Ledger;

// Keep exact correlation private. No SignedBlock, payload, signer or application references.
internal sealed record LocalBlock(long Position, Guid Id, string Digest, byte Kind, int Bytes,
    long SignedUtcMs, long ValidatedUtcMs, long DurableUtcMs, DashboardEventDetail? Detail = null);
internal sealed record BlockWindow(RegistrationSelection Selection, long Worker, bool Restarted,
    long CapturedUtcMs, long Evicted, ImmutableArray<LocalBlock> Recent, ImmutableArray<long> Seconds);

// One writer (the registered mutation owner). Readers never acquire the writer or its locks.
// Keep the current partial second separate from the preceding 60 completed seconds.
internal sealed class BlockActivity(RegistrationSelection selection, long worker, TimeProvider clock)
{
    internal const int Capacity = 16, Window = 60;
    private readonly LocalBlock?[] recent = new LocalBlock?[Capacity];
    private readonly (long Second, long Count)[] buckets = new (long, long)[Window + 1];
    private readonly long start = clock.GetTimestamp();
    private long stamp, position, firstComplete;
    private volatile bool retired, restarted, unavailable;

    internal void Retire() => retired = true;
    internal void MarkRestart() => restarted = true;
    private long Second() => clock.GetElapsedTime(start, clock.GetTimestamp()).Ticks / TimeSpan.TicksPerSecond;

    // Only the fresh signing callback issues a ticket. Completion uses the original
    // validated hash and the independent successful Import result, without hashing
    // or parsing again. A failed publication has no completed pair to display.
    internal readonly record struct Validation(BlockActivity Source, long PriorPosition, Guid Id, string Digest, long UtcMs);
    internal Validation? Validated(Guid id, string digest)
    {
        if (retired || unavailable) return null;
        try { return new Validation(this, position, id, digest, clock.GetUtcNow().ToUnixTimeMilliseconds()); }
        catch (Exception) { unavailable = true; return null; }
    }

    internal void Published(Validation? validation, SignedBlock block, string digest, bool duplicate)
    {
        if (retired || unavailable || duplicate) return;
        Interlocked.Increment(ref stamp);
        try
        {
            if (validation is not { } check || !ReferenceEquals(check.Source, this))
            {
                // Attachment crossed signing. Omit the incomplete second and
                // disclose the gap even after the rate window fills again.
                restarted = true;
                firstComplete = Second() + 1;
                return;
            }
            // One synchronous writer. Even a repeated handoff of a completed
            // validation cannot earn a second entry or increment the rate.
            if (check.PriorPosition != position) return;
            if (check.Id != block.Id || check.Digest != digest || digest.Length != 128 ||
                block.Event is not { } item || position == long.MaxValue)
            {
                unavailable = true;
                return;
            }
            long second = Second();
            var entry = new LocalBlock(position + 1, block.Id, digest, item.Kind, block.Raw.Length,
                block.Timestamp, check.UtcMs, clock.GetUtcNow().ToUnixTimeMilliseconds(),
                DashboardEventDetail.Capture(item));
            ref var bucket = ref buckets[second % buckets.Length];
            bucket = (second, bucket.Second == second ? bucket.Count + 1 : 1);
            recent[position % Capacity] = entry;
            position++;
        }
        catch (Exception) { unavailable = true; } // Observation cannot change the publication outcome.
        finally { Interlocked.Increment(ref stamp); }
    }

    // One bounded copy on the display producer. A concurrent change returns
    // unavailable for this capture. Never spin, retry, or return mixed samples.
    internal BlockWindow? Capture()
    {
        long before = Interlocked.Read(ref stamp);
        if (retired || unavailable || (before & 1) != 0) return null;
        long end = Second(), total = Volatile.Read(ref position);
        var at = clock.GetUtcNow().ToUnixTimeMilliseconds();
        var entries = ImmutableArray.CreateBuilder<LocalBlock>((int)Math.Min(total, Capacity));
        for (long n = total - entries.Capacity; n < total; ++n)
        {
            if (recent[n % Capacity] is not { } row || row.Position != n + 1) return null;
            entries.Add(row);
        }
        var seconds = ImmutableArray.CreateBuilder<long>((int)Math.Clamp(end - Volatile.Read(ref firstComplete), 0, Window));
        for (long i = end - seconds.Capacity; i < end; ++i)
        {
            var slot = buckets[i % buckets.Length];
            seconds.Add(slot.Second == i ? slot.Count : 0);
        }
        if (Interlocked.Read(ref stamp) != before || unavailable || retired) return null;
        return new(selection, worker, restarted, at, total - entries.Count,
            entries.MoveToImmutable(), seconds.MoveToImmutable());
    }
}
