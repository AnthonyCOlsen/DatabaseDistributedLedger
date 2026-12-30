#if UDDL_WIN_REGISTERED_WAL
using System.Buffers.Binary;

namespace UserDimensions.Ledger;

// One dedicated connection, one original op19 grant. Not a grant or refresh.
// The private dispatcher must run Release only after removing the original
// token, Terminal after native teardown and Seal after all calls have drained.
internal sealed class McpFenceClose
{
    private readonly long connection;
    private readonly byte[] pair;
    private enum Stage { Held, Released, Terminal, Sealed, Failed }
    private Stage stage;
    private readonly object gate = new();

    internal McpFenceClose(long connection, MutationRoutedProjectionRead original)
    {
        if (connection <= 0) throw new InvalidDataException();
        this.connection = connection;
        pair = Pair(original);
    }

    private static byte[] Pair(MutationRoutedProjectionRead original)
    {
        if (original.Released || original.Correlation == Guid.Empty || original.Generation == Guid.Empty)
            throw new InvalidDataException();
        return [.. Binary.GuidBytes(original.Correlation), .. Binary.GuidBytes(original.Generation)];
    }

    private byte[] Expected(int op, int payload)
    {
        byte[] frame = new byte[32 + payload];
        "UDDLNA01"u8.CopyTo(frame);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(8), op);
        BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(12), connection);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(28), payload);
        return frame;
    }

    internal bool Release(ReadOnlySpan<byte> originalRelease)
    {
        lock (gate)
        {
            bool held = stage == Stage.Held;
            stage = Stage.Failed;
            byte[] expected = Expected(18, 32);
            pair.CopyTo(expected, 32);
            if (!held || !originalRelease.SequenceEqual(expected)) return false;
            stage = Stage.Released;
            return true;
        }
    }

    internal bool Terminal(ReadOnlySpan<byte> nativeClose)
    {
        lock (gate)
        {
            bool released = stage == Stage.Released;
            stage = Stage.Failed;
            byte[] expected = Expected(10, 56);
            "UDDLCLS1"u8.CopyTo(expected.AsSpan(32));
            pair.CopyTo(expected, 40);
            // Direct + held + matching lease. No pending probe. All three rc fields zero.
            expected[72] = 7;
            if (!released || !nativeClose.SequenceEqual(expected)) return false;
            stage = Stage.Terminal;
            return true;
        }
    }

    // Match the entire final response, including owner, no pending work
    // and no mutation state. Never infer disposal from the public close rc.
    internal bool Seal(ReadOnlySpan<byte> reply, Task disposal, Stream reports)
    {
        lock (gate)
        {
            bool terminal = stage == Stage.Terminal;
            stage = Stage.Failed;
            byte[] expected = new byte[136];
            "UDDLNR01"u8.CopyTo(expected);
            BinaryPrimitives.WriteInt64LittleEndian(expected.AsSpan(20), connection);
            "CONNECTION_CLOSED"u8.CopyTo(expected.AsSpan(56));
            if (!terminal || !disposal.IsCompletedSuccessfully || !reply.SequenceEqual(expected)) return false;
            stage = Stage.Sealed;
        }
        // Single final write to the unbuffered standard error handle. No
        // fallible flush follows a complete record. Poison a partial or
        // indeterminate write, never retry a success record.
        byte[] record = [.. "UDDLEND1"u8, .. pair];
        try { reports.Write(record, 0, record.Length); }
        catch
        {
            try { reports.Write(new byte[41]); } catch { }
            throw;
        }
        return true;
    }

    // The owner acknowledges buffered output while the original pin is
    // still held. Read the resulting close report before service retirement.
    // Demand EOF independently after process exit, never retry a partial read.
    internal sealed class Supervisor(Stream reports, MutationRoutedProjectionRead grant)
    {
        private int stage;
        internal async Task AcknowledgeAsync(Stream identity, CancellationToken stop)
        {
            if (Interlocked.CompareExchange(ref stage, 1, 0) != 0) throw new InvalidDataException();
            stop.ThrowIfCancellationRequested();
            await identity.WriteAsync(new byte[] { 0x50 }, stop).ConfigureAwait(false);
            await identity.FlushAsync(stop).ConfigureAwait(false);
            await ReadReport(reports, grant, stop).ConfigureAwait(false);
            Volatile.Write(ref stage, 2);
        }

        internal async Task AfterExitAsync()
        {
            int state = Interlocked.Exchange(ref stage, 3);
            if (state == 0) await ConfirmAsync(reports, grant).ConfigureAwait(false);
            else if (state == 2) await ConfirmEnd(reports, null).ConfigureAwait(false);
            else throw new McpCleanupFailure(new InvalidDataException());
        }
    }

    private static async Task ReadReport(Stream reports, MutationRoutedProjectionRead grant, CancellationToken stop)
    {
        byte[] expected = [.. "UDDLEND1"u8, .. Pair(grant)];
        byte[] actual = new byte[expected.Length];
        await reports.ReadExactlyAsync(actual, stop).ConfigureAwait(false);
        if (!actual.AsSpan().SequenceEqual(expected)) throw new InvalidDataException();
    }

    internal static Task ConfirmAsync(Stream reports, MutationRoutedProjectionRead original) =>
        ConfirmEnd(reports, original);
    private static async Task ConfirmEnd(Stream reports, MutationRoutedProjectionRead? original)
    {
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            if (original != null) await ReadReport(reports, original, deadline.Token).ConfigureAwait(false);
            if (await reports.ReadAsync(new byte[1], deadline.Token).ConfigureAwait(false) != 0)
                throw new InvalidDataException();
            deadline.Token.ThrowIfCancellationRequested();
        }
        catch (Exception error) { throw new McpCleanupFailure(error); }
    }
}
#endif
