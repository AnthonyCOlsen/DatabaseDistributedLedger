namespace UserDimensions.Ledger;

// Physical rowids are assigned in canonical table order. Preserve the maximal
// unchanged prefix. The suffix must be rewritten if any identity, storage class
// or value changed. A different schema requires a new table in the transaction.
internal static class ProjectionTableDelta
{
    internal static int? Retain(ProjectionReplayImage.Table previous,
        ProjectionReplayImage.Table current, CancellationToken stop)
    {
        if (previous.Id != current.Id || previous.Name != current.Name ||
            previous.Columns.Count != current.Columns.Count) return null;
        for (int i = 0; i < previous.Columns.Count; i++)
        {
            var a = previous.Columns[i];
            var b = current.Columns[i];
            if (a.Id != b.Id || a.Name != b.Name || a.DeclaredType != b.DeclaredType ||
                a.Nullable != b.Nullable || !Equal(a.Default, b.Default)) return null;
        }

        int retained = 0;
        using var next = current.Rows.GetEnumerator();
        foreach (var row in previous.Rows)
        {
            stop.ThrowIfCancellationRequested();
            if (!next.MoveNext() || row.Key != next.Current.Key) break;
            foreach (var column in current.Columns)
            {
                if (!Equal(row.Value.GetValueOrDefault(column.Id),
                    next.Current.Value.GetValueOrDefault(column.Id))) return retained;
            }
            retained++;
        }
        return retained;
    }

    private static bool Equal(LedgerValue? a, LedgerValue? b)
    {
        if (a is null || b is null) return a is null && b is null;
        if (a.Tag != b.Tag) return false;
        return a.Tag switch
        {
            0 => a.Value is null && b.Value is null,
            1 => a.Value is long i && b.Value is long j && i == j,
            2 => a.Value is double x && b.Value is double y &&
                BitConverter.DoubleToInt64Bits(x) == BitConverter.DoubleToInt64Bits(y),
            3 => a.Value is string s && b.Value is string t && s == t,
            4 => a.Value is byte[] p && b.Value is byte[] q && p.AsSpan().SequenceEqual(q),
            _ => false
        };
    }
}
