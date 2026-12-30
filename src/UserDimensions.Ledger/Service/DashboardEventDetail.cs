using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Copy only a bounded, immutable view of the decoded event on the publication worker.
// No signing material, raw event, mutable buffers or original collection references.
internal sealed class DashboardEventDetail
{
    private readonly record struct Text(string Prefix, bool Truncated);
    private readonly record struct Blob(ImmutableArray<byte> Prefix, int Length);
    private readonly record struct Field(Guid Id, Text? Name, Text? Type, bool Nullable, object? Value);
    private readonly Guid table, entity;
    private readonly byte kind;
    private readonly Text? name;
    private readonly ImmutableArray<Field> fields;
    private readonly bool more;

    internal static DashboardEventDetail? Capture(LedgerEvent item)
    {
        try { return item.Kind is 0x20 or 0x21 ? null : new(item); }
        catch (Exception) { return null; } // Display failure cannot affect publication.
    }

    private static Text Clip(string value)
    {
        int n = Math.Min(value.Length, 256);
        if (n < value.Length && char.IsHighSurrogate(value[n - 1])) n--;
        return new(value[..n], n < value.Length);
    }

    private static object Copy(LedgerValue value) => (value.Tag, value.Value) switch
    {
        (0, null) => DBNull.Value,
        (1, long i) => i,
        (2, double d) => d,
        (3, string s) => Clip(s),
        (4, byte[] b) => new Blob(ImmutableArray.Create(b, 0, Math.Min(b.Length, 64)), b.Length),
        _ => throw new InvalidOperationException()
    };

    private DashboardEventDetail(LedgerEvent item)
    {
        table = item.TableId;
        entity = item.EntityId;
        kind = item.Kind;
        name = item.Name is null ? null : Clip(item.Name);
        // Even the shortest column line takes over 48 characters including its GUID.
        const int limit = 43;
        var copy = ImmutableArray.CreateBuilder<Field>();
        if (item.Fields is { } row)
        {
            more = row.Count > limit;
            foreach (var f in row.Take(limit))
                copy.Add(new(f.ColumnId, null, null, false, Copy(f.Value)));
        }
        else if (item.Columns is { } schema)
        {
            more = schema.Count > limit;
            foreach (var c in schema.Take(limit))
                copy.Add(new(c.Id, Clip(c.Name), Clip(c.DeclaredType), c.Nullable,
                    c.Default is null ? null : Copy(c.Default)));
        }
        fields = copy.ToImmutable();
    }

    // Only the display producer formats data. Admit complete lines or omit them.
    private static string Quote(Text s) =>
        JsonSerializer.Serialize(s.Prefix) + (s.Truncated ? " [Truncated]" : "");

    private static string Format(object? value) => value switch
    {
        DBNull => "NULL",
        long i => "INTEGER " + i.ToString(CultureInfo.InvariantCulture),
        double d => "REAL " + d.ToString("R", CultureInfo.InvariantCulture),
        Text s => "TEXT " + Quote(s),
        Blob b => $"BLOB ({b.Length} bytes) " + Convert.ToHexString(b.Prefix.AsSpan()) +
            (b.Length > b.Prefix.Length ? " [Truncated]" : ""),
        _ => "Unavailable"
    };

    internal string Describe()
    {
        const int limit = 2048;
        const string marker = "\nTruncated";
        var text = new StringBuilder("Table ID: ").Append(table);
        if (kind is 1 or 2 or 3) text.Append("\nRow ID: ").Append(entity);
        if (kind is 0x14 or 0x15) text.Append("\nColumn ID: ").Append(entity);
        if (name is { } n) text.Append("\nName: ").Append(Quote(n));
        foreach (var field in fields)
        {
            var value = field.Name is { } label && field.Type is { } type
                ? Quote(label) + " type " + Quote(type) + (field.Nullable ? " nullable" : " not null") +
                  (field.Value is null ? "" : " default " + Format(field.Value))
                : Format(field.Value);
            string line = $"\nColumn {field.Id}: {value}";
            if (text.Length + line.Length > limit - marker.Length) return text.Append(marker).ToString();
            text.Append(line);
        }
        if (more) text.Append(marker);
        return text.ToString();
    }
}
