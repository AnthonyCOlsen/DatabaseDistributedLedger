namespace UserDimensions.Ledger;

// Build a private logical image from a verified cut. A failed replay never
// exposes a partial image. The SQLite writer must commit the image and progress together.
internal sealed class ProjectionReplayImage
{
    internal sealed class Table(Guid id, string name, IReadOnlyList<ColumnDefinition> columns)
    {
        internal Guid Id { get; } = id;
        internal string Name { get; set; } = name;
        internal List<ColumnDefinition> Columns { get; } = new(columns);
        internal Dictionary<Guid, Dictionary<Guid, LedgerValue>> Rows { get; } = new();
    }

    internal sealed record Omission(Guid EventId, Guid TableId, Guid EntityId, Guid? ColumnId);
    internal enum UnsignedDisposition { Applicable, PartiallyOmitted, WhollyObsolete, Unresolved }
    internal sealed record Deletion(Guid BlockId, Guid TableId, Guid EntityId);
    internal sealed record UnsignedEvaluation(UnsignedDisposition Disposition, IReadOnlyList<Deletion> Deletions);

    private readonly Dictionary<Guid, Table> tables = new();
    private readonly HashSet<Guid> declared = new();
    private readonly Dictionary<Guid, Guid> deletedTables = new();
    private readonly Dictionary<(Guid Table, Guid Column), Guid> deletedColumns = new();
    private readonly Dictionary<(Guid Table, Guid Row), Guid> deletedRows = new();
    private readonly List<Omission> omissions = new();
    private readonly List<Guid> deferred = new();
    private readonly List<Guid> fullyOmitted = new();

    internal IReadOnlyCollection<Table> Tables => tables.Values;
    internal IReadOnlyList<Omission> Omissions => omissions.AsReadOnly();
    internal IReadOnlyList<Guid> Deferred => deferred.AsReadOnly();
    internal IReadOnlyList<Guid> FullyOmitted => fullyOmitted.AsReadOnly();

    internal IReadOnlySet<Guid> ConflictedTables()
    {
        var conflicts = new HashSet<Guid>();
        foreach (var group in tables.Values.GroupBy(table => SQLiteName(table.Name), StringComparer.Ordinal))
        {
            if (group.Count() > 1) conflicts.UnionWith(group.Select(table => table.Id));
        }
        foreach (var table in tables.Values)
        {
            if (table.Columns.Select(column => SQLiteName(column.Name)).Distinct(StringComparer.Ordinal).Count() != table.Columns.Count)
                conflicts.Add(table.Id);
        }
        return conflicts;

        // SQLite's default identifier comparison folds ASCII letters only.
        static string SQLiteName(string name) => string.Create(name.Length, name, (folded, input) =>
        {
            for (int i = 0; i < input.Length; i++)
                folded[i] = input[i] is >= 'A' and <= 'Z' ? (char)(input[i] + ('a' - 'A')) : input[i];
        });
    }

    // Only signed deletions in the verified canonical image can establish an
    // omission. An absent dependency never authorizes suppressing unsigned work.
    internal UnsignedEvaluation EvaluateUnsigned(LedgerEvent change)
    {
        var tableId = change.TableId;
        if (change.Kind == 0x10)
            return Result(UnsignedDisposition.Applicable);
        if (!tables.TryGetValue(tableId, out var table))
            return deletedTables.TryGetValue(tableId, out var dropTable)
                ? Result(UnsignedDisposition.WhollyObsolete, new Deletion(dropTable, tableId, tableId))
                : Result(UnsignedDisposition.Unresolved);
        if (change.Kind is 2 or 3 && !table.Rows.ContainsKey(change.EntityId))
            return deletedRows.TryGetValue((tableId, change.EntityId), out var dropRow)
                ? Result(UnsignedDisposition.WhollyObsolete, new Deletion(dropRow, tableId, change.EntityId))
                : Result(UnsignedDisposition.Unresolved);
        if (change.Kind is 0x14 or 0x15 or 0x16)
        {
            var column = change.Kind == 0x16 ? change.Columns![0].Id : change.EntityId;
            if (!table.Columns.Exists(definition => definition.Id == column))
                return deletedColumns.TryGetValue((tableId, column), out var dropColumn)
                    ? Result(UnsignedDisposition.WhollyObsolete, new Deletion(dropColumn, tableId, column))
                    : Result(UnsignedDisposition.Unresolved);
        }
        if (change.Kind is 1 or 2)
        {
            var removed = new List<Deletion>();
            foreach (var field in change.Fields!)
            {
                if (table.Columns.Exists(column => column.Id == field.ColumnId)) continue;
                if (!deletedColumns.TryGetValue((tableId, field.ColumnId), out var dropColumn))
                    return Result(UnsignedDisposition.Unresolved);
                removed.Add(new(dropColumn, tableId, field.ColumnId));
            }
            if (removed.Count != 0)
                return new(change.Kind == 2 && removed.Count == change.Fields!.Count
                    ? UnsignedDisposition.WhollyObsolete : UnsignedDisposition.PartiallyOmitted, removed.AsReadOnly());
        }
        return Result(UnsignedDisposition.Applicable);

        static UnsignedEvaluation Result(UnsignedDisposition disposition, params Deletion[] deletions)
            => new(disposition, Array.AsReadOnly(deletions));
    }

    internal static ProjectionReplayImage Build(ProjectionReplayPlan cut, CancellationToken stop = default)
        => Materialize(cut, cut.EventIds.Count, stop);

    // Rebuild only from a prefix of the currently authorized cut. A previous
    // checkpoint is evidence of progress, never a source of event authority.
    internal static ProjectionReplayImage Predecessor(ProjectionReplayPlan cut,
        IReadOnlyDictionary<Guid, string> applied, CancellationToken stop)
    {
        Errors.Require(cut.EventIds.Count > applied.Count &&
            cut.EventIds.Count - applied.Count <= ProjectionReplayPlan.MaxOrdinaryAppendEvents &&
            cut.OrderedOriginals().Take(applied.Count).SequenceEqual(applied.Select(e => (e.Key, e.Value))),
            "PROJECTION_CUT_CHANGED", 4, "The current cut does not extend the exact signed predecessor.");
        return Materialize(cut, applied.Count, stop);
    }

    private static ProjectionReplayImage Materialize(ProjectionReplayPlan cut, int count, CancellationToken stop)
    {
        var image = new ProjectionReplayImage();
        for (int i = 0; i < count; i++)
        {
            stop.ThrowIfCancellationRequested();
            var entry = cut.ReadEvent(i);
            var disposition = image.EvaluateUnsigned(entry.Event).Disposition;
            if (disposition == UnsignedDisposition.Unresolved)
                image.deferred.Add(entry.Id);
            else
            {
                image.Apply(entry.Id, entry.Event);
                if (disposition == UnsignedDisposition.WhollyObsolete) image.fullyOmitted.Add(entry.Id);
            }
        }
        stop.ThrowIfCancellationRequested();
        return image;
    }

    private void Claim(Guid id)
        => Errors.Require(id != Guid.Empty && declared.Add(id), "PROJECTION_GUID_CONFLICT", 4,
            "A replay identity has already been assigned.");

    private void Apply(Guid eventId, LedgerEvent change)
    {
        var tableId = change.TableId;
        if (change.Kind == 0x10)
        {
            Claim(tableId);
            foreach (var definition in change.Columns!) Claim(definition.Id);
            tables.Add(tableId, new(tableId, change.Name!, change.Columns!));
            return;
        }
        if (!tables.TryGetValue(tableId, out var table))
        {
            RequireKnownDeletion(deletedTables.ContainsKey(tableId));
            omissions.Add(new(eventId, tableId, change.EntityId, null));
            return;
        }
        switch (change.Kind)
        {
            case 1:
                Claim(change.EntityId);
                var inserted = new Dictionary<Guid, LedgerValue>();
                ApplyFields(eventId, change, table, inserted);
                table.Rows.Add(change.EntityId, inserted);
                break;
            case 2:
            case 3:
                if (!table.Rows.TryGetValue(change.EntityId, out var row))
                {
                    RequireKnownDeletion(deletedRows.ContainsKey((tableId, change.EntityId)));
                    omissions.Add(new(eventId, tableId, change.EntityId, null));
                }
                else if (change.Kind == 2) ApplyFields(eventId, change, table, row);
                else
                {
                    table.Rows.Remove(change.EntityId);
                    deletedRows.Add((tableId, change.EntityId), eventId);
                }
                break;
            case 0x11:
                tables.Remove(tableId);
                deletedTables.Add(tableId, eventId);
                break;
            case 0x12:
                table.Name = change.Name!;
                break;
            case 0x13:
                var added = change.Columns![0];
                Claim(added.Id);
                table.Columns.Add(added);
                if (added.Default is { Tag: not 0 } value)
                    foreach (var values in table.Rows.Values) values.Add(added.Id, value);
                break;
            case 0x14:
            case 0x15:
            case 0x16:
                ApplyColumnChange(eventId, change, table);
                break;
            default:
                throw new LedgerException("PROJECTION_EVENT_UNSUPPORTED", 4, "The event has no relational replay implementation.");
        }
    }

    private void ApplyColumnChange(Guid eventId, LedgerEvent change, Table table)
    {
        var column = change.Kind == 0x16 ? change.Columns![0].Id : change.EntityId;
        var index = table.Columns.FindIndex(definition => definition.Id == column);
        if (index < 0)
        {
            RequireKnownDeletion(deletedColumns.ContainsKey((table.Id, column)));
            omissions.Add(new(eventId, table.Id, Guid.Empty, column));
            return;
        }
        switch (change.Kind)
        {
            case 0x14:
                table.Columns.RemoveAt(index);
                deletedColumns.Add((table.Id, column), eventId);
                foreach (var values in table.Rows.Values) values.Remove(column);
                break;
            case 0x15:
                table.Columns[index] = table.Columns[index] with { Name = change.Name! };
                break;
            case 0x16:
                table.Columns[index] = change.Columns![0];
                break;
        }
    }

    private void ApplyFields(Guid eventId, LedgerEvent change, Table table, Dictionary<Guid, LedgerValue> row)
    {
        foreach (var field in change.Fields!)
        {
            if (table.Columns.Exists(column => column.Id == field.ColumnId))
                row[field.ColumnId] = field.Value;
            else
            {
                RequireKnownDeletion(deletedColumns.ContainsKey((table.Id, field.ColumnId)));
                omissions.Add(new(eventId, table.Id, change.EntityId, field.ColumnId));
            }
        }
    }

    private static void RequireKnownDeletion(bool deleted)
        => Errors.Require(deleted, "PROJECTION_DEPENDENCY_UNRESOLVED", 4,
            "The replay cut cannot establish the referenced identity or its deletion.");
}
