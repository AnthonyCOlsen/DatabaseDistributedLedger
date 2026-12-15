namespace UserDimensions.Ledger;

// Physical addresses come from the writer's transaction, never from signed
// history. This private encoding matches the existing native UDDLMAP1 reader.
internal static class ProjectionIdentityMap
{
    private const int MaxTables = 128, MaxColumns = 1024, MaxRows = 65536, MaxBytes = 4 * 1024 * 1024;

    internal sealed record TableAddress(uint RootPage, Guid TableId,
        IReadOnlyList<Guid> Columns, IReadOnlyList<(long RowId, Guid Id)> Rows);

    internal static byte[] Encode(MutationDatabaseTarget target, Guid generation,
        uint schemaCookie, IReadOnlyList<TableAddress> tables)
    {
        Errors.Require(generation != Guid.Empty && tables.Count <= MaxTables,
            "PROJECTION_MAP_INVALID", 4, "Invalid generation or table count for the native identity map.");
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);
        writer.Write("UDDLMAP1"u8);
        writer.Write(Binary.GuidBytes(target.InstanceId));
        writer.Write(StrictJson.Hex(target.Signer, 32));
        writer.Write(StrictJson.Hex(target.LedgerId, 32));
        writer.Write(StrictJson.Hex(target.GenesisHash, 64));
        writer.Write(Binary.GuidBytes(generation));
        writer.Write(schemaCookie);
        writer.Write(tables.Count);
        var identities = new HashSet<Guid>();
        uint previousRoot = 1;
        int rowCount = 0;
        foreach (var table in tables.OrderBy(table => table.RootPage))
        {
            Errors.Require(table.RootPage > previousRoot && table.Columns.Count <= MaxColumns &&
                table.Rows.Count <= MaxRows - rowCount &&
                buffer.Length + 28L + table.Columns.Count * 16L + table.Rows.Count * 24L <= MaxBytes,
                "PROJECTION_MAP_INVALID", 4, "Invalid root page or oversized native identity map.");
            previousRoot = table.RootPage;
            rowCount += table.Rows.Count;
            writer.Write(table.RootPage);
            WriteIdentity(table.TableId);
            writer.Write(table.Columns.Count);
            foreach (var column in table.Columns) WriteIdentity(column);
            writer.Write(table.Rows.Count);
            long? previousRow = null;
            foreach (var row in table.Rows.OrderBy(row => row.RowId))
            {
                Errors.Require(previousRow != row.RowId, "PROJECTION_MAP_INVALID", 4,
                    "A physical row address is repeated.");
                previousRow = row.RowId;
                writer.Write(row.RowId);
                WriteIdentity(row.Id);
            }
        }
        return buffer.ToArray();

        void WriteIdentity(Guid id)
        {
            Errors.Require(id != Guid.Empty && identities.Add(id), "PROJECTION_MAP_INVALID", 4,
                "An entity identity is absent or repeated.");
            writer.Write(Binary.GuidBytes(id));
        }
    }
}
