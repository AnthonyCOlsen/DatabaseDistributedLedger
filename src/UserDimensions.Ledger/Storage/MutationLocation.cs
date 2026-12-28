namespace UserDimensions.Ledger;

// Read-only location observation. It never creates an official database or
// sidecar. A confirmed missing projection is distinct from inaccessible storage:
// accepted ledger work remains independent of Step 3 reconstruction.
internal static class MutationLocation
{
    // Only discovery of an already required projection uses this observation.
    // Bootstrap/existence probes elsewhere keep their existing semantics.
    internal static bool ObserveRequiredProjectionMissing(string databasePath)
    {
        bool missing = ProjectionMissing(databasePath);
        if (missing) ProductStorageEventLog.Missing(databasePath);
        return missing;
    }

    internal static bool ProjectionMissing(string databasePath)
    {
        try
        {
            Paths.Safe(databasePath);
#if UDDL_WAL_TARGET_READER
            // A second open/close of the main inode can drop this process's
            // SQLite locks. Use statx only for presence, never as admission.
            if (OperatingSystem.IsLinux())
            {
                if (ManagedDatabaseName.Exact(databasePath)) return LinuxDurableFiles.WalFileMissing(databasePath);
                LinuxDurableFiles.ObserveWalFile(databasePath);
                return false;
            }
#endif
            using var file = new FileStream(databasePath, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            _ = file.Length;
            return false;
        }
        catch (FileNotFoundException)
        {
            try
            {
                var parent = Path.GetDirectoryName(databasePath) ?? throw new IOException("No parent.");
                Paths.Safe(parent);
                // Enumeration distinguishes an accessible parent from File.Exists
                // returning false on access denial. The result is an observation,
                // not permission to create or overwrite a destination.
                using var entries = Directory.EnumerateFileSystemEntries(parent).GetEnumerator();
                _ = entries.MoveNext();
                if ((File.GetAttributes(parent) & FileAttributes.Directory) == 0)
                    throw new IOException("Parent is not a directory.");
                if (databasePath.EndsWith(".DLDB", StringComparison.OrdinalIgnoreCase))
                {
                    if (!ManagedDatabaseName.Exact(databasePath)) throw Unavailable();
                    foreach (var variant in ManagedDatabaseName.OtherSuffixSpellings(databasePath))
                        if (!LeafAbsent(variant)) throw Unavailable();
                    if (!LeafAbsent(databasePath)) throw Unavailable();
                }
                return true;
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
            {
                throw Unavailable();
            }
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            throw Unavailable();
        }
    }

    // Only an absent leaf is evidence here. Parent loss and access errors
    // propagate to the enclosing unavailable-location handler.
    private static bool LeafAbsent(string path)
    {
        try { _ = File.GetAttributes(path); return false; }
        catch (FileNotFoundException) { return true; }
    }

    private static LedgerException Unavailable() => new("LOCATION_UNAVAILABLE", 4,
        "Database location is inaccessible or cannot be validated; a later valid call must revalidate it before maintenance resumes.");
}

