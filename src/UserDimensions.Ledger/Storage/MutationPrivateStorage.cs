namespace UserDimensions.Ledger;

internal static class MutationPrivateStorage
{
    internal static void ValidatePrivateRoot(string root, bool requireProtected = false)
    {
        if (OperatingSystem.IsWindows()) MutationServiceStorage.ValidatePrivateRoot(root, requireProtected);
        else if (OperatingSystem.IsLinux()) LinuxServicePaths.RequirePrivateRoot(root);
        else throw new PlatformNotSupportedException();
    }

    internal static void ValidatePrivateFile(string path)
    {
        if (OperatingSystem.IsWindows()) MutationServiceStorage.ValidatePrivateFile(path);
        else if (OperatingSystem.IsLinux()) LinuxServicePaths.RequirePrivateFile(path);
        else throw new PlatformNotSupportedException();
    }

    // Strict selection for private recovery evidence; unlike File.Exists this
    // cannot turn an unreadable final/confirmation name into permission to write.
    internal static string ConfirmationSourceOrRefuse(string path)
    {
        Paths.Safe(path);
        var pending = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
        Paths.Safe(pending);
        bool original = Paths.ExistsOrRefuse(path);
        bool interrupted = Paths.ExistsOrRefuse(pending);
        Errors.Require(!(original && interrupted), "RECOVERY_REQUIRED", 4,
            "Conflicting private namespace-confirmation artifacts.");
        return interrupted ? pending : path;
    }
}
