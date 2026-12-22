namespace UserDimensions.Ledger;

internal static class MutationPipeEndpoint
{
    internal const string Default = "uddl-ledger-service-v1";
    internal const string SettingsSuffix = ".uddl-endpoint.json";

    // Windows pipe names are case-insensitive. A single spelling keeps local
    // selection, protected provisioning and retained route comparisons aligned.
    internal static string Validate(string name)
    {
        Errors.Require(name.Length is > 0 and <= 96 && IsLetterOrDigit(name[0]) &&
            name.All(c => IsLetterOrDigit(c) || c is '-' or '_'),
            "SERVICE_ENDPOINT_INVALID", 4, "Expected a bounded local Ledger pipe name.");
        return name;
    }

    private static bool IsLetterOrDigit(char c)
        => c is >= 'a' and <= 'z' or >= '0' and <= '9';

    internal static string? ReadSelection(string databasePath)
    {
        var settings = RegisteredImagePaths.Live(databasePath).AuxStem + SettingsSuffix;
        Errors.Require(!Paths.ExistsOrRefuse(databasePath + SettingsSuffix), "SERVICE_ENDPOINT_INVALID", 4,
            "An adjacent endpoint selection requires reconciliation.");
        if (!Paths.ExistsOrRefuse(settings)) return null;
        try
        {
            using var document = StrictJson.Parse(Paths.ReadBounded(settings, 4096, "SERVICE_ENDPOINT_INVALID"));
            var json = document.RootElement;
            StrictJson.Fields(json, "version", "pipe_name");
            Errors.Require(StrictJson.Integer(json, "version") == 1, "SERVICE_ENDPOINT_INVALID", 4,
                "Unsupported database endpoint configuration.");
            return Validate(StrictJson.Text(json, "pipe_name"));
        }
        catch (LedgerException e) when (e.Code == "IDENTITY_MISMATCH")
        {
            throw new LedgerException("SERVICE_ENDPOINT_INVALID", 4, "Malformed database endpoint configuration.");
        }
    }
}
