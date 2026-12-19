#if UDDL_WAL_TARGET_READER
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

namespace UserDimensions.Ledger;

// Detached normal Linux installer, one explicit registration. The caller supplies
// independently authenticated original facts and one protected stopped capture.
// No path lookups, installer, maintenance claims, adoption or launch capability.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class LegacyWalComparison
{
    internal enum Result { InvalidOriginal, InvalidSuccessor, EvidenceMatches }
    internal sealed record Location(string Deployment, string State, string RegistryPath,
        string Dotnet, string Cli, string Home, string Socket, uint Uid, uint Gid,
        ulong StateDevice, ulong StateInode, ulong LogDevice, ulong LogInode);
    internal sealed record Original(Location Layout, Guid Installation, long Revision,
        string Configuration, Guid Registry, MutationDatabaseRegistration Registration,
        Guid Generation, Guid Checkpoint, string ProfileId, string ProfileSha256, Inventory Retained);
    internal sealed record Capture(object Interval, Location Observed, Guid Generation, Guid Checkpoint,
        string ReceiptPath, string Receipt, string AssociationPath, string Association, string Registry,
        string ProfilePath, string ProfileId, string Profile, Inventory Logs);
    // Separate reviewed role hashes and independently measured package contents.
    internal sealed record Package(string Root, string Cli, string Ledger, string Reader,
        string Projector, string Descriptor);
    internal sealed record Candidate(object Interval, Package Measured, string Manifest);

    internal static Result Inspect(object interval, Original? prior, Capture? current,
        Package? reviewed, Candidate? successor)
    {
        var refusal = Result.InvalidOriginal;
        try
        {
            if (interval is null || prior is null || current is null ||
                !ReferenceEquals(current.Interval, interval)) return refusal;
            Validate(prior, current);
            refusal = Result.InvalidSuccessor;
            if (reviewed is null || successor is null || !ReferenceEquals(successor.Interval, interval) ||
                reviewed != successor.Measured) return refusal;
            Absolute(reviewed.Root);
            string[] hashes = [reviewed.Cli, reviewed.Ledger, reviewed.Reader, reviewed.Projector, reviewed.Descriptor];
            foreach (var hash in hashes) _ = StrictJson.Hex(hash, 32);
            Require(hashes.Distinct(StringComparer.Ordinal).Count() == hashes.Length);
            var descriptor = Bytes(successor.Manifest, 4096);
            Require(Digest(descriptor) == reviewed.Descriptor &&
                ProjectionNativeImage.ReadInstalledPin(descriptor) == reviewed.Projector);
            return Result.EvidenceMatches;
        }
        catch (Exception e) when (e is LedgerException or InvalidDataException or JsonException or
            InvalidOperationException or ArgumentException or KeyNotFoundException or FormatException or
            OverflowException or NullReferenceException or IndexOutOfRangeException)
        {
            return refusal;
        }
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidDataException();
    }

    private static string Digest(byte[] bytes) => Binary.Hex(SHA256.HashData(bytes));
    private static byte[] Bytes(string raw, int limit)
    {
        Require(raw.Length > 0 && raw.Length <= limit && Binary.Utf8.GetByteCount(raw) <= limit);
        return Binary.Utf8.GetBytes(raw);
    }

    private static void Absolute(string path)
    {
        Require(path.Length is > 1 and <= 4096 && path[0] == '/' && Binary.Utf8.GetByteCount(path) <= 4096 &&
            !path.Any(char.IsControl) && path[1..].Split('/').All(c => c is not ("" or "." or "..")));
    }

    private static void Validate(Original pin, Capture sample)
    {
        var l = pin.Layout;
        var row = pin.Registration;
        var target = row.Target;
        Require(l == sample.Observed && pin.Generation != Guid.Empty && pin.Checkpoint != Guid.Empty &&
            sample.Generation == pin.Generation && sample.Checkpoint == pin.Checkpoint &&
            pin.Installation != Guid.Empty && pin.Registry != Guid.Empty && pin.Installation != pin.Registry &&
            pin.Revision > 0 && l.Uid is > 0 and < uint.MaxValue && l.Gid is > 0 and < uint.MaxValue &&
            !row.AllowFirstSetup && row.RecoveryAnchor is null && row.RecoveryGenerations is null &&
            target.InstanceId != Guid.Empty);
        foreach (var path in new[] { l.Deployment, l.State, l.RegistryPath, l.Dotnet, l.Cli, l.Home, l.Socket,
            target.DatabasePath, target.InstanceRoot, row.ServiceRoot, row.CheckpointRoot }) Absolute(path);
        Require(l.State != l.Deployment && !l.State.StartsWith(l.Deployment + "/", StringComparison.Ordinal) &&
            !l.Deployment.StartsWith(l.State + "/", StringComparison.Ordinal) &&
            l.RegistryPath[..l.RegistryPath.LastIndexOf('/')] == l.State &&
            l.Dotnet.EndsWith("/dotnet", StringComparison.Ordinal) && l.Cli.EndsWith("/ledgerctl.dll", StringComparison.Ordinal) &&
            Binary.Utf8.GetByteCount(l.Socket) <= 107 && l.StateDevice > 0 && l.StateInode > 0 &&
            l.LogDevice > 0 && l.LogInode > 0 && (l.StateDevice, l.StateInode) != (l.LogDevice, l.LogInode) &&
            target.DatabasePath == target.InstanceRoot + ".DLDB" && row.ServiceRoot != row.CheckpointRoot);
        _ = StrictJson.Hex(target.Signer, 32);
        _ = StrictJson.Hex(target.LedgerId, 32);
        _ = StrictJson.Hex(target.GenesisHash, 64);

        Require(sample.ReceiptPath == l.Deployment + "/uddl-eventlog-installation.v1.json" &&
            sample.AssociationPath == l.Deployment + "/.uddl-association-" + pin.Configuration &&
            sample.ProfilePath == "/etc/uddl/service.json");
        Absolute(sample.ReceiptPath);
        Absolute(sample.AssociationPath);
        Absolute(l.State + "/eventlog");
        var prior = pin.Retained;
        Require(!ReferenceEquals(prior, sample.Logs) && !ReferenceEquals(prior.Files, sample.Logs.Files) &&
            !ReferenceEquals(prior.Writers, sample.Logs.Writers) &&
            Compare(prior, sample.Logs) == Continuity.InventoryMatches);
        foreach (var writer in prior.Writers)
        {
            using var health = JsonDocument.Parse(writer.Receipt);
            var seen = sample.Logs.Writers.Single(w => w.Writer == writer.Writer && w.Role == writer.Role);
            Require(!writer.Receipt.Equals(seen.Receipt) && StrictJson.Text(health.RootElement, "state") == "CLOSED");
        }
        var identities = new HashSet<string>(StringComparer.Ordinal);
        byte[] Bound(Scope role, string text, int limit)
        {
            var pinFile = prior.Files.Single(f => f.Kind == role);
            var bytes = Bytes(text, limit);
            Require(bytes[^1] == 10 && !string.IsNullOrWhiteSpace(pinFile.Identity) &&
                identities.Add(pinFile.Identity) && Digest(bytes) == pinFile.Sha256);
            return bytes;
        }
        var receipt = Bound(Scope.InstallationReceipt, sample.Receipt, 65536);
        var association = Bound(Scope.LaunchAssociation, sample.Association, 65536);
        var registry = Bound(Scope.Registry, sample.Registry, 2097152);
        var uid = l.Uid.ToString(CultureInfo.InvariantCulture);
        var canonical = new MutationRegistry(pin.Registry, "uid:" + uid, [row]);
        Require(registry.AsSpan().SequenceEqual(canonical.Encode()));

        var profile = Bytes(sample.Profile, 4096);
        Require(!string.IsNullOrWhiteSpace(pin.ProfileId) && pin.ProfileId == sample.ProfileId &&
            identities.Add(pin.ProfileId) && Digest(profile) == pin.ProfileSha256);
        using var endpoint = StrictJson.Parse(profile);
        var p = endpoint.RootElement;
        StrictJson.Fields(p, "version", "service_uid", "socket_path");
        Require(StrictJson.Integer(p, "version") == 1 && StrictJson.Integer(p, "service_uid") == l.Uid &&
            StrictJson.Text(p, "socket_path") == l.Socket);

        using var document = StrictJson.Parse(receipt, 65536);
        var r = document.RootElement;
        StrictJson.Fields(r, "schema_version", "installation_id", "revision", "deployment_directory",
            "service_account", "service_state_root", "eventlog_directory", "configuration_id");
        var account = r.GetProperty("service_account");
        StrictJson.Fields(account, "kind", "value");
        string[] values = [pin.Installation.ToString("D"), pin.Revision.ToString(CultureInfo.InvariantCulture),
            l.Deployment, "POSIX_UID", uid, l.State, l.State + "/eventlog"];
        Require(StrictJson.Integer(r, "schema_version") == 1 && values.SequenceEqual(new[] {
            StrictJson.Text(r, "installation_id"), StrictJson.Text(r, "revision"), StrictJson.Text(r, "deployment_directory"),
            StrictJson.Text(account, "kind"), StrictJson.Text(account, "value"), StrictJson.Text(r, "service_state_root"),
            StrictJson.Text(r, "eventlog_directory") }));
        var input = "UDDL-EVENTLOG-INSTALLATION-V1\n" + string.Concat(values.Select(v =>
            Binary.Utf8.GetByteCount(v).ToString(CultureInfo.InvariantCulture) + ":" + v));
        Require(Digest(Binary.Utf8.GetBytes(input)) == pin.Configuration &&
            StrictJson.Text(r, "configuration_id") == pin.Configuration);

        using var link = StrictJson.Parse(association, 65536);
        var a = link.RootElement;
        StrictJson.Fields(a, "receipt_utf8", "receipt_sha256", "launch");
        Require(StrictJson.Text(a, "receipt_utf8") == sample.Receipt &&
            StrictJson.Text(a, "receipt_sha256") == Digest(receipt));
        var launch = a.GetProperty("launch");
        StrictJson.Fields(launch, "argv", "env", "uid", "gid", "registry_id", "effective_directories");
        var args = launch.GetProperty("argv").EnumerateArray().Select(v => v.GetString());
        Require(args.SequenceEqual(new[] { l.Dotnet, l.Cli, "service", "run", "--registry", l.RegistryPath }) &&
            StrictJson.Integer(launch, "uid") == l.Uid && StrictJson.Integer(launch, "gid") == l.Gid &&
            StrictJson.Text(launch, "registry_id") == pin.Registry.ToString("D"));
        var env = launch.GetProperty("env");
        StrictJson.Fields(env, "DOTNET_ROOT", "DOTNET_CLI_TELEMETRY_OPTOUT", "HOME", "PATH");
        var root = l.Dotnet[..l.Dotnet.LastIndexOf('/')];
        Require(StrictJson.Text(env, "DOTNET_ROOT") == (root.Length == 0 ? "/" : root) &&
            StrictJson.Text(env, "DOTNET_CLI_TELEMETRY_OPTOUT") == "1" &&
            StrictJson.Text(env, "HOME") == l.Home && StrictJson.Text(env, "PATH") == "/usr/bin:/bin");
        var dirs = launch.GetProperty("effective_directories").EnumerateArray().Select(v => v.GetUInt64());
        Require(dirs.SequenceEqual(new[] { l.StateDevice, l.StateInode, l.LogDevice, l.LogInode }));
    }
}
#endif
