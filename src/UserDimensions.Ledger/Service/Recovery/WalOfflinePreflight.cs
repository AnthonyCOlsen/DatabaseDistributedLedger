#if UDDL_WAL_TARGET_READER
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using static UserDimensions.Ledger.WalMaintenanceProbe;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

namespace UserDimensions.Ledger;

// Detached comparison for one normal installer association. No installed
// provider, operation delegate, transferable result or path-based file open.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class WalOfflinePreflight
{
    internal sealed record Original(Binding Binding, long Revision, string Deployment,
        string State, string RegistryPath, string LaunchSha256);

    internal sealed record Artifact(string Identity, ReadOnlyMemory<byte> Bytes);
    internal sealed record Snapshot(Attempt Owner, Artifact Receipt, Artifact Association,
        Artifact Registry, ReadOnlyMemory<byte> EffectiveLaunch);

    // Read from independently protected, currently held resources. EffectiveLaunch
    // is the independently reconstructed installer encode(settings), never a copy
    // of the association or a call to launch/verify. No operator stop flag.
    internal interface IOffline : IParticipants
    {
        Snapshot Sample();
    }

    internal static void Inspect(Original pin, IReadOnlyList<Fingerprint> files, Attempt owner, Snapshot snapshot)
    {
        if (!ReferenceEquals(snapshot.Owner, owner)) throw new Refusal(Failure.Lost, Part.Deployment);
        try { Validate(pin, files, snapshot); }
        catch (Exception e) when (e is JsonException or LedgerException or InvalidOperationException
            or ArgumentException or FormatException or OverflowException or KeyNotFoundException)
        {
            throw new Refusal(Failure.Binding, Part.Deployment);
        }
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new Refusal(Failure.Binding, Part.Deployment);
    }

    private static void Absolute(string path)
    {
        Require(path.Length is > 1 and <= 4096 && path[0] == '/' && Binary.Utf8.GetByteCount(path) <= 4096 &&
            !path.Any(char.IsControl) && path[1..].Split('/').All(c => c is not ("" or "." or "..")));
    }

    private static string Digest(ReadOnlySpan<byte> raw) => Binary.Hex(SHA256.HashData(raw));

    private static void Validate(Original pin, IReadOnlyList<Fingerprint> files, Snapshot sample)
    {
        byte[] Copy(Artifact file, Scope role, int max)
        {
            Require(file.Bytes.Length > 0 && file.Bytes.Length <= max && !string.IsNullOrWhiteSpace(file.Identity));
            var bytes = file.Bytes.ToArray();
            Require(bytes[^1] == 10 && files.Single(f => f.Kind == role) ==
                new Fingerprint(role, file.Identity, Digest(bytes)));
            return bytes;
        }

        var binding = pin.Binding;
        Require(pin.Revision > 0 && binding.Installation != binding.Registry);
        var paths = new[] { pin.Deployment, pin.State, pin.RegistryPath, binding.Registration.ServiceRoot,
            binding.Registration.CheckpointRoot, binding.Registration.Target.InstanceRoot,
            binding.Registration.Target.DatabasePath };
        foreach (var path in paths) Absolute(path);
        Require(pin.State != pin.Deployment && !pin.State.StartsWith(pin.Deployment + "/", StringComparison.Ordinal) &&
            !pin.Deployment.StartsWith(pin.State + "/", StringComparison.Ordinal) &&
            pin.RegistryPath[..pin.RegistryPath.LastIndexOf('/')] == pin.State);
        var target = binding.Registration.Target;
        Require(target.DatabasePath == target.InstanceRoot + ".DLDB");
        var receipt = Copy(sample.Receipt, Scope.InstallationReceipt, 65536);
        var association = Copy(sample.Association, Scope.LaunchAssociation, 65536);
        var registry = Copy(sample.Registry, Scope.Registry, 2097152);
        Require(new[] { sample.Receipt.Identity, sample.Association.Identity, sample.Registry.Identity }
            .Distinct(StringComparer.Ordinal).Count() == 3);
        var service = binding.ServiceUid.ToString(CultureInfo.InvariantCulture);
        var canonical = new MutationRegistry(binding.Registry, "uid:" + service, [binding.Registration]);
        Require(registry.AsSpan().SequenceEqual(canonical.Encode()));

        using var doc = StrictJson.Parse(receipt, 65536);
        var r = doc.RootElement;
        StrictJson.Fields(r, "schema_version", "installation_id", "revision", "deployment_directory",
            "service_account", "service_state_root", "eventlog_directory", "configuration_id");
        var account = r.GetProperty("service_account");
        StrictJson.Fields(account, "kind", "value");
        string[] fields = [binding.Installation.ToString("D"), pin.Revision.ToString(CultureInfo.InvariantCulture),
            pin.Deployment, "POSIX_UID", service, pin.State, pin.State + "/eventlog"];
        Require(StrictJson.Integer(r, "schema_version") == 1 &&
            fields.SequenceEqual(new[] { StrictJson.Text(r,"installation_id"), StrictJson.Text(r,"revision"),
                StrictJson.Text(r,"deployment_directory"), StrictJson.Text(account,"kind"), StrictJson.Text(account,"value"),
                StrictJson.Text(r,"service_state_root"), StrictJson.Text(r,"eventlog_directory") }));
        // receipt.py configuration(): lengths count UTF-8 bytes.
        var input = "UDDL-EVENTLOG-INSTALLATION-V1\n" + string.Concat(fields.Select(value =>
            Binary.Utf8.GetByteCount(value).ToString(CultureInfo.InvariantCulture) + ":" + value));
        Require(Digest(Binary.Utf8.GetBytes(input)) == binding.Configuration &&
            StrictJson.Text(r,"configuration_id") == binding.Configuration);

        using var linked = StrictJson.Parse(association, 65536);
        var a = linked.RootElement;
        StrictJson.Fields(a, "receipt_utf8", "receipt_sha256", "launch");
        Require(StrictJson.Text(a,"receipt_utf8") == Binary.Utf8.GetString(receipt) &&
            StrictJson.Text(a,"receipt_sha256") == Digest(receipt));
        var launch = a.GetProperty("launch");
        Require(sample.EffectiveLaunch.Length is > 0 and <= 65536);
        var current = sample.EffectiveLaunch.ToArray();
        Require(Digest(current) == pin.LaunchSha256 &&
            current.AsSpan().SequenceEqual(Binary.Utf8.GetBytes(launch.GetRawText() + "\n")));
        StrictJson.Fields(launch,"argv","env","uid","gid","registry_id","effective_directories","wal");
        var args = launch.GetProperty("argv");
        int prefix = args.GetArrayLength() - 4;
        Require(prefix is 1 or 2 && args[prefix].GetString() == "service" && args[prefix + 1].GetString() == "run" &&
            args[prefix + 2].GetString() == "--registry" && args[prefix + 3].GetString() == pin.RegistryPath &&
            StrictJson.Integer(launch,"uid") == binding.ServiceUid && StrictJson.Integer(launch,"gid") is >= 0 and < uint.MaxValue &&
            StrictJson.Text(launch,"registry_id") == binding.Registry.ToString("D"));
        var env = launch.GetProperty("env");
        StrictJson.Fields(env,"DOTNET_ROOT","DOTNET_CLI_TELEMETRY_OPTOUT","HOME","PATH");
        Absolute(StrictJson.Text(env,"HOME"));
        var dotnet = StrictJson.Text(env,"DOTNET_ROOT") + "/dotnet";
        Absolute(dotnet);
        var executable = args[0].GetString() ?? "";
        Absolute(executable);
        if (prefix == 1)
            Require(executable.EndsWith("/host/UDDL.DashboardHost", StringComparison.Ordinal));
        else
        {
            var cli = args[1].GetString() ?? "";
            Absolute(cli);
            Require(executable == dotnet && cli.EndsWith("/managed/ledgerctl.dll", StringComparison.Ordinal));
        }
        Require(StrictJson.Text(env,"DOTNET_CLI_TELEMETRY_OPTOUT") == "1" && StrictJson.Text(env,"PATH") == "/usr/bin:/bin");
        var dirs = launch.GetProperty("effective_directories");
        Require(dirs.GetArrayLength() == 4 && dirs.EnumerateArray().All(x => x.GetUInt64() > 0) &&
            (dirs[0].GetUInt64() != dirs[2].GetUInt64() || dirs[1].GetUInt64() != dirs[3].GetUInt64()));
        var wal = launch.GetProperty("wal");
        StrictJson.Fields(wal,"modules","reader_profile_sha256","stage_inode");
        Require(wal.GetProperty("stage_inode").GetUInt64() > 0);
        _ = StrictJson.Hex(StrictJson.Text(wal,"reader_profile_sha256"),32);
        var modules = wal.GetProperty("modules");
        StrictJson.Fields(modules,"reader","projector");
        _ = StrictJson.Hex(StrictJson.Text(modules,"reader"),32);
        _ = StrictJson.Hex(StrictJson.Text(modules,"projector"),32);
        Require(StrictJson.Text(modules,"reader") != StrictJson.Text(modules,"projector"));
    }
}
#endif
