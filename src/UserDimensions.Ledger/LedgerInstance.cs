using System.Globalization;
using System.Text.Json.Serialization;

namespace UserDimensions.Ledger;

internal sealed record ImportInterruption(BlockDisposition Disposition,bool NewlyPersisted,string Cause);
internal sealed record LedgerHistoryFailure(
    [property:JsonPropertyName("reason")] string Reason,
    [property:JsonPropertyName("path")] string Path);

public sealed partial class LedgerInstance : IDisposable
{
    public string Root { get; }
    public InstanceManifest Manifest { get; private set; }
    private readonly SigningIdentity identity;
    private readonly IdentityLease? rootLease;
    private readonly MutationDatabaseTarget? serviceTarget;
    private readonly bool managedServiceOwner;
    private bool disposed;
    private readonly int acquiringThread = Environment.CurrentManagedThreadId;
    private readonly IDisposable? identityLease;
    private readonly DurableFiles files;
    public ResourceLimits Limits { get; private set; }
    public string? ConfigError { get; private set; }
    public string PublicKey => Manifest.PublicKey;
    private string ManifestPath => Path.Combine(Root,"instance.identity.json");
    private string KeyPath => Path.Combine(Root,"signing-key.v1.json");
    private string ConfigPath => Path.Combine(Root,"instance.config.json");

    private LedgerInstance(string root, InstanceManifest manifest, SigningIdentity key, IdentityLease rootLease, DurableFiles files,
        MutationIdentityOwnership? ownership = null, bool serviceOwner = false)
    {
        Root=root; Manifest=manifest; identity=key; this.rootLease=rootLease; this.files=files;
        managedServiceOwner = serviceOwner || ownership is not null;
        identityLease = ownership is null ? new IdentityLease("identity:" + manifest.InstanceId.ToString("D")) : ownership.Acquire(manifest, root);
        try
        {
            Limits = LoadInitialLimits();
        }
        catch
        {
            // Open still owns the key and root lease until this constructor returns.
            // Only this additionally acquired identity lease is ours to unwind here.
            identityLease.Dispose();
            throw;
        }
    }
    // A registered client owns only proof capability. The service retains its
    // root/identity leases and is the only event signer for this location.
    private LedgerInstance(MutationDatabaseTarget target, SigningIdentity key, DurableFiles files)
    {
        Root = target.InstanceRoot;
        Manifest = new(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash));
        identity = key; this.files = files; serviceTarget = target;
        Limits = LoadInitialLimits();
    }

    public static LedgerInstance Open(string root, DurableFiles? files = null)
    {
        root = Paths.Absolute(root);
        if (OperatingSystem.IsLinux()) LinuxDurableFiles.RequireInstanceStorage(root);
        if (MutationClientPlatform.Supported && (!OperatingSystem.IsLinux() || LinuxMutationEndpoint.ProfileDirectoryPresent()) &&
            MutationLegacyRouting.Resolve(root) is { } target)
        {
            var key = MutationClientConnection.ReadOriginal(target);
            try { return new(target, key, files ?? new()); }
            catch { key.Dispose(); throw; }
        }
        return OpenCore(root, files, null);
    }

    // Internal service/administration owners acquire real exclusion directly.
    // This route is never selected by a public client's service failure.
    internal static LedgerInstance OpenOwned(string root, DurableFiles? files = null)
        => OpenCore(root, files, null, serviceOwner: true);

    internal static LedgerInstance OpenManaged(string root, DurableFiles files, MutationIdentityOwnership ownership)
    {
        ArgumentNullException.ThrowIfNull(ownership);
        return OpenCore(root, files, ownership);
    }

    private static LedgerInstance OpenCore(string root, DurableFiles? files, MutationIdentityOwnership? ownership, bool serviceOwner = false)
    {
        root=Paths.Absolute(root);
        if (OperatingSystem.IsLinux()) LinuxDurableFiles.RequireInstanceStorage(root);
        var lease = new IdentityLease("root:" + Normalize(root)); SigningIdentity? key=null;
        try
        {
            Errors.Require(File.Exists(Path.Combine(root,"instance.identity.json")) && File.Exists(Path.Combine(root,"signing-key.v1.json")),"RECOVERY_REQUIRED",4,"Original instance identity is missing.");
            var manifest=InstanceManifest.Decode(Paths.ReadBounded(Path.Combine(root,"instance.identity.json"),4096,"IDENTITY_MISMATCH"));
            key=SigningIdentity.Decode(Paths.ReadBounded(Path.Combine(root,"signing-key.v1.json"),4096,"IDENTITY_MISMATCH")); Match(manifest,key);
            if (OperatingSystem.IsLinux() && !serviceOwner && ownership is null)
                LinuxMutationEndpoint.RequireStandalone(root, manifest, key);
            return new(root,manifest,key,lease,files ?? new(),ownership,serviceOwner);
        }
        catch { key?.Dispose(); lease.Dispose(); throw; }
    }
    private static string Normalize(string path) => OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path;
    public static InstanceManifest Initialize(string root, DurableFiles? files = null)
    {
        root=Paths.Absolute(root); files ??= new();
        using var lease=new IdentityLease("root:"+Normalize(root));
        bool supportExisted = Directory.Exists(root);
        Errors.Require(!supportExisted || !Directory.EnumerateFileSystemEntries(root).Any(),"RECOVERY_REQUIRED",4,"Existing instance content requires original-identity recovery.");
        Errors.Require(ManagedDatabaseName.MatchesEntry(root + ".DLDB"), "RECOVERY_REQUIRED", 4, "Conflicting database filename.");
        Errors.Require(!File.Exists(root + ".DLDB") || new FileInfo(root+".DLDB").Length==0,"RECOVERY_REQUIRED",4,"Existing database requires recovery.");
        Paths.Safe(RegisteredImagePaths.Live(root + ".DLDB").Journal);
        if (Directory.Exists(Path.GetDirectoryName(root)))
            Paths.RequireAbsentCompanions(root + ".DLDB");
        Errors.Require(root.Length + 250 < 32000,"INVALID_ARGUMENT",2,"Root leaves insufficient room for ledger paths.");
        files.InitializeSupportDirectory(root, supportExisted);
        using var key=SigningIdentity.Create(); var manifest=new InstanceManifest(key.InstanceId,Binary.Hex(key.PublicKey),null);
        files.PublishIdentityMember(Path.Combine(root,"signing-key.v1.json"),key.Encode());
        files.PublishIdentityMember(Path.Combine(root,"instance.identity.json"),manifest.Encode()); return manifest;
    }
    private static void Match(InstanceManifest manifest, SigningIdentity key) => Errors.Require(manifest.InstanceId==key.InstanceId && manifest.PublicKey==Binary.Hex(key.PublicKey),"IDENTITY_MISMATCH",4,"Manifest and signing key do not match.");
    public void Dispose()
    {
        if (disposed) return;
        // Refuse before erasing the key or marking disposal complete; the actual
        // acquiring thread must remain able to release its native mutexes.
        if (rootLease is not null && acquiringThread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Ledger owner disposal requires its acquiring thread.");
        disposed = true;
        try { identity.Dispose(); }
        finally { try { identityLease?.Dispose(); } finally { rootLease?.Dispose(); } }
    }
    private void RequireLocalOwnership()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        Errors.Require(serviceTarget is null, "SERVICE_OPERATION_REQUIRED", 4,
            "A registered database operation must use its owned Ledger Service route.");
    }
    private void RequireStandalonePublication()
    {
        RequireLocalOwnership();
        if (!managedServiceOwner && OperatingSystem.IsLinux())
            LinuxMutationEndpoint.RequireStandalone(Root, Manifest, identity);
        if (!managedServiceOwner && OperatingSystem.IsWindows())
            Errors.Require(MutationLegacyRouting.Resolve(Root) is null, "SERVICE_ROUTING_REQUIRED", 4,
                "The location became registered; dispose this standalone handle and reopen through the Ledger Service.");
    }
    public void EnsureConfig()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        Errors.Require(ConfigError==null,ConfigError ?? "CONFIG_CORRUPT",ConfigError=="RESOURCE_LIMIT"?5:4,"Configuration requires explicit repair.");
    }
    private ResourceLimits LoadInitialLimits()
    {
        try { return ReadRecoveryLimits(Root, Manifest.InstanceId); }
        catch (LedgerException error)
        {
            ConfigError = error.Code;
            EventDiagnostics.Emit("CONFIG_LOAD_FAILED", new { error = EventDiagnostics.Error(error) });
            return new ResourceLimits();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            EventDiagnostics.Emit("CONFIG_LOAD_FAILED", new { error = EventDiagnostics.Error(error) });
            throw;
        }
    }
    internal static ResourceLimits ReadRecoveryLimits(string root, Guid instanceId)
        => DecodeRecoveryLimits(ReadRecoveryConfiguration(root, instanceId), instanceId);

    // Zero bytes is an internal sentinel for demonstrable absence, never an
    // unreadable, vanished-after-observation, empty or invalid existing file.
    internal static byte[] ReadRecoveryConfiguration(string root, Guid instanceId)
    {
        var configPath = Path.Combine(root, "instance.config.json");
        if (!Paths.ExistsOrRefuse(configPath)) return Array.Empty<byte>();
        var bytes = Paths.ReadBounded(configPath, 4096, "CONFIG_CORRUPT");
        Errors.Require(bytes.Length != 0, "CONFIG_CORRUPT", 4, "Existing configuration is empty.");
        _ = DecodeRecoveryLimits(bytes, instanceId);
        return bytes;
    }

    internal static ResourceLimits DecodeRecoveryLimits(byte[] bytes, Guid instanceId)
        => DecodeInstanceConfiguration(bytes, instanceId).Limits;

    internal const long DefaultProjectionDelaySeconds = 60;
    internal const long MaximumProjectionDelaySeconds = 2592000;
    internal sealed record InstanceConfiguration(ResourceLimits Limits, long ProjectionDelaySeconds, long? Version);

    internal static InstanceConfiguration DecodeInstanceConfiguration(byte[] bytes, Guid instanceId)
    {
        if (bytes.Length == 0) return new(new ResourceLimits(), DefaultProjectionDelaySeconds, null);
        try
        {
            using var doc=StrictJson.Parse(bytes,4096); var r=doc.RootElement;
            Errors.Require(r.ValueKind == System.Text.Json.JsonValueKind.Object && r.TryGetProperty("version", out _),
                "CONFIG_CORRUPT", 4, "Configuration version is missing.");
            var version = StrictJson.Integer(r, "version");
            Errors.Require(version is 1 or 2,
                "CONFIG_CORRUPT", 4, "Unsupported config format.");
            long delay = DefaultProjectionDelaySeconds;
            if (version == 1)
                StrictJson.Fields(r, "format", "version", "instance_guid", "limits");
            else
            {
                StrictJson.Fields(r, "format", "version", "instance_guid", "limits", "projection");
                var projection = r.GetProperty("projection");
                StrictJson.Fields(projection, "projection_delay_seconds");
                delay = StrictJson.Integer(projection, "projection_delay_seconds");
                ValidateProjectionDelay(delay);
            }
            Errors.Require(StrictJson.Text(r, "format") == "UDDL-INSTANCE-CONFIG",
                "CONFIG_CORRUPT", 4, "Unsupported config format.");
            Errors.Require(StrictJson.Uuid(StrictJson.Text(r,"instance_guid"))==instanceId,"CONFIG_IDENTITY_MISMATCH",4,"Configuration belongs to another instance.");
            var l=r.GetProperty("limits"); StrictJson.Fields(l,"max_raw_block_bytes","max_decompressed_event_bytes","max_inflight_import_bytes","per_block_timeout_seconds");
            var limits=new ResourceLimits(StrictJson.Integer(l,"max_raw_block_bytes"),StrictJson.Integer(l,"max_decompressed_event_bytes"),StrictJson.Integer(l,"max_inflight_import_bytes"),StrictJson.Integer(l,"per_block_timeout_seconds")); ValidateLimits(limits); return new(limits, delay, version);
        }
        catch (LedgerException e) when (e.Code is not "CONFIG_IDENTITY_MISMATCH" and not "RESOURCE_LIMIT") { throw new LedgerException("CONFIG_CORRUPT",4,"Malformed or unsupported configuration."); }
    }
    internal static void ValidateProjectionDelay(long seconds) =>
        Errors.Require(seconds is >= 0 and <= MaximumProjectionDelaySeconds, "INVALID_ARGUMENT", 2,
            "Projection delay must be from 0 to 2592000 whole seconds.");

    internal static byte[] EncodeRecoveryConfiguration(Guid instanceId, ResourceLimits limits, long? projectionDelaySeconds = null)
    {
        Errors.Require(instanceId != Guid.Empty, "CONFIG_IDENTITY_MISMATCH", 4, "Configuration requires an instance identity.");
        ValidateLimits(limits);
        var limitFields = new {
                max_raw_block_bytes = limits.MaxRawBlockBytes,
                max_decompressed_event_bytes = limits.MaxDecompressedEventBytes,
                max_inflight_import_bytes = limits.MaxInflightImportBytes,
                per_block_timeout_seconds = limits.PerBlockTimeoutSeconds };
        if (projectionDelaySeconds is long seconds)
            ValidateProjectionDelay(seconds);
        var bytes = projectionDelaySeconds is null
            ? StrictJson.Write(new { format = "UDDL-INSTANCE-CONFIG", version = 1,
                instance_guid = instanceId.ToString("D"), limits = limitFields })
            : StrictJson.Write(new { format = "UDDL-INSTANCE-CONFIG", version = 2,
                instance_guid = instanceId.ToString("D"), limits = limitFields,
                projection = new { projection_delay_seconds = projectionDelaySeconds.Value } });
        Errors.Require(bytes.Length <= 4096, "RESOURCE_LIMIT", 5, "Configuration exceeds its bounded reader.");
        return bytes;
    }

    internal static void ValidateLimits(ResourceLimits l)
    {
        Errors.Require(l.MaxRawBlockBytes>=227 && l.MaxDecompressedEventBytes>=1 && l.MaxInflightImportBytes>=227 && l.PerBlockTimeoutSeconds>=1,"INVALID_ARGUMENT",2,"Invalid positive resource limit.");
        Errors.Require(l.MaxRawBlockBytes<=int.MaxValue && l.MaxDecompressedEventBytes<=int.MaxValue && l.MaxInflightImportBytes<=int.MaxValue && l.PerBlockTimeoutSeconds<=long.MaxValue/1000,"RESOURCE_LIMIT",5,"Requested limit exceeds this buffered implementation's enforceable platform bounds.");
    }
    public object LimitFields()
    {
        EnsureConfig();
        if (serviceTarget is not null)
        {
            if (!MutationClientPlatform.Supported)
                throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered configuration requires its installed service.");
            Limits = MutationLegacyRouting.Configuration(serviceTarget, null).Limits;
        }
        return CapturedLimitFields();
    }
    public void Configure(string name, long value)
    {
        EnsureConfig();
        if (serviceTarget is not null)
        {
            if (!MutationClientPlatform.Supported)
                throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered configuration requires its installed service.");
            var change = new MutationConfigurationInput(name, value);
            _ = change.Apply(Limits); // Known invalid values fail before any service invocation.
            Limits = MutationLegacyRouting.Configuration(serviceTarget, change).Limits;
            return;
        }
        RequireStandalonePublication(); var next=name switch {
            "max_raw_block_bytes" => Limits with { MaxRawBlockBytes=value }, "max_decompressed_event_bytes" => Limits with { MaxDecompressedEventBytes=value },
            "max_inflight_import_bytes" => Limits with { MaxInflightImportBytes=value }, "per_block_timeout_seconds" => Limits with { PerBlockTimeoutSeconds=value },
            _ => throw new LedgerException("INVALID_ARGUMENT",2,"Unknown Phase 1 limit.") };
        ValidateLimits(next);
        var prior = DecodeInstanceConfiguration(ReadRecoveryConfiguration(Root, Manifest.InstanceId), Manifest.InstanceId);
        PublishConfiguration(next, prior.Version == 2 ? prior.ProjectionDelaySeconds : null);
    }

    // Invoked by the owning Step 3 service after request validation and while it
    // holds the same serialized configuration admission used for limit writes.
    internal InstanceConfiguration ConfigureOwnedProjectionDelay(long seconds)
    {
        ValidateProjectionDelay(seconds);
        RequireLocalOwnership();
        EnsureConfig();
        RequireStandalonePublication();
        var prior = DecodeInstanceConfiguration(ReadRecoveryConfiguration(Root, Manifest.InstanceId), Manifest.InstanceId);
        PublishConfiguration(prior.Limits, seconds);
        return new(prior.Limits, seconds, 2);
    }

    internal void ConfigureOwnedLimits(ResourceLimits limits, long projectionDelaySeconds)
    {
        RequireStandalonePublication();
        EnsureConfig();
        PublishConfiguration(limits, projectionDelaySeconds);
    }

    internal MutationRoutedConfiguration? RouteManagementConfiguration(MutationConfigurationInput? change)
    {
        EnsureConfig();
        if (serviceTarget is null)
        {
            Errors.Require(change?.ChangesProjectionDelay != true, "SERVICE_OPERATION_REQUIRED", 4,
                "Projection delay requires the registered owner's authenticated route.");
            return null;
        }
        if (!MutationClientPlatform.Supported)
            throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered configuration requires its installed service.");
        var result = MutationLegacyRouting.Configuration(serviceTarget, change);
        Limits = result.Limits;
        return result;
    }

    internal MutationRoutedReplay RequestLocalProjectionReplay(Guid replayId)
    {
        EnsureConfig();
        if (serviceTarget is null || !MutationClientPlatform.Supported)
            throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Local replay requires the registered authenticated target.");
        return MutationLegacyRouting.Replay(serviceTarget, replayId);
    }

    private void PublishConfiguration(ResourceLimits next, long? projectionDelaySeconds)
    {
        var bytes = EncodeRecoveryConfiguration(Manifest.InstanceId, next, projectionDelaySeconds);
        try
        {
            files.Publish(ConfigPath,bytes,File.Exists(ConfigPath));
            Errors.Require(Paths.ReadBounded(ConfigPath,4096,"CONFIG_CORRUPT").AsSpan().SequenceEqual(bytes),
                "DURABILITY_UNCERTAIN",6,"Configuration readback differs from the completed replacement.");
            Limits=next;
        }
        catch
        {
            // Do not let this live owner use stale limits after a possible replace.
            // Reopen/explicit configuration recovery must inspect the complete file.
            ConfigError="CONFIG_PUBLICATION_UNCERTAIN";
            throw;
        }
    }
    private List<(SignedBlock Block,string Path)> Inventory(bool allowMutationConfirmation = false, ProjectionInventoryView? previous = null)
    {
        RequireLocalOwnership();
        EnsureConfig();
        var result = new List<(SignedBlock,string)>();
        var directory = Path.Combine(Root,"BLK");
        long resident = 0;

        if (!Directory.Exists(directory))
        {
            if (Manifest.Binding != null)
                throw new LedgerException("RECOVERY_REQUIRED",4,"Pinned signed genesis storage is missing.",
                    new LedgerHistoryFailure("LEDGER_HISTORY_INCOMPLETE",directory));
            return result;
        }

        foreach (var path in SafeInventoryFiles(directory))
        {
            var length = new FileInfo(path).Length;
            Limits.CheckRaw(length);
            Errors.Require(resident + length*8 <= Limits.MaxInflightImportBytes,"RESOURCE_LIMIT",5,"Canonical replay exceeds configured buffered history memory; raise the limit.");

            SignedBlock block;
            try
            {
                var raw = Paths.ReadBounded(path,Math.Min(Limits.MaxRawBlockBytes,Limits.MaxInflightImportBytes/4));
                block = previous?.Match(result.Count, path, raw) ?? BlockCodec.Parse(raw,Limits);
            }
            catch (LedgerException e) when (e.Code is "BAD_FRAME" or "HASH_MISMATCH" or "BAD_SIGNATURE" or "BAD_EVENT" or
                "UNSUPPORTED_VERSION" or "LEDGER_IDENTITY_MISMATCH" or "CONSENT_EXPIRED")
            {
                ProductStorageEventLog.Corrupt(path,e.Code);
                // This boundary reads retained history, not untrusted new input. Resource,
                // timeout and I/O failures keep their existing, distinct diagnostics.
                throw new LedgerException("RECOVERY_REQUIRED",4,"Retained signed history failed verification ("+e.Code+").",
                    new LedgerHistoryFailure("LEDGER_HISTORY_CORRUPT",path));
            }
            if (Manifest.Binding != null && Manifest.Binding.LedgerId != block.LedgerId) continue;

            var expected = BlockPath(block,path.EndsWith(".XBLK",StringComparison.Ordinal));
            if (!string.Equals(path,expected,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
            {
                // A service-owned namespace confirmation preserves the exact signed
                // original under one deterministic temporary name. It is readable
                // as known history only with independent authenticated custody.
                // Ordinary Step 1 operations never recognize or repair this name.
                var marker = Path.Combine(Path.GetDirectoryName(expected)!, ".confirm-" + Path.GetFileName(expected));
                if (!(allowMutationConfirmation && !block.IsGenesis &&
                    path.EndsWith(".BLK", StringComparison.Ordinal) &&
                    string.Equals(path, marker, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal) &&
                    !File.Exists(expected) && mutationConfirmationEvidence is not null &&
                    mutationConfirmationEvidence(block)))
                    throw new LedgerException("RECOVERY_REQUIRED", 4, "Block filename lacks exact authenticated confirmation evidence.",
                        new LedgerHistoryFailure("LEDGER_HISTORY_CORRUPT", path));
            }

            resident += length*8 + block.EventBytes.LongLength*4;
            Errors.Require(resident <= Limits.MaxInflightImportBytes,"RESOURCE_LIMIT",5,"Decoded history exceeds configured memory.");
            result.Add((block,path));
        }

        if (Manifest.Binding is {} binding && !result.Any(x=>x.Item1.IsGenesis && x.Item1.LedgerId==binding.LedgerId && x.Item1.Hash==binding.GenesisHash))
            throw new LedgerException("RECOVERY_REQUIRED",4,"The exact pinned signed genesis is missing; preserve the original identity and trust binding.",
                new LedgerHistoryFailure("LEDGER_HISTORY_INCOMPLETE",directory));

        return result;
    }
    private static IEnumerable<string> SafeInventoryFiles(string root)
    {
        Paths.Safe(root);
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            Paths.Safe(path);
            if (Directory.Exists(path)) { foreach (var child in SafeInventoryFiles(path)) yield return child; }
            else if (path.EndsWith(".BLK",StringComparison.Ordinal) || path.EndsWith(".XBLK",StringComparison.Ordinal)) yield return path;
        }
    }
    public string BlockPath(SignedBlock b, bool archive) => RetainedBlockPath(Root, b, archive);
    internal static string RetainedBlockPath(string root, SignedBlock b, bool archive)
    {
        string directory, stamp;
        try
        {
            var date=DateTimeOffset.FromUnixTimeMilliseconds(b.Timestamp);
            directory=Path.Combine(root,"BLK",date.ToString("yyyy",CultureInfo.InvariantCulture),date.ToString("yyyyMM",CultureInfo.InvariantCulture),date.ToString("yyyyMMdd",CultureInfo.InvariantCulture));
            stamp=date.ToString("yyyyMMdd-HHmmssfff",CultureInfo.InvariantCulture)+"0";
        }
        catch (ArgumentOutOfRangeException)
        { directory=Path.Combine(root,"BLK","OUTOFRANGE"); stamp="T"+(unchecked((ulong)b.Timestamp)^0x8000000000000000UL).ToString("x16",CultureInfo.InvariantCulture); }
        return Path.Combine(directory,stamp+"-"+b.Id.ToString("D")+"-"+(archive?Binary.Hex(b.Signer):b.Hash)+(archive?".XBLK":".BLK"));
    }
    private AuthorizationSnapshot Reclassify(List<(SignedBlock Block,string Path)> inventory)
    {
        var snapshot=AuthorizationReplay.Evaluate(inventory.Select(x=>x.Block),Manifest.Binding);
        foreach (var disposition in snapshot.Blocks)
        {
            var destination=BlockPath(disposition.Block,disposition.Status!="retained");
            foreach (var item in inventory.Where(x=>x.Block.Hash==disposition.Block.Hash))
            {
                if (item.Path==destination) continue;
                if (File.Exists(destination))
                {
                    throw new LedgerException("OUTPUT_EXISTS",4,"Archive transition destination already exists; preserve both records for diagnosis.",new { path=destination });
                }
                else files.Move(item.Path,destination);
            }
        }
        return snapshot;
    }
    public AuthorizationSnapshot Snapshot()
    {
        RequireStandalonePublication();
        return Reclassify(Inventory());
    }
    internal AuthorizationSnapshot EvaluateRetained() => AuthorizationReplay.Evaluate(Inventory(allowMutationConfirmation: mutationConfirmationEvidence is not null).Select(x=>x.Block),Manifest.Binding);
    public BlockDisposition Import(byte[] raw, out bool duplicate)
    {
        EnsureConfig();
        if (serviceTarget is not null)
        {
            if (!MutationClientPlatform.Supported)
                throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4, "Registered import requires its installed service.");
            Limits.CheckRaw(raw.LongLength);
            return MutationLegacyRouting.Import(serviceTarget, raw, out duplicate);
        }
        RequireStandalonePublication();
        var block=BlockCodec.Parse(raw,Limits);
        Errors.Require(Manifest.Binding==null || block.LedgerId==Manifest.Binding.LedgerId,"LEDGER_IDENTITY_MISMATCH",4,"Imported block belongs to another ledger.");
        var inventory=Inventory(); duplicate=inventory.Any(x=>x.Block.Hash==block.Hash);
        if (block.IsGenesis)
        {
            Errors.Require(Manifest.Binding==null || Manifest.Binding.GenesisHash==block.Hash,"GENESIS_CONFLICT",4,"Incoming genesis differs from the pinned signed genesis.");
            Errors.Require(!inventory.Any(x=>x.Block.IsGenesis && x.Block.LedgerId==block.LedgerId && x.Block.Hash!=block.Hash),"GENESIS_CONFLICT",4,"Another signed genesis already exists for this ledger.");
        }
        if (duplicate) return Reclassify(inventory).Blocks.Single(x=>x.Block.Hash==block.Hash);
        // Do not allow an untrusted GUID copy to change the authorization of retained history.
        var prefix=inventory.Select(x=>x.Block).Where(x=>x.LedgerId==block.LedgerId && x.Id!=block.Id).Append(block);
        var preflight=AuthorizationReplay.Evaluate(prefix,Manifest.Binding).Blocks.Single(x=>x.Block.Hash==block.Hash);
        RequireIncomingAuthority(preflight);
        Errors.Require(!inventory.Any(x=>x.Block.LedgerId==block.LedgerId && x.Block.Id==block.Id),"BLOCK_GUID_CONFLICT",4,"Retained GUID already identifies different signed bytes.");
        var classified=AuthorizationReplay.Evaluate(inventory.Select(x=>x.Block).Append(block),Manifest.Binding).Blocks.Single(x=>x.Block.Hash==block.Hash);
        RequireIncomingAuthority(classified);
        if (!duplicate)
        {
            var path=BlockPath(block,false); files.Publish(path,block.Raw); inventory.Add((block,path));
        }
        try { return Reclassify(inventory).Blocks.Single(x=>x.Block.Hash==block.Hash); }
        catch(Exception e) when(e is LedgerException or IOException or UnauthorizedAccessException)
        {
            throw new LedgerException("DURABILITY_UNCERTAIN",6,"Signed bytes are retained, but classification transition needs recovery.",
                new ImportInterruption(classified,!duplicate,e is LedgerException le?le.Code:"IO_ERROR"));
        }
    }
    internal BlockDisposition ImportBuffered(byte[] raw,out bool duplicate,long reservedMemory)
    {
        var original=Limits;
        Errors.Require(reservedMemory>=0 && reservedMemory<original.MaxInflightImportBytes,"RESOURCE_LIMIT",5,"Batch working memory exhausted.");
        try { Limits=original with { MaxInflightImportBytes=original.MaxInflightImportBytes-reservedMemory }; return Import(raw,out duplicate); }
        finally { Limits=original; }
    }
    private static void RequireIncomingAuthority(BlockDisposition state)
    {
        if(state.Status=="retained" && state.Authorization=="authorized") return;
        throw new LedgerException(state.Authorization=="pending"?"AUTHORITY_UNRESOLVED":"NOT_AUTHORIZED",4,
            "Historical authority must be established before any incoming bytes are written.");
    }
    private void Bind(SignedBlock genesis)
    {
        var next=Manifest with { Binding=new(genesis.LedgerId,genesis.Hash) }; files.PublishIdentityMember(ManifestPath,next.Encode(),true); Manifest=next;
    }
    public SignedBlock InitializeLedger()
    {
        RequireStandalonePublication();
        EnsureConfig(); Errors.Require(Manifest.Binding==null,"ALREADY_BOUND",4,"Instance already bound.");
        var inventory=Inventory(); Errors.Require(!inventory.Any(x=>x.Block.IsGenesis),"GENESIS_BINDING_INCOMPLETE",4,"Existing durable genesis requires explicit creation/join recovery.");
        var priorBlockRoot=Path.Combine(Root,"BLK");
        Errors.Require(!Directory.Exists(priorBlockRoot) || !Directory.EnumerateFileSystemEntries(priorBlockRoot,".uddl-*",SearchOption.AllDirectories).Any(),"RECOVERY_REQUIRED",4,"Unfinished ledger publication artifacts require explicit recovery.");
        var raw=identity.CreateBlock(PublicKey,Guid.NewGuid(),DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),null);
        var genesis=Import(raw,out _).Block; files.Checkpoint("genesis-durable-before-binding"); Bind(genesis); return genesis;
    }
    public SignedBlock RecoverGenesis(string ledger,string hash)
    {
        if (serviceTarget is not null)
        {
            Errors.Require(ledger == serviceTarget.LedgerId && hash == serviceTarget.GenesisHash,
                "GENESIS_CONFLICT", 4, "Registered recovery cannot replace its full original trust pin.");
            if (!MutationClientPlatform.Supported) throw new LedgerException("SERVICE_OPERATION_REQUIRED", 4,
                "Registered genesis recovery requires its installed service.");
            return MutationLegacyRouting.RecoverGenesis(serviceTarget);
        }
        // Standalone recovery retains its existing explicit trust-binding route.
        RequireStandalonePublication();
        EnsureConfig(); StrictJson.Hex(ledger,32,"INVALID_ARGUMENT"); StrictJson.Hex(hash,64,"INVALID_ARGUMENT");
        Errors.Require(Manifest.Binding==null || Manifest.Binding==new LedgerBinding(ledger,hash),"GENESIS_CONFLICT",4,"Existing binding differs; recovery cannot replace trust.");
        var inventory=Inventory();
        var selected=inventory.Select(x=>x.Block).Where(b=>b.IsGenesis && b.LedgerId==ledger).DistinctBy(b=>b.Hash).ToList();
        Errors.Require(selected.Count<=1 && selected.All(b=>b.Hash==hash),"GENESIS_CONFLICT",4,"Retained genesis conflicts with the supplied trust pin.");
        // A fully flushed original genesis temporary file can be explicitly finished, never silently replaced.
        var blockRoot=Path.Combine(Root,"BLK");
        if (Directory.Exists(blockRoot)) foreach (var temporary in Directory.EnumerateFiles(blockRoot,".uddl-*.tmp",SearchOption.AllDirectories))
        {
            SignedBlock candidate;
            try { candidate=BlockCodec.Parse(Paths.ReadBounded(temporary,Limits.MaxRawBlockBytes),Limits); } catch(LedgerException) { continue; }
            if(!candidate.IsGenesis || candidate.LedgerId!=ledger || candidate.Hash!=hash) continue;
            var destination=BlockPath(candidate,false);
            if(!File.Exists(destination)) files.Move(temporary,destination);
        }
        inventory=Inventory();
        var own=inventory.Select(x=>x.Block).Where(b=>b.IsGenesis && b.LedgerId==ledger).DistinctBy(b=>b.Hash).ToList();
        Errors.Require(own.Count<=1,"GENESIS_CONFLICT",4,"Multiple original genesis candidates.");
        var genesis=own.SingleOrDefault(b=>b.LedgerId==ledger && b.Hash==hash);
        Errors.Require(genesis!=null,"GENESIS_MISMATCH",4,"Matching exact signed genesis not found.");
        if(Manifest.Binding==null) Bind(genesis!); return genesis!;
    }
    public SignedBlock Join(string ledger,string hash,byte[] rawGenesis)
    {
        EnsureConfig(); StrictJson.Hex(ledger,32,"INVALID_ARGUMENT"); StrictJson.Hex(hash,64,"INVALID_ARGUMENT");
        Errors.Require(Manifest.Binding==null || Manifest.Binding.LedgerId==ledger,"LEDGER_IDENTITY_MISMATCH",4,"Instance is bound to another ledger.");
        Errors.Require(Manifest.Binding==null || Manifest.Binding.GenesisHash==hash,"GENESIS_CONFLICT",4,"Existing genesis trust pin cannot be replaced.");
        Errors.Require(rawGenesis.Length == 227, "BAD_FRAME", 2, "Join requires one raw 227-byte genesis.");
        rawGenesis = rawGenesis.ToArray(); // One bounded immutable capture for validation and import.
        Errors.Require(!rawGenesis.AsSpan().StartsWith("DDLB"u8),"BAD_FRAME",2,"Join requires raw signed genesis bytes, not a DDLB transport wrapper.");
        var genesis=BlockCodec.Parse(rawGenesis,Limits);
        Errors.Require(genesis.IsGenesis && rawGenesis.Length==227,"BAD_FRAME",2,"Join requires one raw 227-byte genesis.");
        Errors.Require(genesis.LedgerId==ledger,"LEDGER_IDENTITY_MISMATCH",4,"Supplied ledger ID differs from signed genesis.");
        Errors.Require(genesis.Hash==hash,"GENESIS_CONFLICT",4,"Supplied full signed-genesis SHA-512 differs.");
        if (serviceTarget is not null)
        {
            // Registration already fixes the full original genesis binding.
            // Rejoining confirms/imports those exact bytes through the owner;
            // the proof-only client must not bind, checkpoint or reclassify locally.
            Errors.Require(Manifest.Binding == new LedgerBinding(ledger, hash),
                "GENESIS_CONFLICT", 4, "Registered join cannot establish or replace a trust pin.");
            return Import(rawGenesis, out _).Block;
        }
        RequireStandalonePublication();
        Import(rawGenesis,out _); files.Checkpoint("genesis-durable-before-binding");
        if(Manifest.Binding==null) Bind(genesis); Snapshot(); return genesis;
    }
    private LedgerBinding Bound()
    { RequireLocalOwnership(); EnsureConfig(); return Manifest.Binding ?? throw new LedgerException("ALREADY_BOUND",4,"A trusted ledger binding is required."); }
    public BlockDisposition Publish(byte[] eventBytes, Guid? blockId=null,bool compress=false)
    {
        EnsureConfig(); CheckPublicationSize(eventBytes);
        Errors.Require(EventCodec.Decode(eventBytes).Kind != 0x21, "BAD_EVENT", 2, "Revocation requires a signed consent package.");
        if (serviceTarget is not null && MutationClientPlatform.Supported)
            return MutationLegacyRouting.Publish(serviceTarget, eventBytes, blockId, compress);
        RequireStandalonePublication();
        Bound();
        Errors.Require(EventCodec.Decode(eventBytes).Kind!=0x21,"BAD_EVENT",2,"Revocation requires a signed consent package.");
        return PublishCore(eventBytes,blockId,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds,compress);
    }
    private void CheckPublicationSize(byte[] bytes) => Errors.Require(bytes.LongLength<=Limits.MaxDecompressedEventBytes && bytes.LongLength<=Limits.MaxInflightImportBytes/8,
        "RESOURCE_LIMIT",5,"Event exceeds configured buffered publication bounds.");
    internal BlockDisposition? RecognizePublication(Guid id, byte[] body) => ExistingPublication(id, body);

    private BlockDisposition? ExistingPublication(Guid id,byte[] body,List<(SignedBlock Block,string Path)>? inventory=null)
    {
        var binding=Bound();
        inventory ??= Inventory();
        var matches=inventory.Where(x=>x.Block.LedgerId==binding.LedgerId && x.Block.Id==id).ToList();
        if(matches.Count==0)
        {
            var root=Path.Combine(Root,"BLK");
            if(Directory.Exists(root)) foreach(var path in Directory.EnumerateFiles(root,".uddl-*.tmp",SearchOption.AllDirectories))
            {
                SignedBlock temporary;
                try { temporary=BlockCodec.Parse(Paths.ReadBounded(path,Limits.MaxRawBlockBytes),Limits); }
                catch(LedgerException) { throw new LedgerException("RECOVERY_REQUIRED",4,"Incomplete publication evidence requires diagnosis before retry.",new { path }); }
                Errors.Require(temporary.LedgerId!=binding.LedgerId || temporary.Id!=id,"DURABILITY_UNCERTAIN",6,"Original publication has only temporary bytes; diagnose before signing another variant.");
            }
            return null;
        }
        Errors.Require(matches.Select(x=>x.Block.Hash).Distinct().Count()==1,"BLOCK_GUID_CONFLICT",4,"Conflicting retained GUID.");
        var original=matches[0].Block;
        Errors.Require(Binary.Hex(original.Signer)==PublicKey && !original.IsGenesis && original.EventBytes.AsSpan().SequenceEqual(body),"BLOCK_GUID_CONFLICT",4,"GUID identifies different signed content or signer.");
        var state=AuthorizationReplay.Evaluate(inventory.Select(x=>x.Block),binding).Blocks.Single(x=>x.Block.Hash==original.Hash);
        if((state.Status is "pending" or "quarantined") && matches.All(x=>x.Path==BlockPath(original,true)))
            throw new LedgerException("BLOCK_ARCHIVED",4,"The original publication is retained as archived history.",new {
                original_publication=HistoricalPublicationFields(original),
                current=new { state="archived",status=state.Status,authorization=state.Authorization,reason=state.Reason,path=matches[0].Path,retained=true },
                new_publication=false,mutated=false });
        Errors.Require(state.Status=="retained" && state.Authorization=="authorized","NOT_AUTHORIZED",4,"Previously published block is no longer historically authorized.");
        // Only a final active file, not an interrupted temporary publication, proves completion.
        Errors.Require(matches.All(x=>x.Path==BlockPath(original,false)),"RECOVERY_REQUIRED",4,"Publication requires archive/durability reconciliation.");
        return state;
    }
    private object HistoricalPublicationFields(SignedBlock block)
    {
        // Historical success is separate from present archive eligibility. Derive all
        // fields from authenticated original bytes, without obtaining a new UTC time.
        if(block.Event?.Kind==0x21) return new {
            operation="block.publish",ledger_id_hex=block.LedgerId,block_guid=block.Id,sha512=block.Hash,
            timestamp_utc_ms=block.Timestamp.ToString(CultureInfo.InvariantCulture),authorization="authorized",durable=true,path=BlockPath(block,false),
            consent_timestamp_utc_ms=block.Event.ConsentTimestamp.ToString(CultureInfo.InvariantCulture),
            consent_age_ms=RevocationConsent.CheckInterval(block.Timestamp,block.Event.ConsentTimestamp) };
        return new { operation="block.publish",ledger_id_hex=block.LedgerId,block_guid=block.Id,sha512=block.Hash,
            timestamp_utc_ms=block.Timestamp.ToString(CultureInfo.InvariantCulture),authorization="authorized",durable=true,path=BlockPath(block,false) };
    }
    private BlockDisposition PublishCore(byte[] body,Guid? id,Func<long> utc,bool compress=false)
    {
        var binding=Bound(); CheckPublicationSize(body);
        // Verify retained history before acquiring a fresh timestamp or signing.
        var inventory=Inventory();
        if(id!=null && ExistingPublication(id.Value,body,inventory) is {} original) return original;
        files.Checkpoint("publication-entered");
        var raw=identity.CreateBlock(binding.LedgerId,id ?? Guid.NewGuid(),utc(),body,compress);
        var candidate=BlockCodec.Parse(raw,Limits);
        var state=AuthorizationReplay.Evaluate(inventory.Select(x=>x.Block).Where(x=>x.Id!=candidate.Id).Append(candidate),binding).Blocks.Single(x=>x.Block.Hash==candidate.Hash);
        Errors.Require(state.Status=="retained" && state.Authorization=="authorized","NOT_AUTHORIZED",4,"Local publication requires historically authorized signers.");
        return Import(raw,out _);
    }
    // Deterministic authoring is restricted to the Developer regression assembly.
    internal BlockDisposition PublishForTesting(byte[] body,Guid? blockId=null,long? timestamp=null,bool compress=false) =>
        PublishCore(body,blockId,()=>timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),compress);

    public RevocationConsent CreateRevocationConsent(byte[] outer,byte[] target)
        => ConsentResult(outer, target, null).Consent;

    // Recovery supplies a request correlation, never a block GUID or timestamp.
    // It cannot initialize missing service intent or use standalone signing.
    public RevocationConsent RecoverRevocationConsent(Guid originalRequest, byte[] outer, byte[] target)
        => ConsentResult(outer, target, originalRequest).Consent;

    internal (Guid? Request, RevocationConsent Consent) ConsentResult(byte[] outer, byte[] target, Guid? recoveryRequest)
    {
        EnsureConfig();
        if (serviceTarget is not null && MutationClientPlatform.Supported)
        {
            var result = MutationLegacyRouting.Countersign(serviceTarget, outer, target, recoveryRequest);
            return (result.Request, result.Consent);
        }
        Errors.Require(recoveryRequest is null, "SERVICE_ROUTING_REQUIRED", 4,
            "Consent request recovery requires its original registered service location.");
        RequireStandalonePublication();
        return (null, CreateConsent(Guid.NewGuid(),DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),outer,target));
    }
    private RevocationConsent CreateConsent(Guid id,long time,byte[] outer,byte[] target)
    {
        var binding=Bound(); var local=identity.PublicKey;
        Errors.Require(outer.Length==32 && target.Length==32 && !local.AsSpan().SequenceEqual(outer) &&
            (target.AsSpan().SequenceEqual(local) || target.AsSpan().SequenceEqual(outer)),"BAD_EVENT",2,"Invalid signer/target roles.");
        var prefix=Inventory().Select(x=>x.Block).Where(x=>x.Timestamp<time ||
            (x.Timestamp==time && (Binary.CompareGuid(x.Id,id)<0 || (x.Id==id && x.Signer.AsSpan().SequenceCompareTo(outer)<0))));
        var snapshot=AuthorizationReplay.Evaluate(prefix,binding);
        Errors.Require(snapshot.AuthorizedKeys.Contains(PublicKey) && snapshot.AuthorizedKeys.Contains(Binary.Hex(outer)),
            "NOT_AUTHORIZED",4,"Both distinct signers must be currently authorized to prepare consent.");
        var intent=Signing.RevocationIntent(binding.LedgerId,id,time,outer,target,local);
        return new(binding.LedgerId,id,time,outer.ToArray(),target.ToArray(),local,identity.Sign(intent));
    }
    internal RevocationConsent CreateConsentForTesting(Guid id,long time,byte[] outer,byte[] target) => CreateConsent(id,time,outer,target);
    public BlockDisposition PublishRevocationConsent(byte[] package)
    {
        if (serviceTarget is not null && MutationClientPlatform.Supported)
        {
            EnsureConfig();
            var consent = RevocationConsent.Parse(package);
            Errors.Require(consent.LedgerId == serviceTarget.LedgerId && Binary.Hex(consent.OuterSigner) == PublicKey,
                "LEDGER_IDENTITY_MISMATCH", 4, "Consent names another ledger or outer signer.");
            var body = EventCodec.Encode(new(0x21, PublicKey: consent.Target, Countersigner: consent.Countersigner,
                Countersignature: consent.Signature, ConsentTimestamp: consent.Timestamp));
            return MutationLegacyRouting.Publish(serviceTarget, body, consent.BlockId, false);
        }
        RequireStandalonePublication();
        return PublishConsent(package,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds);
    }
    internal BlockDisposition PublishConsentForTesting(byte[] package,long time) => PublishConsent(package,()=>time);
    private BlockDisposition PublishConsent(byte[] package,Func<long> utc)
    {
        var binding=Bound(); var consent=RevocationConsent.Parse(package);
        Errors.Require(consent.LedgerId==binding.LedgerId,"LEDGER_IDENTITY_MISMATCH",4,"Consent names another ledger.");
        Errors.Require(Binary.Hex(consent.OuterSigner)==PublicKey,"BAD_EVENT",2,"Consent names another outer signer.");
        var body=EventCodec.Encode(new(0x21,PublicKey:consent.Target,Countersigner:consent.Countersigner,
            Countersignature:consent.Signature,ConsentTimestamp:consent.Timestamp));
        if(ExistingPublication(consent.BlockId,body) is {} original) return original;
        var time=utc(); RevocationConsent.CheckInterval(time,consent.Timestamp);
        return PublishCore(body,consent.BlockId,()=>time);
    }
    private string SelectLedger(string? requested, IReadOnlyList<BlockDisposition> all)
    {
        if (Manifest.Binding!=null)
        { Errors.Require(requested==null || requested==Manifest.Binding.LedgerId,"LEDGER_IDENTITY_MISMATCH",4,"Requested ledger differs from binding."); return Manifest.Binding.LedgerId; }
        if (requested!=null) { StrictJson.Hex(requested,32,"INVALID_ARGUMENT"); return requested; }
        var ids=all.Select(x=>x.Block.LedgerId).Distinct().ToList(); Errors.Require(ids.Count==1,"AMBIGUOUS_LEDGER",4,"Select an explicit ledger ID."); return ids[0];
    }
    public SignedBlock Get(Guid id,string? ledger=null,string? hash=null)
    {
        if (serviceTarget is not null) return ReadRegisteredHistory(ledger, new(id, hash)).Single();
        var snapshot=Snapshot(); var selected=SelectLedger(ledger,snapshot.Blocks); var matching=snapshot.Blocks.Where(x=>x.Block.LedgerId==selected && x.Block.Id==id).ToList();
        if (hash!=null)
        {
            var exact=matching.SingleOrDefault(x=>x.Block.Hash==hash);
            if (exact!=null && exact.Status!="retained") throw new LedgerException("BLOCK_NOT_FOUND",4,"Archived blocks are not exportable.",new { reason="ARCHIVED_NOT_EXPORTABLE" });
        }
        Errors.Require(!matching.Any(x=>x.Reason=="BLOCK_ID_DISPUTED"),"BLOCK_ID_DISPUTED",4,"Block identity is disputed.");
        var b=matching.SingleOrDefault(x=>x.Status=="retained" && (hash==null || x.Block.Hash==hash));
        Errors.Require(b!=null,"BLOCK_NOT_FOUND",4,"Active block not found."); return b!.Block;
    }
    public (string LedgerId,List<SignedBlock> Blocks) SelectExport(string? ledger=null,Guid? id=null,string? hash=null,long? from=null,long? to=null)
    {
        Errors.Require((hash==null || id!=null) && (id==null || (from==null && to==null)) && (from==null || to==null || from<=to),"INVALID_ARGUMENT",2,"Incompatible export filters.");
        if (serviceTarget is not null)
            return (serviceTarget.LedgerId, ReadRegisteredHistory(ledger, new(id, hash, from, to)));
        var snapshot=Snapshot(); var selected=SelectLedger(ledger,snapshot.Blocks);
        if (id!=null) { var block=Get(id.Value,selected,hash); return (selected,[block]); }
        return (selected,SignedBlock.Ordered(snapshot.Blocks.Where(x=>x.Block.LedgerId==selected && x.Status=="retained").Select(x=>x.Block).Where(x=>(from==null || x.Timestamp>=from) && (to==null || x.Timestamp<=to))).ToList());
    }
    public void WriteOutput(string path,byte[] bytes) { EnsureConfig(); files.Publish(Paths.Absolute(path),bytes); }
    public void Backup(string directory)
    {
        EnsureConfig(); directory=Paths.Absolute(directory);
        Errors.Require(directory!=Root && !directory.StartsWith(Root+Path.DirectorySeparatorChar,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal),"INVALID_ARGUMENT",2,"Backup must be separate from the instance root.");
        // A registered client holds no lifetime root lease. Capture and validate
        // the exact original pair before creating any backup output; never mix
        // records from a changed location or regenerate an absent original.
        var keyBytes = Paths.ReadBounded(KeyPath, 4096, "IDENTITY_MISMATCH");
        var manifestBytes = Paths.ReadBounded(ManifestPath, 4096, "IDENTITY_MISMATCH");
        var captured = InstanceManifest.Decode(manifestBytes);
        using (var key = SigningIdentity.Decode(keyBytes))
        {
            Match(captured, key);
            Errors.Require(captured == Manifest, "IDENTITY_MISMATCH", 4,
                "Backup source differs from this handle's original identity and binding.");
        }
        Errors.Require(Paths.ReadBounded(KeyPath, 4096, "IDENTITY_MISMATCH").AsSpan().SequenceEqual(keyBytes) &&
            Paths.ReadBounded(ManifestPath, 4096, "IDENTITY_MISMATCH").AsSpan().SequenceEqual(manifestBytes),
            "IDENTITY_MISMATCH", 4, "Original backup records changed during capture.");
        var members = new[] {
            (Name: "signing-key.v1.json", Bytes: keyBytes),
            (Name: "instance.identity.json", Bytes: manifestBytes)
        };
        // Validate existing members together before publishing either missing
        // member. Interrupted no-overwrite publication still leaves resumable
        // exact originals; it is not a backup of service request/recovery state.
        foreach (var member in members)
        {
            var target = Path.Combine(directory, member.Name);
            if (File.Exists(target)) Errors.Require(Paths.ReadBounded(target,4096).AsSpan().SequenceEqual(member.Bytes),
                "OUTPUT_EXISTS",4,"Existing backup member differs.");
        }
        files.Directory(directory);
        foreach (var member in members)
        {
            var target = Path.Combine(directory, member.Name);
            if (File.Exists(target)) Errors.Require(Paths.ReadBounded(target,4096).AsSpan().SequenceEqual(member.Bytes),
                "OUTPUT_EXISTS",4,"Existing backup member differs.");
            else files.Publish(target,member.Bytes);
        }
    }
    public static InstanceManifest Recover(string root,string source,bool keyOnly=false,DurableFiles? files=null)
    {
        root=Paths.Absolute(root); source=Paths.Absolute(source); files ??= new(); using var rootLock=new IdentityLease("root:"+Normalize(root));
        var supportExisted = Directory.Exists(root);
        var sourceKey=keyOnly?source:Path.Combine(source,"signing-key.v1.json");
        var originalBytes = Paths.ReadBounded(sourceKey,4096,"IDENTITY_MISMATCH");
        using var key=SigningIdentity.Decode(originalBytes);
        using var lease=new IdentityLease("identity:"+key.InstanceId.ToString("D")); InstanceManifest manifest;
        var manifestPath=Path.Combine(root,"instance.identity.json"); var keyPath=Path.Combine(root,"signing-key.v1.json");
        if (keyOnly)
        {
            Errors.Require(string.Equals(source,keyPath,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal),"INVALID_ARGUMENT",2,"Key-only recovery requires the canonical surviving original key.");
            manifest=new(key.InstanceId,Binary.Hex(key.PublicKey),null);
            if(File.Exists(manifestPath))
            {
                InstanceManifest? current=null; try { current=InstanceManifest.Decode(Paths.ReadBounded(manifestPath,4096,"IDENTITY_MISMATCH")); } catch(LedgerException) { }
                if(current!=manifest) throw new LedgerException("RECOVERY_REQUIRED",4,"Existing or malformed manifest is conflicting binding evidence.",new { reason="BOUND_OR_CONFLICTING_EVIDENCE" });
            }
            var allowed=new HashSet<string>(StringComparer.OrdinalIgnoreCase){"signing-key.v1.json","instance.identity.json"};
            var conflicts=Directory.EnumerateFileSystemEntries(root).Where(p=>!allowed.Contains(Path.GetFileName(p))).ToList();
            // Only a complete matching temp manifest is recoverable automatically; unknown remnants are preserved for operator diagnosis.
            foreach (var conflict in conflicts.ToArray())
            {
                if (!File.Exists(conflict) || !Path.GetFileName(conflict).StartsWith(".uddl-",StringComparison.Ordinal) || !Path.GetFileName(conflict).EndsWith(".tmp",StringComparison.Ordinal)) continue;
                try { if (InstanceManifest.Decode(Paths.ReadBounded(conflict,4096,"IDENTITY_MISMATCH"))==manifest) conflicts.Remove(conflict); } catch (LedgerException) { }
            }
            if (conflicts.Count!=0 || !ManagedDatabaseName.MatchesEntry(root+".DLDB") || File.Exists(root+".DLDB")) throw new LedgerException("RECOVERY_REQUIRED",4,"Bound or conflicting initialization evidence.",new { reason="BOUND_OR_CONFLICTING_EVIDENCE" });
        }
        else
        {
            manifest=InstanceManifest.Decode(Paths.ReadBounded(Path.Combine(source,"instance.identity.json"),4096,"IDENTITY_MISMATCH")); Match(manifest,key);
            var readableOriginalManifest=false;
            if(File.Exists(manifestPath))
            {
                InstanceManifest? current=null; try { current=InstanceManifest.Decode(Paths.ReadBounded(manifestPath,4096,"IDENTITY_MISMATCH")); } catch(LedgerException) { }
                if(current!=null)
                {
                    readableOriginalManifest=true;
                    Errors.Require(current.InstanceId==manifest.InstanceId && current.PublicKey==manifest.PublicKey && (manifest.Binding==null || current.Binding==null || current.Binding==manifest.Binding),"IDENTITY_MISMATCH",4,"Backup conflicts with surviving original identity/binding.");
                    if(current.Binding!=null) manifest=current;
                }
            }
            if (!readableOriginalManifest && Directory.Exists(Path.Combine(root,"BLK")))
            {
                var geneses=SafeInventoryFiles(Path.Combine(root,"BLK")).Select(p=>BlockCodec.Parse(Paths.ReadBounded(p,16777216))).Where(b=>b.IsGenesis).ToList();
                if(manifest.Binding==null) Errors.Require(!geneses.Any(b=>Binary.Hex(b.Signer)==manifest.PublicKey),"RECOVERY_REQUIRED",4,"Local original genesis requires binding recovery.");
                else Errors.Require(geneses.Any(b=>b.LedgerId==manifest.Binding.LedgerId && b.Hash==manifest.Binding.GenesisHash),"GENESIS_MISMATCH",4,"Original pinned genesis not found.");
            }
        }
        if (File.Exists(manifestPath))
        {
            InstanceManifest? existing=null;
            try { existing=InstanceManifest.Decode(Paths.ReadBounded(manifestPath,4096,"IDENTITY_MISMATCH")); } catch(LedgerException) { }
            if(existing!=null)
            {
                Errors.Require(existing.InstanceId==manifest.InstanceId && existing.PublicKey==manifest.PublicKey && (existing.Binding==null || existing.Binding==manifest.Binding),"IDENTITY_MISMATCH",4,"Existing manifest is a different original identity/binding.");
                if(existing!=manifest) files.PublishIdentityMember(manifestPath,manifest.Encode(),true);
            }
            else
            {
                // A corrupt manifest needs surviving original-key evidence before backup replacement.
                SigningIdentity? original=null;
                if(File.Exists(keyPath)) try { original=SigningIdentity.Decode(Paths.ReadBounded(keyPath,4096,"IDENTITY_MISMATCH")); } catch(LedgerException) { }
                if(original!=null) { using(original) Match(manifest,original); }
                else Errors.Require(!keyOnly,"RECOVERY_REQUIRED",4,"Explicit original backup is required.");
                files.RetainCorruptMember(manifestPath,Path.Combine(root,".uddl-corrupt-manifest-"+Guid.NewGuid().ToString("N")+".tmp"));
            }
        }
        if (File.Exists(keyPath))
        {
            SigningIdentity? existing=null;
            try { existing=SigningIdentity.Decode(Paths.ReadBounded(keyPath,4096,"IDENTITY_MISMATCH")); } catch(LedgerException) { }
            if(existing!=null) { using(existing) Match(manifest,existing); }
            else
            {
                Errors.Require(!keyOnly,"RECOVERY_REQUIRED",4,"Explicit original backup is required for corrupt key restoration.");
                files.RetainCorruptMember(keyPath,Path.Combine(root,".uddl-corrupt-key-"+Guid.NewGuid().ToString("N")+".tmp"));
            }
        }
        // Only complete, validated original backup evidence can restore a
        // missing directory. Publish exactly the bytes that were verified.
        if (!supportExisted && !keyOnly) files.InitializeSupportDirectory(root, existed: false);
        if (!File.Exists(keyPath)) files.PublishIdentityMember(keyPath,originalBytes);
        if (!File.Exists(manifestPath)) files.PublishIdentityMember(manifestPath,manifest.Encode());
        return manifest;
    }
}

public static class Ddlb
{
    public static byte[] Encode(IReadOnlyList<SignedBlock> blocks)
    {
        using var s=new MemoryStream(); s.Write("DDLB"u8); s.Write([0,1]); Binary.WriteU64(s,(ulong)blocks.Count);
        foreach (var block in blocks) { Binary.WriteU64(s,(ulong)block.Raw.Length); s.Write(block.Raw); } return s.ToArray();
    }
}
