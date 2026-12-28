using System.Buffers.Binary;
using System.Globalization;
using System.Text.Json;

namespace UserDimensions.Ledger;

/// <summary>The finite Phase 1 CLI contract; also callable in-process without starting SQLite.</summary>
public static class Management
{
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr) => Run(args,stdout,stderr,null);

    /// <summary>Explicit dependency injection for test-only fault observation. The CLI uses the three-argument overload with no callbacks.</summary>
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr, DurableFiles? files)
    {
        using var loggingBoundary=EventLogBoundary.Enter();
        Arguments? parsed = null;
        try
        {
            parsed = new Arguments(args);
            var data = Execute(parsed, files);
            if(EventLogBoundary.Failure is {} incompleteLogging)throw incompleteLogging;
            stdout.Write(JsonSerializer.Serialize(new { ok=true,data,error=(object?)null })+"\n");
            return 0;
        }
        catch(Exception exception)
        {
            if(exception is LedgerException {Code:"EVENT_LOG_PERSISTENCE_FAILED"} &&
                EventLogBoundary.Failure is {} routedLogging)exception=routedLogging;
            var e=exception is EventLogFailure logging
                ? new LedgerException("EVENT_LOG_PERSISTENCE_FAILED",6,"EVENT_LOG_PERSISTENCE_FAILED",
                    logging.ManagementDetails(parsed?.Command??"UNKNOWN"))
                : exception as LedgerException ?? (exception is IOException or UnauthorizedAccessException
                ? new LedgerException("IO_ERROR",6,"Filesystem operation failed: "+exception.Message)
                : new LedgerException("INTERNAL_ERROR",6,"Internal operation failed."));
            if(e.Code!="EVENT_LOG_PERSISTENCE_FAILED" && EventLogBoundary.Failure is not null &&
                !e.Message.Contains("EVENT_LOG_PERSISTENCE_FAILED",StringComparison.Ordinal))
                e=new LedgerException(e.Code,e.ExitCode,e.Message+" EVENT_LOG_PERSISTENCE_FAILED",e.Details);
            var details=e.Details is ImportInterruption receipt ? new { ledger_id_hex=receipt.Disposition.Block.LedgerId,block_guid=receipt.Disposition.Block.Id,sha512=receipt.Disposition.Block.Hash,durable=true,reason=receipt.Cause } : e.Details;
            if(e.Code!="EVENT_LOG_PERSISTENCE_FAILED")
                details = ProjectionErrorDetails(args, parsed is null, e.Code, details);
            stdout.Write(JsonSerializer.Serialize(new { ok=false,data=(object?)null,error=new { code=e.Code,message=e.Message,retryable=e.Code is "IO_ERROR" or "DUPLICATE_INSTANCE" or "AUTHORITY_UNRESOLVED",details } })+"\n");
            stderr.WriteLine(e.Code+": "+e.Message); return e.ExitCode;
        }
    }
    private static object ProjectionErrorDetails(string[] args, bool beforeDispatch, string code, object details)
    {
        string? action = args switch
        {
            ["--instance-root", _, "config", "set", ..] => "RECONCILE_CONFIG",
            ["--instance-root", _, "instance", "replay", ..] => "QUERY_SAME_REPLAY",
            ["--instance-root", _, "config", "get", ..] or ["--instance-root", _, "status", ..] => "REPAIR_PREREQUISITE",
            _ => null
        };
        if (action is null) return details;

        var fields = JsonSerializer.SerializeToNode(details)!.AsObject();
        // The authenticated route can supply a more precise effect, target and correlation.
        // Preserve those fields, including a deliberately unknown (null) effect.
        fields.TryAdd("schema_version", 2);
        bool readOnly = action == "REPAIR_PREREQUISITE";
        fields.TryAdd("possible_effect", beforeDispatch || readOnly ? false : (bool?)null);
        fields.TryAdd("next_action", code == "INVALID_ARGUMENT" ? "FIX_ARGUMENT" : action);
        return fields;
    }

    private sealed class Arguments
    {
        public string Root { get; }
        public string Command { get; }
        private readonly Dictionary<string,string> options=new(StringComparer.Ordinal);
        public Arguments(string[] args)
        {
            Errors.Require(args.Length>=3 && args[0]=="--instance-root","INVALID_ARGUMENT",2,"Use ledgerctl --instance-root ABS COMMAND."); Root=Paths.Absolute(args[1]);
            var position=3; Command=args[2]; if(Command!="status") { Errors.Require(args.Length>=4 && !args[3].StartsWith("--",StringComparison.Ordinal),"INVALID_ARGUMENT",2,"Missing subcommand."); Command+="."+args[3]; position=4; }
            var allowed=Command switch {
                "instance.init" or "instance.status" or "ledger.init" or "config.get" => Array.Empty<string>(),
                "status" => ["replay-id"],
                "instance.recover" => ["from","confirm-unbound-initialization"], "ledger.join" => ["ledger-id","genesis-sha512","genesis-file"], "ledger.recover-genesis" => ["ledger-id","genesis-sha512"],
                "key.backup" or "key.restore" => ["directory"], "block.publish" => ["event-file","block-guid","revocation-consent-file"],
                "block.import" => ["input"], "block.get" => ["id","output","ledger-id","sha512"],
                "block.export" => ["output","ledger-id","id","sha512","from-timestamp-ms","to-timestamp-ms"],
                "master.countersign-revocation" => ["outer-signer-public-key","revoked-public-key","output","request-id"],
                "instance.replay" => ["replay-id"],
                "config.set" => ["name","value"], _ => throw new LedgerException("INVALID_ARGUMENT",2,"Unknown Phase 1 command.") };
            while(position<args.Length)
            {
                var flag=args[position++]; Errors.Require(flag.StartsWith("--",StringComparison.Ordinal) && allowed.Contains(flag[2..],StringComparer.Ordinal),"INVALID_ARGUMENT",2,"Unknown option.");
                var name=flag[2..]; string value;
                if(name=="confirm-unbound-initialization") value="true";
                else { Errors.Require(position<args.Length && !args[position].StartsWith("--",StringComparison.Ordinal),"INVALID_ARGUMENT",2,"Missing option value."); value=args[position++]; }
                Errors.Require(options.TryAdd(name,value),"INVALID_ARGUMENT",2,"Duplicate option.");
            }
            string[] required=Command switch {
                "instance.recover" => ["from"], "ledger.join" => ["ledger-id","genesis-sha512","genesis-file"], "ledger.recover-genesis" => ["ledger-id","genesis-sha512"],
                "key.backup" or "key.restore" => ["directory"], "block.publish" => [], "block.import" => ["input"],
                "block.get" => ["id","output"], "block.export" => ["output"], "config.set" => ["name","value"], "instance.replay" => ["replay-id"],
                "master.countersign-revocation" => ["outer-signer-public-key","revoked-public-key","output"], _ => [] };
            foreach(var r in required) Need(r);
            foreach(var pair in options)
            {
                if(pair.Key is "from" or "directory" or "event-file" or "genesis-file" or "revocation-consent-file" or "input" or "output") Paths.Absolute(pair.Value);
                if(pair.Key is "id" or "block-guid" or "request-id" or "replay-id") StrictJson.Uuid(pair.Value,"INVALID_ARGUMENT");
                if(pair.Key is "sha512" or "genesis-sha512") StrictJson.Hex(pair.Value,64,"INVALID_ARGUMENT");
                if(pair.Key is "outer-signer-public-key" or "revoked-public-key" or "ledger-id") StrictJson.Hex(pair.Value,32,"INVALID_ARGUMENT");
                if(pair.Key is "from-timestamp-ms" or "to-timestamp-ms" or "value") Number(pair.Key);
            }
            if(Command=="block.publish") Errors.Require((Get("event-file")!=null) != (Get("revocation-consent-file")!=null) && (Get("revocation-consent-file")==null || Get("block-guid")==null),"INVALID_ARGUMENT",2,"Choose ordinary event-file with optional GUID, or revocation-consent-file alone.");
            if (Command == "config.set")
            {
                var change = new MutationConfigurationInput(Need("name"), Number("value")!.Value);
                _ = change.Encode();
            }
            if(Command=="block.export") Errors.Require((Get("sha512")==null || Get("id")!=null) && (Get("id")==null || (Get("from-timestamp-ms")==null && Get("to-timestamp-ms")==null)) && (Number("from-timestamp-ms")==null || Number("to-timestamp-ms")==null || Number("from-timestamp-ms")<=Number("to-timestamp-ms")),"INVALID_ARGUMENT",2,"Incompatible export filters.");
            if(Command=="instance.recover" && Get("confirm-unbound-initialization")==null && File.Exists(Need("from"))) throw new LedgerException("INVALID_ARGUMENT",2,"Key-only recovery requires explicit --confirm-unbound-initialization.");
        }
        public string? Get(string name) => options.GetValueOrDefault(name);
        public string Need(string name) => Get(name) ?? throw new LedgerException("INVALID_ARGUMENT",2,"Missing --"+name);
        public Guid? Guid(string name) => Get(name) is {} text ? StrictJson.Uuid(text,"INVALID_ARGUMENT") : null;
        public long? Number(string name)
        {
            if(Get(name) is not {} text) return null;
            var digits=text.StartsWith('-') && name!="value"?text[1..]:text;
            Errors.Require(digits.Length>0 && digits.All(c=>c is >= '0' and <= '9') && long.TryParse(text,NumberStyles.AllowLeadingSign,CultureInfo.InvariantCulture,out _),"INVALID_ARGUMENT",2,"Invalid ASCII integer.");
            return long.Parse(text,CultureInfo.InvariantCulture);
        }
    }
    private static object Execute(Arguments a,DurableFiles? files)
    {
        var op=a.Command;
        if(op=="instance.init") { var m=LedgerInstance.Initialize(a.Root,files); return new { operation=op,instance_guid=m.InstanceId,public_key_hex=m.PublicKey,instance_root=a.Root,durable=true }; }
        if(op=="instance.recover" || op=="key.restore")
        {
            var keyOnly=a.Get("confirm-unbound-initialization")!=null; var m=LedgerInstance.Recover(a.Root,a.Need(op=="instance.recover"?"from":"directory"),keyOnly,files);
            if(op=="key.restore") return new { operation=op,instance_guid=m.InstanceId,public_key_hex=m.PublicKey,restored=true,state=m.Binding==null?"unbound":"bound" };
            return new { operation=op,instance_guid=m.InstanceId,public_key_hex=m.PublicKey,recovered=true,state=m.Binding==null?"unbound":"bound",recovery_kind=keyOnly?"key_only_unbound":"original_backup" };
        }
        if(op is "instance.status" or "status") return Status(a.Root,op,a.Guid("replay-id"));
        using var instance=OpenForOperation(a.Root,files); instance.EnsureConfig();
        switch(op)
        {
            case "instance.replay":
                var replay = instance.RequestLocalProjectionReplay(a.Guid("replay-id")!.Value);
                return new { operation = op, schema_version = 2, target = new {
                    database_path = replay.Target.DatabasePath, instance_root = replay.Target.InstanceRoot,
                    instance_guid = replay.Target.InstanceId, public_key_hex = replay.Target.Signer,
                    ledger_id_hex = replay.Target.LedgerId, genesis_sha512 = replay.Target.GenesisHash
                }, correlation_id = replay.Correlation, replay_id = replay.Replay.ReplayId,
                    disposition = replay.Disposition, request_durable = replay.RequestDurable,
                    replay = ReplayFields(replay.Replay) };
            case "ledger.init": var genesis=instance.InitializeLedger(); return new { operation=op,ledger_id_hex=genesis.LedgerId,genesis_sha512=genesis.Hash,genesis_block_guid=genesis.Id,durable=true,binding_durable=true };
            case "ledger.join": genesis=instance.Join(a.Need("ledger-id"),a.Need("genesis-sha512"),Paths.ReadBounded(a.Need("genesis-file"),Math.Min(instance.Limits.MaxRawBlockBytes,instance.Limits.MaxInflightImportBytes/4))); return new { operation=op,ledger_id_hex=genesis.LedgerId,genesis_sha512=genesis.Hash,genesis_block_guid=genesis.Id,binding_durable=true };
            case "ledger.recover-genesis": genesis=instance.RecoverGenesis(a.Need("ledger-id"),a.Need("genesis-sha512")); return new { operation=op,ledger_id_hex=genesis.LedgerId,genesis_sha512=genesis.Hash,genesis_block_guid=genesis.Id,recovered=true,binding_durable=true };
            case "key.backup": instance.Backup(a.Need("directory")); return new { operation=op,directory=Paths.Absolute(a.Need("directory")),instance_guid=instance.Manifest.InstanceId,public_key_hex=instance.PublicKey,durable=true };
            case "config.get":
            case "config.set":
                var change = op == "config.set"
                    ? new MutationConfigurationInput(a.Need("name"), a.Number("value")!.Value)
                    : null;
                var configuration = instance.RouteManagementConfiguration(change);
                if (configuration is not null)
                    return new { operation = op, schema_version = 2, target = new {
                        database_path = configuration.Target.DatabasePath, instance_root = configuration.Target.InstanceRoot,
                        instance_guid = configuration.Target.InstanceId, public_key_hex = configuration.Target.Signer,
                        ledger_id_hex = configuration.Target.LedgerId, genesis_sha512 = configuration.Target.GenesisHash
                    }, correlation_id = configuration.Correlation, config_file_version = configuration.ConfigFileVersion,
                        limits = instance.CapturedLimitFields(),
                        projection = new { projection_delay_seconds = configuration.ProjectionDelaySeconds },
                        changed_name = configuration.ChangedName, durable = configuration.Durable };
                if (change is null) return new { operation = op, limits = instance.LimitFields() };
                instance.Configure(change.Name, change.Value);
                return new { operation = op, limits = instance.CapturedLimitFields(), changed_name = change.Name };
            case "block.publish":
                var isRevocation=a.Get("revocation-consent-file")!=null;
                var eventBytes=Paths.ReadBounded(a.Need(isRevocation?"revocation-consent-file":"event-file"),isRevocation?229:Math.Min(instance.Limits.MaxDecompressedEventBytes,instance.Limits.MaxInflightImportBytes/8));
                var published=isRevocation?instance.PublishRevocationConsent(eventBytes):instance.Publish(eventBytes,a.Guid("block-guid")); var b=published.Block;
                if(isRevocation) return new { operation=op,ledger_id_hex=b.LedgerId,block_guid=b.Id,sha512=b.Hash,timestamp_utc_ms=b.Timestamp.ToString(CultureInfo.InvariantCulture),authorization=published.Authorization,durable=true,path=instance.BlockPath(b,false),consent_timestamp_utc_ms=b.Event!.ConsentTimestamp.ToString(CultureInfo.InvariantCulture),consent_age_ms=RevocationConsent.CheckInterval(b.Timestamp,b.Event.ConsentTimestamp) };
                return new { operation=op,ledger_id_hex=b.LedgerId,block_guid=b.Id,sha512=b.Hash,timestamp_utc_ms=b.Timestamp.ToString(CultureInfo.InvariantCulture),authorization=published.Authorization,durable=true,path=instance.BlockPath(b,false) };
            case "master.countersign-revocation":
                var consentResult=instance.ConsentResult(StrictJson.Hex(a.Need("outer-signer-public-key"),32),
                    StrictJson.Hex(a.Need("revoked-public-key"),32),a.Guid("request-id"));
                var consent=consentResult.Consent;
                try { instance.WriteOutput(a.Need("output"),consent.Encode()); }
                catch(Exception e) when(consentResult.Request is not null && e is LedgerException or IOException or UnauthorizedAccessException)
                {
                    throw new LedgerException(e is LedgerException le ? le.Code : "CONSENT_OUTPUT_UNCERTAIN",6,
                        "The service retained the consent; recover the original request before retrying output.",
                        new { request_id=consentResult.Request,block_guid=consent.BlockId,next="RECOVER_SAME_CONSENT" });
                }
                if(consentResult.Request is not null)
                    return new { operation=op,request_id=consentResult.Request,ledger_id_hex=consent.LedgerId,
                        block_guid=consent.BlockId,consent_timestamp_utc_ms=consent.Timestamp.ToString(CultureInfo.InvariantCulture),
                        outer_signer_public_key=a.Need("outer-signer-public-key"),revoked_public_key=a.Need("revoked-public-key"),
                        countersigner_public_key=instance.PublicKey,consent_sha512=Binary.Sha512(consent.Intent),
                        signature_hex=Binary.Hex(consent.Signature),path=Paths.Absolute(a.Need("output")),bytes=229,durable=true };
                return new { operation=op,ledger_id_hex=consent.LedgerId,block_guid=consent.BlockId,consent_timestamp_utc_ms=consent.Timestamp.ToString(CultureInfo.InvariantCulture),outer_signer_public_key=a.Need("outer-signer-public-key"),revoked_public_key=a.Need("revoked-public-key"),countersigner_public_key=instance.PublicKey,consent_sha512=Binary.Sha512(consent.Intent),signature_hex=Binary.Hex(consent.Signature),path=Paths.Absolute(a.Need("output")),bytes=229,durable=true };
            case "block.get":
                b=instance.Get(a.Guid("id")!.Value,a.Get("ledger-id"),a.Get("sha512")); instance.WriteOutput(a.Need("output"),b.Raw);
                return new { operation=op,ledger_id_hex=b.LedgerId,block_guid=b.Id,sha512=b.Hash,path=Paths.Absolute(a.Need("output")),bytes=b.Raw.Length,durable=true };
            case "block.export":
                var selection=instance.SelectExport(a.Get("ledger-id"),a.Guid("id"),a.Get("sha512"),a.Number("from-timestamp-ms"),a.Number("to-timestamp-ms"));
                long length=14; foreach(var selected in selection.Blocks) length=checked(length+8+selected.Raw.Length);
                Errors.Require(length<=instance.Limits.MaxInflightImportBytes/2,"RESOURCE_LIMIT",5,"Buffered export exceeds configured memory.");
                var bytes=Ddlb.Encode(selection.Blocks); instance.WriteOutput(a.Need("output"),bytes);
                return new { operation=op,ledger_id_hex=selection.LedgerId,path=Paths.Absolute(a.Need("output")),bytes=bytes.Length,sha512=Binary.Sha512(bytes),block_count=selection.Blocks.Count,durable=true };
            case "block.import": return Import(instance,a.Need("input"),files);
            default: throw new LedgerException("INVALID_ARGUMENT",2,"Unknown operation.");
        }
    }
    private static object ReplayFields(ProjectionReplayEntry entry, string? activePhase = null) => new {
        replay_id = entry.ReplayId, reason = entry.EffectiveReason,
        state = activePhase is not null ? "running" : entry.State == "complete" ? "completed" : entry.State,
        phase = activePhase ?? (entry.State == "pending" ? "awaiting_context" : entry.State),
        processed_event_count = entry.EvaluatedEvents, total_event_count = entry.EvaluatedEvents,
        started_at_utc_ms = entry.StartedUtcMs?.ToString(CultureInfo.InvariantCulture),
        completed_at_utc_ms = entry.CompletedUtcMs?.ToString(System.Globalization.CultureInfo.InvariantCulture),
        result_generation = entry.Generation,
        failure = entry.State == "failed" ? ReplayFailure(entry) : null
    };

    private static object ReplayFailure(ProjectionReplayEntry? entry) => new {
        code = entry?.FailureCode ?? "REPLAY_FAILED", phase = "failed",
        native_primary_code = entry?.NativeExtendedCode & 255,
        native_extended_code = entry?.NativeExtendedCode, retryable = false, message = "Replay failed before validated completion."
    };
    private static LedgerInstance OpenForOperation(string root,DurableFiles? files)
    {
        try { return LedgerInstance.Open(root,files); }
        catch(LedgerException e) when(e.Code is "IDENTITY_MISMATCH" or "SIGNING_IDENTITY_UNAVAILABLE")
        { throw new LedgerException("RECOVERY_REQUIRED",4,"Original identity must be restored before ordinary processing.",new {reason=e.Code}); }
    }
    private sealed record ImportResult(int index,string? ledger_id_hex,Guid? block_guid,string? sha512,string status,string reason,string authorization,bool duplicate,bool durable,bool retryable);
    private static object Import(LedgerInstance instance,string path,DurableFiles? files)
    {
        Paths.Safe(path); using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        var results=new List<ImportResult>(); var errors=new SortedDictionary<int,LedgerException>();
        var candidates=new List<(int Index,SignedBlock Block)>(); long total=1, resident=0; var committed=0; var duplicates=0; var isBatch=false;
        ImportResult Rejected(int index,SignedBlock? block,LedgerException e) => new(index,block?.LedgerId,block?.Id,block?.Hash,"rejected",e.Code,
            e.Code=="AUTHORITY_UNRESOLVED"?"pending":e.Code=="NOT_AUTHORIZED"?"unauthorized":e.Code=="BLOCK_GUID_CONFLICT"?"authorized":"not_evaluated",false,false,e.Code=="AUTHORITY_UNRESOLVED" || e.Code=="IO_ERROR");
        void ReadItem(int index,long size)
        {
            SignedBlock? block=null;
            try
            {
                instance.Limits.CheckRaw(size);
                Errors.Require(resident+size*8+1024<=instance.Limits.MaxInflightImportBytes/2,"RESOURCE_LIMIT",5,"Bounded batch validation memory exceeded; split the batch or raise the configured limit.");
                var raw=new byte[(int)size]; input.ReadExactly(raw); block=BlockCodec.Parse(raw,instance.Limits);
                resident+=size*8+block.EventBytes.LongLength*4+1024;
                Errors.Require(resident<=instance.Limits.MaxInflightImportBytes/2,"RESOURCE_LIMIT",5,"Decoded batch memory exceeded.");
                candidates.Add((index,block)); results.Add(new(index,block.LedgerId,block.Id,block.Hash,"rejected","NOT_PROCESSED","not_evaluated",false,false,false));
            }
            catch(LedgerException e) { errors[index]=e; results.Add(Rejected(index,block,e)); }
        }
        try
        {
            var magic=new byte[4]; var count=input.Read(magic); input.Position=0;
            if(count==4 && magic.AsSpan().SequenceEqual("DDLB"u8))
            {
                isBatch=true;
                var header=new byte[14]; input.ReadExactly(header); Errors.Require(header[4]==0 && header[5]==1,"BAD_FRAME",2,"Unsupported DDLB container version.");
                var announced=BinaryPrimitives.ReadUInt64BigEndian(header.AsSpan(6));
                Errors.Require(announced<=(ulong)Math.Min(int.MaxValue,instance.Limits.MaxInflightImportBytes/2048),"RESOURCE_LIMIT",5,"DDLB result-count memory limit."); total=(long)announced;
                var lengthBytes=new byte[8];
                for(var i=0;i<total;i++)
                {
                    input.ReadExactly(lengthBytes); var size=BinaryPrimitives.ReadUInt64BigEndian(lengthBytes);
                    Errors.Require(size<=long.MaxValue && size<=(ulong)(input.Length-input.Position),"BAD_FRAME",2,"Truncated/overflowed DDLB record.");
                    var next=checked(input.Position+(long)size); ReadItem(i,(long)size); input.Position=next;
                }
                Errors.Require(input.Position==input.Length,"BAD_FRAME",2,"Trailing DDLB bytes.");
            }
            else ReadItem(0,input.Length);
        }
        catch(Exception e) when(e is EndOfStreamException or LedgerException or IOException or UnauthorizedAccessException)
        {
            var failure=e as LedgerException ?? new LedgerException(e is EndOfStreamException?"BAD_FRAME":"IO_ERROR",e is EndOfStreamException?2:6,"Incomplete import framing or input I/O.");
            var index=results.Count; errors[index]=failure;
            while(results.Count<total) results.Add(Rejected(results.Count,null,failure));
        }
        // Only successfully durable history is authority for the next item. Canonical sorting makes
        // grants durable before their dependents, even when transport order is inverted.
        instance.RequireImportCohortCapacity(candidates.Select(x => x.Block.Id).Distinct().Count());
        var durabilityInterrupted=false;
        foreach(var item in candidates.OrderBy(x=>x.Block.Timestamp).ThenBy(x=>x.Block.Id,Comparer<Guid>.Create(Binary.CompareGuid))
            .ThenBy(x=>Binary.Hex(x.Block.Signer),StringComparer.Ordinal).ThenBy(x=>x.Index))
        {
            var block=item.Block;
            if(durabilityInterrupted)
            {
                var stopped=new LedgerException("DURABILITY_UNCERTAIN",6,"An earlier publication needs durability reconciliation; remaining batch items were not written.");
                errors[item.Index]=stopped; results[item.Index]=Rejected(item.Index,block,stopped); continue;
            }
            try
            {
                var d=instance.ImportBuffered(block.Raw,out var duplicate,resident);
                results[item.Index]=new(item.Index,block.LedgerId,block.Id,block.Hash,d.Status,d.Reason,d.Authorization,duplicate,true,false);
                if(duplicate) duplicates++; else committed++;
            }
            catch(Exception exception) when(exception is LedgerException or IOException or UnauthorizedAccessException)
            {
                var e=exception as LedgerException ?? new LedgerException("IO_ERROR",6,"Block publication failed."); errors[item.Index]=e;
                durabilityInterrupted=e.ExitCode==6 || e.Code is "IO_ERROR" or "DURABILITY_UNCERTAIN";
                if(e.Details is ImportInterruption receipt)
                {
                    var d=receipt.Disposition;
                    results[item.Index]=new(item.Index,block.LedgerId,block.Id,block.Hash,d.Status,d.Reason,d.Authorization,!receipt.NewlyPersisted,true,false);
                    if(receipt.NewlyPersisted) committed++; else duplicates++;
                }
                else results[item.Index]=Rejected(item.Index,block,e);
            }
            if(isBatch && files!=null)
            {
                // ImportBuffered has returned and the result/counts are complete. No next
                // candidate is processed while a test observer holds either boundary.
                // A new grant has met the existing durability procedure before its signal.
                try
                {
                    if(results[item.Index].durable && !results[item.Index].duplicate && block.Event?.Kind==0x20)
                        files.Checkpoint("batch-grant-durable:"+item.Index.ToString(CultureInfo.InvariantCulture)+":"+block.Hash);
                    files.Checkpoint("batch-item-completed:"+item.Index.ToString(CultureInfo.InvariantCulture)+":"+block.Hash);
                }
                catch(Exception e) when(e is LedgerException or IOException or UnauthorizedAccessException)
                {
                    // An injected observer failure cannot erase the already durable receipt
                    // or allow subsequent writes to proceed under an uncertain test outcome.
                    errors.TryAdd(item.Index,new LedgerException("DURABILITY_UNCERTAIN",6,"Batch checkpoint observer interrupted after item completion.",new { reason=e is LedgerException le?le.Code:"IO_ERROR" }));
                    durabilityInterrupted=true;
                }
            }
        }
        if(committed+duplicates>0)
        {
            try
            {
                var final=instance.ClassifyImported(results.Where(x=>x.durable)
                    .Select(x=>new MutationBlockKey(x.block_guid!.Value,x.sha512!)));
                for(var i=0;i<results.Count;i++) if(results[i].durable && final.TryGetValue(results[i].sha512!,out var d))
                    results[i]=results[i] with {status=d.Status,reason=d.Reason,authorization=d.Authorization,retryable=false};
            }
            catch(Exception e) when(e is LedgerException or IOException or UnauthorizedAccessException)
            { errors.TryAdd(results.Count,e as LedgerException ?? new LedgerException("IO_ERROR",6,"Final classification failed.")); }
        }
        var rejected=results.Count(x=>!x.durable);
        var counts=new { results,durable_count=committed,duplicate_count=duplicates,rejected_count=rejected,total_count=total };
        if(errors.Count>0)
        {
            var first=errors.First().Value;
            throw new LedgerException(committed+duplicates>0?"PARTIAL_IMPORT":first.Code,committed+duplicates>0?3:first.ExitCode,
                "Import did not complete without errors.",new { counts.results,counts.durable_count,counts.duplicate_count,counts.rejected_count,counts.total_count,
                    reason=first.Details is LedgerHistoryFailure history?history.Reason:first.Code });
        }
        return new { operation="block.import",counts.results,counts.durable_count,counts.duplicate_count,counts.rejected_count,counts.total_count };
    }
    private static object Status(string root,string operation,Guid? replayId)
    {
        InstanceManifest? manifest = null;
        var available = false;
        var authorized = false;
        var historyUnavailable = false;
        var projectorAbsent = false;
        var codes = new List<string>();
        AuthorizationSnapshot? snapshot = null;
        MutationRoutedStatus? serviceStatus = null;
        Errors.Require(ManagedDatabaseName.MatchesEntry(root+".DLDB"), "RECOVERY_REQUIRED", 4, "Conflicting database filename.");
        var newRoot = (!Directory.Exists(root) || !Directory.EnumerateFileSystemEntries(root).Any()) &&
            (!File.Exists(root+".DLDB") || new FileInfo(root+".DLDB").Length == 0);

        try
        {
            if (!newRoot)
            {
                using var instance = LedgerInstance.Open(root);
                manifest = instance.Manifest;
                available = true;
                if (instance.ConfigError != null) codes.Add(instance.ConfigError);
                else
                {
                    serviceStatus = instance.ReadServiceStatus(replayId);
                    if (serviceStatus is not null) authorized = serviceStatus.Authorized;
                    else
                    {
                        snapshot = instance.Snapshot();
                        // A successfully qualified standalone instance and explicit
                        // platform installation absence establish projector absence.
                        // Recovery or inconclusive Windows SCM inquiry stays unavailable.
                        projectorAbsent = (OperatingSystem.IsLinux() && !LinuxMutationEndpoint.ProfileDirectoryPresent()) ||
                            (OperatingSystem.IsWindows() && MutationInstalledClient.ServiceAbsentForStatus());
                        authorized = manifest.Binding != null && snapshot.AuthorizedKeys.Contains(manifest.PublicKey);
                    }
                }
            }
        }
        catch (Exception e) when (e is not EventLogFailure && EventLogBoundary.Failure is null &&
            e is LedgerException or IOException or UnauthorizedAccessException)
        {
            snapshot = null;
            authorized = false;
            if (e is LedgerException {Details:LedgerHistoryFailure history})
            {
                // History verification failure does not invalidate a successfully opened signing key.
                historyUnavailable = true;
                codes.Add(history.Reason);
            }
            else
            {
                available = false;
                codes.Add(e is LedgerException le?le.Code:"IO_ERROR");
            }
            try
            {
                manifest = InstanceManifest.Decode(Paths.ReadBounded(Path.Combine(root,"instance.identity.json"),4096,"IDENTITY_MISMATCH"));
            }
            catch (Exception secondary) when (secondary is LedgerException or IOException or UnauthorizedAccessException) { }
        }

        var state = newRoot?"uninitialized":(!available || historyUnavailable)?"recovery_required":manifest!.Binding==null?"unbound":"bound";
        var sorted = codes.Order(StringComparer.Ordinal).ToArray();
        if (operation == "instance.status")
            return new
            {
                operation,state,instance_guid=manifest?.InstanceId,public_key_hex=manifest?.PublicKey,
                signing_available=available,ledger_id_hex=manifest?.Binding?.LedgerId,
                genesis_sha512=manifest?.Binding?.GenesisHash,recovery_codes=sorted
            };

        var blocks = snapshot?.Blocks;
        var replayRecovery = serviceStatus?.ReplayRecoveryCode ??
            (serviceStatus is null && replayId is not null ? "REPLAY_STATUS_UNKNOWN" : null);
        var projection = serviceStatus?.Projection;
        var checkpoint = projection?.Checkpoint;
        var age = projection?.Age;
        string? ActivePhase(ProjectionReplayEntry entry) =>
            projection?.ActiveReplayId == entry.ReplayId ? projection.ActivePhase : null;
        var observation = serviceStatus?.Correlation ?? Guid.NewGuid();
        var recoveryCodes = sorted.Concat(new[] { replayRecovery, projection?.RecoveryCode }.OfType<string>())
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        object? blockFields = blocks==null && serviceStatus==null && !newRoot?null:new
        {
            retained_count=serviceStatus?.RetainedCount ?? blocks?.Count ?? 0,
            pending_count=serviceStatus?.PendingCount ?? blocks?.Count(x=>x.Status=="pending") ?? 0,
            quarantined_count=serviceStatus?.QuarantinedCount ?? blocks?.Count(x=>x.Status=="quarantined") ?? 0,
            disputed_count=0,opaque_count=0
        };
        var status = new Dictionary<string, object?>
        {
            ["operation"] = operation,
            ["schema_version"] = 2,
            ["target"] = serviceStatus is null ? null : new {
                database_path = serviceStatus.Target.DatabasePath, instance_root = serviceStatus.Target.InstanceRoot,
                instance_guid = serviceStatus.Target.InstanceId, public_key_hex = serviceStatus.Target.Signer,
                ledger_id_hex = serviceStatus.Target.LedgerId, genesis_sha512 = serviceStatus.Target.GenesisHash
            },
            ["correlation_id"] = observation,
            ["instance"] = new {state,instance_guid=manifest?.InstanceId,public_key_hex=manifest?.PublicKey,recovery_codes=sorted},
            ["binding"] = new {ledger_id_hex=manifest?.Binding?.LedgerId,genesis_sha512=manifest?.Binding?.GenesisHash,state=manifest?.Binding==null?"unbound":"bound"},
            ["signing"] = new {available,authorized},
            ["blocks"] = blockFields,
            ["projection"] = new {
                schema_version = 1, state = projection?.State ?? (newRoot || projectorAbsent ? "not_installed" : "unavailable"),
                observation_id = observation,
                observed_at_utc_ms = (serviceStatus?.ObservedUtcMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()).ToString(CultureInfo.InvariantCulture),
                generation = checkpoint?.Generation, last_completed_generation = serviceStatus?.LastCompletedGeneration,
                applied_checkpoint = checkpoint is null ? null : new {
                    id = checkpoint.Id, generation = checkpoint.Generation, history_revision = checkpoint.HistoryRevision,
                    applied_event_count = checkpoint.AppliedEventCount
                },
                applied_count = checkpoint?.AppliedEventCount,
                projection_delay_seconds = serviceStatus?.ProjectionDelaySeconds,
                age_evaluation = age is null ? null : new {
                    evaluated_at_utc_ms = age.EvaluatedUtcMs.ToString(CultureInfo.InvariantCulture),
                    cutoff_utc_ms = age.CutoffUtcMs.ToString(CultureInfo.InvariantCulture),
                    delay_seconds = age.DelaySeconds, history_revision = age.HistoryRevision
                },
                pending = new { by_age = projection?.PendingByAge, authorization = projection?.PendingAuthorization, dependencies = projection?.PendingDependencies },
                read_gate = new { state = projection?.State == "ready" ? "open" : "blocked",
                    reason = projection is null ? (newRoot || projectorAbsent ? "NOT_INSTALLED" : "PROJECTOR_UNAVAILABLE") : projection.ReadGateReason },
                projector = new { availability = projection?.Availability ?? "unknown", reconstruction_required = projection?.ReconstructionRequired },
                replay = serviceStatus?.LatestReplay is { } latest ? ReplayFields(latest, ActivePhase(latest)) : null,
                failure = projection?.State == "failed" ? ReplayFailure(serviceStatus?.LatestReplay) : null,
                recovery_codes = recoveryCodes
            },
            ["peers"] = (!available || historyUnavailable) && !newRoot?null:new {state="not_installed",connected_count=(int?)null}
        };
        if (replayId is { } id)
            status["replay_lookup"] = new {
                replay_id = id,
                result = serviceStatus is null || serviceStatus.ReplayRecoveryCode is not null ? "unknown" :
                    serviceStatus.SelectedReplay is null ? "not_found" : "found",
                replay = serviceStatus?.SelectedReplay is { } selected ? ReplayFields(selected, ActivePhase(selected)) : null
            };
        return status;
    }
}
