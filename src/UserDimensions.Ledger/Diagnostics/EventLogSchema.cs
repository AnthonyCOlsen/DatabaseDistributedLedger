using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace UserDimensions.Ledger;

// The diagnostic vocabulary is closed. Callers cannot send arbitrary message,
// path, exception, SQL or payload fields to the file writer.
internal static partial class EventLogSchema
{
    internal const int MaximumRecord = 16 * 1024;
    internal static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    internal sealed record Error(string? Code = null, int? NativePrimary = null, int? NativeExtended = null);
    internal sealed record Limit(string Scope = "NONE", string? Name = null, Guid? OperationId = null,
        string? Budget = null, string? Observed = null, string? Unit = null);
    internal sealed record Correlation(Guid? DatabaseId = null, Guid? LocationId = null, Guid? ConnectionId = null,
        Guid? StatementId = null, Guid? AttemptId = null, Guid? RequestId = null, Guid? ReplayId = null, Guid? GenerationId = null);
    internal sealed record Observation(string Event, string Severity, long? Timestamp, long? Elapsed,
        long Sequence, Correlation Correlation, JsonElement Details, Guid RecordId = default,
        string EvidenceOrigin = "OBSERVED");
    internal static string Number(long n) => n.ToString(CultureInfo.InvariantCulture);
    private const string CodePattern = @"\A[A-Z][A-Z0-9_]{0,63}\z";
    private static readonly Dictionary<string, string> Fields = new(StringComparer.Ordinal) {
        ["COMPONENT_STARTED"]="reason", ["COMPONENT_READY"]="ready_scope", ["COMPONENT_STOPPED"]="reason",
        ["COMPONENT_FAILED"]="error", ["CONFIG_CHANGE_REQUESTED"]="setting",
        ["CONFIG_CHANGED"]="setting old_value new_value", ["CONFIG_CHANGE_REJECTED"]="setting error",
        ["CONFIG_LOAD_FAILED"]="error", ["COMMIT_STARTED"]="boundary", ["MUTATION_FROZEN"]="required_count",
        ["SUBMISSION_POSSIBLE"]="required_count", ["ROLLBACK_FINISHED"]="native_primary native_extended submission_state",
        ["SERVICE_REQUEST_STATE"]="phase outcome required_count durable_count error next_action",
        ["OPERATION_STARTED"]="operation_id operation budget_ms",
        ["OPERATION_FINISHED"]="operation_id operation result elapsed_ms limit error",
        ["PUBLICATION_DURABLE"]="event_guid ordinal required_count ack_id coverage_first coverage_last origin",
        ["PUBLICATION_ACK_SENT"]="event_guid ordinal required_count ack_id coverage_first coverage_last origin",
        ["PUBLICATION_ACK_RECEIVED"]="event_guid ordinal required_count ack_id coverage_first coverage_last origin",
        ["COMMIT_FINISHED"]="boundary native_primary native_extended service_code cleanup_primary cleanup_extended result terminal_reason limit required_count durable_count acknowledged_count last_ack_id last_ack_coverage_first last_ack_coverage_last last_ack_elapsed_ms publication_state preparation_confirmed acceptance_confirmed possible_submission",
        ["ELIGIBILITY_SCAN_STATE"]="trigger state error",
        ["PROJECTION_ELIGIBILITY_EVALUATED"]="trigger history_revision cutoff_utc_ms delay_seconds eligible_count pending_age pending_authorization pending_dependencies",
        ["PROJECTOR_CONTEXT_CHANGED"]="availability reason",
        ["PROJECTION_CHECKPOINT_COMMITTED"]="checkpoint_id history_revision applied_event_count",
        ["PROJECTION_FAILED"]="error checkpoint_id", ["REPLAY_REQUESTED"]="reason history_revision",
        ["REPLAY_STARTED"]="reason history_revision",
        ["REPLAY_PHASE_CHANGED"]="phase history_revision processed_event_count total_event_count",
        ["REPLAY_COMPLETED"]="checkpoint_id", ["REPLAY_FAILED"]="error phase",
        ["SQL_ADMISSION_DECIDED"]="operation disposition gate_state generation_available native_primary native_extended diagnostic",
        ["READER_INTERRUPTED"]="native_primary native_extended", ["CONNECTION_RETIRED"]="reason",
        ["CONNECTION_CLEANUP"]="action native_primary native_extended error_role",
        ["FILE_MISSING_DETECTED"]="artifact error", ["FILE_CORRUPTION_DETECTED"]="artifact error",
        ["STORAGE_OPERATION_FAILED"]="artifact operation error error_role possible_effect",
        ["REQUEST_REJECTED"]="reason error limit", ["UNEXPECTED_EXCEPTION"]="error possible_effect",
        ["EVENT_LOG_RESUMED"]="recovered_count unresolved_count completeness",
        ["COMMIT_RETURN_OVERRIDDEN"]="supersedes_record_id native_primary native_extended terminal_reason publication_state possible_submission next_action"
    };
    internal const int CurrentVersion = 4;
    internal static bool Known(string name)=>Fields.ContainsKey(name);
    internal static string Severity(string name, JsonElement d) => name switch {
        "COMPONENT_FAILED" or "CONFIG_LOAD_FAILED" or "PROJECTION_FAILED" or "REPLAY_FAILED" or
        "FILE_CORRUPTION_DETECTED" or "STORAGE_OPERATION_FAILED" or "UNEXPECTED_EXCEPTION" => "ERROR",
        "REQUEST_REJECTED" or "READER_INTERRUPTED" or "CONNECTION_RETIRED" or "FILE_MISSING_DETECTED" or
        "CONFIG_CHANGE_REJECTED" or "EVENT_LOG_RESUMED" => "WARN",
        "PUBLICATION_DEQUEUED" => PublicationSeverity(Text(d,"disposition")),
        "RECOVERY_WORK_STATE" when Text(d,"phase")=="STARTED" => "INFO",
        "RECOVERY_WORK_STATE" or "PUBLICATION_REPLY_FINISHED" => PublicationSeverity(Text(d,"result")),
        "COMMIT_FINISHED" when d.GetProperty("result").GetString() == "FAILURE" => "WARN",
        _ => "INFO"
    };

    internal static JsonElement Capture(string name, object details, Correlation c)
    {
        var d = JsonSerializer.SerializeToElement(details, Json);
        if (IsPublicationDetail(name))
        {
            ValidatePublication(d,name,c,false,null);
            return d;
        }
        if (!Fields.TryGetValue(name, out var fields)) throw new InvalidDataException();
        Exact(d, fields);
        foreach (var p in d.EnumerateObject()) ValidateValue(name, p.Name, p.Value);
        foreach (var id in new[] { c.DatabaseId,c.LocationId,c.ConnectionId,c.StatementId,c.AttemptId,c.RequestId,c.ReplayId,c.GenerationId })
            if (id == Guid.Empty) throw new InvalidDataException();
        if (name is "MUTATION_FROZEN" or "SUBMISSION_POSSIBLE" && c.RequestId is null) throw new InvalidDataException();
        if (name == "CONNECTION_RETIRED" && c.ConnectionId is null) throw new InvalidDataException();
        if (name == "REPLAY_COMPLETED" && (c.ReplayId is null || c.GenerationId is null)) throw new InvalidDataException();
        if (name == "SQL_ADMISSION_DECIDED")
        {
            string disposition = Text(d, "disposition");
            if (disposition == "ADMIT" && (c.GenerationId is null || Text(d,"gate_state") != "OPEN" ||
                d.GetProperty("generation_available").ValueKind != JsonValueKind.True)) throw new InvalidDataException();
            if (disposition == "REFUSE_REPLAY" && (d.GetProperty("native_primary").GetInt32()!=5 ||
                Text(d,"diagnostic")!="REPLAY_IN_PROGRESS" || d.GetProperty("generation_available").ValueKind!=JsonValueKind.False))
                throw new InvalidDataException();
        }
        if (name == "COMPONENT_READY" && Text(d,"ready_scope")=="DATABASE" &&
            (c.DatabaseId is null || c.LocationId is null || c.GenerationId is null)) throw new InvalidDataException();
        RequireSemantics(name,d,c);
        return d;
    }
    private static long? N(JsonElement d,string field)=>d.GetProperty(field).ValueKind==JsonValueKind.Null?null:
        long.Parse(d.GetProperty(field).GetString()!,CultureInfo.InvariantCulture);
    private static long? Position(JsonElement d,string field)
    {
        var value=d.GetProperty(field);
        return value.ValueKind==JsonValueKind.Null ? null : value.GetInt64();
    }
    private static void Required(JsonElement d,params string[] fields)
    {if(fields.Any(f=>d.GetProperty(f).ValueKind==JsonValueKind.Null))throw new InvalidDataException();}
    private static void RequireSemantics(string name,JsonElement d,Correlation c)
    {
        if(name=="MUTATION_FROZEN")Required(d,"required_count");
        if(name is "COMMIT_STARTED" or "COMMIT_FINISHED" && (c.ConnectionId is null||c.AttemptId is null))
            throw new InvalidDataException();
        if(name.StartsWith("PUBLICATION_",StringComparison.Ordinal))
        {
            if(c.RequestId is null)throw new InvalidDataException();
            Required(d,"required_count");
            long total=N(d,"required_count")!.Value;
            if(total<1)throw new InvalidDataException();
            if(name=="PUBLICATION_DURABLE")
            {
                Required(d,"event_guid","ordinal");
                if(Position(d,"ordinal")<1||Position(d,"ordinal")>total||
                   d.GetProperty("ack_id").ValueKind!=JsonValueKind.Null||Position(d,"coverage_first") is not null||
                   Position(d,"coverage_last") is not null)throw new InvalidDataException();
            }
            else
            {
                Required(d,"ack_id","coverage_first","coverage_last");
                var first=Position(d,"coverage_first");var last=Position(d,"coverage_last");
                if(first<1||last<first||last>total)throw new InvalidDataException();
                bool single=first==last;
                if(single){Required(d,"event_guid","ordinal");if(Position(d,"ordinal")!=first)throw new InvalidDataException();}
                else if(d.GetProperty("event_guid").ValueKind!=JsonValueKind.Null||Position(d,"ordinal") is not null)
                    throw new InvalidDataException();
            }
        }
        if(name=="PROJECTION_CHECKPOINT_COMMITTED")Required(d,"checkpoint_id","history_revision","applied_event_count");
        if(name=="REPLAY_COMPLETED")Required(d,"checkpoint_id");
        if(name=="OPERATION_STARTED")Required(d,"operation_id");
        if(name=="OPERATION_FINISHED")Required(d,"operation_id","elapsed_ms");
        if(name is "READER_INTERRUPTED" or "ROLLBACK_FINISHED" or "COMMIT_FINISHED")
            Required(d,"native_primary","native_extended");
        if(name=="CONNECTION_CLEANUP")
        {
            bool result=Text(d,"action") is "CLOSE_RETURNED" or "CLOSE_V2_RETURNED" or "FINALIZE_FAILED";
            if(result)Required(d,"native_primary","native_extended");
            else if(d.GetProperty("native_primary").ValueKind!=JsonValueKind.Null ||
                    d.GetProperty("native_extended").ValueKind!=JsonValueKind.Null)throw new InvalidDataException();
        }
        if(name=="COMMIT_FINISHED")
        {
            int code=d.GetProperty("native_extended").GetInt32();
            if((Text(d,"result")=="SUCCESS")!=(code is 0 or 101))throw new InvalidDataException();
            var total=N(d,"required_count");var durable=N(d,"durable_count");var acknowledged=N(d,"acknowledged_count");
            if(total is not null && (durable>total||acknowledged>total) || durable is not null && acknowledged>durable)
                throw new InvalidDataException();
            bool ack=d.GetProperty("last_ack_id").ValueKind!=JsonValueKind.Null;
            if(ack!=(N(d,"last_ack_elapsed_ms") is not null))throw new InvalidDataException();
            var first=Position(d,"last_ack_coverage_first");var last=Position(d,"last_ack_coverage_last");
            if((first is null)!=(last is null)||first<1||last<first||(total is not null&&last>total)||!ack&&first is not null)
                throw new InvalidDataException();
            if(Text(d,"terminal_reason")=="OVERALL_COMMIT_LIMIT"&&Text(d.GetProperty("limit"),"scope")!="OVERALL_COMMIT")
                throw new InvalidDataException();
        }
        if(name=="EVENT_LOG_RESUMED")
        {
            var recovered=N(d,"recovered_count");var unresolved=N(d,"unresolved_count");
            if(Text(d,"completeness")=="COMPLETE" && (recovered is null || unresolved!=0))
                throw new InvalidDataException();
        }
        if(name=="COMMIT_RETURN_OVERRIDDEN")
        {
            Required(d,"native_primary","native_extended");
            if(c.AttemptId is null || Text(d,"terminal_reason")!="EVENT_LOG_FAILURE")
                throw new InvalidDataException();
        }
    }
    private static string Text(JsonElement d, string n) => d.GetProperty(n).GetString() ?? "";
    private static void Exact(JsonElement d, string fields)
    {
        if (d.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
        var expected = fields.Split(' ').ToHashSet(StringComparer.Ordinal);
        foreach (var p in d.EnumerateObject()) if (!expected.Remove(p.Name)) throw new InvalidDataException();
        if (expected.Count != 0) throw new InvalidDataException();
    }
    private static void Choice(JsonElement v, string choices, bool nullable=false)
    {
        if (nullable && v.ValueKind == JsonValueKind.Null) return;
        if (v.ValueKind != JsonValueKind.String || !choices.Split(' ').Contains(v.GetString(),StringComparer.Ordinal))
            throw new InvalidDataException();
    }
    private static void Decimal(JsonElement v, bool signed=false, bool nullable=true)
    {
        if (nullable && v.ValueKind==JsonValueKind.Null) return;
        if (v.ValueKind!=JsonValueKind.String || !long.TryParse(v.GetString(),NumberStyles.AllowLeadingSign,
            CultureInfo.InvariantCulture,out var n) || (!signed && n<0) || Number(n)!=v.GetString()) throw new InvalidDataException();
    }
    private static void Uuid(JsonElement v, bool nullable=true)
    {
        if (nullable && v.ValueKind==JsonValueKind.Null) return;
        if (v.ValueKind!=JsonValueKind.String || !Guid.TryParseExact(v.GetString(),"D",out var id) ||
            id==Guid.Empty || id.ToString("D")!=v.GetString()) throw new InvalidDataException();
    }
    private static void Code(JsonElement v)
    {
        if (v.ValueKind==JsonValueKind.Null) return;
        if (v.ValueKind!=JsonValueKind.String || !Regex.IsMatch(v.GetString()!,CodePattern,RegexOptions.CultureInvariant))
            throw new InvalidDataException();
    }
    private static void Native(JsonElement v)
    {
        if (v.ValueKind==JsonValueKind.Null) return;
        if (v.ValueKind!=JsonValueKind.Number || !v.TryGetInt32(out var n) || n<0) throw new InvalidDataException();
    }
    private static void ValidateValue(string e,string n,JsonElement v)
    {
        switch(n)
        {
            case "error":
                Exact(v,"code native_primary native_extended"); Code(v.GetProperty("code"));
                Native(v.GetProperty("native_primary")); Native(v.GetProperty("native_extended")); return;
            case "limit":
                Exact(v,"scope name operation_id budget observed unit");
                Choice(v.GetProperty("scope"),"NONE OPERATION RESOURCE CANCELLATION AUTHORITY RECOVERY OVERALL_COMMIT UNKNOWN");
                Uuid(v.GetProperty("operation_id")); Decimal(v.GetProperty("budget")); Decimal(v.GetProperty("observed"));
                Choice(v.GetProperty("unit"),"MILLISECONDS BYTES COUNT",true);
                if(v.GetProperty("name").ValueKind!=JsonValueKind.Null) Setting(v.GetProperty("name"),false);
                if(Text(v,"scope")=="NONE" && v.EnumerateObject().Any(p=>p.Name!="scope" && p.Value.ValueKind!=JsonValueKind.Null))
                    throw new InvalidDataException();
                return;
            case "native_primary": case "native_extended": case "cleanup_primary": case "cleanup_extended": Native(v); return;
            case "service_code": case "diagnostic": Code(v); return;
            case "supersedes_record_id": case "operation_id": case "event_guid": case "ack_id": case "last_ack_id": case "checkpoint_id": Uuid(v); return;
            case "ordinal": case "coverage_first": case "coverage_last":
            case "last_ack_coverage_first": case "last_ack_coverage_last":
                if (v.ValueKind != JsonValueKind.Null &&
                    (v.ValueKind != JsonValueKind.Number || !v.TryGetInt64(out var position) || position < 1))
                    throw new InvalidDataException();
                return;
            case "required_count": case "durable_count": case "acknowledged_count":
            case "last_ack_elapsed_ms": case "budget_ms": case "elapsed_ms": case "eligible_count":
            case "pending_age": case "pending_authorization": case "pending_dependencies": case "applied_event_count":
            case "processed_event_count": case "total_event_count": case "first_omitted_sequence":
            case "last_omitted_sequence": case "omitted_count": case "recovered_count": case "unresolved_count": case "old_value": case "new_value": Decimal(v); return;
            case "cutoff_utc_ms": Decimal(v,true); return;
            case "delay_seconds":
                if(v.ValueKind!=JsonValueKind.Null && (v.ValueKind!=JsonValueKind.Number || !v.TryGetInt32(out var delay) || delay<0 || delay>2592000))
                    throw new InvalidDataException(); return;
            case "generation_available": case "preparation_confirmed": case "acceptance_confirmed":
            case "possible_submission": case "possible_effect":
                if(v.ValueKind is not (JsonValueKind.Null or JsonValueKind.True or JsonValueKind.False)) throw new InvalidDataException(); return;
            case "history_revision":
                if(v.ValueKind==JsonValueKind.Null) return;
                if(v.ValueKind!=JsonValueKind.String || v.GetString()!.Length is <1 or >128 ||
                    v.GetString()!.Any(ch=>ch<33 || ch>126)) throw new InvalidDataException(); return;
            case "setting": Setting(v,true); return;
            case "boundary": Choice(v,"EXPLICIT_COMMIT IMPLICIT_COMPLETION OUTERMOST_RELEASE"); return;
            case "submission_state": Choice(v,"NOT_SUBMITTED POSSIBLE_SUBMISSION PREPARED ACCEPTED UNKNOWN"); return;
            case "publication_state": Choice(v,"NOT_SUBMITTED POSSIBLE_SUBMISSION PREPARED ACCEPTED_PENDING PARTIAL COMPLETE UNKNOWN"); return;
            case "result": Choice(v,e=="OPERATION_FINISHED"?"SUCCESS FAILURE CANCELED":"SUCCESS FAILURE"); return;
            case "terminal_reason": Choice(v,"COMPLETED NATIVE_FAILURE OPERATION_LIMIT RESOURCE_LIMIT CALLER_CANCELED AUTHORITY_FAILURE RECOVERY_REQUIRED STORAGE_FAILURE PUBLICATION_UNCERTAIN OVERALL_COMMIT_LIMIT EVENT_LOG_FAILURE UNKNOWN"); return;
            case "outcome": Choice(v,"PENDING BLOCKED COMPLETE PARTIAL UNCERTAIN REJECTED TERMINAL_ZERO"); return;
            case "next_action": Choice(v,"NONE LOOKUP RESUME_SAME LOCAL_SETTLE WAIT_REPAIR REOPEN_REPREPARE FIX_ARGUMENT"); return;
            case "phase": Choice(v,e=="SERVICE_REQUEST_STATE"?
                "AUTHENTICATED_RECEIVED QUEUED EXECUTION_STARTED PREPARATION_CONFIRMED ACCEPTANCE_CONFIRMED BLOCKED EXECUTION_FINISHED RESPONSE_ATTEMPTED RECONCILED":
                e=="REPLAY_FAILED"?"AWAITING_CONTEXT RECONCILING DRAINING REBUILDING VALIDATING ACTIVATING":
                "AWAITING_CONTEXT RECONCILING DRAINING REBUILDING VALIDATING ACTIVATING COMPLETE FAILED"); return;
            case "operation": Choice(v,e=="SQL_ADMISSION_DECIDED"?"OPEN PREPARE FIRST_STEP REPREPARE":
                e=="STORAGE_OPERATION_FAILED"?"READ CREATE WRITE FLUSH RENAME DELETE LOCK":"VALIDATE AUTHORIZE PERSIST ACK_TRANSPORT PUBLICATION_CALL"); return;
            case "origin": Choice(v,"NEW_PUBLICATION RETAINED_RECONCILIATION"); return;
            case "trigger": Choice(v,"STARTUP RECONNECT HISTORY_CHANGED CONFIG_CHANGED PERIODIC"); return;
            case "state": Choice(v,"STARTED COMPLETED BLOCKED"); return;
            case "availability": Choice(v,"AVAILABLE APPLICATION_OFFLINE CONNECTION_UNAVAILABLE OWNERSHIP_UNRESOLVED"); return;
            case "reason": Choice(v,e switch {
                "COMPONENT_STARTED"=>"PROCESS_START MODULE_INITIALIZED", "COMPONENT_STOPPED"=>"CLEAN_SHUTDOWN",
                "PROJECTOR_CONTEXT_CHANGED"=>"STARTUP AUTHENTICATED_CONNECT DISCONNECT OWNERSHIP_CHANGE SHUTDOWN",
                "CONNECTION_RETIRED"=>"REPLAY_INVALIDATION",
                "REQUEST_REJECTED"=>"INVALID_ARGUMENT AUTHENTICATION AUTHORITY BINDING STATE RESOURCE TIMEOUT UNSUPPORTED",
                _=>"MANUAL MISSING_DATABASE HISTORY_CHANGE RECOVERY"}); return;
            case "ready_scope": Choice(v,"HOST DATABASE"); return;
            case "disposition": Choice(v,"ADMIT DEFER_RECONSTRUCTION REFUSE_REPLAY REFUSE_RETIRED REFUSE_OTHER"); return;
            case "gate_state": Choice(v,"OPEN BLOCKED UNKNOWN"); return;
            case "action": Choice(v,"CLOSE_REQUESTED CLOSE_RETURNED CLOSE_V2_REQUESTED CLOSE_V2_RETURNED DESTROYED FINALIZE_FAILED"); return;
            case "error_role": Choice(v,e=="CONNECTION_CLEANUP"?"NONE CLEANUP":"ORIGINAL CLEANUP"); return;
            case "artifact": Choice(v,"DATABASE WAL SHM ROLLBACK_JOURNAL BLOCK_HISTORY IDENTITY CONFIG INTENT CHECKPOINT OTHER_REQUIRED_STATE"); return;
            case "completeness": Choice(v,"COMPLETE UNKNOWN"); return;
            default: throw new InvalidDataException();
        }
    }
    private static void Setting(JsonElement v,bool other)
    {
        Choice(v,other?"projection_delay_seconds max_raw_block_bytes max_decompressed_event_bytes max_inflight_import_bytes per_block_timeout_seconds OTHER_REDACTED":"projection_delay_seconds max_raw_block_bytes max_decompressed_event_bytes max_inflight_import_bytes per_block_timeout_seconds");
    }

    internal static void ValidateEncoded(JsonElement v) => ValidateEncoded(v,v.GetProperty("schema_version").GetInt32());

    internal static void ValidateEncoded(JsonElement v, int expectedVersion)
    {
        Exact(v,"schema_version record_id evidence_origin event component build_id statement_id severity timestamp_utc_ms writer_id sequence elapsed_ms sink database_id location_id connection_id attempt_id request_id replay_id generation_id details");
        if (v.GetProperty("schema_version").GetInt32()!=expectedVersion ||
            !ReadableEvent(expectedVersion,Text(v,"event"))) throw new InvalidDataException();
        Uuid(v.GetProperty("record_id"),false);Uuid(v.GetProperty("writer_id"),false);
        Choice(v.GetProperty("evidence_origin"),"OBSERVED RECOVERED");
        Choice(v.GetProperty("component"),"LEDGER_SERVICE SQLITE_FORK");
        Choice(v.GetProperty("sink"),Text(v,"component")=="LEDGER_SERVICE" ? "SERVICE" : "DATABASE");
        Decimal(v.GetProperty("sequence"),nullable:false);
        if(N(v,"sequence")<1)throw new InvalidDataException();
        bool recovered=Text(v,"evidence_origin")=="RECOVERED";
        Decimal(v.GetProperty("timestamp_utc_ms"),signed:true,nullable:recovered);
        Decimal(v.GetProperty("elapsed_ms"),nullable:recovered);
        string? build=v.GetProperty("build_id").GetString();
        if(build is not null && !Regex.IsMatch(build,"^[A-Za-z0-9._+\\-]{1,128}\\z",RegexOptions.CultureInvariant))
            throw new InvalidDataException();
        Guid? Id(string field)
        {
            Uuid(v.GetProperty(field));
            return v.GetProperty(field).ValueKind==JsonValueKind.Null?null:Guid.ParseExact(Text(v,field),"D");
        }
        var c=new Correlation(Id("database_id"),Id("location_id"),Id("connection_id"),
            Id("statement_id"),Id("attempt_id"),Id("request_id"),Id("replay_id"),Id("generation_id"));
        string name=Text(v,"event");
        if (!Known(name))
        {
            if (Text(v,"component")!="LEDGER_SERVICE" ||
                Text(v,"severity")!=ValidatePublication(v.GetProperty("details"),name,c,recovered,v.GetProperty("record_id").GetGuid()))
                throw new InvalidDataException();
            return;
        }
        var details=Capture(name,v.GetProperty("details"),c);
        if(Text(v,"severity")!=Severity(name,details))throw new InvalidDataException();
    }

    internal static byte[] Encode(Observation o,string component,string? build,Guid writer,string sink,int version=2)
    {
        if(!ReadableEvent(version,o.Event))throw new InvalidDataException();
        Choice(JsonSerializer.SerializeToElement(component),"LEDGER_SERVICE SQLITE_FORK");
        if (sink != (component == "LEDGER_SERVICE" ? "SERVICE" : "DATABASE")) throw new InvalidDataException();
        if(build is not null && !Regex.IsMatch(build,"^[A-Za-z0-9._+\\-]{1,128}$",RegexOptions.CultureInvariant))
            throw new InvalidDataException();
        if(o.EvidenceOrigin is not ("OBSERVED" or "RECOVERED"))throw new InvalidDataException();
        if(writer==Guid.Empty||o.Sequence<1||o.Elapsed<0 ||
            o.EvidenceOrigin=="OBSERVED"&&(o.Timestamp is null||o.Elapsed is null))
            throw new InvalidDataException();
        var c=o.Correlation;
        var bytes=JsonSerializer.SerializeToUtf8Bytes(new {
            schema_version=version,record_id=o.RecordId==Guid.Empty?throw new InvalidDataException():o.RecordId,
            evidence_origin=o.EvidenceOrigin,@event=o.Event,component,build_id=build,statement_id=c.StatementId,severity=o.Severity,
            timestamp_utc_ms=o.Timestamp is {} ts?Number(ts):null,writer_id=writer,sequence=Number(o.Sequence),
            elapsed_ms=o.Elapsed is {} elapsed?Number(elapsed):null,sink,
            database_id=c.DatabaseId,location_id=c.LocationId,connection_id=c.ConnectionId,attempt_id=c.AttemptId,
            request_id=c.RequestId,replay_id=c.ReplayId,generation_id=c.GenerationId,details=o.Details
        });
        if(bytes.Length+1>MaximumRecord) throw new InvalidDataException();
        var line=new byte[bytes.Length+1];bytes.CopyTo(line,0);line[^1]=10;return line;
    }
}
