using System.Text.Json;

namespace UserDimensions.Ledger;

internal static partial class EventLogSchema
{
    // Keep the v2 catalogue closed, including for retained obligations.
    internal static bool ReadableEvent(int version, string name) => version switch
    {
        2 => Known(name),
        3 or 4 => Known(name) || IsPublicationDetail(name),
        _ => false
    };

    // Detached records only. Never use this result to admit custody or infer a peer outcome.
    internal enum ReadStatus { ShapeOnly, Unsupported, Malformed }
    internal sealed record LineRead(ReadStatus Status, byte[] Original, int? Version);

    internal static LineRead ReadDetachedLine(ReadOnlySpan<byte> line)
    {
        byte[] original = line.ToArray();
        int? version = null;
        try
        {
            if (original.Length is < 2 or > MaximumRecord || original[^1] != 10 ||
                original.AsSpan(0,original.Length-1).IndexOfAny((byte)10,(byte)13) >= 0)
                throw new InvalidDataException();
            using var doc = JsonDocument.Parse(original, new JsonDocumentOptions { AllowDuplicateProperties=false });
            var record = doc.RootElement;
            if (!record.GetProperty("schema_version").TryGetInt32(out int n)) throw new InvalidDataException();
            version = n;
            if (n is not (2 or 3 or 4)) return new(ReadStatus.Unsupported, original, n);
            ValidateEncoded(record,n);
            return new(ReadStatus.ShapeOnly, original, n);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or KeyNotFoundException or FormatException or ArgumentException or OverflowException)
        {
            return new(ReadStatus.Malformed, original, version);
        }
    }

    // A valid receipt describes the writer at one revision. It cannot qualify
    // a later operation, close a gap or establish persistence on its own.
    internal readonly record struct HealthFields(Guid Writer,long Revision,long RetentionRevision,
        long Readable,long Captured);

    internal static LineRead ReadDetachedHealth(ReadOnlySpan<byte> bytes) => ReadDetachedHealth(bytes,out _);

    internal static LineRead ReadDetachedHealth(ReadOnlySpan<byte> bytes,out HealthFields fields)
    {
        fields=default;
        var original = bytes.ToArray();
        int? version = null;
        try
        {
            if (original.Length is 0 or > 8192) throw new InvalidDataException();
            using var doc = JsonDocument.Parse(original, new JsonDocumentOptions { AllowDuplicateProperties=false });
            var h = doc.RootElement;
            version = h.GetProperty("schema_version").GetInt32();
            if (version is not (1 or 2)) return new(ReadStatus.Unsupported, original, version);
            Exact(h, "schema_version writer_id state revision captured_through readable_through pending_count oldest_retained_sequence retention_revision error_code");
            Uuid(h.GetProperty("writer_id"),false);
            Choice(h.GetProperty("state"),version == 1
                ? "HEALTHY RECOVERING UNAVAILABLE CLOSED DURABLE_FALLBACK"
                : "HEALTHY RECOVERING UNAVAILABLE CLOSED");
            Choice(h.GetProperty("error_code"),"EVENT_LOG_PERSISTENCE_FAILED",true);
            foreach (var field in new[]{"revision","captured_through","readable_through","retention_revision"})
                Decimal(h.GetProperty(field),nullable:false);
            Decimal(h.GetProperty("pending_count"));
            Decimal(h.GetProperty("oldest_retained_sequence"));
            long Number(string field)=>long.Parse(Text(h,field),System.Globalization.CultureInfo.InvariantCulture);
            long readable=Number("readable_through"), captured=Number("captured_through");
            if (Text(h,"revision")=="0" || Text(h,"oldest_retained_sequence")=="0" ||
                readable>captured ||
                Text(h,"state")=="CLOSED" && Text(h,"pending_count")!="0" ||
                Text(h,"state")=="UNAVAILABLE" && Text(h,"error_code")!="EVENT_LOG_PERSISTENCE_FAILED" ||
                (Text(h,"state") is "HEALTHY" or "CLOSED") && Text(h,"error_code")!="")
                throw new InvalidDataException();
            fields=new(h.GetProperty("writer_id").GetGuid(),Number("revision"),Number("retention_revision"),readable,captured);
            return new(ReadStatus.ShapeOnly,original,version);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or KeyNotFoundException or FormatException or ArgumentException or OverflowException)
        {
            return new(ReadStatus.Malformed,original,version);
        }
    }

    // PR60 section 6.2. Shape checks cannot establish cross-record references or timing.
    private static bool IsPublicationDetail(string name) =>
        name is "PUBLICATION_DEQUEUED" or "RECOVERY_WORK_STATE" or "PUBLICATION_REPLY_FINISHED";

    private static string ValidatePublication(JsonElement d, string name, Correlation c, bool recovered, Guid? recordId)
    {
        if (c.DatabaseId is null || c.LocationId is null || c.AttemptId is null || c.ConnectionId is not null)
            throw new InvalidDataException();
        void Link(string field)
        {
            Uuid(d.GetProperty(field),false);
            if (recordId is {} id && d.GetProperty(field).GetGuid()==id) throw new InvalidDataException();
        }
        void TerminalError()
        {
            var e=d.GetProperty("error");
            ValidateValue(name,"error",e);
        }
        string outcome;
        if (name=="RECOVERY_WORK_STATE")
        {
            Exact(d,"phase owner_id work started_record_id operation_id result error");
            Uuid(d.GetProperty("owner_id"));
            Choice(d.GetProperty("work"),"HISTORY_RECONCILIATION RETAINED_IMPORT REGISTRATION REQUEST_ADVANCE REQUEST_COMPACTION");
            if (Text(d,"work") is ("REQUEST_ADVANCE" or "REQUEST_COMPACTION") && c.RequestId is null)
                throw new InvalidDataException();
            Choice(d.GetProperty("phase"),"STARTED FINISHED");
            TerminalError();
            if (Text(d,"phase")=="STARTED")
            {
                if (d.GetProperty("error").EnumerateObject().Any(p=>p.Value.ValueKind!=JsonValueKind.Null) ||
                    new[]{"started_record_id","operation_id","result"}.Any(f=>d.GetProperty(f).ValueKind!=JsonValueKind.Null))
                    throw new InvalidDataException();
                outcome="STARTED";
            }
            else
            {
                Link("started_record_id");
                Uuid(d.GetProperty("operation_id"));
                Choice(d.GetProperty("result"),"RETURNED BLOCKED FAILED CANCELED UNKNOWN");
                outcome=Text(d,"result");
            }
        }
        else
        {
            if (c.RequestId is null) throw new InvalidDataException();
            Uuid(d.GetProperty("service_exchange_id"),false);
            Uuid(d.GetProperty("client_operation_id"));
            Choice(d.GetProperty("call"),"PREPARE PREPARE_PUBLICATION RESUME LOOKUP");
            if (name=="PUBLICATION_DEQUEUED")
            {
                Exact(d,"service_exchange_id client_operation_id call owner_id queued_record_id disposition queue_ms");
                Link("queued_record_id");
                Uuid(d.GetProperty("owner_id"));
                Decimal(d.GetProperty("queue_ms"),nullable:recovered);
                Choice(d.GetProperty("disposition"),"DISPATCH REFUSE");
                outcome=Text(d,"disposition");
            }
            else
            {
                Exact(d,"service_exchange_id client_operation_id call response_record_id operation_id ack_id result error");
                Link("response_record_id");
                Uuid(d.GetProperty("operation_id"));
                Uuid(d.GetProperty("ack_id"));
                TerminalError();
                Choice(d.GetProperty("result"),"WRITTEN FAILED CANCELED UNKNOWN");
                outcome=Text(d,"result");
            }
        }
        return PublicationSeverity(outcome);
    }

    private static string PublicationSeverity(string outcome) => outcome switch {
            "STARTED" or "DISPATCH" or "WRITTEN" or "RETURNED"=>"INFO",
            "FAILED"=>"ERROR", _=>"WARN"
        };
}
