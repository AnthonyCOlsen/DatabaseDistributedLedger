using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using S=UserDimensions.Ledger.EventLogSchema;
using State=UserDimensions.Ledger.EventLogSchema.ReadStatus;

using UserDimensions.Ledger;

internal static class EventLogReaderTests
{
    internal static void Run()
    {
        var err=new {code=(string?)null,native_primary=(int?)null,native_extended=(int?)null};
        string Id(int i)=>new Guid(i,0,0,new byte[8]).ToString();
        string Line(string name,object details,string severity="INFO",int version=3)=>
            JsonSerializer.Serialize(new {schema_version=version,record_id=Id(1),evidence_origin="OBSERVED",
            @event=name,component="LEDGER_SERVICE",build_id=(string?)null,statement_id=(string?)null,severity,
            timestamp_utc_ms="1",writer_id=Id(2),sequence="1",elapsed_ms="0",sink="SERVICE",database_id=Id(3),
            location_id=Id(4),connection_id=(string?)null,attempt_id=Id(5),request_id=Id(6),replay_id=(string?)null,
            generation_id=(string?)null,details})+"\n";
        int count=0;
        void Probe(string label,string text,State expected)
        {
            var bytes=Encoding.UTF8.GetBytes(text);
            var result=S.ReadDetachedLine(bytes);
            bytes[0]=0;
            if(result.Status!=expected || !result.Original.SequenceEqual(Encoding.UTF8.GetBytes(text)))
                throw new Exception(label+" got "+result.Status);
            Console.WriteLine($"{++count} {label} {result.Status} original-exact");
        }
        var old=Line("COMPONENT_STARTED",new {reason="PROCESS_START"},version:2).Replace("START\"","ST\\u0041RT\"");
        var q=Line("PUBLICATION_DEQUEUED",new {service_exchange_id=Id(7),client_operation_id=(string?)null,call="RESUME",
            owner_id=Id(8),queued_record_id=Id(9),disposition="DISPATCH",queue_ms="0"});
        var start=Line("RECOVERY_WORK_STATE",new {phase="STARTED",owner_id=Id(8),work="REQUEST_ADVANCE",
            started_record_id=(string?)null,operation_id=(string?)null,result=(string?)null,error=err});
        var end=Line("RECOVERY_WORK_STATE",new {phase="FINISHED",owner_id=Id(8),work="REQUEST_ADVANCE",
            started_record_id=Id(10),operation_id=(string?)null,result="UNKNOWN",error=err},"WARN");
        var reply=Line("PUBLICATION_REPLY_FINISHED",new {service_exchange_id=Id(7),client_operation_id=(string?)null,
            call="RESUME",response_record_id=Id(11),operation_id=(string?)null,ack_id=(string?)null,result="WRITTEN",error=err});
        string Version(string line,int n)=>line.Replace("schema_version\":3","schema_version\":"+n);
        foreach (int version in new[] { 2, 3, 4 })
        {
            string Failure(string code) => Line("COMPONENT_FAILED",
                new { error = new { code, native_primary=(int?)null, native_extended=(int?)null } },
                "ERROR", version);
            Probe($"v{version}-plain-code",Failure("UNEXPECTED_EXCEPTION"),State.ShapeOnly);
            Probe($"v{version}-trailing-LF",Failure("UNEXPECTED_EXCEPTION\n"),State.Malformed);
        }
        Probe("escaped-v2",old,State.ShapeOnly);
        Probe("v3-common",old.Replace("version\":2","version\":3"),State.ShapeOnly);
        foreach(var l in new[]{q,start,end,reply}) {
            var name=JsonNode.Parse(l)!["event"]!.ToString();
            Probe(name,l,State.ShapeOnly);
            Probe(name+"-v4",Version(l,4),State.ShapeOnly);
            Probe(name+"-as-v2",Version(l,2),State.Malformed);
            if(S.ReadableEvent(2,name)) throw new Exception("v3 name accepted under v2");
            using var doc=JsonDocument.Parse(l);
            try { S.ValidateEncoded(doc.RootElement,2); throw new Exception("v3 admitted to v2 custody"); }
            catch(InvalidDataException) {}
        }
        Probe("v2-again",old,State.ShapeOnly);
        Probe("future",Version(q,5),State.Unsupported);
        Probe("missing-attempt",q.Replace("\"attempt_id\":\""+Id(5)+"\",",""),State.Malformed);
        Probe("bad-link",reply.Replace(Id(11),"bad"),State.Malformed);
        Probe("negative",q.Replace("queue_ms\":\"0","queue_ms\":\"-1"),State.Malformed);
        Probe("unknown-duration",q.Replace("\"queue_ms\":\"0\"","\"queue_ms\":null"),State.Malformed);
        Probe("recovered",q.Replace("OBSERVED","RECOVERED").Replace("\"queue_ms\":\"0\"","\"queue_ms\":null"),State.ShapeOnly);
        Probe("unknown-member",reply.Replace("\"error\":","\"extra\":0,\"error\":"),State.Malformed);
        Probe("duplicate",q.Replace("\"call\":","\"c\\u0061ll\":\"LOOKUP\",\"call\":"),State.Malformed);
        Probe("fractional-version",q.Replace("version\":3","version\":3.0"),State.Malformed);
        Probe("wrong-result",start.Replace("result\":null","result\":\"RETURNED\""),State.Malformed);
        Probe("wrong-severity",end.Replace("WARN","INFO"),State.Malformed);
        Probe("missing-lf",q.TrimEnd(),State.Malformed);
        Probe("fork",q.Replace("LEDGER_SERVICE","SQLITE_FORK").Replace("\"SERVICE\"","\"DATABASE\""),State.Malformed);

        foreach (int version in new[]{1,2,3})
        {
            var h=JsonSerializer.SerializeToUtf8Bytes(new {schema_version=version,writer_id=Id(2),
                state="HEALTHY",revision="1",captured_through="0",readable_through="0",
                pending_count="0",oldest_retained_sequence=(string?)null,retention_revision="0",error_code=(string?)null});
            var result=S.ReadDetachedHealth(h);
            Require(result.Original.SequenceEqual(h) && result.Version==version &&
                result.Status==(version==3 ? State.Unsupported : State.ShapeOnly));
            if(version==3)continue;
            var malformed=JsonNode.Parse(h)!;
            malformed["readable_through"]="1";
            Require(S.ReadDetachedHealth(JsonSerializer.SerializeToUtf8Bytes(malformed)).Status==State.Malformed);
            malformed["readable_through"]="0";
            malformed["extra"]=1;
            Require(S.ReadDetachedHealth(JsonSerializer.SerializeToUtf8Bytes(malformed)).Status==State.Malformed);
        }
        Console.WriteLine("PASS v1/v2 health, unsupported preserved, inconsistent watermarks and extra fields refused");
        PriorHealth(3);
        PriorHealth(4);
        Restart(false);
        Restart(true);
        RecoverStaged(3);
        RecoverStaged(4);
        RestartWriter();
        Console.WriteLine("PASS reader, custody restart, interrupted assignment and version binding");
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("reader control failed");
    }

    internal static string Fresh()
    {
        string parent=Path.Combine(Environment.CurrentDirectory,"reader-test-"+Guid.NewGuid().ToString("N"));
        // Only this new synthetic root is owned by the test. Use the same
        // private creation path as service setup on inherited Windows volumes.
        if(OperatingSystem.IsWindows())MutationServiceStorage.CreatePrivateRoot(parent,new DurableFiles());
        else new DurableFiles().Directory(parent);
        string root=Path.Combine(parent,"eventlog");
        using var sink=new EventLogDirectory(root,Guid.NewGuid());
        sink.EnsureRoot();
        return root;
    }

    private static byte[] Legacy(EventLogCustody.Ticket assigned)
    {
        var c=assigned.Correlation;
        var detail=S.Capture(assigned.Event,new {reason="PROCESS_START"},c);
        byte[] raw=S.Encode(new(assigned.Event,"INFO",1,0,assigned.Sequence,c,detail,assigned.Record),
            "LEDGER_SERVICE",null,assigned.Writer,"SERVICE");
        return Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(raw).Replace("PROCESS_START","PROCESS_ST\\u0041RT"));
    }

    private static void PriorHealth(int version)
    {
        var root=Fresh();
        var writer=Guid.NewGuid();
        using var custody=new EventLogCustody(root,writer,eventVersion:version);
        var path=Path.Combine(root,"health",writer.ToString("D")+".json");
        custody.PublishHealth(root,"HEALTHY");
        var original=File.ReadAllBytes(path);
        var valid=JsonNode.Parse(original)!.AsObject();
        Require(valid["revision"]!.GetValue<string>()=="1");

        void Refuse(byte[] changed)
        {
            File.WriteAllBytes(path,changed);
            try { custody.PublishHealth(root,"HEALTHY"); }
            catch (EventLogFailure e) when (e.Token=="EVENT_LOG_UNAVAILABLE")
            {
                Require(File.ReadAllBytes(path).SequenceEqual(changed));
                return;
            }
            throw new Exception("Conflicting health receipt overwritten");
        }
        void Conflict(string field,JsonNode value)
        {
            var changed=valid.DeepClone();
            changed[field]=value;
            var bytes=JsonSerializer.SerializeToUtf8Bytes(changed);
            Require(S.ReadDetachedHealth(bytes).Status==State.ShapeOnly);
            Refuse(bytes);
        }
        Refuse("{"u8.ToArray());
        Conflict("writer_id",Guid.NewGuid().ToString("D"));
        Conflict("schema_version",version==4 ? 1 : 2);
        Conflict("revision","2");
        Conflict("revision","3");
        Conflict("retention_revision","1");
        Conflict("captured_through","1");
        var ahead=valid.DeepClone();
        ahead["captured_through"]="1";
        ahead["readable_through"]="1";
        Refuse(JsonSerializer.SerializeToUtf8Bytes(ahead));

        File.WriteAllBytes(path,original);
        custody.PublishHealth(root,"HEALTHY");
        valid["revision"]="2";
        Require(JsonNode.DeepEquals(valid,JsonNode.Parse(File.ReadAllBytes(path))));
        Console.WriteLine($"PASS prior health v{version} fresh read, refusal without overwrite, revision recovery");
    }


    private static void Restart(bool interrupt)
    {
        string root=Fresh();
        Guid writer=Guid.NewGuid();
        EventLogCustody.Ticket prepared;
        byte[] expected=[];
        bool armed=false,hit=false;
        var files=new DurableFiles(point=>{
            if (armed && point=="before-write:state.v3.json") { hit=true; throw new IOException("synthetic cut"); }
        });
        using(var store=new EventLogCustody(root,writer,durable:files))
        {
            prepared=store.Reserve("COMPONENT_STARTED",new());
            armed=interrupt;
            try { store.Capture(prepared,t=>expected=Legacy(t)); }
            catch(IOException) when(hit) {}
            Require(hit==interrupt && expected.Length!=0);
        }
        using var previous=new EventLogCustody(root,writer,recover:true);
        var pending=previous.Pending().Single();
        Require(pending.RecordVersion==2 && pending.Record==prepared.Record && pending.Writer==writer &&
            pending.Correlation==prepared.Correlation && pending.Sequence==(interrupt?0:1));
        var ticket=previous.ReconcileCapturedPayload(pending);
        Require(ticket.Sequence==1 && previous.Read(ticket).SequenceEqual(expected));
        var decoded=S.ReadDetachedLine(expected);
        Require(decoded.Version==2 && decoded.Status==State.ShapeOnly && decoded.Original.SequenceEqual(expected));
        bool refused=false;
        try { previous.Read(ticket with { RecordVersion=3 }); }
        catch(EventLogFailure) { refused=true; }
        Require(refused && previous.Read(ticket).SequenceEqual(expected));
        string segment;
        using (var output=new EventLogDirectory(root,writer))
        {
            output.EnsureRoot();
            output.BindCustody(root);
            output.Append(previous.Read(ticket),DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            segment=output.CurrentSegment!;
            previous.MarkReadable(ticket,segment);
            previous.PublishHealth(root,"HEALTHY");
            previous.RetireReadable();
        }
        Require(previous.Pending().Count==0 && File.ReadAllBytes(segment).SequenceEqual(expected));
    }

    private static void RestartWriter()
    {
        string root=Fresh();
        Guid old=Guid.NewGuid();
        byte[] expected=[];
        using(var previous=new EventLogCustody(root,old))
        {
            var ticket=previous.Reserve("COMPONENT_STARTED",new());
            previous.Capture(ticket,t=>expected=Legacy(t));
        }
        using(var current=new EventLogWriter("LEDGER_SERVICE","pr60",_=>{}))
            current.Emit("COMPONENT_STARTED",new {reason="PROCESS_START"},new(),root,"SERVICE");
        var segments=Directory.GetFiles(root,"*.jsonl").Select(File.ReadAllBytes).ToArray();
        Require(expected.Length>0 && segments.Count(bytes=>bytes.SequenceEqual(expected))==1);
        var lines=segments.SelectMany(bytes=>Encoding.UTF8.GetString(bytes).Split('\n',
            StringSplitOptions.RemoveEmptyEntries)).Select(line=>S.ReadDetachedLine(Encoding.UTF8.GetBytes(line+"\n"))).ToArray();
        Require(lines.All(l=>l.Status==State.ShapeOnly) && lines.Count(l=>l.Version==2)==1 &&
            lines.Any(l=>l.Version==S.CurrentVersion));
        using var closed=new EventLogCustody(root,old,recover:true);
        Require(closed.Pending().Count==0);
        Console.WriteLine("PASS writer auto-recovery, byte-identical escaped v2 alongside current schema");
    }

    private static void RecoverStaged(int version)
    {
        // Seed a synthetic crash cut in test storage only. No production v3 reservation or emission.
        string root=Fresh();
        Guid writer=Guid.NewGuid();
        EventLogCustody.Ticket original;
        using(var store=new EventLogCustody(root,writer))
            original=store.Reserve("COMPONENT_STARTED",new());
        string dir=Path.Combine(root,"custody.v3",writer.ToString("D"));
        string index=Path.Combine(dir,"state.v3.json");
        var state=JsonNode.Parse(File.ReadAllBytes(index))!;
        var entry=state["Prepared"]![original.Record.ToString("D")]!;
        entry["RecordVersion"]=version;
        if(version==4)state["Version"]=4;
        var files=new DurableFiles();
        files.Publish(index,JsonSerializer.SerializeToUtf8Bytes(state),replace:true);
        byte[] line=Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Legacy(original with { Sequence=1 }))
            .Replace("\"schema_version\":2","\"schema_version\":"+version));
        using(var prepared=new EventLogCustody(root,writer,recover:true))
        {
            var t=prepared.Pending().Single();
            Require(t.RecordVersion==version && !prepared.IsCaptured(t));
            bool rejected=false;
            try { prepared.Capture(t,Legacy); } catch(InvalidDataException) { rejected=true; }
            Require(rejected && !prepared.IsCaptured(t));
        }
        files.Publish(Path.Combine(dir,original.Record.ToString("D")+".record"),line);
        using(var recovery=new EventLogCustody(root,writer,recover:true))
        {
            var t=recovery.ReconcileCapturedPayload(recovery.Pending().Single());
            Require(t.RecordVersion==version && t.Sequence==1 && recovery.Read(t).SequenceEqual(line));
        }
        using var again=new EventLogCustody(root,writer,recover:true);
        var recovered=again.Pending().Single();
        Require(recovered.RecordVersion==version && recovered.Record==original.Record && again.Read(recovered).SequenceEqual(line));
    }
}
