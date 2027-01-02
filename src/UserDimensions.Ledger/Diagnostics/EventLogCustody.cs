#if UDDL_WAL_TARGET_READER
using SinkStorage = UserDimensions.Ledger.WalReaderLog;
#else
using SinkStorage = UserDimensions.Ledger.MutationPrivateStorage;
#endif
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

// A logging outbox is not Ledger authority. Prepared entries record obligations,
// never completed effects. Only a captured immutable observation can be drained.
internal sealed class EventLogCustody : IDisposable
{
    internal const int MaximumPending = 16384;
    internal const long MaximumBytes = 256L * 1024 * 1024;
    private readonly string root;
    private readonly Guid writer;
    private readonly DurableFiles durable;
    private readonly FileStream ownership;
    private readonly string directory;
    private State state;
    private bool poisoned;
    internal sealed class State
    {
        public int Version { get; set; } = 3;
        public Guid Writer { get; set; }
        public long Revision { get; set; }
        public long Allocated { get; set; }
        public long Captured { get; set; }
        public long Readable { get; set; }
        public long RetentionRevision { get; set; }
        public long? OldestRetained { get; set; }
        public string? HealthRoot { get; set; }
        public string Health { get; set; } = "RECOVERING";
        public Dictionary<string,long> Retained { get; set; } = new();
        public HashSet<string> Deleting { get; set; } = new();
        public Dictionary<long, Entry> Pending { get; set; } = new();
        public Dictionary<Guid,Entry> Prepared { get; set; } = new();
    }
    internal sealed class Entry
    {
        // Legacy entries omit this member. Absence always means v2, even after a writer upgrade.
        [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public int? RecordVersion { get; set; }
        public Guid Record { get; set; }
        public string Event { get; set; } = "";
        public EventLogSchema.Correlation Correlation { get; set; } = new();
        [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public JsonElement? Recovery {get; set;}
        [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public string? Destination { get; set; }
        public string? Digest { get; set; }
        public int Length { get; set; }
        public bool Readable { get; set; }
    }
    internal sealed record Ticket(Guid Writer, long Sequence, Guid Record, string Event,
        EventLogSchema.Correlation Correlation, int WaitedMilliseconds = 0, ServiceRecoveryProof? Recovery = null,
        int RecordVersion = 2);
    internal string Root => root;
    internal Guid Writer => writer;
    internal long Allocated => state.Allocated;
    internal bool SkipForkRecovery { get; }

    // Only an older, never-bound fork startup. A missing route by itself is
    // not evidence that an outstanding operation belongs to another context.
    internal bool UnboundForkStartup()
    {
        // The bridge can reject an OPEN before the fork records its admission
        // decision. Match both IDs in this writer's captured, unbound startup.
        HashSet<EventLogSchema.Correlation>? admissions = null;
        bool MatchesAdmission(EventLogSchema.Correlation correlation)
        {
            admissions ??= state.Pending.Values.Where(p => p.Event == "SQL_ADMISSION_DECIDED")
                .Select(p => p.Correlation).ToHashSet();
            return admissions.Contains(correlation);
        }
        bool Local(Entry e) =>
            e.Destination is null && e.Recovery is null && !e.Readable &&
            (e.Event == "COMPONENT_STARTED" && e.Correlation == new EventLogSchema.Correlation() ||
             (e.Event is "SQL_ADMISSION_DECIDED" or "CONNECTION_CLEANUP" ||
              e.Event == "REQUEST_REJECTED" && MatchesAdmission(e.Correlation)) &&
             e.Correlation is { DatabaseId: null, LocationId: null, StatementId: null,
                 RequestId: null, ReplayId: null, GenerationId: null, ConnectionId: not null, AttemptId: not null });
        return state.Version == 4 && state.Health == "RECOVERING" && state.HealthRoot is null && state.Revision == 0 &&
            state.Captured == 0 && state.Readable == 0 && state.RetentionRevision == 0 &&
            state.Retained.Count == 0 && state.Deleting.Count == 0 &&
            state.Pending.TryGetValue(1, out var start) && start.Event == "COMPONENT_STARTED" &&
            state.Pending.Values.All(e => e.Digest is not null && Local(e)) &&
            state.Prepared.Values.All(e => e.Event == "CONNECTION_CLEANUP" && Local(e));
    }

    internal bool OsAccepted => state.Version == 4;

    // Ownership is exclusive for the incarnation or its dead-writer recovery.
    // The caller establishes and validates the protected capture root first.
    internal EventLogCustody(string root, Guid writer, bool recover = false, DurableFiles? durable = null, int eventVersion = 2, string? forkScanRoot = null)
    {
        this.root = root; this.writer = writer; this.durable = durable ?? new();
        MutationPrivateStorage.ValidatePrivateRoot(root);
        var parent = Path.Combine(root, "custody.v3");
        this.durable.Directory(parent);
        MutationPrivateStorage.ValidatePrivateRoot(parent);
        directory = Path.Combine(parent, writer.ToString("D"));
        if (!recover) this.durable.PublishEmptyDirectory(directory,
            Path.Combine(parent, ".new-" + Guid.NewGuid().ToString("N")));
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        string owner = Path.Combine(directory, "owner.lock");
        if (!recover) this.durable.Publish(owner, Array.Empty<byte>());
        MutationPrivateStorage.ValidatePrivateFile(owner);
        ownership = new(owner, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if(!recover)this.durable.Publish(Path.Combine(directory,"state.lock"),Array.Empty<byte>());
            if (recover && forkScanRoot is not null)
            {
                // Inspect private metadata under owner.lock before touching a former sink.
                // Never skip debt, pruning, or a route belonging to this destination.
                state = ReadState(StatePath, writer, accountingOnly: true);
                SkipForkRecovery = state.Pending.Count == 0 && state.Prepared.Count == 0 &&
                    state.Deleting.Count == 0 && state.Allocated == state.Captured &&
                    state.Captured == state.Readable &&
                    // A drained V4 writer can still report historical uncertainty. Leave its
                    // health untouched and require positive route evidence before skipping.
                    (state.Health is "HEALTHY" or "CLOSED" ||
                     (state.Version == 4 && state.Health is ("RECOVERING" or "UNAVAILABLE") &&
                      state.HealthRoot is not null && state.Retained.Count != 0)) &&
                    !Paths.Comparer.Equals(state.HealthRoot, forkScanRoot) &&
                    !state.Retained.Keys.Any(p => Paths.Comparer.Equals(Path.GetDirectoryName(p), forkScanRoot));
                if (!SkipForkRecovery) state = Load();
            }
            else if (recover) state = Load();
            else
            {
                state = new() { Writer = writer, Version = eventVersion==4 ? 4 : 3 };
                Save(replace: false);
            }
        }
        catch { ownership.Dispose(); throw; }
    }
    private string StatePath => Path.Combine(directory, "state.v3.json");
    private string Payload(Guid record) => Path.Combine(directory, record.ToString("D") + ".record");
    private State Load()=>ReadState(StatePath,writer);
    private static State ReadState(string StatePath,Guid writer,bool accountingOnly=false)
    {
        MutationPrivateStorage.ValidatePrivateFile(StatePath);
        using var doc = StrictJson.Parse(Paths.ReadBounded(StatePath, 8 * 1024 * 1024), 8 * 1024 * 1024);
        StrictJson.Fields(doc.RootElement, "Version", "Writer", "Revision", "Allocated", "Captured",
            "Readable", "RetentionRevision", "OldestRetained", "HealthRoot", "Health", "Retained", "Deleting", "Pending", "Prepared");
        var result = JsonSerializer.Deserialize<State>(doc.RootElement) ?? throw new InvalidDataException();
        if (result.Version is not (3 or 4) || result.Version == 4 && result.Health == "DURABLE_FALLBACK" || result.Writer != writer || result.Allocated < 0 ||
            result.Readable < 0 || result.Captured < result.Readable || result.Allocated < result.Captured ||
            result.Revision < 0 || result.RetentionRevision < 0 || result.Pending is null || result.Prepared is null ||
            result.Retained is null || result.Deleting is null || result.Pending.Count+result.Prepared.Count > MaximumPending ||
            result.Allocated-result.Readable>MaximumPending || result.Retained.Count>16384 ||
            result.Health is not ("HEALTHY" or "DURABLE_FALLBACK" or "RECOVERING" or "UNAVAILABLE" or "CLOSED"))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        foreach(var property in doc.RootElement.GetProperty("Pending").EnumerateObject()
            .Concat(doc.RootElement.GetProperty("Prepared").EnumerateObject()))
        {
            var fields = new List<string> { "Record", "Event", "Correlation", "Digest", "Length", "Readable" };
            if (property.Value.TryGetProperty("RecordVersion", out var version))
            {
                if (version.ValueKind!=JsonValueKind.Number || !version.TryGetInt32(out int schema) ||
                    schema is not (2 or 3 or 4)) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                fields.Add("RecordVersion");
            }
            if (property.Value.TryGetProperty("Destination", out var destination))
            {
                _ = StrictJson.Hex(destination.GetString() ?? "", 32);
                fields.Add("Destination");
            }
            if (property.Value.TryGetProperty("Recovery",out var descriptor))
            {
                fields.Add("Recovery");
                var entry=property.Value.Deserialize<Entry>() ?? throw new InvalidDataException();
                ServiceRecoveryProof.Decode(descriptor).Validate(entry.Event,entry.Correlation);
            }
            if ((result.Version==4) != (version.ValueKind==JsonValueKind.Number && version.GetInt32()==4))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            StrictJson.Fields(property.Value, fields.ToArray());
            StrictJson.Fields(property.Value.GetProperty("Correlation"),"DatabaseId","LocationId","ConnectionId",
                "StatementId","AttemptId","RequestId","ReplayId","GenerationId");
        }
        // A private pre-authentication inventory can parse recorded path names,
        // but must not stat a public sink. Paths.Absolute performs filesystem I/O.
        // Loading a writer for use, recovery or pruning always validates the sink.
        void ValidateRoute(string path, bool segment)
        {
            if (accountingOnly)
            {
                if (!Path.IsPathFullyQualified(path) || path.Length >= 32000 ||
                    Path.GetFullPath(path) != path || Path.GetFileName(path).Length == 0)
                    throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                return;
            }
            _ = Paths.Absolute(path);
#if UDDL_WAL_TARGET_READER
            SinkStorage.ValidateRetainedRoot(segment ? Path.GetDirectoryName(path)! : path);
#else
            SinkStorage.ValidatePrivateRoot(segment ? Path.GetDirectoryName(path)! : path);
#endif
        }
        if(result.HealthRoot is {} healthRoot)
            ValidateRoute(healthRoot, false);
        if(result.Retained.Any(p=>p.Value<1||p.Value>result.Allocated) ||
            result.Deleting.Any(p=>!result.Retained.ContainsKey(p)) ||
            result.OldestRetained!=(result.Retained.Count==0?null:result.Retained.Values.Min()))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        foreach(string segment in result.Retained.Keys)
        {
            ValidateRoute(segment, true);
            if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(segment),
                @"^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{3}\.jsonl$"))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        for(long n=result.Readable;n<result.Allocated;)
            if(!result.Pending.ContainsKey(++n))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var ids = new HashSet<Guid>();
        foreach (var (sequence, entry) in result.Pending)
        {
            if (entry is null || entry.Correlation is null || !EventLogSchema.ReadableEvent(entry.RecordVersion ?? 2,entry.Event) ||
                sequence < 1 || sequence <= result.Readable && !entry.Readable || sequence > result.Allocated || entry.Record == Guid.Empty ||
                !ids.Add(entry.Record) || entry.Length < 0 || entry.Length > EventLogSchema.MaximumRecord ||
                (entry.Digest is null) != (entry.Length == 0) || entry.Readable && entry.Digest is null)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if (entry.Digest is not null) _ = StrictJson.Hex(entry.Digest, 32);
            var c=entry.Correlation;
            if(new[]{c.DatabaseId,c.LocationId,c.ConnectionId,c.StatementId,c.AttemptId,c.RequestId,c.ReplayId,c.GenerationId}
                .Any(id=>id==Guid.Empty))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if(sequence<=result.Captured && entry.Digest is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        foreach(var (record,entry) in result.Prepared)
        {
            if(entry is null || record==Guid.Empty || record!=entry.Record || !ids.Add(record) ||
                !EventLogSchema.ReadableEvent(entry.RecordVersion ?? 2,entry.Event) || entry.Correlation is null ||
                entry.Digest is not null || entry.Length!=0 || entry.Readable)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            var c=entry.Correlation;
            if(new[]{c.DatabaseId,c.LocationId,c.ConnectionId,c.StatementId,c.AttemptId,c.RequestId,c.ReplayId,c.GenerationId}
                .Any(id=>id==Guid.Empty))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        return result;
    }
    private FileStream StateLock()
    {
        string path=Path.Combine(directory,"state.lock");
        MutationPrivateStorage.ValidatePrivateFile(path);
        return new(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
    }
    private void Save(bool replace = true, bool durableReservation = false)
    {
        if(poisoned)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        try
        {
            byte[] data=JsonSerializer.SerializeToUtf8Bytes(state);
            if (replace && OsAccepted && !durableReservation) EventLogFile.Publish(StatePath,data,true);
            else durable.Publish(StatePath,data,replace);
        }
        catch { poisoned=true;throw; }
    }
    internal readonly record struct CapacityWait(long Deadline, CancellationToken Cancellation)
    {
        internal bool Expired => Cancellation.IsCancellationRequested || Stopwatch.GetTimestamp() >= Deadline;
    }

    private FileStream BudgetLock(CapacityWait? wait)
    {
        string path=Path.Combine(root,"custody.v3","capacity.lock");
        if(!Paths.ExistsOrRefuse(path))
        {
            try { durable.Publish(path,Array.Empty<byte>()); }
            catch(LedgerException e)when(e.Code=="OUTPUT_EXISTS") { }
        }
        // Only the exclusive open can be retried. Creation, validation and
        // all protected work stay outside the contention handler.
        while (true)
        {
            MutationPrivateStorage.ValidatePrivateFile(path);
            if (!OperatingSystem.IsLinux() || wait is not { } budget)
                return new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

            if (budget.Expired) throw new TimeoutException();
            FileStream held;
            try { held = new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException error) when (error.HResult == 11) // Linux EAGAIN
            {
                long remaining = budget.Deadline - Stopwatch.GetTimestamp();
                if (remaining <= 0 || budget.Cancellation.IsCancellationRequested) throw;
                int delay = (int)Math.Min(5, remaining * 1000 / Stopwatch.Frequency);
                if (delay == 0) Thread.Yield();
                else if (budget.Cancellation.WaitHandle.WaitOne(delay)) throw;
                continue;
            }
            if (!budget.Expired) return held;
            held.Dispose();
            throw new TimeoutException();
        }
    }
    private void CheckBudget(bool forkInventory=false)
    {
        long bytes=0,slots=0;
        foreach(string path in System.IO.Directory.GetDirectories(Path.Combine(root,"custody.v3")))
        {
            MutationPrivateStorage.ValidatePrivateRoot(path);
            string index=Path.Combine(path,"state.v3.json");
            var value=ReadState(index,Guid.ParseExact(Path.GetFileName(path),"D"),accountingOnly: forkInventory);
            slots=checked(slots+(value.Pending.Count+value.Prepared.Count));
            // Include retained/orphan payloads and conservative reserved capacity.
            long physical=0;
            foreach(var file in System.IO.Directory.GetFiles(path,"*.record"))
            {
                MutationPrivateStorage.ValidatePrivateFile(file);
                physical=checked(physical+new FileInfo(file).Length);
            }
            bytes=checked(bytes+Math.Max(physical,(long)(value.Pending.Count+value.Prepared.Count)*EventLogSchema.MaximumRecord));
        }
        if(slots>=MaximumPending || bytes>MaximumBytes-EventLogSchema.MaximumRecord)
            throw new EventLogFailure("EVENT_LOG_CAPACITY");
    }
    internal Ticket Reserve(string name, EventLogSchema.Correlation correlation, ServiceRecoveryProof? recovery=null, string? destination=null,int recordVersion=2,bool durableReservation=false,
        CapacityWait? wait=null)
        => ReserveCore(name,correlation,recovery,destination,recordVersion,durableReservation,false,wait);

#if UDDL_WAL_TARGET_READER
    // Only the fork's private outbox before a target is known. No destination
    // is accepted here. Bound work and all recovery use the full validator.
    internal Ticket ReserveUnboundFork(string name, EventLogSchema.Correlation correlation,
        ServiceRecoveryProof? recovery, bool durableReservation, CapacityWait? wait=null)
        => ReserveCore(name,correlation,recovery,null,EventLogSchema.CurrentVersion,durableReservation,true,wait);
#endif

    private Ticket ReserveCore(string name, EventLogSchema.Correlation correlation, ServiceRecoveryProof? recovery,
        string? destination, int recordVersion, bool durableReservation, bool unboundFork, CapacityWait? wait)
    {
        using var budget=BudgetLock(wait);
        CheckBudget(unboundFork || destination is not null);
        using var held=StateLock();state=Load();
        return ReserveHeld(name,correlation,recovery,destination,recordVersion,durableReservation,true);
    }

    // An immediate V4 record is never handed to a product effect owner as
    // a pre-effect reservation. Hold capacity through capture and publish
    // its precise identity in a single state update. Explicit Prepare and
    // earlier version obligations retain their separate durable boundary.
    internal Ticket CaptureImmediate(string name,EventLogSchema.Correlation correlation,
        string? destination,Func<Ticket,byte[]> encode, CapacityWait? wait=null)
    {
        using var budget=BudgetLock(wait);
        CheckBudget(destination is not null);
        using var held=StateLock();state=Load();
        if(!OsAccepted)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var ticket=ReserveHeld(name,correlation,null,destination,4,false,false);
        return CaptureHeld(ticket,encode);
    }
    private Ticket ReserveHeld(string name,EventLogSchema.Correlation correlation,
        ServiceRecoveryProof? recovery,string? destination,int recordVersion,bool durableReservation,bool save)
    {
        int count=state.Pending.Count+state.Prepared.Count;
        if ((recordVersion==4)!=(state.Version==4) || !EventLogSchema.ReadableEvent(recordVersion,name) || count>=MaximumPending ||
            state.Allocated>long.MaxValue-state.Prepared.Count-1)
            throw new EventLogFailure("EVENT_LOG_CAPACITY");
        var record = Guid.NewGuid();
        recovery?.Validate(name,correlation);
        state.Prepared.Add(record, new() { RecordVersion = recordVersion==2 ? null : recordVersion, Record = record, Event = name, Correlation = correlation, Destination = destination, Recovery=recovery is null ? null : JsonSerializer.SerializeToElement(recovery,recovery.GetType()) });
        if(save)Save(durableReservation:durableReservation || recovery is not null); // Reserve before an effect, never assign a sequence here.
        return new(writer, 0, record, name, correlation, Recovery:recovery, RecordVersion:recordVersion);
    }
    private Entry Require(Ticket ticket)
    {
        Entry? entry=null;
        if(ticket.Sequence==0)state.Prepared.TryGetValue(ticket.Record,out entry);
        else state.Pending.TryGetValue(ticket.Sequence,out entry);
        if (ticket.Writer != writer || entry is null ||
            (entry.RecordVersion ?? 2) != ticket.RecordVersion ||
            entry.Record != ticket.Record || entry.Event != ticket.Event || entry.Correlation != ticket.Correlation)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        return entry;
    }
    internal void ResolveUnobserved(Ticket ticket)
    {
        if(poisoned || ticket.Sequence!=0 || ticket.Event is not ("COMMIT_RETURN_OVERRIDDEN" or "PUBLICATION_ACK_SENT" or "PUBLICATION_DURABLE" or "CONNECTION_CLEANUP" or "PUBLICATION_DEQUEUED"))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        RemoveUnobserved(ticket);
    }
#if UDDL_WAL_TARGET_READER
    internal void ResolveAbandonedWal(Ticket ticket, PilotCheckpoint owner)
    {
        if (poisoned || !owner.Abandoned || ticket != owner.Ticket || ticket.Sequence != 0 ||
            ticket.Event != "PROJECTION_CHECKPOINT_COMMITTED")
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        RemoveUnobserved(ticket);
    }
#endif
    private void RemoveUnobserved(Ticket ticket)
    {
        using var held=StateLock();state=Load();
        _=Require(ticket);
        if(Paths.ExistsOrRefuse(Payload(ticket.Record)))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        // A live owner or an independently witnessed unsigned disposition has
        // established nonoccurrence. Absence alone never supplies that proof.
        state.Prepared.Remove(ticket.Record);Save();
    }
    internal Ticket BindRequest(Ticket ticket,Guid request)
    {
        if(poisoned || request==Guid.Empty || ticket.Sequence!=0 ||
            ticket.Event is not ("COMMIT_FINISHED" or "COMMIT_RETURN_OVERRIDDEN"))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        using var held=StateLock();state=Load();
        var entry=Require(ticket);
        if(ticket.Correlation.RequestId is {} known)
        {
            if(known!=request)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            return ticket;
        }
        // The native attempt predates freezing its request. Fill that one
        // previously unknown binding before acceptance-capable traffic; never
        // retarget any known correlation or a captured observation.
        var bound=ticket with {Correlation=ticket.Correlation with {RequestId=request}};
        entry.Correlation=bound.Correlation;Save(durableReservation:true);
        return bound;
    }
    internal Ticket Capture(Ticket ticket,Func<Ticket,byte[]> encode)
    {
        if(poisoned)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        using var held=StateLock();state=Load();
        return CaptureHeld(ticket,encode);
    }
    private Ticket CaptureHeld(Ticket ticket,Func<Ticket,byte[]> encode)
    {
        if(poisoned)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE",true);
        var entry = Require(ticket);
        Ticket assigned=ticket.Sequence==0?ticket with {Sequence=checked(state.Allocated+1)}:ticket;
        byte[] line=encode(assigned);
        Validate(line, assigned);
        string hash = Convert.ToHexStringLower(SHA256.HashData(line));
        if (entry.Digest is not null)
        {
            if (entry.Digest != hash || !Read(ticket).AsSpan().SequenceEqual(line))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            return ticket;
        }
        string path = Payload(ticket.Record);
        try
        {
            if (OsAccepted)
            {
                if (Paths.ExistsOrRefuse(path))
                {
                    MutationPrivateStorage.ValidatePrivateFile(path);
                    if (!Paths.ReadBounded(path,EventLogSchema.MaximumRecord).AsSpan().SequenceEqual(line))
                        throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
                }
                else EventLogFile.Publish(path,line,false);
            }
            else if (Paths.ExistsOrRefuse(path))durable.ConfirmNamespace(path,line);
            else durable.Publish(path,line);
        }
        catch
        {
            // A payload may already carry the next sequence. No other fresh
            // capture may reuse it while its namespace outcome is uncertain.
            poisoned=true;throw;
        }
        // Legacy capture is durable. V4 staging preserves exact bytes when
        // available but cannot advance either public watermark.
        if(ticket.Sequence==0)
        {
            if(!state.Prepared.Remove(ticket.Record) || !state.Pending.TryAdd(assigned.Sequence,entry))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            state.Allocated=assigned.Sequence;
        }
        entry.Digest = hash; entry.Length = line.Length;
        while (!OsAccepted && state.Pending.TryGetValue(state.Captured + 1, out var next) && next.Digest is not null)
            state.Captured++;
        Save();
        return assigned;
    }
    internal Ticket Capture(Ticket ticket,byte[] line)=>Capture(ticket,_=>line);
    private static void Validate(byte[] line, Ticket ticket)
    {
        if (line.Length is < 2 or > EventLogSchema.MaximumRecord || line[^1] != 10 ||
            line.AsSpan(0,line.Length-1).IndexOfAny((byte)10,(byte)13)>=0)
            throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED");
        using var doc = StrictJson.Parse(line, EventLogSchema.MaximumRecord);
        var v = doc.RootElement;
        EventLogSchema.ValidateEncoded(v,ticket.RecordVersion);
        if (StrictJson.Uuid(StrictJson.Text(v, "record_id")) != ticket.Record ||
            StrictJson.Uuid(StrictJson.Text(v, "writer_id")) != ticket.Writer ||
            StrictJson.Text(v, "sequence") != EventLogSchema.Number(ticket.Sequence) ||
            StrictJson.Text(v, "event") != ticket.Event)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var c=ticket.Correlation;
        var expected=new Dictionary<string,Guid?> {
            ["database_id"]=c.DatabaseId,["location_id"]=c.LocationId,["connection_id"]=c.ConnectionId,
            ["statement_id"]=c.StatementId,["attempt_id"]=c.AttemptId,["request_id"]=c.RequestId,
            ["replay_id"]=c.ReplayId,["generation_id"]=c.GenerationId
        };
        foreach(var (name,id) in expected)
        {
            var field=v.GetProperty(name);
            Guid? actual=field.ValueKind==JsonValueKind.Null?null:field.GetGuid();
            if(actual!=id)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
    }
    internal byte[] Read(Ticket ticket)
    {
        var entry = Require(ticket);
        string path = Payload(ticket.Record);
        MutationPrivateStorage.ValidatePrivateFile(path);
        var line = Paths.ReadBounded(path, EventLogSchema.MaximumRecord);
        Validate(line, ticket);
        if (entry.Digest is not null && (line.Length != entry.Length ||
            Convert.ToHexStringLower(SHA256.HashData(line)) != entry.Digest))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        return line;
    }
    internal IReadOnlyList<Ticket> Pending() => state.Pending.Select(p =>
        new Ticket(writer, p.Key, p.Value.Record, p.Value.Event, p.Value.Correlation,
            RecordVersion:p.Value.RecordVersion ?? 2))
        .Concat(state.Prepared.Select(p=>new Ticket(writer,0,p.Key,p.Value.Event,p.Value.Correlation,Recovery:p.Value.Recovery is {} proof ? ServiceRecoveryProof.Decode(proof) : null,
            RecordVersion:p.Value.RecordVersion ?? 2))).ToArray();
    internal string? Destination(Ticket ticket) => Require(ticket).Destination;

    internal void BindDestination(Ticket ticket, string destination)
    {
        _ = StrictJson.Hex(destination, 32);
        using var held = StateLock();
        state = Load();
        var entry = Require(ticket);
        if (entry.Destination is not null && entry.Destination != destination)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        if (entry.Destination is null) { entry.Destination = destination; Save(); }
    }

    internal bool IsCaptured(Ticket ticket) => Require(ticket).Digest is not null;
    internal bool IsReadable(Ticket ticket) => Require(ticket).Readable;
    internal void ReloadForRecovery()
    {
        // Retain owner.lock. A failed replace may have selected either complete
        // index; strict parsing and subsequent payload reconciliation decide it.
        using var held=StateLock();
        state=Load();poisoned=false;
    }
    internal Ticket ReconcileCapturedPayload(Ticket ticket)
    {
        var entry = Require(ticket);
        if (entry.Digest is null && Paths.ExistsOrRefuse(Payload(ticket.Record)))
        {
            MutationPrivateStorage.ValidatePrivateFile(Payload(ticket.Record));
            var line=Paths.ReadBounded(Payload(ticket.Record),EventLogSchema.MaximumRecord);
            using var doc=StrictJson.Parse(line,EventLogSchema.MaximumRecord);
            long assigned=long.Parse(StrictJson.Text(doc.RootElement,"sequence"),
                System.Globalization.CultureInfo.InvariantCulture);
            if(ticket.Sequence==0 && assigned!=checked(state.Allocated+1))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            var original=ticket with {Sequence=assigned};Validate(line,original);
            return Capture(ticket,line);
        }
        return ticket;
    }
    internal void MarkReadable(Ticket ticket,string? segment)
    {
        using var held=StateLock();state=Load();
        MarkReadableHeld(ticket,segment);
        Save();
    }
    private void MarkReadableHeld(Ticket ticket,string? segment)
    {
        if(segment is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        {
            if(state.Retained.Count>=16384&&!state.Retained.ContainsKey(segment))throw new EventLogFailure("EVENT_LOG_CAPACITY");
            state.Retained[segment]=state.Retained.TryGetValue(segment,out var prior)?Math.Min(prior,ticket.Sequence):ticket.Sequence;
        }
        var entry = Require(ticket);
        if (entry.Digest is null) throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        entry.Readable = true;
        state.OldestRetained = state.OldestRetained is { } old ? Math.Min(old, ticket.Sequence) : ticket.Sequence;
        while (state.Pending.TryGetValue(state.Readable + 1, out var next) && next.Readable)
            state.Readable++;
        if (OsAccepted) state.Captured=state.Readable;
    }
    internal void RequireCleanStop(Ticket? stop)
    {
        using var held = StateLock();
        state = Load();
        if (stop is not null)
        {
            if (stop.Sequence != 0 || stop.Event != "COMPONENT_STOPPED")
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            Require(stop);
        }
        RequireDrained(stop?.Record);
    }

    private void RequireDrained(Guid? finishingStop = null)
    {
        if (state.Prepared.Keys.Any(id => id != finishingStop) || state.Pending.Values.Any(entry => !entry.Readable))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE") { KnownUndrained = true };
    }

    internal void PublishHealth(string sinkRoot, string health, bool unknown = false)
    {
        using var held=StateLock();state=Load();
        PublishHealthHeld(sinkRoot,health,unknown);
    }

    // Keep the state lock through watermark publication and retirement.
    // No segment allocation or product callback while holding either lock.
    internal void CompleteAppend(Ticket ticket,string? segment,string root,string health,bool unknown,
        CapacityWait? wait=null)
    {
        using var budget=BudgetLock(wait);
        using var held=StateLock();state=Load();
        MarkReadableHeld(ticket,segment);
        PublishHealthHeld(root,health,unknown);
        RetireHeld();
    }
    private void PublishHealthHeld(string sinkRoot,string health,bool unknown)
    {
        if (health == "CLOSED") RequireDrained();
        if(health is "HEALTHY" or "DURABLE_FALLBACK" && state.Pending.Any(p=>!p.Value.Readable))
            health="RECOVERING";
        state.Revision = checked(state.Revision + 1);
        state.HealthRoot=sinkRoot;state.Health=health;
        CheckPriorReceipt(state,sinkRoot);
        Save();
        WriteHealth(state,sinkRoot,durable,unknown);
    }
    private static void CheckPriorReceipt(State state,string sinkRoot)
    {
        string directory=Path.Combine(sinkRoot,"health");
        if(!Paths.ExistsOrRefuse(directory))return;
        SinkStorage.ValidatePrivateRoot(directory);
        string path=Path.Combine(directory,state.Writer.ToString("D")+".json");
        // A crash can leave a newer public observation than its staging
        // index. Never overwrite newer, foreign, or unsupported evidence.
        if (Paths.ExistsOrRefuse(path))
        {
            SinkStorage.ValidatePrivateFile(path);
            var prior=EventLogSchema.ReadDetachedHealth(Paths.ReadBounded(path,8192),out var previous);
            if (prior.Status!=EventLogSchema.ReadStatus.ShapeOnly || prior.Version!=(state.Version==4 ? 2 : 1))
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            if(previous.Writer!=state.Writer || previous.Revision>=state.Revision ||
                previous.RetentionRevision>state.RetentionRevision || previous.Readable>state.Readable ||
                previous.Captured>state.Captured)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
    }
    private static void WriteHealth(State state,string sinkRoot,DurableFiles durable,bool unknown=false)
    {
        var healthRoot = Path.Combine(sinkRoot, "health");
        durable.Directory(healthRoot);
        SinkStorage.ValidatePrivateRoot(healthRoot);
        string path = Path.Combine(healthRoot, state.Writer.ToString("D") + ".json");
        bool replace=Paths.ExistsOrRefuse(path);
        if (state.Version==4) EventLogFile.Publish(path,HealthBytes(state,unknown),replace);
        else durable.Publish(path,HealthBytes(state,unknown),replace);
    }
    private static byte[] HealthBytes(State state, bool unknown)
    {
        var writer=state.Writer;
        var health=state.Health;
        return StrictJson.Write(new {
            schema_version = state.Version == 4 ? 2 : 1, writer_id = writer, state = health,
            revision = EventLogSchema.Number(state.Revision),
            captured_through = EventLogSchema.Number(state.Captured),
            readable_through = EventLogSchema.Number(state.Readable),
            pending_count = unknown ? null : EventLogSchema.Number(state.Prepared.Count+state.Pending.Count(p => !p.Value.Readable)),
            oldest_retained_sequence = state.OldestRetained is { } n ? EventLogSchema.Number(n) : null,
            retention_revision = EventLogSchema.Number(state.RetentionRevision),
            error_code = health is "UNAVAILABLE" or "RECOVERING" ? "EVENT_LOG_PERSISTENCE_FAILED" : null
        });
    }
    // Called under exclusive recovery ownership. A crash between the custody
    // save and public receipt replacement can leave unlike revisions.
    internal bool HasSettledReceipt()
    {
        using var held = StateLock();
        state = Load();
        if (state.HealthRoot is null || state.Revision == 0 ||
            state.Health is not ("HEALTHY" or "DURABLE_FALLBACK" or "CLOSED") ||
            state.Prepared.Count != 0 || state.Pending.Count != 0 || state.Deleting.Count != 0 ||
            state.Readable != state.Captured || state.Captured != state.Allocated)
            return false;
        string directory = Path.Combine(state.HealthRoot, "health");
        string path = Path.Combine(directory, writer.ToString("D") + ".json");
        if (!Paths.ExistsOrRefuse(path)) return false;
        SinkStorage.ValidatePrivateRoot(directory);
        SinkStorage.ValidatePrivateFile(path);
        var receipt=EventLogSchema.ReadDetachedHealth(Paths.ReadBounded(path,8192));
        if (receipt.Status != EventLogSchema.ReadStatus.ShapeOnly ||
            receipt.Version != (state.Version==4 ? 2 : 1))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        return receipt.Original.AsSpan().SequenceEqual(HealthBytes(state,false));
    }
    internal void RetireReadable(CapacityWait? wait=null)
    {
        // Keep the original identity/digest indexed until deletion is confirmed.
        // A restart can resume this retirement even if unlink already completed;
        // it never treats an unindexed/orphan payload as disposable.
        using var budget=BudgetLock(wait);
        using var held=StateLock();state=Load();
        RetireHeld();
    }
    private void RetireHeld()
    {
        var retired=state.Pending.Where(p=>p.Value.Readable && p.Key<=state.Readable)
            .Select(p=>new Ticket(writer,p.Key,p.Value.Record,p.Value.Event,p.Value.Correlation,
                RecordVersion:p.Value.RecordVersion ?? 2)).ToArray();
        if(retired.Length==0)return;
        foreach(var ticket in retired)
        {
            string path=Payload(ticket.Record);
            if(Paths.ExistsOrRefuse(path))
            {
                _=Read(ticket); // Exact original bytes, not a filename-only claim.
                durable.Checkpoint("before-eventlog-retire-payload");
                File.Delete(path);
            }
            if(!OsAccepted && OperatingSystem.IsLinux())LinuxDurableFiles.ConfirmLoggingDeletion(path);
            durable.Checkpoint("after-eventlog-retire-payload");
            state.Pending.Remove(ticket.Sequence);
        }
        Save();
    }
    // Called under the sink allocation lock, before a completed segment deletion.
    // This short metadata lock does not confer recovery ownership of the process.
    internal static bool BeforePrune(string captureRoot,Guid writer,string segment,long last)
    {
        MutationPrivateStorage.ValidatePrivateRoot(captureRoot);
        string directory=Path.Combine(captureRoot,"custody.v3",writer.ToString("D"));
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        string lockPath=Path.Combine(directory,"state.lock");
        MutationPrivateStorage.ValidatePrivateFile(lockPath);
        using var held=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        string path=Path.Combine(directory,"state.v3.json");
        var state=ReadState(path,writer);
        if(!state.Retained.ContainsKey(segment) || state.Readable<last || state.HealthRoot is null || state.Health=="DURABLE_FALLBACK")return false;
        state.HealthRoot = Path.GetDirectoryName(segment)!;
        state.RetentionRevision=checked(state.RetentionRevision+1);
        state.Revision=checked(state.Revision+1);
        state.Deleting.Add(segment);
        if(state.Pending.Any(p=>!p.Value.Readable))state.Health="RECOVERING";
        CheckPriorReceipt(state,state.HealthRoot!);
        var durable=new DurableFiles();
        durable.Publish(path,JsonSerializer.SerializeToUtf8Bytes(state),replace:true);
        WriteHealth(state,state.HealthRoot,durable);
        return true;
    }
    internal static void AfterPrune(string captureRoot,Guid writer,string segment)
    {
        string directory=Path.Combine(captureRoot,"custody.v3",writer.ToString("D"));
        MutationPrivateStorage.ValidatePrivateRoot(directory);
        string lockPath=Path.Combine(directory,"state.lock");
        MutationPrivateStorage.ValidatePrivateFile(lockPath);
        using var held=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        string path=Path.Combine(directory,"state.v3.json");
        var state=ReadState(path,writer);
        if(state.Health=="DURABLE_FALLBACK" || !state.Deleting.Contains(segment)||Paths.ExistsOrRefuse(segment))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        state.HealthRoot = Path.GetDirectoryName(segment)!;
        if(OperatingSystem.IsLinux())LinuxDurableFiles.ConfirmLoggingDeletion(segment);
        state.Deleting.Remove(segment);state.Retained.Remove(segment);
        state.OldestRetained=state.Retained.Count==0?null:state.Retained.Values.Min();
        state.Revision=checked(state.Revision+1);
        CheckPriorReceipt(state,state.HealthRoot!);
        var durable=new DurableFiles();
        durable.Publish(path,JsonSerializer.SerializeToUtf8Bytes(state),replace:true);
        if(state.HealthRoot is null)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        WriteHealth(state,state.HealthRoot,durable);
    }
    internal void ReconcilePruning(string? qualifiedRoot = null)
    {
        foreach(string segment in state.Deleting.ToArray())
            if (Paths.Comparer.Equals(Path.GetDirectoryName(segment), qualifiedRoot ?? root) &&
                !Paths.ExistsOrRefuse(segment)) AfterPrune(root, writer, segment);
        state=Load();
    }
    public void Dispose() => ownership.Dispose();
}
