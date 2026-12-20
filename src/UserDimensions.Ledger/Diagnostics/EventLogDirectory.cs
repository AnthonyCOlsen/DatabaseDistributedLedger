#if UDDL_WAL_TARGET_READER
using SinkStorage = UserDimensions.Ledger.WalReaderLog;
#else
using SinkStorage = UserDimensions.Ledger.MutationPrivateStorage;
#endif
using System.Globalization;
using System.Text.Json;

namespace UserDimensions.Ledger;

internal sealed class EventLogFailure(string token,bool possibleWrite=false,int nativeCode=10) : IOException("EVENT_LOG_PERSISTENCE_FAILED")
{
    internal string Token { get; }=token;
    internal int NativeCode { get; }=nativeCode==13?13:10;
    // Only a typed operating-system storage error establishes disk
    // exhaustion. Logical queue/slot limits, arbitrary low words, exception
    // text and unknown platforms are not disk evidence.
    internal static int StorageCode(Exception error)
    {
        if(error is EventLogFailure known)return known.NativeCode;
        if(error is IOException io)
        {
            if(OperatingSystem.IsWindows() && io.HResult is unchecked((int)0x80070070) or unchecked((int)0x80070027))
                return 13;
            if(OperatingSystem.IsLinux() && io.HResult is 28 or 122)return 13;
        }
        if(error is System.ComponentModel.Win32Exception system)return FromOsError(system.NativeErrorCode);
        // DurableFiles and LinuxDurableFiles retain the native error in
        // their local, assembly-specific typed detail. Never parse messages.
        if(error is LedgerException {Code: "IO_ERROR" or "DURABILITY_UNCERTAIN"} storage)
        {
            static int? Native<T>(object value,T shape,Func<T,int?> read)=>value is T item ? read(item) : null;
            int? number=Native(storage.Details,new {path="",native_error=0},v=>v.native_error) ??
                Native(storage.Details,new {path="",native_error=(int?)null},v=>v.native_error);
            if(number is {} n)return FromOsError(n);
        }
        return 10;
    }
    internal static int FromOsError(int code)=>
        (OperatingSystem.IsWindows() && code is 112 or 39) || // ERROR_DISK_FULL / ERROR_HANDLE_DISK_FULL
        (OperatingSystem.IsLinux() && code is 28 or 122) ? 13 : 10; // ENOSPC / EDQUOT
    internal static EventLogFailure Storage(Exception error,bool possible)=>
        error as EventLogFailure ?? new EventLogFailure("EVENT_LOG_UNAVAILABLE",possible,StorageCode(error));
    internal bool HistoricalFence {get;init;}
    internal bool KnownUndrained {get;init;}
    internal bool PossibleWrite { get; }=possibleWrite;
    internal EventLogSchema.Correlation? Correlation { get; set; }
    internal Guid? CapturedRecord { get; set; }
    internal MutationDatabaseTarget? Target { get; set; }
    internal bool? PossibleEffect { get; set; }
    internal object ManagementDetails(string operation)=>new {
        schema_version=3,operation,correlation_id=Correlation?.AttemptId,target=Target is null?null:EventLogBoundary.ManagementTarget(Target),
        request_id=Correlation?.RequestId,publication_state="UNKNOWN",possible_effect=PossibleEffect,
        next_action=Correlation?.RequestId is null?"WAIT_REPAIR":"LOOKUP",logging_state="UNAVAILABLE"
    };
}

// Calls execute on the serialized caller, outside product/lifecycle locks.
// The directory lock covers allocation, conservative byte reservations and pruning.
// Each live segment also has a lifetime handle denying another exclusive owner.
internal sealed class EventLogDirectory : IDisposable
{
    internal const long MaximumSegment=16L*1024*1024,MaximumDirectory=256L*1024*1024;
    private readonly string root;
    private readonly Guid writer;
    private readonly DurableFiles durable=new();
    private FileStream? segment;
    private string? name;
    private bool poisoned, fresh;
    private long expectedLength;
    private string? captureRoot;
    internal string? CurrentSegment=>name is null?null:Path.Combine(root,name);
    internal void BindCustody(string value)
    {
        MutationPrivateStorage.ValidatePrivateRoot(value);
        if(captureRoot is not null&&!Paths.Comparer.Equals(captureRoot,value))throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        captureRoot=value;
    }
    private sealed class Owner
    {
        public Guid Writer { get; set; }
        public string Root { get; set; }="";
        public long Last { get; set; }
    }
    private sealed class Allocation
    {
        public int Version { get; set; }=1;
        public string Floor { get; set; }="0001-01-01";
        public string Highest { get; set; }="0001-01-01";
        public Dictionary<string,int> Dates { get; set; }=new(StringComparer.Ordinal);
        public Dictionary<string,long> Reserved { get; set; }=new(StringComparer.Ordinal);
        public Dictionary<string,Owner> Owners { get; set; }=new(StringComparer.Ordinal);
    }
    private readonly OptionalLogFlush? flush;
    internal EventLogDirectory(string root,Guid writer,OptionalLogFlush? flush=null)
    { this.root=Path.GetFullPath(root);this.writer=writer;this.flush=flush; }
    private static void Require(bool value)
    { if(!value)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE"); }
    private void Prepare()
    {
        // The caller must supply a previously verified role root, not an
        // unvalidated requested database. Validate again before opening it.
#if UDDL_WAL_TARGET_READER
        // The installed reader may not create a sink, lock or rotation state.
        if (WalReaderLog.IsSink(root)) return;
#endif
        string parent=Path.GetDirectoryName(root)!;
        MutationPrivateStorage.ValidatePrivateRoot(parent);
        if(!Paths.ExistsOrRefuse(root))
        {
            try { durable.PublishEmptyDirectory(root,Path.Combine(parent,".eventlog-init-"+Guid.NewGuid().ToString("N"))); fresh=true; }
            catch(IOException) when(Directory.Exists(root)) { }
        }
        SinkStorage.ValidatePrivateRoot(root);
        string lockPath=Path.Combine(root,"allocation.lock");
        if(!Paths.ExistsOrRefuse(lockPath))
        {
            try
            {
                using var created=Create(lockPath,FileShare.ReadWrite);
                created.Flush(true);
            }
            catch(IOException) when(File.Exists(lockPath)) { }
        }
        SinkStorage.ValidatePrivateFile(lockPath);
    }
    private static FileStream Create(string path,FileShare share)
    {
        var options=new FileStreamOptions { Mode=FileMode.CreateNew,Access=FileAccess.ReadWrite,Share=share,
            BufferSize=4096,Options=FileOptions.None };
        if(!OperatingSystem.IsWindows())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
        return new FileStream(path,options);
    }
    private FileStream Acquire()
    {
        Prepare();
        string path=Path.Combine(root,"allocation.lock");
        SinkStorage.ValidatePrivateFile(path);
        // .NET uses a kernel flock on Linux and share-denial on Windows.
        // Contention is a bounded logging failure, never permission to drop evidence.
        var held=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        try { SinkStorage.ValidatePrivateFile(path);return held; }
        catch{held.Dispose();throw;}
    }
    private static string Date(long timestamp)=>DateTimeOffset.FromUnixTimeMilliseconds(timestamp).UtcDateTime.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture);
    private static bool ValidDate(string text)=>DateOnly.TryParseExact(text,"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out var d)&&d.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)==text;
    private static bool ValidName(string n)=>n.Length==20 && n[10]==' ' && n.EndsWith(".jsonl",StringComparison.Ordinal) &&
        ValidDate(n[..10]) && int.TryParse(n.AsSpan(11,3),NumberStyles.None,CultureInfo.InvariantCulture,out var i)&&i is >=1 and <=999;
    private Allocation Load()
    {
        string path=Path.Combine(root,"rotation.v1.json");
        var names=Directory.GetFileSystemEntries(root).Select(Path.GetFileName).ToArray();
        if(!Paths.ExistsOrRefuse(path))
        {
            // Lock creation is the only permitted pre-initialization artifact.
            Require(fresh && names.All(n=>n=="allocation.lock"));
            var initial=new Allocation();Save(initial,false);fresh=false;return initial;
        }
        SinkStorage.ValidatePrivateFile(path);
        var bytes=Paths.ReadBounded(path,2*1024*1024);
        using var doc=StrictJson.Parse(bytes,2*1024*1024);
        if(doc.RootElement.TryGetProperty("Owners",out _))
            StrictJson.Fields(doc.RootElement,"Version","Floor","Highest","Dates","Reserved","Owners");
        else StrictJson.Fields(doc.RootElement,"Version","Floor","Highest","Dates","Reserved");
        var value=JsonSerializer.Deserialize<Allocation>(bytes)??throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        Require(value.Version==1&&ValidDate(value.Floor)&&ValidDate(value.Highest)&&
            string.CompareOrdinal(value.Floor,value.Highest)<=0&&value.Dates.Count<=7&&value.Reserved.Count<=6993);
        foreach(var pair in value.Dates)
            Require(ValidDate(pair.Key)&&string.CompareOrdinal(pair.Key,value.Floor)>=0&&
                string.CompareOrdinal(pair.Key,value.Highest)<=0&&pair.Value is >=1 and <=999);
        foreach(var pair in value.Reserved)
            Require(ValidName(pair.Key)&&pair.Value is >=0 and <=MaximumSegment &&
                (string.CompareOrdinal(pair.Key[..10],value.Floor)<0 ||
                 value.Dates.TryGetValue(pair.Key[..10],out var high)&&int.Parse(pair.Key.AsSpan(11,3),CultureInfo.InvariantCulture)<=high));
        foreach(var n in names)
        {
            if(n=="allocation.lock"||n=="rotation.v1.json")continue;
            if(n is "health" or "custody.v3")
            {
                SinkStorage.ValidatePrivateRoot(Path.Combine(root,n));
                continue;
            }
            // Unconfirmed metadata or unclassified possible segment is preserved.
            Require(n is not null && ValidName(n)&&value.Reserved.ContainsKey(n));
            SinkStorage.ValidatePrivateFile(Path.Combine(root,n!));
            Require(new FileInfo(Path.Combine(root,n!)).Length<=value.Reserved[n!]);
        }
        return value;
    }
    private void Save(Allocation a,bool replace=true)
    {
        var bytes=JsonSerializer.SerializeToUtf8Bytes(a);
        try { durable.Publish(Path.Combine(root,"rotation.v1.json"),bytes,replace); }
        catch(Exception error) { poisoned=true;throw EventLogFailure.Storage(error,false); }
    }
    private bool TryRemove(Allocation state,string n)
    {
        if(n==name)return false;
        string path=Path.Combine(root,n);
        if(!Paths.ExistsOrRefuse(path))
        {
            if(state.Owners.TryGetValue(n,out var missingOwner))
                EventLogCustody.AfterPrune(missingOwner.Root,missingOwner.Writer,path);
            else if(OperatingSystem.IsLinux())LinuxDurableFiles.ConfirmLoggingDeletion(path);
            return true;
        }
        SinkStorage.ValidatePrivateFile(path);
        try
        {
            // Closed means exclusive ownership can be established, not a PID
            // guess or a stale timestamp. Never delete an active/unknown writer.
            using var closed=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
            SinkStorage.ValidatePrivateFile(path);
            if(closed.Length!=0)
            {
                closed.Position=closed.Length-1;
                if(closed.ReadByte()!=10)return false; // Preserve an unreconciled torn tail.
            }
            if(state.Owners.TryGetValue(n,out var owner))
            {
                // V4 reserves growth in extents. The allocation metadata can
                // precede the final record. Verify the whole segment before
                // allowing the custody watermark to authorize its deletion.
                long last=owner.Last;
                if (closed.Length>0)
                {
                    closed.Position=0;
                    using var records=new StreamReader(closed,new System.Text.UTF8Encoding(false,true),false,4096,true);
                    while (records.ReadLine() is {} text)
                    {
                        using var doc=JsonDocument.Parse(text);
                        var item=doc.RootElement;
                        if(item.GetProperty("writer_id").GetGuid()!=owner.Writer)return false;
                        last=Math.Max(last,long.Parse(item.GetProperty("sequence").GetString()!,CultureInfo.InvariantCulture));
                    }
                }
                if(!EventLogCustody.BeforePrune(owner.Root,owner.Writer,path,last))return false;
            }
            else if(closed.Length!=0)
            {
                closed.Position=0;
                using var reader=new StreamReader(closed,leaveOpen:true);
                using var first=JsonDocument.Parse(reader.ReadLine()??"");
                if(first.RootElement.GetProperty("schema_version").GetInt32()!=1)return false;
            }
            if(OperatingSystem.IsWindows())
            {
                // Windows cannot unlink this no-delete-share handle. Keep it
                // closed for this ownership check; directory lock excludes all
                // participating allocators and no incarnation reopens a segment.
                closed.Dispose();
            }
            File.Delete(path);
            if(state.Owners.TryGetValue(n,out var removedOwner))
                EventLogCustody.AfterPrune(removedOwner.Root,removedOwner.Writer,path);
            else if(OperatingSystem.IsLinux())LinuxDurableFiles.ConfirmLoggingDeletion(path);
            return true;
        }
        catch(IOException){return false;}
        catch(UnauthorizedAccessException){return false;}
    }
    private void Prune(Allocation a,string date,long extra)
    {
        if(string.CompareOrdinal(date,a.Highest)>0)
        {
            a.Highest=date;
            var floor=DateOnly.ParseExact(date,"yyyy-MM-dd",CultureInfo.InvariantCulture);
            a.Floor=floor.DayNumber>=6?floor.AddDays(-6).ToString("yyyy-MM-dd",CultureInfo.InvariantCulture):"0001-01-01";
            foreach(var d in a.Dates.Keys.Where(d=>string.CompareOrdinal(d,a.Floor)<0).ToArray())a.Dates.Remove(d);
            // Persist the nondecreasing expiration boundary before any deletion.
            // Older active/uncertain reservations still count toward capacity;
            // their names can never be reused because they are below this floor.
            Save(a);
        }
        foreach(var n in a.Reserved.Keys.Order(StringComparer.Ordinal).ToArray())
        {
            bool expired=string.CompareOrdinal(n[..10],a.Floor)<0;
            if(!expired && a.Reserved.Values.Sum()+extra<=MaximumDirectory)continue;
            if(TryRemove(a,n)){a.Reserved.Remove(n);a.Owners.Remove(n);}
        }
        if(a.Reserved.Values.Sum()+extra>MaximumDirectory)throw new EventLogFailure("EVENT_LOG_CAPACITY");
    }
    internal void EnsureRoot()
    {
        using var allocation=Acquire();
        _=Load();
    }
    internal void Append(byte[] line,long timestamp,int version=2)
    {
        if(poisoned)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        if(line.Length is <2 or >EventLogSchema.MaximumRecord || line[^1]!=10)
            throw new EventLogFailure("EVENT_LOG_ENCODING_FAILED");
        bool possible=false;
        try
        {
            using var allocation=Acquire();
            var state=Load();string date=Date(timestamp);
            if(string.CompareOrdinal(date,state.Floor)<0)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
            bool rotate=segment is null || name![..10]!=date || segment.Length+line.Length>MaximumSegment;
            if(rotate)CloseSegment();
            long length=segment?.Length??0;
            long prior=0;
            if (!rotate)
            {
                Require(state.Reserved.TryGetValue(name!,out prior) && length==expectedLength &&
                        segment!.Position==length && prior>=length);
                SinkStorage.ValidatePrivateFile(Path.Combine(root,name!));
                Require(new FileInfo(Path.Combine(root,name!)).Length==length);
            }
            // Persist capacity *before* growth. Unused bytes remain charged
            // even across a crash. Never prune just to buy speculative slack.
            long needed=Math.Max(0,length+line.Length-prior);
            int before=state.Reserved.Count;
            Prune(state,date,needed);
            long increase=needed;
            if (version==4 && needed>0)
                increase=Math.Min(Math.Min(MaximumDirectory-state.Reserved.Values.Sum(), MaximumSegment-prior),
                    Math.Max(64*1024,needed));
            Require(increase>=needed);
            if(rotate)
            {
                int next=state.Dates.GetValueOrDefault(date)+1;
                if(next>999)throw new EventLogFailure("EVENT_LOG_EXHAUSTED");
                name=date+" "+next.ToString("000",CultureInfo.InvariantCulture)+".jsonl";
                state.Dates[date]=next;state.Reserved.Add(name,increase);
                if(captureRoot is not null)
                {
                    using var record=JsonDocument.Parse(line);
                    Require(record.RootElement.GetProperty("writer_id").GetGuid()==writer);
                    state.Owners.Add(name,new(){Writer=writer,Root=captureRoot,
                        Last=long.Parse(record.RootElement.GetProperty("sequence").GetString()!,CultureInfo.InvariantCulture)});
                }
                // Durable reservation precedes exclusive creation, so a crash
                // can consume a number but can never recycle it.
                Save(state);
                // Establish the empty segment namespace durably before appending.
                // A crash may leave an empty reserved segment, never reuse its name.
                durable.Publish(Path.Combine(root,name),Array.Empty<byte>());
                segment=new FileStream(Path.Combine(root,name),FileMode.Open,FileAccess.ReadWrite,FileShare.Read,bufferSize:1);
                SinkStorage.ValidatePrivateFile(Path.Combine(root,name));
            }
            else
            {
                state.Reserved[name!]=prior+increase;
                if(state.Owners.TryGetValue(name!,out var owner))
                {
                    using var record=JsonDocument.Parse(line);
                    Require(record.RootElement.GetProperty("writer_id").GetGuid()==writer);
                    owner.Last=Math.Max(owner.Last,long.Parse(record.RootElement.GetProperty("sequence").GetString()!,CultureInfo.InvariantCulture));
                }
                if(increase!=0 || before!=state.Reserved.Count)Save(state);
            }
            if (OperatingSystem.IsLinux())
                Require(LinuxDurableFiles.ProjectionIdentity(segment!.SafeFileHandle,false)==
                    LinuxDurableFiles.ProjectionIdentity(Path.Combine(root,name!),false));
            flush?.RequireAvailable(root);
            possible=true;
            segment!.Write(line); // BufferSize=1, synchronous, includes LF.
            if (version!=4) segment.Flush(flushToDisk:true);
            expectedLength=checked(length+line.Length);
            Require(segment.Position==expectedLength && segment.Length==expectedLength);
            if(version==4)flush?.NoteWrite(writer,root,segment);
        }
        catch(EventLogFailure error)
        {
            if(possible){poisoned=true;throw new EventLogFailure(error.Token,true,error.NativeCode);}
            throw;
        }
        catch(Exception error)
        {
            if(possible)poisoned=true;
            throw EventLogFailure.Storage(error,possible);
        }
    }
    private void CloseSegment()
    {
        var prior=segment;
        segment=null;name=null;expectedLength=0;
        if(prior is null)return;
        try
        {
            if(flush is null)EventLogFile.Close(prior);
            else flush.Retire(writer,root,prior);
        }
        catch { poisoned=true;throw; }
    }
    public void Dispose()=>CloseSegment();
}
