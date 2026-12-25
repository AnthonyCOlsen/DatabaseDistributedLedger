using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using UserDimensions.Ledger;

internal static class EventLogTimerTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);
    private static void Check(bool ok,string what)
    {
        if(!ok)throw new Exception(what);
        Console.WriteLine("PASS "+what);
    }
    private static Guid Ready(EventLogWriter writer,string root) =>
        writer.Emit("COMPONENT_READY",new {ready_scope="HOST"},new(),root,"SERVICE");
    private static void Start(EventLogWriter writer,string root) =>
        writer.Emit("COMPONENT_STARTED",new {reason="PROCESS_START"},new(),root,"SERVICE");
    private static void Stop(EventLogWriter writer,string root) =>
        writer.Emit("COMPONENT_STOPPED",new {reason="CLEAN_SHUTDOWN"},new(),root,"SERVICE");
    private static string Health(EventLogWriter writer,string root)
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,"health",writer.WriterId+".json")));
        var data=doc.RootElement;
        if(data.GetProperty("schema_version").GetInt32()!=2)throw new Exception();
        // All these fixtures have no outstanding record when healthy. After
        // an unclassified failed probe the aggregate must indicate uncertainty.
        if(data.GetProperty("state").GetString() is "HEALTHY" or "CLOSED")
        {
            if(data.GetProperty("pending_count").GetString()!="0")throw new Exception("a flush is not a pending record");
        }
        else if(data.GetProperty("pending_count").ValueKind!=JsonValueKind.Null ||
            data.GetProperty("error_code").GetString()!="EVENT_LOG_PERSISTENCE_FAILED")
            throw new Exception("missing uncertainty or emergency signal");
        return data.GetProperty("state").GetString()!;
    }

    internal static void Run()
    {
        var clock=new Clock();
        int sync=0;
        string root=EventLogReaderTests.Fresh();
        using(var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{},periodicFlush:false,
            flushClock:clock,synchronize:_=>sync++))
        {
            Start(writer,root);Ready(writer,root);Stop(writer,root);
            Check(!clock.Armed && sync==0 && Health(writer,root)=="CLOSED","disabled, no periodic or shutdown sync");
        }
        using(var unavailable=new EventLogWriter("LEDGER_SERVICE",null,_=>{},unavailableAtStart:true,flushClock:clock))
            Check(!clock.Armed,"unavailable placeholder does not arm a timer");
        root=EventLogReaderTests.Fresh();
        using(var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{},
            flushClock:clock,synchronize:h=>{ RandomAccess.FlushToDisk(h);sync++; }))
        {
            Check(clock.Armed && clock.Due==60,"service default armed at one minute");
            void Fire(int elapsed) { clock.Fire(elapsed);writer.Flush.CurrentJob.WaitAsync(Limit).GetAwaiter().GetResult(); }
            Fire(60);Check(sync==0,"clean minute");
            clock.Advance(1);Start(writer,root);Fire(59);
            Check(sync==1 && Health(writer,root)=="HEALTHY","real sync, pending remains zero");
            Fire(60); Fire(480);
            Check(sync==3 && clock.Due==720,"recent write and skipped boundaries");
            clock.InjectOverlap();Fire(60);
            Check(sync==3,"outside recent interval and duplicate callback skipped");
            Stop(writer,root);
            Check(sync==3 && !clock.Armed && Health(writer,root)=="CLOSED","no final forced flush");
            Console.WriteLine("observed successful RandomAccess.FlushToDisk calls="+sync);
        }
        Slow(false,false,false);
        Slow(true,true,false);
        Slow(false,false,true);
        Slow(false,true,false);
        ForegroundClose();
        TwoDestinations();
        NewerReceipt();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void Lifecycle()
    {
        SlowAppend();
        Capacity();
        NativeGenerations();
    }

    private static void SlowAppend()
    {
        string root=EventLogReaderTests.Fresh();
        using var held=new ManualResetEventSlim();
        using var resume=new ManualResetEventSlim();
        var clock=new Clock();
        int calls=0,closes=0,sync=0;
        var day=DateTimeOffset.UtcNow;
        DateTimeOffset Utc()
        {
            if(++calls==4)
            {
                held.Set();
                if(!resume.Wait(TimeSpan.FromSeconds(15)))throw new TimeoutException();
                return day.AddDays(1);
            }
            return day;
        }
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{},Utc,periodicFlush:true,
            flushClock:clock,synchronize:_=>sync++,close:f=>{EventLogFile.Close(f);Interlocked.Increment(ref closes);});
        Start(writer,root);
        var append=Task.Run(()=>
        {
            try { Ready(writer,root);return false; }
            catch(EventLogFailure) { return true; }
        });
        try
        {
            Check(held.Wait(Limit),"append held immediately before rotation");
            var watch=Stopwatch.StartNew();
            bool refused=false;
            try { writer.Complete(); } catch(EventLogFailure error) {refused=error.NativeCode==10;}
            clock.InjectOverlap();
            Check(refused && watch.ElapsedMilliseconds is >=4900 and <7500,"bounded shutdown refusal");
            Check(!clock.Armed && sync==0 && closes==0 && !writer.ShutdownCompletion.IsCompleted,
                "timer disarmed while pending owner retains exact handle");
        }
        finally { resume.Set(); }
        Check(append.WaitAsync(Limit).GetAwaiter().GetResult(),"expired append not reported successful");
        writer.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        writer.Complete();
        Check(closes==2 && !writer.CleanShutdown && Health(writer,root)=="UNAVAILABLE",
            "rotation and eventual disposal exactly once without CLOSED");
        using var lease=new EventLogCustody(root,writer.WriterId,recover:true);
        Check(lease.Writer==writer.WriterId,"exclusive custody released after blocked append");
        foreach(var path in Directory.GetFiles(root,"*.jsonl"))
            using(new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None)) { }
    }

    private static IOException Full() => new("synthetic",OperatingSystem.IsWindows()?unchecked((int)0x80070070):28);

    private static void Capacity()
    {
        Check(EventLogFailure.StorageCode(Full())==13 && EventLogFailure.StorageCode(
            new System.ComponentModel.Win32Exception(OperatingSystem.IsWindows()?39:122))==13,
            "typed storage capacity maps to FULL");
        Check(EventLogFailure.StorageCode(new IOException("ENOSPC disk full"))==10 &&
            EventLogFailure.StorageCode(new IOException("synthetic",unchecked((int)0x81230070)))==10 &&
            EventLogFailure.StorageCode(new EventLogFailure("EVENT_LOG_CAPACITY"))==10,
            "no inference from text, unrelated low words or admission limits");
        string root=EventLogReaderTests.Fresh();
        var day=DateTimeOffset.UtcNow;
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{},()=>day,periodicFlush:false,
            close:f=>{EventLogFile.Close(f);throw Full();});
        Start(writer,root);
        string original=Directory.GetFiles(root,"*.jsonl").Single();
        day=day.AddDays(1);
        int rc=0;
        try { Ready(writer,root); } catch(EventLogFailure error) { rc=error.NativeCode; }
        Check(rc==13 && writer.Flush.Failure(root) is {Operation:"CLOSE",NativeCode:13} failure &&
            failure.Path==original && Health(writer,root)=="UNAVAILABLE","foreground FULL preserves original segment");
    }

    [System.Runtime.InteropServices.UnmanagedFunctionPointer(System.Runtime.InteropServices.CallingConvention.Cdecl)]
    private delegate int Diagnostic(IntPtr bytes,int length,IntPtr warning,int action);

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static unsafe void NativeGenerations(string? probe=null)
    {
        if(!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var m=typeof(MutationNativeBridge).GetMethod("EmitDiagnostic",
            System.Reflection.BindingFlags.Static|System.Reflection.BindingFlags.NonPublic)!;
        var diagnostic=m.MethodHandle.GetFunctionPointer();
        var bridge=System.Runtime.InteropServices.Marshal.GetDelegateForFunctionPointer<Diagnostic>(diagnostic);
        IntPtr address=IntPtr.Zero;
        delegate* unmanaged[Cdecl]<int,int> sqlite=null;
        if(probe is not null)
        {
            // The private test-only DLL wraps this fork's unchanged amalgamation.
            // Keep it loaded for the entire lifetime of this isolated test process.
            var library=System.Runtime.InteropServices.NativeLibrary.Load(
                Path.Combine(AppContext.BaseDirectory,"WriterCallbackProbe.dll"));
            var bind=(delegate* unmanaged[Cdecl]<IntPtr,IntPtr>)
                System.Runtime.InteropServices.NativeLibrary.GetExport(library,"bindDiagnostic");
            sqlite=(delegate* unmanaged[Cdecl]<int,int>)
                System.Runtime.InteropServices.NativeLibrary.GetExport(library,"lifecycle");
            address=bind(diagnostic);
            Check(address!=IntPtr.Zero && sqlite(0)==0,"callback A, initialize, query, finalize and close");
        }
        var clock=new Clock();
        using var entered=new ManualResetEventSlim();
        using var resume=new ManualResetEventSlim();
        string staging=EventLogReaderTests.Fresh(),root=EventLogReaderTests.Fresh();
        string instance=Path.GetDirectoryName(root)!;
        var target=new MutationDatabaseTarget(instance+".DLDB",instance,Guid.NewGuid(),
            new string('0',64),new string('a',64),new string('b',128));
        int starts=0;
        EventLogWriter Create(Action<string> foreground,Action<string> background)
        {
            int index=Interlocked.Increment(ref starts);
            var owner=new EventLogWriter("SQLITE_FORK",null,probe is null ? _=>{} : foreground,
                backgroundFallback:probe is null ? null : background,flushClock:clock,
                close:file=>
                {
                    EventLogFile.Close(file);
                    if(probe=="close")throw new IOException("synthetic close");
                },
                synchronize:h=>
                {
                    if(index==3)throw Full();
                    entered.Set();
                    if(!resume.Wait(Limit))throw new TimeoutException();
                    if(probe=="sync")throw Full();
                    RandomAccess.FlushToDisk(h);
                });
            var store=new EventLogCustody(staging,owner.WriterId,eventVersion:4);
            typeof(EventLogWriter).GetField("custody",System.Reflection.BindingFlags.Instance|
                System.Reflection.BindingFlags.NonPublic)!.SetValue(owner,store);
            return owner;
        }
        Guid connection=Guid.NewGuid(),attempt=Guid.NewGuid();
        byte[] Cleanup(string action,int? rc=null)=>JsonSerializer.SerializeToUtf8Bytes(new {
            @event="CONNECTION_CLEANUP",connection_id=connection,attempt_id=attempt,statement_id=(Guid?)null,
            request_id=(Guid?)null,generation_id=(Guid?)null,
            details=new{action,native_primary=rc,native_extended=rc,error_role="NONE"}
        },EventLogSchema.Json);
        void BoundClose()
        {
            NativeEventLog.Receive(Cleanup("CLOSE_REQUESTED"),IntPtr.Zero,target);
            NativeEventLog.Receive(Cleanup("CLOSE_RETURNED",0),IntPtr.Zero,target);
            NativeEventLog.Receive(Cleanup("DESTROYED"),IntPtr.Zero,target);
        }
        int Shutdown()=>bridge(IntPtr.Zero,0,IntPtr.Zero,2);
        var first=NativeEventLog.EnsureWriter(address,Create);
        BoundClose();
        string? segment=null;
        if(probe is not null)
        {
            segment=Directory.GetFiles(root,"*.jsonl").Single();
            // A synchronous warning must still reach the live callback.
            try { first.Omitted("EVENT_LOG_ENCODING_FAILED"); } catch(EventLogFailure) { }
            Check(sqlite(3)==1 && sqlite(4)==0,"synchronous callback A live before shutdown");
        }
        clock.Fire(60);
        try
        {
            Check(entered.Wait(Limit),"native generation owns active flush");
            Check((probe is null ? Shutdown() : sqlite(2))==0 && !first.CleanShutdown && !clock.Armed,
                "shutdown defers pending flush");
            if(probe is not null)
                Check(sqlite(1)==0,"callback B replaces A, reinitialize, query, finalize and close");
            bool blocked=false;
            try { NativeEventLog.EnsureWriter(IntPtr.Zero,Create); } catch(EventLogFailure) {blocked=true;}
            Check(blocked && starts==1,"no new incarnation while old close remains unverified");
        }
        finally { resume.Set(); }
        first.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        if(probe is not null)
        {
            Check(sqlite(3)==1 && sqlite(4)==0,"retirement never invokes old or replacement callback");
            if(probe!="clean")
            {
                var retiredFault=first.Flush.Failure(root);
                Check(retiredFault is not null && retiredFault.Writer==first.WriterId && retiredFault.Path==segment &&
                    retiredFault.Operation==(probe=="sync"?"SYNC":"CLOSE") && retiredFault.NativeCode==(probe=="sync"?13:10),
                    "late failure retains exact original writer, segment, operation and code");
                Check(!first.CleanShutdown && Health(first,root)=="UNAVAILABLE","retired failure cannot claim CLOSED");
                int code=0;
                try { NativeEventLog.EnsureWriter(address,Create); } catch(EventLogFailure failure) {code=failure.NativeCode;}
                Check(code==retiredFault!.NativeCode && starts==1,"reinitialization cannot hide retired error");
                Check(sqlite(2)==0 && sqlite(3)==1 && sqlite(4)==0,"second shutdown leaves both callbacks untouched");
                return;
            }
        }
        Check(first.CleanShutdown && Health(first,root)=="CLOSED","retired incarnation has its own verified CLOSED");
        connection=Guid.NewGuid();attempt=Guid.NewGuid();
        var writers=Enumerable.Range(0,4).Select(_=>Task.Run(()=>NativeEventLog.EnsureWriter(address,Create))).ToArray();
        Task.WaitAll(writers);
        var second=writers[0].Result;
        Check(starts==2 && writers.All(t=>ReferenceEquals(t.Result,second)) && second.WriterId!=first.WriterId,
            "one fresh incarnation for concurrent initialization");
        BoundClose();
        if(probe is not null)
        {
            try { second.Omitted("EVENT_LOG_ENCODING_FAILED"); } catch(EventLogFailure) { }
            Check(sqlite(3)==1 && sqlite(4)==1,"fresh synchronous warning reaches callback B only");
            Check(sqlite(2)==0,"public shutdown after successful reinitialization");
        }
        else Check(Shutdown()==0 && Shutdown()==0,"ordinary shutdown and repeated shutdown");
        second.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        Check(second.CleanShutdown && Health(second,root)=="CLOSED","reinitialized fork writes and closes");
        foreach(var id in new[]{first.WriterId,second.WriterId})
        {
            var events=Directory.GetFiles(root,"*.jsonl").SelectMany(File.ReadAllLines)
                .Select(line=>JsonDocument.Parse(line).RootElement.Clone())
                .Where(row=>row.GetProperty("writer_id").GetGuid()==id).ToArray();
            Check(events.Length==5 && events[0].GetProperty("event").GetString()=="COMPONENT_STARTED" &&
                events[0].GetProperty("sequence").GetString()=="1" &&
                events[^1].GetProperty("event").GetString()=="COMPONENT_STOPPED","distinct fork startup and terminal records");
        }
        connection=Guid.NewGuid();attempt=Guid.NewGuid();
        if(probe is not null)return;
        var third=NativeEventLog.EnsureWriter(IntPtr.Zero,Create);
        NativeEventLog.Receive(Cleanup("CLOSE_REQUESTED"),IntPtr.Zero,target);
        clock.Fire(60);third.Flush.CurrentJob.WaitAsync(Limit).GetAwaiter().GetResult();
        var bytes=new byte[8].Concat(Cleanup("CLOSE_RETURNED",0)).ToArray();
        unsafe
        {
            fixed(byte* packet=bytes)
                Check(bridge((IntPtr)packet,bytes.Length,IntPtr.Zero,0)==13 &&
                    bridge(IntPtr.Zero,0,IntPtr.Zero,3)==13,"affected managed C ABI call reports late FULL");
            byte[] ids=new byte[48];
            connection.TryWriteBytes(ids,true,out _);
            attempt.TryWriteBytes(ids.AsSpan(16),true,out _);
            fixed(byte* context=ids)
                Check(bridge((IntPtr)context,48,IntPtr.Zero,1)==0,"native diagnostic context re-established");
            var invoke=(delegate* unmanaged[Cdecl]<IntPtr,int,IntPtr,int,int>)&MutationNativeBridge.Invoke;
            byte[] malformed=new byte[32],result=new byte[136];
            fixed(byte* input=malformed,output=result)
                Check(invoke((IntPtr)input,32,(IntPtr)output,136)==1 &&
                    result.AsSpan(56,80).StartsWith("NATIVE_CALL_INVALID"u8) &&
                    bridge(IntPtr.Zero,0,IntPtr.Zero,3)==13,"prior native rejection stays primary with FULL secondary");
        }
        Check(third.Flush.Failure(root) is {Operation:"SYNC",NativeCode:13} fault && fault.Writer==third.WriterId &&
            Health(third,root)=="UNAVAILABLE","late sync FULL is latched on original writer");
        Check(Shutdown()!=0,"unresolved shutdown remains unsuccessful");
        third.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        bool refused=false;
        try { NativeEventLog.EnsureWriter(IntPtr.Zero,Create); } catch(EventLogFailure) {refused=true;}
        Check(refused && starts==3 && !third.CleanShutdown,"failed shutdown cannot be masked by reinitialization");
    }

    private static void Slow(bool rotate,bool failSync,bool failClose)
    {
        var clock=new Clock();
        var day=new DateTimeOffset(2026,1,2,0,0,0,TimeSpan.Zero);
        string root=EventLogReaderTests.Fresh();
        int sync=0,closed=0,emergency=0;
        using var entered=new ManualResetEventSlim();
        using var resume=new ManualResetEventSlim();
        SafeFileHandle? original=null;
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>Interlocked.Increment(ref emergency),
            ()=>day,periodicFlush:true,flushClock:clock,synchronize:h=>
            {
                original=h;
                Interlocked.Increment(ref sync);
                entered.Set();
                if(!resume.Wait(Limit) || failSync)throw new IOException();
                RandomAccess.FlushToDisk(h);
            },close:f=>
            {
                EventLogFile.Close(f);Interlocked.Increment(ref closed);
                if(failClose)throw new IOException();
            });
        Start(writer,root);
        string path=Directory.GetFiles(root,"*.jsonl").Single();
        clock.Fire(60);
        Task job=writer.Flush.CurrentJob;
        try
        {
            Check(entered.Wait(Limit),"synchronization started");
            clock.Fire(60);clock.Fire(60);
            Check(sync==1 && job==writer.Flush.CurrentJob,"single outstanding sync, no backlog");
            Guid id=Ready(writer,root);
            using(var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite))
            using(var reader=new StreamReader(input))
                Check(reader.ReadToEnd().Contains(id.ToString()),"append independently visible during blocked sync");
            if(rotate)
            {
                day=day.AddDays(1); Ready(writer,root);
                Check(Directory.GetFiles(root,"*.jsonl").Length==2,"rotated during blocked sync");
            }
            else
            {
                var elapsed=Stopwatch.StartNew();
                Stop(writer,root);writer.Dispose();
                Check(!clock.Armed && !writer.ShutdownCompletion.IsCompleted &&
                    elapsed.Elapsed < TimeSpan.FromSeconds(5),"bounded shutdown without cancelling I/O");
            }
            Check(emergency==0 && !original!.IsClosed && Health(writer,root)=="HEALTHY",
                "pending sync keeps exact handle and withholds CLOSED without failure");
        }
        finally { resume.Set(); }
        job.WaitAsync(Limit).GetAwaiter().GetResult();
        writer.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        Check(closed==1 && original!.IsClosed && sync==1,"retired handle checked exactly once");
        if(failSync || failClose)
        {
            var fault=writer.Flush.Failure(root);
            Check(fault?.Writer==writer.WriterId && fault.Path==path && fault.Operation==(failSync?"SYNC":"CLOSE") &&
                Health(writer,root)=="UNAVAILABLE" && emergency==1,"late failure attributed and visible on original route");
            if(rotate)
            {
                bool refused=false;
                try { Ready(writer,root); } catch(EventLogFailure e) { refused=e.NativeCode==10; }
                Check(refused && Health(writer,root)=="UNAVAILABLE","next affected call refused after rotation");
            }
        }
        else Check(emergency==0 && Health(writer,root)=="CLOSED","CLOSED only after successful completion");
    }

    private static void TwoDestinations()
    {
        // Bind the fork's real writer to synthetic private staging only.
        // Do not read or initialize a user's per-process native singleton.
        string staging=EventLogReaderTests.Fresh();
        string first=EventLogReaderTests.Fresh(),second=EventLogReaderTests.Fresh();
        CheckDestinations(first,second,staging,null,null);
    }

    internal static void RegisteredDestinations(MutationDatabaseTarget north, MutationDatabaseTarget south, string staging) =>
        CheckDestinations(Path.Combine(north.InstanceRoot,"eventlog"),Path.Combine(south.InstanceRoot,"eventlog"),
            staging,north,south);

    private static void CheckDestinations(string first,string second,string staging,
        MutationDatabaseTarget? north,MutationDatabaseTarget? south)
    {
        var clock=new Clock();
        int calls=0, notices=0;
        using var writer=new EventLogWriter("SQLITE_FORK",null,_=>notices++,
            flushClock:clock,synchronize:h=>{if(++calls==1)throw new IOException();RandomAccess.FlushToDisk(h);});
        Check(clock.Armed && clock.Due==60,"fork default armed at one minute");
        // Only the standalone synthetic case supplies its own store.
        if(north is null)
        {
            var store=new EventLogCustody(staging,writer.WriterId,eventVersion:4);
            typeof(EventLogWriter).GetField("custody",System.Reflection.BindingFlags.Instance|
                System.Reflection.BindingFlags.NonPublic)!.SetValue(writer,store);
        }
        EventLogSchema.Correlation Register(string root, MutationDatabaseTarget? registered)
        {
            var instance=Path.GetDirectoryName(root)!;
            var target=registered ?? new MutationDatabaseTarget(instance+".DLDB",instance,Guid.NewGuid(),
                new string('0',64),new string('a',64),new string('b',128));
            var c=new EventLogSchema.Correlation(DatabaseId:target.InstanceId,LocationId:Guid.NewGuid(),
                GenerationId:Guid.NewGuid(),ConnectionId:Guid.NewGuid());
            Check(writer.RegisterTarget(target,c.ConnectionId)==root,"validated database path");
            return c;
        }
        var a=Register(first,north); var b=Register(second,south);
        writer.Emit("COMPONENT_STARTED",new{reason="MODULE_INITIALIZED"},new(),NativeEventLog.UserSink,"DATABASE");
        Check(Directory.GetFiles(staging,"*.jsonl").Length==0 && !Directory.Exists(Path.Combine(staging,"health")),
            "unbound fork staging does not claim readability");
        var detail=new{ready_scope="DATABASE"};
        writer.Emit("COMPONENT_READY",detail,a,first,"DATABASE");
        writer.Emit("COMPONENT_READY",detail,b,second,"DATABASE");
        clock.Fire(60);writer.Flush.CurrentJob.WaitAsync(Limit).GetAwaiter().GetResult();
        Check(calls==2 && notices==1 && writer.Flush.Failure(first)?.Writer==writer.WriterId &&
            writer.Flush.Failure(second) is null && Health(writer,first)=="UNAVAILABLE","fork sync failure attributed to one destination");
        bool refused=false;
        try { writer.Check(a,NativeEventLog.UserSink,"DATABASE"); } catch(EventLogFailure) {refused=true;}
        Guid id=writer.Emit("COMPONENT_READY",detail,b,second,"DATABASE");
        using var input=new FileStream(Directory.GetFiles(second,"*.jsonl").Single(),FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
        using var reader=new StreamReader(input);
        Check(refused && reader.ReadToEnd().Contains(id.ToString()) && Health(writer,first)=="UNAVAILABLE" &&
            Health(writer,second)=="RECOVERING","failed connection fenced, unrelated captured work still served");
    }

    private static void NewerReceipt()
    {
        string root=EventLogReaderTests.Fresh();
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{});
        Start(writer,root);
        string path=Path.Combine(root,"health",writer.WriterId+".json");
        var receipt=System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllBytes(path))!;
        receipt["revision"]="2";
        byte[] newer=JsonSerializer.SerializeToUtf8Bytes(receipt);
        EventLogFile.Publish(path,newer,true);
        bool refused=false;
        try { Ready(writer,root); } catch(EventLogFailure) { refused=true; }
        Check(refused && File.ReadAllBytes(path).SequenceEqual(newer),"ahead-of-index receipt never overwritten");
    }

    private static void ForegroundClose()
    {
        var day=DateTimeOffset.UtcNow;
        string root=EventLogReaderTests.Fresh();
        int failures=0;
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>failures++,()=>day,periodicFlush:false,
            close:f=>{EventLogFile.Close(f);throw new IOException();});
        Start(writer,root);day=day.AddDays(1);
        bool refused=false;
        try { Ready(writer,root); } catch(EventLogFailure) { refused=true; }
        Check(refused && failures>0 && writer.Flush.Failure(root)?.Operation=="CLOSE" &&
            Health(writer,root)=="UNAVAILABLE","synchronous rotation failure latched with timer disabled");
    }

    internal static void RealMinute()
    {
        string root=EventLogReaderTests.Fresh();
        int calls=0;
        var elapsed=Stopwatch.StartNew();
        using var completed=new ManualResetEventSlim();
        using var writer=new EventLogWriter("LEDGER_SERVICE",null,_=>{},
            synchronize:h=>{RandomAccess.FlushToDisk(h);Interlocked.Increment(ref calls);completed.Set();});
        Start(writer,root);
        Check(completed.Wait(TimeSpan.FromSeconds(75)) && calls==1 && elapsed.Elapsed.TotalSeconds>=59.9,
            "system timer, measured real successful disk sync");
        Console.WriteLine($"elapsed_ms={elapsed.Elapsed.TotalMilliseconds} calls={calls}");
        Stop(writer,root);
        writer.ShutdownCompletion.WaitAsync(Limit).GetAwaiter().GetResult();
        Check(calls==1 && Health(writer,root)=="CLOSED","actual timer stopped, healthy close");
    }

    private sealed class Clock : TimeProvider, ITimer
    {
        private long now;
        private TimerCallback callback = null!;
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => Interlocked.Read(ref now);
        public bool Armed { get; private set; }
        public long Due { get; private set; }
        public void Advance(int seconds) => Interlocked.Add(ref now, seconds);
        public override ITimer CreateTimer(TimerCallback tick, object? state, TimeSpan delay, TimeSpan period)
        {
            callback = tick;
            Change(delay, period);
            return this;
        }
        public bool Change(TimeSpan delay, TimeSpan period)
        {
            if (delay <= TimeSpan.Zero || delay > TimeSpan.FromMinutes(1) || period != Timeout.InfiniteTimeSpan)
                throw new Exception("Unexpected rearm");
            Due = now + (long)delay.TotalSeconds;
            return Armed = true;
        }
        public void Fire(int seconds)
        {
            if (!Armed || now + seconds < Due) throw new Exception("Not due");
            Advance(seconds);
            Armed = false;
            callback(null);
        }
        public void InjectOverlap() => callback(null);
        public void Dispose() => Armed = false;
        public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
    }
}
