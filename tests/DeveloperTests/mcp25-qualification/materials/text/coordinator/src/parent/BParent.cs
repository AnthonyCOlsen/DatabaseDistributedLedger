using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// Trusted independent parent only. Run once outside the observer and both counted jobs.
// Reuse exact HQ05 Attempt04. The proof fixture has no map, journal or key.
internal static unsafe partial class BParent
{
    internal sealed record Plan(string Root, string Allocation, string Frozen, string Boot,
        string Fixture, string RuntimePlan, string Release, long Until, long Cleanup);
    internal sealed record Capture(byte[] Raw, string Stream, long Last, long OutEof, long ErrEof);
    internal sealed record Slot(string Name, string Original, bool Attempted, bool Closed, uint Error);
    internal sealed record Inventory(string Reference, string PumpJoin, string ReaderJoin,
        string CaptureDrain, string Watchdog, string FixturePipes, string AcquisitionAudit, IReadOnlyDictionary<string,string> Acquired,
        IReadOnlyList<Slot> Closed, int PlannedLocks);

    // Only the pre-existing approved process owner and verifier supply these.
    // No callback accepts a worker's assertion or opens a process by number.
    internal interface IHost
    {
        // Exact allowlist {map, owner process wait handle}. Keep the original process/thread under the independent
        // supervisor, including interrupted creation. Return an owned process HANDLE.
        SafeProcessHandle CreateObserverSuspended(nint map,nint owner,string scope,Plan plan);
        void ResumeVerified(SafeProcessHandle original);
        // Return the existing independently resolved B receipt, matching the original
        // Read-BufferedB and Observer03 join, not a second invocation or re-parsed timeline.
        string ResolveBuffered(string scope,Capture frozen,string typedReference);
        Inventory ResolveInventory(string scope,string reference,bool adverse,int sequence,bool terminal);
        bool ObserverRetired {get;}
        void Veto(int first);
        void CheckLive(); // retained cancellation and loss latch, no post-close scans
        void FinishObserver(SafeProcessHandle original,long cleanup); // retire or retain original
    }
    [DllImport("kernel32.dll",ExactSpelling=true)]
    static extern nint CreateFileMappingW(nint file,nint attrs,uint protection,uint hi,uint lo,nint name);
    [DllImport("kernel32.dll")] static extern nint MapViewOfFile(nint file,uint rights,uint hi,uint lo,nuint len);
    [DllImport("kernel32.dll")] static extern bool UnmapViewOfFile(nint address);
    [DllImport("kernel32.dll")] static extern nint GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool DuplicateHandle(nint src,nint original,nint destination,
        out nint copy,uint rights,bool inherit,uint options);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(nint h);
    [DllImport("kernel32.dll")] static extern bool SetHandleInformation(nint h,uint mask,uint value);
    [DllImport("kernel32.dll")] static extern uint GetProcessId(SafeProcessHandle h);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeProcessHandle h,uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(SafeProcessHandle h,out uint code);

    static void Need(bool ok){if(!ok)throw new InvalidDataException("B HOLD");}
    static byte[] Id(string s){
        Need(s.Length==64 && s!=new string('0',64));
        var a=Convert.FromHexString(s);Need(Convert.ToHexString(a)==s);return a;
    }
    static string Hash(params string[] fields)=>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(string.Join("|",fields))));
    static long Now=>Environment.TickCount64;
    static ref int Cell(nint p,int offset)=>ref *(int*)(p+offset);
    static Span<byte> Part(nint p,int offset,int n=32)=>new((void*)(p+offset),n);
    static string ReadId(nint p,int offset){
        string s=Convert.ToHexString(Part(p,offset));_=Id(s);return s;
    }
    static void Match(nint p,int offset,string expected)=>
        Need(CryptographicOperations.FixedTimeEquals(Part(p,offset),Id(expected)));
    static void Step(nint p,int from,int to)=>Need(Interlocked.CompareExchange(ref Cell(p,4),to,from)==from);
    static int First(nint p,int reason){
        if(p==0)return reason;
        int prior=Interlocked.CompareExchange(ref Cell(p,0),reason,0);
        return prior==0?reason:prior;
    }
    static void Current(nint p,Plan plan,IHost host){
        host.CheckLive();
        Need(Volatile.Read(ref Cell(p,0))==0 && Now<plan.Until);
    }
    static void Await(nint p,Plan plan,IHost host,SafeProcessHandle peer,int old,int wanted,ScopedFeed feed){
        for(;;){
            Current(p,plan,host);
            feed.Poll();
            int phase=Volatile.Read(ref Cell(p,4));
            if(phase==wanted)return;
            Need(phase==old || (old==3 && wanted==5 && phase==4)); // provisional is not a candidate
            uint status=WaitForSingleObject(peer,1);
            if(status==0 && wanted==9 && Volatile.Read(ref Cell(p,4))==9)return;
            Need(status==258);
        }
    }
    // This reference is deliberately distinct from SHA256(raw). The stream token
    // identifies the separately held file/pipe, lifetime and authenticated raw record.
    static string CheckB(nint p,string scope,IHost host,bool owner06=false){
        int len=Volatile.Read(ref Cell(p,376));Need(len>0 && len<=8192);
        long Tick(int i)=>BinaryPrimitives.ReadInt64LittleEndian(Part(p,i,8));
        var c=new Capture(Part(p,380,len).ToArray(),ReadId(p,320),Tick(352),Tick(360),Tick(368));
        string sha=Convert.ToHexString(SHA256.HashData(c.Raw));
        string typed=Hash(owner06?"C-CAPTURE-01":"B-CAPTURE-01",scope,c.Stream,
            FormattableString.Invariant($"{c.Last}|{c.OutEof}|{c.ErrEof}|{len}"),sha);
        Need(c.Stream!=sha && c.Stream!=typed && typed!=sha);
        string receipt=host.ResolveBuffered(scope,c,typed);
        Need(receipt!=sha && receipt!=typed && receipt!=c.Stream);
        Match(p,128,receipt);
        return receipt;
    }
    internal static void CheckInventory(Inventory inv,string expected,bool adverse,bool typed=false,bool ownerOnly=false){
        Need(inv.Reference==expected && inv.Acquired.Count==inv.Closed.Count);
        var names=new HashSet<string>(StringComparer.Ordinal);
        var refs=new HashSet<string>(StringComparer.Ordinal){expected};
        foreach(string proof in new[]{inv.PumpJoin,inv.ReaderJoin,inv.CaptureDrain,inv.Watchdog,inv.FixturePipes,inv.AcquisitionAudit}){
            _=Id(proof);Need(refs.Add(proof));
        }
        foreach(var row in inv.Closed){
            _=Id(row.Original);
            Need(names.Add(row.Name) && refs.Add(row.Original) && row.Attempted && row.Closed &&
                 row.Error==0 && inv.Acquired.TryGetValue(row.Name,out string? known) && row.Original==known);
        }
        // Adverse uses the independently audited actual acquisition prefix. A partial
        // start cannot require six processes that were never created.
        if(adverse)return;
        Need(inv.PlannedLocks>0 && !(typed&&ownerOnly)&&inv.PlannedLocks==names.Count-(ownerOnly?6:8) && names.Contains("Port.0") &&
             names.Contains("InnerJob.0"));
        for(int i=0;i<(ownerOnly?4:typed?5:6);i++)Need(names.Contains("Process."+i));
        if(typed)Need(names.Contains("HelperDuplicate.0"));
        for(int i=0;i<inv.PlannedLocks;i++)Need(names.Contains("LockedFile."+i));
    }
    readonly record struct Pending(int Sequence,string Proof,byte[] Prior);
    static Pending? AfterFailure(nint p,Plan plan,IHost host,IBoundB journal,byte[] bound,SafeProcessHandle? peer,
                             string scope,int first,ScopedFeed? feed,IStage05? typed){
        if(Now>=plan.Cleanup)return null;
        byte[] head=journal.Reject(Id(typed?.Failure(first)??Hash("B-FAIL",scope,first.ToString("X8"))),bound);
        typed?.Rejected(head);
        if(p==0 || peer==null || peer.IsInvalid || peer.IsClosed)return null;
        var used=new HashSet<string>(StringComparer.Ordinal);
        for(int i=0;i<128 && Now<plan.Cleanup;){
            int n=Volatile.Read(ref Cell(p,8572));
            Need(n>=i && n<=128);
            if(n==i){
                uint status=WaitForSingleObject(peer,1);
                if(status==0 && Volatile.Read(ref Cell(p,8572))==i)return null;
                Need(status==0||status==258); continue;
            }
            int at=8576+36*i, final=Volatile.Read(ref Cell(p,at));
            string proof=ReadId(p,at+4);
            Need((final==0||final==1)&&used.Add(proof));
            feed!.Poll(true);
            var inv=host.ResolveInventory(scope,proof,true,i,final==1);
            Need(inv.Reference==proof);
            if(final==1)CheckInventory(inv,proof,true);
            Need(Now<plan.Cleanup);
            if(final==1)return new Pending(i,proof,head);
            head=journal.ObserveCleanup(i++,Id(proof),head,false);
        }
        return null;
    }
    // No retries. The trusted parent supplies its confirmed immutable authorization
    // and absolute same-boot expiries, never durations supplied by an observer.
    internal static string Run(Plan plan,IHost host,IBoundB journal,string predecessor,Collector02 local){
        try{
            var bound=Id(predecessor);
            journal.Claim(plan,(byte[])bound.Clone());
            string head=Once(plan,host,journal,bound,local);
            host.CheckLive();Need(Now<plan.Until);
            journal.Finish(Id(head));
            host.CheckLive();Need(Now<plan.Until);
            return head;
        }catch{journal.Invalidate();throw;}
    }
    static string Once(Plan plan,IHost host,IBoundB journal,byte[] bound,Collector02? local,IStage05? typed=null,Func<byte[]>? seal02=null){
        Need((local==null)!=(typed==null));
        Need(Environment.Is64BitProcess && OperatingSystem.IsWindows() &&
             Now<plan.Until && plan.Until<plan.Cleanup && plan.Release.Length==32 &&
             Convert.ToHexString(Convert.FromHexString(plan.Release)).ToLowerInvariant()==plan.Release &&
             plan.Release!=new string('0',32));
        _=Id(plan.Boot);_=Id(plan.Fixture);_=Id(plan.RuntimePlan);_=Id(plan.Frozen);
        string immutable=Hash("B-PLAN-01",plan.Allocation,plan.Frozen,plan.Fixture,plan.RuntimePlan,
            plan.Release,FormattableString.Invariant($"{plan.Until}|{plan.Cleanup}"));
        {
            string scope=typed?.Scope??Hash("B-GRANT-01",immutable,plan.Boot,Convert.ToHexString(bound));
            nint map=0,p=0;ScopedFeed? feed=null;
            SafeProcessHandle? peer=null;
            bool writing=false,finishing=false,duplicatesClosed=false;
            Pending? pending=null;
            try{
                map=CreateFileMappingW(-1,0,4,0,ScopedFeed.Bytes,0);Need(map!=0);
                p=MapViewOfFile(map,6,0,0,ScopedFeed.Bytes);Need(p!=0);
                *(long*)(p+8)=plan.Until;*(long*)(p+16)=plan.Cleanup;
                Cell(p,24)=Environment.ProcessId;
                Id(scope).AsSpan().CopyTo(Part(p,32));
                bound.AsSpan().CopyTo(Part(p,64));
                Current(p,plan,host);
                nint self=GetCurrentProcess();
                // Launcher serializes the short inheritance window. No other child launch.
                Need(DuplicateHandle(self,self,self,out nint owner,0x101000,true,0));
                try{
                    Need(SetHandleInformation(map,1,1));
                    peer=host.CreateObserverSuspended(map,owner,scope,plan);
                }finally{
                    bool reset=SetHandleInformation(map,1,0);
                    bool released=CloseHandle(owner);
                    duplicatesClosed=reset&&released;
                    Need(duplicatesClosed);
                }
                uint pid=GetProcessId(peer);
                Need(pid!=0 && pid!=(uint)Environment.ProcessId && WaitForSingleObject(peer,0)==258);
                Cell(p,28)=unchecked((int)pid);
                if(typed!=null){
                    var stageHash=(seal02??throw new InvalidDataException())();
                    Need(stageHash.Length==32&&Part(p,16000).IndexOfAnyExcept((byte)0)<0);
                    stageHash.AsSpan().CopyTo(Part(p,16000));
                    feed=typed.Attach(p,peer,scope);
                }
                else{
                    local!.Attached(p,peer,scope);
                    feed=new ScopedFeed(p,peer,scope,'B',plan.Until,plan.Cleanup,local.Endpoint,local.Source);
                }
                Current(p,plan,host);Step(p,0,1);
                host.ResumeVerified(peer);
                Await(p,plan,host,peer,1,2,feed);
                Need(Part(p,96).SequenceEqual(bound));
                Current(p,plan,host);Step(p,2,3);
                Await(p,plan,host,peer,3,5,feed);
                string checkedB="",retirement="";
                if(typed!=null)typed.MatchCut(5);
                else{
                    checkedB=CheckB(p,scope,host);
                    retirement=ReadId(p,160);Need(retirement!=checkedB);
                    CheckInventory(host.ResolveInventory(scope,retirement,false,0,true),retirement,false);
                }
                Current(p,plan,host);
                byte[] challenge=RandomNumberGenerator.GetBytes(32);
                challenge.AsSpan().CopyTo(Part(p,192));
                Step(p,5,6);
                Await(p,plan,host,peer,6,7,feed);
                Need(Part(p,224).SequenceEqual(challenge));
                Current(p,plan,host);
                byte[] head;
                if(typed!=null){
                    try{head=typed.Submit(challenge);}
                    finally{writing=typed.Writing;}
                }else{
                    writing=true;
                    head=journal.Commit(Id(Hash("B-ONLY",scope,checkedB,retirement,
                        Convert.ToHexString(challenge))),bound);
                    Current(p,plan,host);local!.Durable(head);
                }
                if(typed!=null)Current(p,plan,host);
                head.AsSpan().CopyTo(Part(p,256));
                Step(p,7,8);
                Await(p,plan,host,peer,8,9,feed);
                Need(Part(p,288).SequenceEqual(head));
                for(;;){
                    Current(p,plan,host);
                    uint status=WaitForSingleObject(peer,1);
                    if(status==0)break;
                    Need(status==258);
                }
                Need(GetExitCodeProcess(peer,out uint code)&&code==0);
                feed.Complete();finishing=true;
                host.FinishObserver(peer,plan.Cleanup);
                Need(peer.IsClosed);
                Current(p,plan,host);
                Need(Interlocked.CompareExchange(ref Cell(p,0),-1,0)==0 && Now<plan.Until);
                return Convert.ToHexString(head); // provisional until map closure, ACK and verified finish
            }catch{
                int first=First(p,0x30001);
                if(typed!=null)typed.Failed(first);else local!.Failed(first);try{host.Veto(first);}
                finally{if(!writing && first>0)pending=AfterFailure(p,plan,host,journal,bound,peer,scope,first,feed,typed);}
                throw;
            }finally{
                try{if(peer!=null && !finishing)host.FinishObserver(peer,plan.Cleanup);}
                finally{
                    try{if(typed!=null)typed.BeforeUnmap();else local!.BeforeUnmap();}
                    finally{
                        feed?.Dispose();
                        bool view=p==0 || UnmapViewOfFile(p);
                    bool closed=map==0 || CloseHandle(map);
                    Need(view && closed);
                        if(typed!=null)typed.AfterClose();else local!.AfterClose();
                    }
                }
                // The adverse observer record alone cannot retire its own creator.
                if(pending is Pending end && duplicatesClosed && host.ObserverRetired &&
                   peer!=null && peer.IsClosed && Now<plan.Cleanup)
                    journal.ObserveCleanup(end.Sequence,Id(end.Proof),end.Prior,true);
            }
        }
    }
}
