#nullable enable
using System;
using System.IO;
using System.Threading;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Coordinator only. Caller keeps original immutable file locks and process
// handles alive until the authenticated inventory is sealed and reconciled.
internal sealed unsafe class Measured05 : CollectorB.IChecked {
    internal sealed record FilePin(FileStream Lock,string Path,string ObservedSha256);
    internal sealed record Birth(SafeProcessHandle Process,SafeProcessHandle Parent,long Created,long Until);
    internal interface IOriginal06 {
        Birth Original(int role);
        void RecordClose(int role,nint acquired,bool closed,int error);
    }
    internal interface ISite : IOriginal06 {
        object DecodeOriginals(AcquisitionAudit.Origin actor, ReadOnlySpan<ScopedFeed.Frame> frozen);
        (string Stream,string Receipt) ResolveAndRetain(AcquisitionAudit.Origin actor,object originals,object authoritativeProjection);
        CollectorB.Proofs Retirement(AcquisitionAudit.Origin actor,System.Collections.Generic.IReadOnlyList<ScopedFeed.Frame> rows,bool adverse,int seq,bool terminal);
        void RequireBound(BParent.Plan plan,WinHost.Image observer,string prior,string scope,string directory,FilePin[] locked,int[][] roles,long limit);
        void JoinBeforeConfirmation(string proposal);
        void Lost();
    }
    [DllImport("kernel32",SetLastError=true)] static extern bool DuplicateHandle(nint from,SafeFileHandle file,SafeProcessHandle target,out nint remote,uint access,bool inherit,uint flags);
    [DllImport("kernel32")] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int kind,byte* info,uint n);
    [DllImport("kernel32")] static extern uint GetProcessId(SafeProcessHandle h);
    [DllImport("kernel32")] static extern bool GetProcessTimes(SafeProcessHandle h,out long born,out long end,out long kernel,out long user);
    [DllImport("kernel32")] static extern uint WaitForSingleObject(SafeProcessHandle h,uint wait);
    readonly BParent.Plan plan; readonly WinHost.Image observer; readonly string prior,dir;
    readonly FilePin[] files; readonly int[][] pins; readonly long limit;
    readonly ISite site;
    internal Site02 Source=>(Site02)site;
    readonly Func<object,byte[],byte[],object> readBuffered; // pinned Join-Buffered05
    int used,next,preparing;
    string? prepared;
    internal void Prepare02(BParent.Plan actual,WinHost.Image image,string previous,string scope){
        Need(Interlocked.Exchange(ref preparing,1)==0&&actual==plan&&observer==image&&prior==previous);
        Live();site.RequireBound(plan,image,prior,scope,dir,(FilePin[])files.Clone(),Array.ConvertAll(pins,x=>(int[])x.Clone()),limit);Live();
        prepared=scope;
    }
    nint mapping;
    SafeProcessHandle? actor;
    readonly Birth?[] original=new Birth?[6];
    [DllImport("kernel32",SetLastError=true,EntryPoint="DuplicateHandle")]
    static extern bool Borrow(SafeProcessHandle source,nint handle,nint target,out nint copy,uint access,bool inherit,uint flags);
    [DllImport("kernelbase")] static extern bool CompareObjectHandles(nint copy,SafeProcessHandle originalHandle);
    [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(nint h);
    internal static Birth VerifyTake06(IOriginal06 site,SafeProcessHandle actor,SafeProcessHandle parent,
        int role,ulong remote,long limit){
        Need(remote>0&&remote<=uint.MaxValue&&!parent.IsInvalid&&!parent.IsClosed);
        var r=site.Original(role);
        Need(r.Created>0&&r.Created<System.Diagnostics.Stopwatch.GetTimestamp()&&r.Until<=limit);
        Need(Borrow(actor!,checked((nint)remote),-1,out nint copy,0x101000,false,0));
        try{
            Need(CompareObjectHandles(copy,r.Process)&&WaitForSingleObject(r.Process,0)==258&&WaitForSingleObject(r.Parent,0)==258);
            Need(CompareObjectHandles(parent.DangerousGetHandle(),r.Parent));
        }finally{
            bool ok=CloseHandle(copy);int error=ok?0:Marshal.GetLastWin32Error();
            site.RecordClose(role,copy,ok,error);Need(ok);
        }
        Need(System.Diagnostics.Stopwatch.GetTimestamp()<r.Until);
        return r;
    }
    internal static void Match06(Birth r,ReadOnlySpan<byte> frame){
        Need(frame.Length==72);
        var t=MemoryMarshal.Cast<byte,long>(frame);
        Identity(r.Process,t[0],t[2]);Identity(r.Parent,t[1],t[3]);
        Need(t[4]==r.Created&&t[5]==r.Until);
    }
    internal void OnTaken(int role,ulong remote){
        Live();Need(role==next&&role<6&&remote>0&&remote<=uint.MaxValue&&actor!=null);
        var r=VerifyTake06(site,actor!,role==0?actor!:original[role==1?0:1]!.Process,role,remote,limit);
        var v=(long*)(mapping+1200+role*64);
        v[1]=GetProcessId(r.Process);v[2]=GetProcessId(r.Parent);
        Need(GetProcessTimes(r.Process,out var birth,out _,out _,out _));
        Need(GetProcessTimes(r.Parent,out var parentBirth,out _,out _,out _));
        v[3]=birth;v[4]=parentBirth;v[5]=r.Created;v[6]=r.Until;
        original[next++]=r;
        Live();Need(System.Diagnostics.Stopwatch.GetTimestamp()<r.Until);
        Volatile.Write(ref *(int*)v,1);
    }
    internal Measured05(ISite trusted,BParent.Plan p,WinHost.Image image,string bound,string directory,
                        FilePin[] held,int[][] roles,long originalQpcLimit,Func<object,byte[],byte[],object> join){
        readBuffered=join;
        site=trusted;plan=p;observer=image;prior=bound;dir=directory;
        files=(FilePin[])held.Clone();pins=Array.ConvertAll(roles,x=>(int[])x.Clone());limit=originalQpcLimit;
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("B measured preflight HOLD");}
    void Live()=>Need(Environment.TickCount64<plan.Until&&System.Diagnostics.Stopwatch.GetTimestamp()<limit);
    static void PathField(byte* p,string s){
        Need(s.Length>0&&s.Length<512&&Path.IsPathFullyQualified(s)&&Path.GetFullPath(s)==s&&!s.Contains('\0'));
        s.AsSpan().CopyTo(new Span<char>(p,512));((char*)p)[s.Length]='\0';
    }
    // While original observer remains suspended. Only the inherited, unnamed
    // control mapping is used. The target duplicates are never inheritable.
    internal void Attach(nint page,SafeProcessHandle peer,string scope,BParent.Plan actual,WinHost.Image image,string previous){
        Need(Interlocked.Exchange(ref used,1)==0&&actual==plan&&observer==image&&prior==previous);
        Need(prepared==scope);Live();((Site02)site).BindObserver(peer);
        Need(files.Length==image.PlannedLocks&&files.Length is >0 and <=512&&pins.Length==6);
        byte* m=(byte*)page+33579008;
        Need(*(int*)m==0);mapping=(nint)m;actor=peer;
        *(int*)(m+4)=files.Length;*(long*)(m+8)=limit;
        Convert.FromHexString(scope).CopyTo(new Span<byte>(m+16,32));
        PathField(m+48,dir);
        int[] expected={1,4,1,5,5,5};
        for(int i=0;i<6;i++){
            Need(pins[i].Length==expected[i]);
            for(int j=0;j<pins[i].Length;j++){
                int index=pins[i][j];Need((uint)index<(uint)files.Length);
                *(int*)(m+1072+4*(5*i+j))=index;
            }
        }
        for(int i=0;i<files.Length;i++){
            var f=files[i];byte* row=m+2048+i*1056;
            Live();PathField(row+32,f.Path);
            Need(f.Lock.Name==f.Path&&!f.Lock.CanWrite&&f.Lock.CanRead);
            // RandomAccess preserves the original stream position.
            byte[] bytes=new byte[65536];long pos=0,end=f.Lock.Length;
            using var digest=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            while(pos<end){
                Live();int n=RandomAccess.Read(f.Lock.SafeFileHandle,bytes,pos);
                Need(n>0);digest.AppendData(bytes,0,n);pos=checked(pos+n);
            }
            Need(pos==end&&end>0&&end==f.Lock.Length&&Convert.ToHexString(digest.GetHashAndReset())==f.ObservedSha256);
            Need(GetFileInformationByHandleEx(f.Lock.SafeFileHandle,18,row+8,24));
            Live();Need(DuplicateHandle(-1,f.Lock.SafeFileHandle,peer,out nint remote,0,false,2));
            *(nint*)row=remote; // owned by observer. No retry or credit on partial publication.
        }
        Live();Volatile.Write(ref *(int*)m,1);
    }
    // Independent creation source, not derived from the observer's Started record.
    // Compare through the original handles while still held, before granting buffered evidence.
    static void Identity(SafeProcessHandle handle,long pid,long birth){
        Need(!handle.IsClosed&&!handle.IsInvalid&&pid>0&&GetProcessId(handle)==pid&&
            GetProcessTimes(handle,out long actual,out _,out _,out _)&&actual==birth&&birth>0);
    }
    public (string Stream,string Receipt) Buffered(AcquisitionAudit.Origin origin,System.Collections.Generic.IReadOnlyList<ScopedFeed.Frame> rows){
        Live();int index=0;
        foreach(var row in rows)if(row.Kind==ScopedFeed.Tag.Started){
            Need(row.Role==index&&row.Data.Length==72);
            var r=original[index++]??throw new InvalidDataException();
            var v=MemoryMarshal.Cast<byte,long>(row.Data.Span);
            Identity(r.Process,v[0],v[2]);Identity(r.Parent,v[1],v[3]);
            Need(v[4]==r.Created&&v[5]==r.Until&&r.Created>0&&r.Created<row.Observed&&row.Observed<r.Until&&r.Until<=limit);
        }
        Need(index==6&&rows.Count>0&&rows[rows.Count-1].Kind==ScopedFeed.Tag.Buffered);
        Live();var frozen=System.Linq.Enumerable.ToArray(rows);
        var originals=site.DecodeOriginals(origin,frozen);
        Need(frozen.Length>=3&&frozen[^3].Kind==ScopedFeed.Tag.Boundary06&&
             frozen[^2].Kind==ScopedFeed.Tag.Stage&&
             System.Linq.Enumerable.Count(frozen,x=>x.Kind==ScopedFeed.Tag.Boundary06)==1);
        Live();var projection=readBuffered(originals,frozen[^1].Data.ToArray(),frozen[^3].Data.ToArray());
        Need(projection!=null);Live();
        var result=site.ResolveAndRetain(origin,originals,projection!);Live();return result;
    }
    public CollectorB.Proofs Retirement(AcquisitionAudit.Origin o,System.Collections.Generic.IReadOnlyList<ScopedFeed.Frame> rows,bool adverse,int seq,bool terminal)
    {
        long end=adverse?plan.Cleanup:plan.Until;
        Need(Environment.TickCount64<end);
        if(!adverse)Live();
        var result=site.Retirement(o,rows,adverse,seq,terminal);
        if(!adverse)Live();
        Need(Environment.TickCount64<end);
        return result;
    }
    internal void Complete(string h){Live();site.JoinBeforeConfirmation(h);Live();}
    internal void Lost()=>site.Lost();
}
