#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using static BParent;

// Windows x64 test-only. One trusted parent, one synchronous creator, one observer.
// All fixture descendants may run only in the two original nested jobs.
// This outer kill domain never substitutes for either counted job.
internal sealed unsafe class WinHost : BParent.IHost
{
    [StructLayout(LayoutKind.Sequential)]
    struct PI { public nint Process, Thread; public uint Pid, Tid; }
    [StructLayout(LayoutKind.Explicit,Size=112)]
    struct Startup {
        [FieldOffset(0)] public uint Size;
        [FieldOffset(104)] public nint List;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Identity { public ulong Volume,First,Second; }
    const string K="kernel32.dll";
    [DllImport(K)] static extern bool GetHandleInformation(nint h,out uint flags);
    [DllImport(K)] static extern bool InitializeProcThreadAttributeList(nint list,int count,int flags,ref nuint bytes);
    [DllImport(K)] static extern bool UpdateProcThreadAttribute(nint list,uint flags,nuint attribute,void* value,nuint size,nint old,nint prior);
    [DllImport(K)] static extern void DeleteProcThreadAttributeList(nint list);
    [DllImport(K,ExactSpelling=true,CharSet=CharSet.Unicode)]
    static extern bool CreateProcessW(string image,char* command,nint pa,nint ta,bool inherit,uint flags,
                                      char* env,string directory,ref Startup si,out PI pi);
    [DllImport(K,ExactSpelling=true)] static extern nint CreateJobObjectW(nint security,nint name);
    [DllImport(K)] static extern bool SetInformationJobObject(nint job,int info,void* bytes,uint length);
    [DllImport(K)] static extern bool QueryInformationJobObject(nint job,int info,void* bytes,uint length,out uint returned);
    [DllImport(K)] static extern bool TerminateProcess(nint process,uint code);
    [DllImport(K)] static extern bool TerminateJobObject(nint job,uint code);
    [DllImport(K)] static extern bool IsProcessInJob(nint proc,nint job,out bool member);
    [DllImport(K)] static extern uint GetProcessId(nint h);
    [DllImport(K)] static extern uint GetThreadId(nint h);
    [DllImport(K)] static extern uint GetProcessIdOfThread(nint h);
    [DllImport(K)] static extern bool GetProcessTimes(nint h,out long created,out long ended,out long kernel,out long user);
    [DllImport(K,ExactSpelling=true)] static extern bool QueryFullProcessImageNameW(nint h,uint flags,char* path,ref uint size);
    [DllImport(K)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int what,out Identity id,uint size);
    [DllImport(K)] static extern uint ResumeThread(nint thread);
    [DllImport(K)] static extern uint WaitForSingleObject(nint h,uint milliseconds);
    [DllImport(K)] static extern bool GetExitCodeProcess(nint h,out uint exit);
    [DllImport(K,SetLastError=true)] static extern bool CloseHandle(nint h);

    internal sealed record Image(string Absolute,string Sha256,int PlannedLocks);
    internal sealed record Close(string Name,nint Original,bool Closed,int Error);
    readonly List<Close> closes=new(3);
    internal IReadOnlyList<Close> Closure => closes.AsReadOnly();
    readonly Plan frozen;
    readonly Image image;
    readonly BRecords records;
    readonly RetainedD? typed;
    readonly CancellationToken stop;
    readonly object custody=new();
    nint job;
    PI pi;
    SafeProcessHandle? peer;
    Thread? timer;
    int used,first,done;
    volatile bool created,resumed,finished;
    bool timerStarted;
    long born;
    public bool ObserverRetired=>ClosedObserver&&Exit==86;
    bool ClosedObserver=>WatchJoined&&created&&CreatorReturned&&Active==0&&
        !KillRequested&&closes.Count==3&&closes.TrueForAll(row=>row.Closed&&row.Error==0);
    internal uint? Exit {get;private set;}
    internal uint? Active {get;private set;}
    internal bool KillRequested {get;private set;}
    internal bool KillConfirmedCall {get;private set;}
    internal bool? LateTermination {get;private set;}
    internal bool CreatorReturned {get;private set;}
    internal bool WatchJoined {get;private set;}
    internal int FirstFailure=>Volatile.Read(ref first);

    // Supplied by the independently checked, frozen fixture entry. Its
    // directory chain and physical pins remain held by the verifier through drain.
    internal WinHost(Plan plan,Image approved,BRecords retained,CancellationToken loss,RetainedD? typedD=null) {
        typed=typedD;
        frozen=plan;image=approved;records=retained;stop=loss;
        Need(OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture==Architecture.X64 &&
             Path.IsPathFullyQualified(image.Absolute)&&Path.GetFullPath(image.Absolute)==image.Absolute&&
             Path.IsPathFullyQualified(frozen.Root)&&Path.GetFullPath(frozen.Root)==frozen.Root&&
             Path.GetPathRoot(frozen.Root) is {Length:3} drive&&drive[1]==':'&&drive[2]=='\\'&&
             Path.GetPathRoot(image.Absolute)==drive&&
             new DriveInfo(drive) is {DriveType:DriveType.Fixed,DriveFormat:"NTFS"}&&
             Path.GetFileName(image.Absolute)=="observer.exe"&&!image.Absolute.Contains('"')&&
             image.PlannedLocks>0&&image.Sha256.Length==64);
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("B host HOLD");}
    static long Now=>Environment.TickCount64;
    public void Veto(int reason){
        Interlocked.CompareExchange(ref first,reason>0?reason:0x41001,0);
        if(created&&!resumed&&!finished)Kill(); // no adverse publisher exists while suspended
    }
    public void CheckLive(){
        if(stop.IsCancellationRequested)Veto(0x41002);
        if(Now>=frozen.Until)Veto(0x41003);
        Need(FirstFailure==0);records.Healthy();
    }
    void Kill(){
        lock(custody){
            if(job!=0&&!KillRequested){
                KillRequested=true;
                KillConfirmedCall=TerminateJobObject(job,0x41004);
            }
        }
    }
    void Watch(){
        // Armed before entering CreateProcessW. No waiting on a creator or
        // evidence callback. A veto leaves live observer cleanup time.
        while(Volatile.Read(ref done)==0){
            if(stop.IsCancellationRequested)Veto(0x41002);
            if(Now>=frozen.Until)Veto(0x41003);
            if(Now>=frozen.Cleanup){Veto(0x41004);Kill();return;}
            Thread.Sleep(1);
        }
    }
    static bool Inherits(nint h)=>h!=0&&h!=-1&&GetHandleInformation(h,out uint f)&&(f&1)!=0;
    static Identity Physical(FileStream stream){
        Need(GetFileInformationByHandleEx(stream.SafeFileHandle,18,out Identity id,24));
        Need(id.First!=0||id.Second!=0);return id;
    }
    void VerifyChild(){
        Need(created&&pi.Pid!=0&&pi.Tid!=0&&pi.Pid!=(uint)Environment.ProcessId&&
             pi.Process!=0&&pi.Thread!=0&&pi.Process!=pi.Thread&&
             GetProcessId(pi.Process)==pi.Pid&&GetThreadId(pi.Thread)==pi.Tid&&
             GetProcessIdOfThread(pi.Thread)==pi.Pid&&WaitForSingleObject(pi.Process,0)==258&&
             WaitForSingleObject(pi.Thread,0)==258&&IsProcessInJob(pi.Process,job,out bool member)&&member);
        Need(GetProcessTimes(pi.Process,out long start,out _,out _,out _)&&start>0);
        if(born==0)born=start;else Need(start==born);
    }
    void Launch(nint map,nint owner,string scope,FileStream locked){
        Need(Inherits(map)&&Inherits(owner)&&map!=owner&&GetProcessId(owner)==(uint)Environment.ProcessId&&
             WaitForSingleObject(owner,0)==258&&GetHandleInformation(job,out uint mask)&&(mask&1)==0);
        nuint size=0;
        Need(!InitializeProcThreadAttributeList(0,2,0,ref size)&&size>0&&size<=65536);
        nint list=Marshal.AllocHGlobal((int)size);
        bool initialized=false;
        try{
            initialized=InitializeProcThreadAttributeList(list,2,0,ref size);Need(initialized);
            nint* pair=stackalloc nint[2]{map,owner};
            nint domain=job;
            Need(UpdateProcThreadAttribute(list,0,0x20002,pair,16,0,0));
            Need(UpdateProcThreadAttribute(list,0,0x2000D,&domain,8,0,0));
            var si=new Startup{Size=112,List=list};
            char[] command=FormattableString.Invariant($"\"{image.Absolute}\" {map:X} {owner:X} {Environment.ProcessId} {scope} {frozen.Until} {frozen.Cleanup}\0").ToCharArray();
            const string env="DOTNET_CLI_TELEMETRY_OPTOUT=1\0DOTNET_GENERATE_ASPNET_CERTIFICATE=false\0"+
                "DOTNET_ROOT=C:\\Program Files\\dotnet\0PATH=C:\\Windows\\System32\0SystemRoot=C:\\Windows\0WINDIR=C:\\Windows\0\0";
            string directory=Path.GetDirectoryName(image.Absolute)!;
            fixed(char* cmd=command, block=env){
                CheckLive();
                bool ok=CreateProcessW(image.Absolute,cmd,0,0,true,0x08080404,block,directory,ref si,out PI result);
                CreatorReturned=true;
                if(!ok)throw new InvalidDataException("observer creation refused");
                pi=result;created=true; // no ownership inferred from failed creation
            }
            CheckLive();VerifyChild();
            char* text=stackalloc char[32768];uint chars=32768;
            Need(QueryFullProcessImageNameW(pi.Process,0,text,ref chars)&&chars>0&&chars<32768);
            string actual=new string(text,0,(int)chars);
            Need(StringComparer.OrdinalIgnoreCase.Equals(actual,image.Absolute));
            using var other=File.Open(actual,FileMode.Open,FileAccess.Read,FileShare.Read);
            Need(Physical(locked).Equals(Physical(other)));
        }finally{
            if(initialized)DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(list);
        }
    }
    public SafeProcessHandle CreateObserverSuspended(nint map,nint owner,string scope,Plan plan){
        Need(Interlocked.Exchange(ref used,1)==0&&plan==frozen&&scope.Length==64);
        CheckLive();
        try{
            if(typed==null)records.Bind(scope,frozen,image);else typed.RequireHost(this,records,scope);
            using var locked=File.Open(image.Absolute,FileMode.Open,FileAccess.Read,FileShare.Read);
            Need(Convert.ToHexString(SHA256.HashData(locked))==image.Sha256);
            job=CreateJobObjectW(0,0);Need(job!=0);
            byte* limits=stackalloc byte[144];new Span<byte>(limits,144).Clear();
            *(uint*)(limits+16)=0x2000; // KILL_ON_JOB_CLOSE, no breakaway or added count limit
            Need(SetInformationJobObject(job,9,limits,144));
            timer=new Thread(Watch){IsBackground=true,Name="B observer expiry"};timer.Start();timerStarted=true;
            Launch(map,owner,scope,locked);
            CheckLive();
            peer=new SafeProcessHandle(pi.Process,false);return peer;
        }catch{
            Veto(0x41005);
            Retire();throw;
        }
    }
    public void ResumeVerified(SafeProcessHandle original){
        Need(!resumed&&ReferenceEquals(peer,original)&&!original.IsClosed&&original.DangerousGetHandle()==pi.Process);
        VerifyChild();CheckLive();
        if(typed==null)records.BindOriginal(pi.Pid,born);else typed.RequireObserver(this,original,pi.Pid,born);CheckLive();
        Need(ResumeThread(pi.Thread)==1);resumed=true;CheckLive();
    }
    public string ResolveBuffered(string scope,Capture frozenCapture,string typedReference){
        Need(typed==null);CheckLive();return records.Resolve(scope,frozenCapture,typedReference);
    }
    public Inventory ResolveInventory(string scope,string reference,bool adverse,int sequence,bool terminal){
        Need(Now<frozen.Cleanup);
        if(!adverse){Need(typed==null);CheckLive();}
        return records.Resolve(scope,reference,adverse,sequence,terminal);
    }
    bool CloseOnce(string name,nint handle){
        bool ok=CloseHandle(handle);
        closes.Add(new Close(name,handle,ok,ok?0:Marshal.GetLastPInvokeError()));
        return ok;
    }
    uint Remaining()=> (uint)Math.Clamp(frozen.Cleanup-Now,0L,(long)int.MaxValue);
    void Retire(){
        Need(!finished);finished=true;
        bool ok=true;
        if(created){
            uint state=WaitForSingleObject(pi.Process,0);
            if(state!=0&&resumed&&FirstFailure!=0){
                // Let the observer detach after its last failure snapshot.
                state=WaitForSingleObject(pi.Process,Remaining());
            }
            if(state!=0){
                Veto(0x41006);
                Kill();
                // A job termination requested while CreateProcessW was blocked
                // cannot certify a later return. Address only our successful PI.
                if(!resumed&&Now>=frozen.Cleanup&&WaitForSingleObject(pi.Process,0)==258)
                    LateTermination=TerminateProcess(pi.Process,0x41008);
                state=WaitForSingleObject(pi.Process,Remaining());
            }
            if(state==0&&GetExitCodeProcess(pi.Process,out uint code))Exit=code;else ok=false;
        }
        Volatile.Write(ref done,1);
        WatchJoined=!timerStarted||timer!.Join((int)Remaining());
        if(!WatchJoined){Veto(0x41007);Kill();throw new InvalidDataException("unjoined watchdog retained");}
        if(job!=0){
            uint* counts=stackalloc uint[12];
            do{
                if(!QueryInformationJobObject(job,1,counts,48,out uint length)||length!=48){Active=null;break;}
                Active=counts[10];
                if(Active==0||Remaining()==0)break;
                Thread.Sleep(1);
            }while(true);
            ok&=Active==0;
        }
        if(created){
            ok&=CloseOnce("observer.thread",pi.Thread);
            ok&=CloseOnce("observer.process",pi.Process);
            peer?.SetHandleAsInvalid();peer?.Dispose();
        }
        if(job!=0)ok&=CloseOnce("observer.job",job);
        Need(ok&&Now<frozen.Cleanup);
    }
    public void FinishObserver(SafeProcessHandle original,long cleanup){
        Need(ReferenceEquals(peer,original)&&cleanup==frozen.Cleanup);
        Retire();
        if(FirstFailure==0){Need(resumed&&ClosedObserver&&Exit==0);Coordinator01.ObservedClosed05(frozen,image,this);}
    }
}
