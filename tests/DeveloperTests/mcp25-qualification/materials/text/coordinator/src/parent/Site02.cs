#nullable enable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using T=ScopedFeed.Tag;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;

// Trusted serial coordinator. Files remain owned by the approved common
// attempt. Only the private non-inheritable duplicates below belong here.
internal sealed partial class Site02 : Measured05.ISite
{
    [DllImport("kernel32",SetLastError=true)] static extern bool DuplicateHandle(
        SafeProcessHandle source,nint h,nint self,out nint copy,uint access,bool inherit,uint flags);
    [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(nint h);
    [DllImport("kernel32")] static extern uint GetProcessId(SafeProcessHandle h);
    [DllImport("kernel32")] static extern uint WaitForSingleObject(SafeProcessHandle h,uint ms);
    [DllImport("kernel32")] static extern bool GetExitCodeProcess(SafeProcessHandle h,out uint exit);
    [DllImport("kernel32")] static extern bool GetProcessTimes(SafeProcessHandle h,out long created,out long exit,out long k,out long u);
    static void Need(bool yes){if(!yes)throw new InvalidDataException("original B observation HOLD");}
    internal sealed record Closed(int Role,nint Handle,bool Comparison,bool Success,int Error);
    readonly List<Closed> closed=new(12);
    readonly Measured05.Birth?[] births=new Measured05.Birth?[6];
    readonly nint[] handles=new nint[6];
    readonly bool[] attempted=new bool[6];
    readonly bool[] compared=new bool[6];
    readonly Dictionary<string,(Frame[] Rows,Closed[] Handles)> evidence=new(StringComparer.Ordinal);
    internal IReadOnlyList<Closed> Outcomes=>closed.AsReadOnly();
    SafeProcessHandle? observer;
    BParent.Plan? bound;
    WinHost.Image? expected;
    string? scope;
    long limit;
    internal Authority03? authority03;
    internal bool forC06;
    internal Physical06? physical06;
    uint pid;
    long birth;
    int count,taken,sequence,issued;
    bool finishAttempted;
    bool sealedCut,normal,lost,joined;
    // Mandatory bindings to original inputs. No optional partial implementations,
    // caller-supplied acceptance bits or substitute timing under a missing join.
    private partial void Authenticate(BParent.Plan p,WinHost.Image image,string head,string grant,
        string dir,Measured05.FilePin[] locked,int[][] roles,long cutoff);
    public partial object DecodeOriginals(Origin actor,ReadOnlySpan<Frame> frozen);
    public partial (string Stream,string Receipt) ResolveAndRetain(Origin actor,object originals,object authoritativeProjection);
    private partial void ReconcileOriginalResources(Origin actor,IReadOnlyList<Frame> rows,bool adverse,int seq,bool terminal);
    private partial void FinishIndependentSources(string? proposal,long absoluteEnd);
    public void RequireBound(BParent.Plan p,WinHost.Image image,string head,string grant,
        string dir,Measured05.FilePin[] locked,int[][] roles,long cutoff){
        Need(bound==null&&!lost&&Environment.TickCount64<p.Until&&Stopwatch.GetTimestamp()<cutoff);
        bound=p;expected=image;scope=grant;limit=cutoff;
        Authenticate(p,image,head,grant,dir,locked,roles,cutoff);
    }
    internal void BindObserver(SafeProcessHandle h){
        Need(observer==null&&bound!=null&&!lost&&WaitForSingleObject(h,0)==258);
        pid=GetProcessId(h);Need(pid>0&&GetProcessTimes(h,out birth,out _,out _,out _)&&birth>0);
        observer=h;ArmCreator(0,h); // borrowed from WinHost until it finishes the same process
    }
    // Call from the independent creator source before the matching Take.
    // sourceValue is the creator's own still-held PROCESS_INFORMATION / child
    // handle. It is never the observer ledger entry or a PID. Creator must
    // keep it pinned until this synchronous duplication and verification finish.
    void RecordCreation(int role,uint creatorPid,nint sourceValue,uint childPid,
                                 long childBirth,long createdQpc,long originalUntil){
        Need(!lost&&!sealedCut&&role==issued++&&role==count&&role<(forC06?4:forD?5:6)&&observer!=null&&bound!=null&&
             sourceValue!=0&&sourceValue!=-1&&childPid>0&&childBirth>0&&createdQpc>0&&
             createdQpc<=Stopwatch.GetTimestamp()&&originalUntil<=limit&&
             Stopwatch.GetTimestamp()<originalUntil&&Environment.TickCount64<bound!.Until);
        var parent=role==0?observer!:births[role==1?0:forD&&role==4?2:1]!.Process;
        Need(creatorPid!=0&&creatorPid==GetProcessId(parent)&&WaitForSingleObject(parent,0)==258);
        Need(DuplicateHandle(parent,sourceValue,-1,out var copy,(role<=1||(forD&&role==2))?0x101040u:0x101000u,false,0));
        handles[role]=copy;count++;
        var h=new SafeProcessHandle(copy,false);
        births[role]=new(h,parent,createdQpc,originalUntil);
        Need(WaitForSingleObject(h,0)==258&&GetProcessId(h)==childPid&&
            GetProcessTimes(h,out long actual,out _,out _,out _)&&actual==childBirth&&
            Stopwatch.GetTimestamp()<originalUntil);
    }
    public Measured05.Birth Original(int role){
        Need(!lost&&!sealedCut&&role==taken&&role<count&&!attempted[role]);
        var b=births[role]??throw new InvalidDataException();
        Need(Stopwatch.GetTimestamp()<b.Until&&WaitForSingleObject(b.Process,0)==258);
        taken++;return b;
    }
    public void RecordClose(int role,nint acquired,bool ok,int error){
        closed.Add(new(role,acquired,true,ok,error));
        Need(role==taken-1&&role>=0&&!compared[role]&&acquired!=0&&acquired!=-1&&ok&&error==0);
        compared[role]=true;
    }
    void CloseOriginals(){
        for(int i=count-1;i>=0;--i){
            if(attempted[i])continue;
            attempted[i]=true;
            bool ok=CloseHandle(handles[i]);int err=ok?0:Marshal.GetLastWin32Error();
            closed.Add(new(i,handles[i],false,ok,err));
            births[i]?.Process.SetHandleAsInvalid();
        }
    }
    void RetireOriginals(bool adverse){
        Need(taken==count&&(adverse||count==(forC06?4:forD?5:6)));
        for(int i=0;i<count;i++){
            var b=births[i]??throw new InvalidDataException();
            Need(compared[i]&&!attempted[i]&&WaitForSingleObject(b.Process,0)==0&&
              GetExitCodeProcess(b.Process,out var exit)&&(adverse||exit==(!forD&&i==2?4u:0u)));
        }
        CloseOriginals();
        Need(closed.Count==2*count+(comparedOffer?1:0)&&(!forD||adverse||(forC06?!comparedOffer:comparedOffer))&&closed.TrueForAll(c=>c.Success&&c.Error==0));
    }
    // Read the original terminal Stage snapshot. Never turn an omitted query
    // into zero active, a pending row into an exit, or an adverse row into B.
    void CheckSuccess(Frame stage){
        Need(stage.Kind==T.Stage&&stage.Role==6&&stage.Data.Length>=40&&(stage.Data.Length-4)%36==0);
        var v=MemoryMarshal.Cast<byte,uint>(stage.Data.Span);
        Need(v[0]==1);
        var seen=new HashSet<(uint,uint)>();
        for(int j=1;j<v.Length;j+=9){
            uint k=v[j],i=v[j+1],op=v[j+2],ok=v[j+3],error=v[j+4],value=v[j+5];
            Need(seen.Add((k,i)));
            switch(k){
            case 1:Need(i<1024);break; // original completed call records retained in full
            case 2:Need(i>=3&&i<=14&&ok!=0&&error==0);break;
            case 3:Need(i<2&&op==11&&ok!=0&&error==0&&value==48&&v[j+6]==(forC06?4u:forD?5u:6u)&&v[j+7]==0&&v[j+8]==0);break;
            case 5:Need(i<3&&op==12&&ok!=0&&error==0&&value==(i==0?4096u:8192u));break;
            case 6:Need(i<6&&op==8&&ok!=0&&error==0);break;
            case 7:Need(i==0&&ok==1&&error==0&&value==0&&v[j+6]==1&&v[j+7]==1&&v[j+8]==0);break;
            default:throw new InvalidDataException();
            }
        }
        for(uint i=3;i<=14;i++)Need(seen.Contains((2,i)));
        for(uint i=0;i<6;i++)Need(seen.Contains((6,i)));
        for(uint i=0;i<3;i++)Need(seen.Contains((5,i)));
        Need(seen.Contains((3,0))&&seen.Contains((3,1))&&seen.Contains((7,0))&&seen.Contains((1,0)));
    }
    public CollectorB.Proofs Retirement(Origin actor,IReadOnlyList<Frame> rows,bool adverse,int seq,bool terminal){
        Need(!sealedCut&&!lost&&actor.Plan==bound&&actor.Image==expected&&actor.Scope==scope&&
             actor.Pid==pid&&actor.CreationFileTime==birth&&seq==sequence&&rows.Count>0);
        var last=rows[^1];
        if(!adverse){
            Need(seq==0&&terminal);
            CheckSuccess(last);
            var pump=rows.Single(x=>x.Kind==T.Pump);
            var p=MemoryMarshal.Cast<byte,ulong>(pump.Data.Span);
            Need(pump.Data.Length==32&&p[0]!=0&&p[1]==0&&p[2]==1&&p[3]==0);
            Need(rows.Count(x=>x.Kind==T.Buffered)==1&&rows.Count(x=>x.Kind==T.Exited)==(forD?4:6));
            if(forC06)Need(rows.All(x=>x.Kind is not (T.HelperExit or T.Selection or T.Drained or T.ServerOpen or T.Server or T.LedgerServer or T.ReaderOpen or T.Reader)));
            else if(forD)Need(rows.Count(x=>x.Kind==T.HelperExit)==1&&rows.Count(x=>x.Kind==T.Drained)==1);
        }else Need(last.Kind==T.Adverse&&last.Data.Length==8&&BitConverter.ToUInt32(last.Data.Span[4..])==(terminal?1u:0u));
        // Verify independent source inventory even on a partial failed start.
        ReconcileOriginalResources(actor,rows,adverse,seq,terminal);
        if(terminal){
            EndSources(!adverse);
            foreach(var pipe in endpoints)if(pipe!=null)
                Need(pipe.Attempted&&pipe.Closed&&pipe.Error==0);
            RetireOriginals(adverse);
        }
        var results=closed.ToArray();
        string Keep(string domain,params T[] tags){
            var originals=rows.Where(x=>tags.Contains(x.Kind)).ToArray();
            if(!adverse)Need(originals.Length>0);
            using var sha=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            sha.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant($"SITE02|{domain}|{actor.Scope}|{actor.Pid}|{actor.CreationFileTime}|{seq}|{last.Mac}|")));
            foreach(var x in originals)sha.AppendData(Convert.FromHexString(x.Mac));
            foreach(var c in results)sha.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant($"|{c.Role}|{c.Handle:X}|{c.Comparison}|{c.Success}|{c.Error}")));
            string id=Convert.ToHexString(sha.GetHashAndReset());
            evidence.Add(id,(originals,results));return id;
        }
        var proof=new CollectorB.Proofs(Keep("pump",T.Pump),forC06?Keep("readers-C",T.Drain02,T.Pump):Keep("readers",T.ReaderOpen,T.Reader),
            forD?Keep("drain",T.Captured,T.Retained,T.Exited,T.Buffered,T.Selection,T.HelperExit,T.Drained):Keep("drain",T.Captured,T.Retained,T.Exited,T.Buffered),Keep("watch",T.Stage,T.Adverse),
            forC06?Keep("pipes-C",T.Drain02,T.Stage):Keep("pipes",T.ServerOpen,T.Server,T.LedgerServer),Keep("acquisitions",T.Take,T.Released,T.Book));
        sequence++;sealedCut=terminal;normal=!adverse;
        return proof; // subject to Audit03.Seal and BRecords comparison
    }
    public void JoinBeforeConfirmation(string proposal){
        Need(!lost&&normal&&sealedCut&&!joined&&bound!=null&&Environment.TickCount64<bound!.Until);
        finishAttempted=true;
        FinishIndependentSources(proposal,bound!.Until);
        Need(Environment.TickCount64<bound!.Until&&Stopwatch.GetTimestamp()<limit);
        joined=true;
    }
    public void Lost(){
        if(lost)return;
        lost=true;
        try{try{EndSources(false);}finally{try{CloseOriginals();}finally{physical06?.Dispose();}}}
        finally{if(!finishAttempted&&bound!=null){finishAttempted=true;FinishIndependentSources(null,bound.Cleanup);}}
    }
}
