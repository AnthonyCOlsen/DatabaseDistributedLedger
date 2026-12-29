#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using static BParent;

// This is the collector passed into the sole Audit02 LocalB.Run. It owns
// neither a second journal nor a second launch or confirmation path.
internal sealed unsafe class Collector02 : LocalB.ICollector
{
    readonly Attempt04 journal;
    readonly Plan frozen;
    readonly WinHost.Image image;
    readonly string predecessor;
    readonly Measured05 measured;
    CollectorB? observed;
    WinHost? supervised;
    nint page;
    int armed,first,lost;
    bool closed;
    string? proposal,ack,returned;
    CollectorB collector=>observed??throw new InvalidDataException();
    WinHost host=>supervised??throw new InvalidDataException();
    internal ScopedFeed.IReader Endpoint=>collector;
    internal Site02 Source=>measured.Source;
    internal Collector02(Attempt04 common,Plan plan,WinHost.Image observer,byte[] bound,Measured05 verifier){
        journal=common;frozen=plan;image=observer;measured=verifier;
        predecessor=Convert.ToHexString(bound);
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("collector binding HOLD");}
    string Head=>Convert.ToHexString(journal.Head);
    static string H(string value)=>Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(value)));
    string Scope(){
        string end=FormattableString.Invariant($"{frozen.Until}|{frozen.Cleanup}");
        string plan=H($"B-PLAN-01|{frozen.Allocation}|{frozen.Frozen}|{frozen.Fixture}|{frozen.RuntimePlan}|{frozen.Release}|{end}");
        return H($"B-GRANT-01|{plan}|{frozen.Boot}|{predecessor}");
    }
    public void Prearm(Plan plan,WinHost.Image observer,string previous,AcquisitionAudit audit,
                       BRecords records,CancellationToken loss){
        Need(Interlocked.Exchange(ref armed,1)==0&&lost==0&&plan==frozen&&observer==image&&
             previous==predecessor&&previous==Head&&loss.CanBeCanceled&&!loss.IsCancellationRequested);
        measured.Prepare02(plan,image,previous,Scope());
        Need(!loss.IsCancellationRequested&&previous==Head&&Environment.TickCount64<plan.Until);
        observed=new CollectorB(plan,observer,measured,audit,records);
    }
    internal Collector02 Connect(Attempt04 common,WinHost owner){
        Need(ReferenceEquals(journal,common)&&supervised==null&&observed!=null&&lost==0&&Head==predecessor);
        supervised=owner;host.CheckLive();return this;
    }
    internal void Attached(nint p,SafeProcessHandle peer,string scope){
        Need(p!=0&&page==0&&!closed&&scope==Scope()&&first==0&&lost==0);
        page=p;measured.Attach(p,peer,scope,frozen,image,predecessor);
    }
    int Cell(int i)=>Volatile.Read(ref *(int*)(page+i));
    string Id(int i)=>Convert.ToHexString(new ReadOnlySpan<byte>((void*)(page+i),32));
    internal void Failed(int code){if(code>0)Interlocked.CompareExchange(ref first,code,0);}
    internal void BeforeUnmap(){
        try{
            if(page!=0&&Cell(0)==-1&&Cell(4)==9&&proposal!=null){
                string id=Id(288);Need(id==proposal&&Id(256)==id);ack=id;
            }
        }finally{page=0;}
    }
    internal void AfterClose(){closed=true;}
    internal void Durable(byte[] value){
        Need(proposal==null&&first==0&&lost==0&&Convert.ToHexString(value)==Head);
        proposal=Convert.ToHexString(value);
    }
    public void JoinVerified(Plan plan,string provisional){
        Need(plan==frozen&&lost==0&&first==0&&closed&&page==0&&returned==null&&
             provisional==ack&&ack==proposal&&proposal==Head);
        host.CheckLive();measured.Complete(provisional);host.CheckLive();
        Need(Head==provisional&&lost==0);returned=provisional;
    }
    public void Lost(Plan plan){
        if(Interlocked.Exchange(ref lost,1)==0)measured.Lost();
    }
    public void Require(Plan plan,string kind,byte[] prior,byte[] evidence,int sequence){
        string previous=Convert.ToHexString(prior),value=Convert.ToHexString(evidence);
        Need(frozen==plan&&armed==1&&lost==0&&previous==Head);
        switch(kind){
        case "BOUND":
            Need(previous==predecessor&&value==plan.Boot&&page==0&&!closed);break;
        case "B":
            host.CheckLive();
            Need(page!=0&&first==0&&previous==predecessor&&Cell(0)==0&&Cell(4)==7&&
                Id(32)==collector.Scope&&Id(64)==previous&&Id(96)==previous&&
                Id(128)==collector.BufferedId&&Id(160)==collector.InventoryId&&Id(192)==Id(224)&&
                value==H($"B-ONLY|{collector.Scope}|{collector.BufferedId}|{collector.InventoryId}|{Id(192)}"));
            break;
        case "UNRESOLVED":
            Need(first>0&&previous==predecessor&&value==H($"B-FAIL|{Scope()}|{first:X8}"));break;
        case "PENDING":case "RETIRED_ONLY":
            Need(first>0&&collector.HasCut(sequence,value,kind=="RETIRED_ONLY"));
            if(kind=="RETIRED_ONLY")Need(closed&&host.ObserverRetired);
            break;
        case "B_ACK_EXIT_CLOSED":case "B_PARENT_RETURNED":
            host.CheckLive();
            Need(first==0&&page==0&&closed&&value==predecessor&&ack==previous&&host.Exit==0&&
                host.Active==0&&!host.KillRequested&&host.WatchJoined&&host.CreatorReturned&&
                host.Closure.Count==3);
            foreach(var row in host.Closure)Need(row.Closed&&row.Error==0);
            if(kind=="B_PARENT_RETURNED")Need(returned==previous);
            break;
        default:throw new InvalidDataException();
        }
    }
}
