#nullable enable
using System;
using System.Linq;
using System.IO;
using System.Threading;
using System.Collections;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;
using Frame=ScopedFeed.Frame;
using A=AcquisitionAudit;

internal sealed partial class Site02 {
    readonly Queue<A.Fact> facts06=new();
    bool uncertain06;
    internal void Flush06(Action<A.Fact> publish,bool terminal){
        Need(forC06);
        while(facts06.Count!=0)publish(facts06.Dequeue());
        if(terminal)RequireClosed06();
    }
    internal (uint,long) Identity06(string name){
        int i=name[^1]-'0';
        Need(forC06&&i>=0&&i<4&&name.Length==9&&i==taken&&i<count);
        var process=births[i]!.Process;
        var s=endpoints[i]!;
        uint child=GetProcessId(process);
        Need(s.Consumed&&child>0&&child==s.Packet[4]);
        Need(GetProcessTimes(process,out long born,out _,out _,out _)&&born==s.Packet[5]);
        return(child,born);
    }
    internal void RequireClosed06(){
        Need(forC06&&!uncertain06&&facts06.Count==0&&count==taken&&count==issued&&
             closed.Count==2*count&&closed.All(x=>x.Success&&x.Error==0&&x.Handle!=0&&x.Handle!=-1));
        for(int i=0;i<endpoints.Length;i++){
            var e=endpoints[i];
            if(e==null){Need(i>=count);continue;}
            Need(i<count&&e.Key06!=null&&e.Consumed&&e.Ended&&e.Closed&&e.Attempted&&e.Error==0&&e.Client06==e.Creator&&
                 e.Completed06==e.Submitted06&&e.Completed06==(i<2?3:4)&&e.Ack06==i+1&&e.Consumed06==0xa5&&
                 attempted[i]&&compared[i]&&births[i]!.Process.IsClosed&&
                 closed.Count(h=>h.Role==i&&h.Comparison)==1&&
                 closed.Count(h=>h.Role==i&&!h.Comparison&&h.Handle==handles[i])==1);
        }
    }
    internal sealed partial class Authority03 {
        internal void BindPhysical06(Physical06 reader){
            Live();Need(d&&Source.physical06==null&&!sent&&Source.observer==null);
            reader.Bind(this,c06?"C":"D",previous,dir,plan);Source.physical06=reader;
        }
        public IDictionary Registered06(){Live();return (IDictionary)runtime.Clone();}
    }
}

internal sealed class Owner06:BParent.IOwner05 {
    readonly CollectorB collector;
    readonly Site02.CheckedD decoder;
    readonly Site02.Authority03 authority;
    readonly string previous;
    int attached;
    bool lost;
    public BParent.Plan Frozen{get;}
    public string Scope{get;}
    public WinHost Host{get;}
    public long Limit{get;}
    public IReadOnlyList<Site02.Closed> FinalHandles=>authority.FinalHandles.AsReadOnly();
    static void Require(bool condition){if(!condition)throw new InvalidDataException("C06");}
    internal Owner06(Attempt04 journal,BParent.Plan plan,WinHost.Image image,string confirmedB,string context,
        string working,Site02.Authority03.Pin[] approved,Measured05.FilePin[] files,int[][] roles,long start,long limit,
        IDictionary runtime,Physical06 physical,CancellationToken stop){
        Frozen=plan;previous=confirmedB;Limit=limit;Scope=BParent.C05.Grant(plan,confirmedB,context);
        authority=new Site02.Authority03(true,journal,plan,image,previous,Scope,working,approved,roles,
                                          start,limit,runtime,ownerOnly06:true);
        authority.BindPhysical06(physical);
        decoder=new Site02.CheckedD(authority.Source,plan,image,previous,Scope,working,files,roles,limit,stop);
        var audit=A.ForC(plan,image);
        var records=new BRecords(plan,image,audit);
        collector=new CollectorB(plan,image,decoder,audit,records);
        // The untyped host binds these records once to the actual suspended child.
        Host=new WinHost(plan,image,records,stop);
    }
    public void Attach(nint original,SafeProcessHandle peer,string grant){
        Require(Interlocked.Exchange(ref attached,1)==0&&grant==Scope&&!lost);
        decoder.Map(original);
        collector.AttachD06(peer,Scope,previous);
        authority.TransferD(original,peer);
    }
    public void Open(string scope,uint pid,long born){
        Require(!lost&&scope==Scope&&attached==1);collector.Open(scope,pid,born);
    }
    public void Keep(Frame row,string? reserved,out string? bytes,out string? proof)=>
        collector.Keep(row,reserved,out bytes,out proof);
    public void Harvest()=>authority.Source.Harvest();
    public void BeforeUnmap()=>decoder.BeforeUnmap();
    public void JoinBeforeConfirmation(string head)=>authority.Source.JoinBeforeConfirmation(head);
    public void Lost(){
        if(lost)return;lost=true;
        try{collector.Lost();}finally{
            try{authority.Source.Lost();}finally{authority.Source.physical06?.Dispose();}
        }
    }
    internal void RequireCut(int sequence,string proof,bool terminal){
        Require(!lost&&collector.HasCut(sequence,proof,terminal));
        if(terminal){
            authority.Source.RequireClosed06();
            (authority.Source.physical06??throw new InvalidDataException()).RetireAdverse06();
        }
    }
    public object[] Roles06(object[] frames,string head,Physical06 reader){
        Require(head==previous&&ReferenceEquals(reader,authority.Source.physical06));
        var original=collector.Originals;
        Require(frames.Length==original.Count);
        for(int i=0;i<frames.Length;i++){
            var a=(Frame)frames[i];var b=original[i];
            Require(a.Kind==b.Kind&&a.Role==b.Role&&a.Observed==b.Observed&&a.Position==i&&b.Position==i&&
                    a.Mac==b.Mac&&a.Data.Span.SequenceEqual(b.Data.Span));
        }
        return authority.Roles05(frames,head,Frozen.Allocation,Frozen.Boot,Frozen.Release);
    }
    public IDictionary Registry06()=>authority.Registered06();
    public IDictionary[] Modules06()=>authority.ActualRows();
}
