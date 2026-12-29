#nullable enable
using System;
using System.IO;

using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Frame=ScopedFeed.Frame;
using T=ScopedFeed.Tag;

internal static unsafe partial class BParent {
    // Same physical map, parent process owner, watchdog, challenge, ACK, cleanup
    // and original return boundary for C and D. No secondary settlement protocol.
    internal interface IStage05 {
        string Scope {get;}
        bool Writing {get;}
        ScopedFeed Attach(nint view,SafeProcessHandle peer,string original);
        void MatchCut(int phase);
        byte[] Submit(byte[] challenge);
        void Failed(int code);
        string Failure(int code);
        void Rejected(byte[] head);
        void BeforeUnmap();
        void AfterClose();
    }

    // D07 continues to own binding, invocation and return. Its private object
    // is the only method target. No registration, timing, or ACK replay here.
    sealed class Forward05(D07 actual):IStage05 {
        public string Scope=>actual.Scope;
        public bool Writing=>actual.Writing;
        public ScopedFeed Attach(nint p,SafeProcessHandle h,string s)=>actual.Attach(p,h,s);
        public void MatchCut(int phase)=>actual.MatchCut(phase);
        public byte[] Submit(byte[] challenge)=>actual.Submit(challenge);
        public void Failed(int code)=>actual.Failed(code);
        public string Failure(int code)=>actual.Failure(code);
        public void Rejected(byte[] head)=>actual.Rejected(head);
        public void BeforeUnmap()=>actual.BeforeUnmap();
        public void AfterClose()=>actual.AfterClose();
    }
    static string Once(Plan plan,IHost host,IBoundB stage,byte[] prior,Collector02? local,D07 typed)=>
        Once(plan,host,stage,prior,local,new Forward05(typed));

    // C has two managed roles but no typed helper. The actual independent
    // four-role reader owns the observer process, pinned site and acquisition
    // audit together. Neither B nor D implements this contract.
    internal interface IOwner05:ScopedFeed.IReader {
        Plan Frozen{get;}
        string Scope{get;}
        WinHost Host{get;}
        long Limit{get;}
        void Attach(nint original,SafeProcessHandle peer,string grant);
        void Harvest();
        void BeforeUnmap();
        void JoinBeforeConfirmation(string confirmed);
        IReadOnlyList<Site02.Closed> FinalHandles{get;}
    }
    internal sealed class C05: IStage05, ScopedFeed.IReader, IBoundB, BoundB.IIndependent {
        readonly Plan plan,next;
        readonly Attempt04 owner;
        readonly WinHost host;
        readonly IOwner05 receiver;
        readonly Func<object,byte[]> submit;

        readonly CancellationToken lost;
        readonly long end;
        readonly int thread=Environment.CurrentManagedThreadId;
        readonly List<Frame> rows=new();
        readonly string context;

        string? stream,receipt,inventory,challenge,facts,ticket,proposal,ack,returned,rejection;
        int first,checks;
        bool opened,inside,read,census,closed,joined;
        nint page;
        public string Scope{get;}
        public string BHead{get;}
        public string Challenge=>challenge??throw new InvalidDataException();
        public object Authority=>receiver;
        public bool Writing{get;private set;}
        string Head=>Convert.ToHexString(owner.Head);
        public static string Grant(Plan c,string b,string ctx)=>Hash("C05",c.Frozen,c.Allocation,c.Boot,c.Fixture,
            c.RuntimePlan,c.Release,b,ctx,FormattableString.Invariant($"{c.Until}|{c.Cleanup}"));
        C05(Attempt04 journal,Plan c,Plan d,string previous,string ctx,IOwner05 original,
            Func<object,byte[]> policy,CancellationToken loss){
            owner=journal;plan=c;next=d;BHead=previous;context=ctx;host=original.Host;receiver=original;
            submit=policy;lost=loss;end=original.Limit;
            long armed=Stopwatch.GetTimestamp();
            Need(end>armed&&end<=checked(armed+210L*Stopwatch.Frequency));
            Scope=Grant(c,previous,ctx);
            _=Id(ctx);_=Id(previous);
            if (!(original.Frozen==c&&original.Scope==Scope&&Head==previous&&loss.CanBeCanceled&&c.Boot==d.Boot&&c.Allocation==d.Allocation&&
                 c.Release!=d.Release&&ctx!=previous&&policy!=null&&host!=null)) throw new InvalidDataException("B HOLD");
        }
        void Live(){
            Need(thread==Environment.CurrentManagedThreadId&&!lost.IsCancellationRequested&&first==0&&
                Stopwatch.GetTimestamp()<end&&Now<plan.Until);
            host.CheckLive();
        }
        public ScopedFeed Attach(nint view,SafeProcessHandle peer,string original){
            Live();Need(page==0&&view!=0&&!opened&&original==Scope);page=view;
            receiver.Attach(view,peer,original);
            return new ScopedFeed(view,peer,Scope,'C',plan.Until,plan.Cleanup,this,receiver.Harvest);
        }
        void ScopedFeed.IReader.Open(string scope,uint pid,long birth){
            Live();Need(!opened&&page!=0&&scope==Scope&&pid>0&&birth>0);
            receiver.Open(scope,pid,birth);opened=true;
        }
        void ScopedFeed.IReader.Lost(){receiver.Lost();}
        void ScopedFeed.IReader.Keep(Frame row,string? reserved,out string? bytes,out string? proof){
            Need(opened&&thread==Environment.CurrentManagedThreadId&&page!=0);
            var copy=row with {Data=row.Data.ToArray()};
            receiver.Keep(row,reserved,out bytes,out proof);
            if(first!=0||reserved!=null)return;
            Live();Need(row.Position==rows.Count&&inventory==null);
            rows.Add(copy);
            if(row.Kind==T.Buffered){
                Need(bytes!=null&&proof!=null&&bytes!=proof&&receipt==null);
                stream=bytes;receipt=proof;
            }else if(row.Kind==T.Stage&&proof!=null){
                Need(row.Role==6&&receipt!=null&&proof!=receipt&&bytes==null);
                inventory=proof;
            }
        }
        public void MatchCut(int phase){
            Live();Need(opened&&page!=0&&!closed&&Volatile.Read(ref Cell(page,4))==phase&&
                Volatile.Read(ref Cell(page,0))==(phase==9?-1:0)&&stream!=null&&receipt!=null&&inventory!=null);
            Match(page,32,Scope);Match(page,64,BHead);Match(page,96,BHead);Match(page,128,receipt!);
            Match(page,160,inventory!);Match(page,320,stream!);
            var packed=rows.Single(x=>x.Kind==T.Buffered).Data.Span;
            int len=Volatile.Read(ref Cell(page,376));
            Need(len>0&&len<=8192&&packed.Length==len+24&&packed[..24].SequenceEqual(Part(page,352,24))
                &&packed[24..].SequenceEqual(Part(page,380,len)));
            if(phase==5){
                Need(CheckB(page,Scope,host,true)==receipt);
                var inv=host.ResolveInventory(Scope,inventory!,false,0,true);
                CheckInventory(inv,inventory!,false,ownerOnly:true);
            }else{Match(page,192,Challenge);Match(page,224,Challenge);}
        }
        public object[] Prefix(){
            MatchCut(7);Need(inside&&!read&&!Writing);read=true;
            return rows.Select(x=>(object)(x with {Data=x.Data.ToArray()})).ToArray();
        }
        public string[] Outer(){
            MatchCut(7);Need(inside&&read&&!census&&!Writing);census=true;
            var cut=rows[^1];Need(cut.Kind==T.Stage&&cut.Role==6&&cut.Data.Length%4==0);
            var u=System.Runtime.InteropServices.MemoryMarshal.Cast<byte,uint>(cut.Data.Span);
            Need(u.Length>=19&&u[0]==1&&(u.Length-1)%9==0);
            var actual=new string[2];
            for(int i=1;i<u.Length;i+=9){
                if(u[i]!=3)continue;
                uint j=u[i+1];Need(j<2&&actual[j]==null&&u[i+2]==11&&u[i+3]!=0&&u[i+4]==0);
                actual[j]=FormattableString.Invariant($"OK|{u[i+5]}|{u[i+6]}|{u[i+7]}|{u[i+8]}");
            }
            Need(actual[0]!=null&&actual[1]!=null);return actual;
        }
        public byte[] Submit(byte[] bytes){
            Need(!inside&&!Writing&&challenge==null);
            challenge=Convert.ToHexString(bytes);MatchCut(7);inside=true;
            try{
                var head=submit(this);MatchCut(7);
                Need(Writing&&proposal!=null&&proposal==Head&&Convert.ToHexString(head)==proposal);
                return Id(proposal!);
            }finally{inside=false;}
        }
        public byte[] Commit(string ctx,string offered,string evidence){
            MatchCut(7);Need(inside&&read&&census&&!Writing&&ctx==context&&Head==BHead);
            _=Id(offered);_=Id(evidence);ticket=offered;
            facts=Hash("C-ONLY-05",Scope,BHead,Challenge,stream!,receipt!,inventory!,offered,evidence);
            Writing=true;
            var head=owner.CommitC07(plan,next,this,context,offered,Id(BHead),Id(facts));
            proposal=Convert.ToHexString(head);MatchCut(7);Need(Head==proposal);return head;
        }
        public void Require(Plan frozen,string kind,byte[] prior,byte[] proof,int seq){
            Live();Need(Writing&&frozen==plan&&seq==-1&&checks<4);
            string a=Convert.ToHexString(prior),b=Convert.ToHexString(proof);
            Need(kind==new[]{"C","C_POLICY_TICKET","C_ACK_EXIT_CLOSED","C_PARENT_RETURNED"}[checks++]);
            if(inside){
                MatchCut(7);Need(Head==BHead&&checks<=2);
                Need(checks==1?a==BHead&&b==facts:a==context&&b==ticket);
            }else{
                Need(checks>2&&closed&&joined&&page==0&&returned==proposal&&proposal==ack&&Head==ack&&
                    a==ack&&b==ticket&&host.Exit==0&&host.Active==0&&!host.KillRequested&&host.CreatorReturned&&
                    host.WatchJoined&&host.Closure.Count==3&&host.Closure.All(x=>x.Closed&&x.Error==0));
            }
        }
        public void BeforeUnmap(){
            try{
                if(page!=0&&proposal!=null&&Volatile.Read(ref Cell(page,0))==-1){
                    MatchCut(9);Match(page,256,proposal);Match(page,288,proposal);
                    Need(Head==proposal);ack=proposal;
                }
            }finally{page=0;receiver.BeforeUnmap();}
        }
        public void AfterClose(){closed=true;}
        public void Failed(int code){if(code>0)Interlocked.CompareExchange(ref first,code,0);}
        public string Failure(int code){Need(code==first&&code>0&&!Writing);return Hash("C-FAIL-05",Scope,code.ToString("X8"));}
        public void Rejected(byte[] head){Need(rejection==null&&Head==Convert.ToHexString(head));rejection=Head;}
        byte[] IBoundB.Reject(byte[] failure,byte[] prior){
            Need(first>0&&!Writing&&rejection==null&&Convert.ToHexString(prior)==BHead&&
                Convert.ToHexString(failure)==Failure(first));return owner.Reject(failure,prior);
        }
        byte[] IBoundB.ObserveCleanup(int sequence,byte[] evidence,byte[] previous,bool terminal){
            // Once resolved each original inventory and checked all terminal closes.
            Need(first>0&&!Writing&&rejection!=null&&Now<plan.Cleanup);
            Need(receiver is Owner06);
            ((Owner06)receiver).RequireCut(sequence,Convert.ToHexString(evidence),terminal);
            if(terminal)Need(closed&&page==0&&host.ObserverRetired);
            return owner.ObserveCleanup(sequence,evidence,previous,terminal);
        }
        void IBoundB.Invalidate()=>owner.VetoProgression();
        void IBoundB.Claim(Plan p,byte[] prior)=>throw new InvalidOperationException();
        void IBoundB.Finish(byte[] returnedHead)=>throw new InvalidOperationException();
        byte[] IBoundB.Commit(byte[] proof,byte[] prior)=>throw new InvalidOperationException();
        internal static string Run(Attempt04 journal,Plan c,Plan d,string previous,string ctx,IOwner05 original,
            Func<object,byte[]> policy,CancellationToken loss){
            try{
                var s=new C05(journal,c,d,previous,ctx,original,policy,loss);
                s.Live();
                string result=Once(c,s.host,s,Id(previous),null,s,()=>journal.Take02(c,"C",previous));
                s.Live();Need(s.closed&&s.page==0&&s.ack==result&&s.Head==result&&s.checks==2);
                original.JoinBeforeConfirmation(result);
                var handles=original.FinalHandles.ToArray();
                Need(handles.Length==8&&handles.All(h=>h.Success&&h.Error==0&&h.Handle!=0&&h.Handle!=-1));
                for(int i=0;i<4;i++)Need(handles.Count(h=>h.Role==i&&h.Comparison)==1&&
                                         handles.Count(h=>h.Role==i&&!h.Comparison)==1);
                s.Live();s.joined=true;s.returned=result;
                journal.ConfirmC07(result);s.Live();Need(s.checks==4);
                return result;
            }catch{
                journal.VetoProgression();try{original.Lost();}catch{ /* no retirement credit */ }
                throw;
            }
        }
    }
}
