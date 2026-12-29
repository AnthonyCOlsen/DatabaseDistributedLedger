#nullable enable
using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

// Only the original independent coordinator calls these. The C verifier owns
// the original authenticated wire, ticket and closure evidence. Never bind a
// verifier supplied by a counted process or replace it on return.
internal sealed partial class Attempt04
{
    private BoundB.IIndependent? cVerifier07;
    private BParent.Plan? cPlan07,dPlan07;
    private string? cTicket07,cContext07,cHead07;
    private bool confirmed07,consumed07;
    private static void Check07(bool value){if(!value)throw new InvalidDataException("D07 continuity");}
    private void Fresh07(long until){
        Check07(!poisoned&&!failed&&!writing&&!awaitingB&&Environment.TickCount64<until);
    }
    internal byte[] CommitC07(BParent.Plan c,BParent.Plan d,BoundB.IIndependent retained,
        string context,string ticket,byte[] actualB,byte[] checkedC)
    {
        lock(gate)try{
            var b=(byte[])actualB.Clone();var proof=(byte[])checkedC.Clone();
            Fresh07(c.Until);
            if (!(index==3&&enteredB&&cVerifier07==null&&retained!=null&&
                admission==d.Allocation&&c.Boot==d.Boot&&c.Allocation==d.Allocation&&c.Release!=d.Release&&
                Environment.TickCount64<d.Until&&c.Until<c.Cleanup&&d.Until<d.Cleanup&&
                Digest(link)==Digest(b)&&Digest(proof)!=Digest(b)&&
                Digest(Convert.FromHexString(context))==context&&Digest(Convert.FromHexString(ticket))==ticket)) throw new InvalidDataException("D07 continuity");
            cVerifier07=retained;cPlan07=c;dPlan07=d;cTicket07=ticket;cContext07=context;
            // Both lookups must resolve to the SAME original retained C cut.
            retained.Require(c,"C", (byte[])b.Clone(),(byte[])proof.Clone(),-1);
            retained.Require(c,"C_POLICY_TICKET",Convert.FromHexString(context),Convert.FromHexString(ticket),-1);
            Fresh07(c.Until);
            var head=Append("C",proof,b);
            Fresh07(c.Until);
            cHead07=Digest(head);Check07(cHead07!=ticket);
            return head;
        }catch{VetoProgression();throw;}
    }
    // Call outside the C parent's return boundary. An on-disk append is not
    // an ACK. Failure or loss never creates a confirmation from journal.Head.
    internal void ConfirmC07(string returned)
    {
        lock(gate)try{
            var c=cPlan07??throw new InvalidDataException();
            Fresh07(c.Until);
            Check07(index==4&&!confirmed07&&!consumed07&&returned==cHead07&&returned==Digest(link));
            foreach(var kind in new[]{"C_ACK_EXIT_CLOSED","C_PARENT_RETURNED"})
                cVerifier07!.Require(c,kind,Convert.FromHexString(returned),Convert.FromHexString(cTicket07!),-1);
            Fresh07(c.Until);
            Check07(returned==Digest(link)&&index==4&&!confirmed07);
            confirmed07=true;
        }catch{VetoProgression();throw;}
    }
    internal void ConsumeC07(BParent.Plan d,string original,string context,string ticket)
    {
        lock(gate)try{
            Fresh07(d.Until);
            Check07(confirmed07&&!consumed07&&index==4&&dPlan07==d&&original==cHead07&&
                original==Digest(link)&&ticket==cTicket07&&context==cContext07);
            consumed07=true;
        }catch{VetoProgression();throw;}
    }
}

internal static unsafe partial class BParent
{
    // The policy callback executes synchronously inside the original trusted
    // runspace. Only the independent coordinator receives this object.
    internal sealed class D07 : BoundB.IIndependent
    {
        readonly Plan plan;
        readonly Attempt04 journal;
        readonly string prior,ticket,context,scope;
        readonly Site02.CheckedD decoder;
        readonly Site02.Authority03 authority;
        readonly BoundD stage;
        readonly RetainedD reader;
        readonly WinHost host;
        readonly Func<D07,byte[]> policy;
        readonly CancellationToken loss;
        readonly int thread=Environment.CurrentManagedThreadId;
        nint page;
        int first;
        bool claimed,closed,inside,read,joined;
        string? challenge,proof,proposal,ack,returned,closing,issue;
        internal string Scope=>scope;
        readonly Action<byte[]> retainRejected;
        internal void Rejected(byte[] actual)=>retainRejected((byte[])actual.Clone());
        internal bool Writing {get;private set;}
        string Head=>Convert.ToHexString(journal.Head);
        internal static string Grant(Plan p,string previous,string ctx,string cTicket){
            _=Id(previous);_=Id(ctx);_=Id(cTicket);
            Need(previous!=cTicket);
            return Hash("D-GRANT-07",p.Allocation,p.Frozen,p.Fixture,p.RuntimePlan,p.Release,p.Boot,
                FormattableString.Invariant($"{p.Until}|{p.Cleanup}"),previous,ctx,cTicket);
        }
        D07(Attempt04 owner,Plan frozen,WinHost.Image image,string previous,string ctx,string cTicket,
            Site02.Authority03 original,Site02.CheckedD source,Func<D07,byte[]> submit,Action<byte[]> rejected,CancellationToken stop){
            journal=owner;plan=frozen;prior=previous;ticket=cTicket;context=ctx;
            authority=original;decoder=source;policy=submit;loss=stop;
            retainRejected=rejected??throw new InvalidDataException();
            scope=Grant(plan,prior,context,ticket);
            Need(ReferenceEquals(decoder.Source,authority.Source)&&ReferenceEquals(authority.Source.authority03,authority)
                &&stop.CanBeCanceled&&!stop.IsCancellationRequested&&submit!=null);
            stage=new BoundD(journal,plan,Id(prior),plan.Until,plan.Cleanup,this);
            reader=new RetainedD(plan,image,decoder,scope,prior,stage,loss);
            host=reader.CreateHost();
        }
        void Live(){
            Need(thread==Environment.CurrentManagedThreadId&&claimed&&first==0&&
                !loss.IsCancellationRequested&&Now<plan.Until&&Stopwatch.GetTimestamp()<decoder.QpcLimit);
            host.CheckLive();
        }
        internal ScopedFeed Attach(nint view,SafeProcessHandle peer,string original){
            Live();Need(page==0&&view!=0&&original==scope&&!closed);page=view;
            return reader.Attach(view,peer);
        }
        internal void MatchCut(int phase){
            Live();Need(page!=0&&!closed&&Volatile.Read(ref Cell(page,4))==phase);
            Need(Volatile.Read(ref Cell(page,0))==(phase==9?-1:0));
            Match(page,32,scope);Match(page,64,prior);Match(page,96,prior);
            var cut=reader.Evidence;Need(cut.Scope==scope&&cut.BufferedId!=cut.InventoryId);
            Match(page,128,cut.BufferedId);Match(page,160,cut.InventoryId);
            int len=Volatile.Read(ref Cell(page,376));Need(len>0&&len<=8192);
            long Tick(int i)=>System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(Part(page,i,8));
            cut.CompareD07(Part(page,380,len),ReadId(page,320),Tick(352),Tick(360),Tick(368));
            if(phase>=7){Match(page,192,challenge!);Match(page,224,challenge!);}
        }
        internal byte[] Submit(byte[] originalChallenge){
            Need(challenge==null&&!inside&&!Writing);
            challenge=Convert.ToHexString(originalChallenge);MatchCut(7);
            inside=true;
            try{
                var response=policy(this);
                MatchCut(7);
                Need(Writing&&proposal!=null&&proposal==Head&&Convert.ToHexString(response)==proposal);
                return Id(proposal!);
            }finally{inside=false;}
        }
        public object Authority=>authority;
        // Private coordinator only. Hand out copies of the authenticated prefix,
        // never writable aliases to checked decoder or journal storage.
        public object[] Prefix(){
            MatchCut(7);Need(inside&&!read&&!Writing);
            var src=reader.Evidence.Originals;
            var copy=new object[src.Count];
            for(int i=0;i<copy.Length;i++)
                copy[i]=src[i] with {Data=src[i].Data.ToArray()};
            return copy;
        }
        public string CHead=>prior;
        public byte[][] Take(string ctx,string priorTicket,string allocation,string boot,long retained,string release){
            MatchCut(7);
            Need(inside&&!read&&!Writing&&ctx==context&&priorTicket==ticket&&
                allocation==plan.Allocation&&boot==plan.Boot&&release==plan.Release);
            read=true;
            return reader.Take(stage,prior,scope,reader.Evidence.BufferedId,reader.Evidence.InventoryId,retained,release);
        }
        bool census;
        public string[] Outer(){
            MatchCut(7);Need(inside&&read&&!census&&!Writing);
            census=true;
            // Same verified native stage snapshot as Site02.CheckSuccess.
            var rows=reader.Evidence.Originals;
            var cut=rows[rows.Count-1];
            Need(cut.Kind==ScopedFeed.Tag.Stage&&cut.Role==6);
            var words=System.Runtime.InteropServices.MemoryMarshal.Cast<byte,uint>(cut.Data.Span);
            Need(words.Length>=19&&words[0]==1&&(words.Length-1)%9==0);
            var actual=new string[2];
            for(int i=1;i<words.Length;i+=9){
                if(words[i]!=3)continue;
                uint j=words[i+1];
                Need(j<2&&actual[j]==null&&words[i+2]==11&&words[i+3]!=0&&words[i+4]==0);
                actual[j]=FormattableString.Invariant($"OK|{words[i+5]}|{words[i+6]}|{words[i+7]}|{words[i+8]}");
            }
            Need(actual[0]!=null&&actual[1]!=null);
            return actual;
        }
        public byte[] CommitD(string value,string offered){
            MatchCut(7);
            Need(inside&&read&&census&&!Writing&&proof==null&&offered!=prior&&offered!=ticket);
            _=Id(value);_=Id(offered);
            proof=Hash("D-ONLY-07",scope,reader.Evidence.BufferedId,reader.Evidence.InventoryId,challenge!,value,offered);
            Writing=true; // any loss from here vetoes even a readable durable record
            var head=stage.Commit(Id(proof),Id(prior));
            proposal=Convert.ToHexString(head);
            Need(proposal==Head);Live();
            return head;
        }
        internal void Failed(int code){if(code>0)Interlocked.CompareExchange(ref first,code,0);}
        public void Uncertain(){Writing=true;stage.Invalidate();}
        public void RetainFirst(byte[] actual){
            Need(inside&&!Writing&&issue==null);
            issue=Convert.ToHexString(actual);_=Id(issue);
        }
        internal string Failure(int code){
            Need(code==first&&code>0&&!Writing);
            return issue==null?Hash("D-FAIL-07",scope,code.ToString("X8")):
                Hash("D-FAIL-07",scope,code.ToString("X8"),issue);
        }
        internal void BeforeUnmap(){
            try{
                if(page!=0&&proposal!=null&&Volatile.Read(ref Cell(page,0))==-1){
                    MatchCut(9);Match(page,256,proposal);Match(page,288,proposal);
                    Need(Head==proposal);ack=proposal;
                }
            }finally{page=0;decoder.BeforeUnmap();}
        }
        internal void AfterClose(){closed=true;}
        public void Require(Plan frozen,string kind,byte[] before,byte[] evidence,int seq){
            string prev=Convert.ToHexString(before),value=Convert.ToHexString(evidence);
            Need(thread==Environment.CurrentManagedThreadId&&plan==frozen&&prev==Head&&!loss.IsCancellationRequested);
            if(kind=="C_PARENT_RETURNED"){
                Need(!claimed&&prior==prev&&value==plan.Boot&&Now<plan.Until&&Stopwatch.GetTimestamp()<decoder.QpcLimit);
                journal.ConsumeC07(plan,prior,context,ticket);claimed=true;return;
            }
            Need(claimed);
            switch(kind){
            case "D":
                MatchCut(7);Need(inside&&read&&Writing&&proof==value&&prev==prior&&issue==null);break;
            case "UNRESOLVED":
                Need(prior==prev&&value==Failure(first));break;
            case "PENDING":case "RETIRED_ONLY":
                Need(first>0&&!Writing&&reader.Evidence.HasCut(seq,value,kind=="RETIRED_ONLY"));
                if(kind=="RETIRED_ONLY"){
                    Need(closed&&page==0&&host.ObserverRetired);
                    (authority.Source.physical06??throw new InvalidDataException()).RetireAdverse06();
                }
                break;
            case "D_ACK_EXIT_CLOSED":case "D_PARENT_RETURNED":case "CLOSED":
                Live();Need(!inside&&Writing&&ack==proposal&&prev==ack&&page==0&&closed&&
                    host.Exit==0&&host.Active==0&&!host.KillRequested&&host.CreatorReturned&&host.WatchJoined&&
                    host.Closure.Count==3);
                foreach(var row in host.Closure)Need(row.Closed&&row.Error==0);
                if(kind!="D_ACK_EXIT_CLOSED")Need(joined&&returned==prev&&authority.FinalHandles.Count==11);
                Need(kind=="CLOSED"?closing!=null&&closing==value:prior==value);
                break;
            default:throw new InvalidDataException();
            }
        }
        string Parent(){
            string result=Once(plan,host,stage,Id(prior),null,new Forward05(this),()=>journal.Take02(plan,"D",prior));
            Live();stage.Finish(Id(result));Live();return result;
        }
        byte[] Confirm(string actual){
            Live();Need(returned==null&&actual==ack&&actual==Head);
            decoder.Source.JoinBeforeConfirmation(actual);
            Live();returned=actual;joined=true;
            closing=Hash("D-CLOSED-07",scope,prior,ticket,proof!,challenge!,actual);
            var final=stage.ConfirmReturned(actual,Id(closing));
            Live();Need(Convert.ToHexString(final)==Head);return final;
        }
        internal static byte[] Run(Attempt04 owner,Plan frozen,WinHost.Image image,string previous,string ctx,
            string cTicket,Site02.Authority03 original,Site02.CheckedD source,Func<D07,byte[]> submit,Action<byte[]> rejected,CancellationToken stop){
            try{
                var local=new D07(owner,frozen,image,previous,ctx,cTicket,original,source,submit,rejected,stop);
                var actual=local.Parent();
                return local.Confirm(actual);
            }catch{
                owner.VetoProgression();
                try{original.Source.Lost();}catch{ /* no retirement credit */ }
                throw;
            }
        }
    }
}
