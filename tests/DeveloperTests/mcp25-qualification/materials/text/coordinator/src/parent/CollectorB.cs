#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using static BParent;
using A=AcquisitionAudit;
using T=ScopedFeed.Tag;

// Installed on the trusted coordinator. No grant, no replacement timing policy.
// The existing HQ validator must resolve the *physical* stream identity, signed
// linked result and actual independent join evidence from the fixed originals.
internal sealed partial class CollectorB : ScopedFeed.IReader
{
    internal sealed record Proofs(string Pump,string Readers,string Drain,string Watchdog,string Pipes,string Audit);
    internal interface IChecked {
        (string Stream,string Receipt) Buffered(A.Origin actor,IReadOnlyList<ScopedFeed.Frame> observed);
        Proofs Retirement(A.Origin actor,IReadOnlyList<ScopedFeed.Frame> observed,bool adverse,int index,bool terminal);
    }
    readonly List<ScopedFeed.Frame> retained=new();
    readonly Dictionary<string,(ulong h,string id)> opened=new(StringComparer.Ordinal);
    readonly Dictionary<string,A.ReaderKey> readers=new(StringComparer.Ordinal);
    readonly Dictionary<string,Slot> slots=new(StringComparer.Ordinal);
    readonly Dictionary<string,BRecords.Pipe> ends=new(StringComparer.Ordinal);
    readonly List<string> order=new();
    readonly A audit;
    bool Owner06=>checks is Site02.CheckedD s&&s.Source.forC06;
    bool FourOrTyped=>Owner06||audit.TypedD;
    readonly BRecords records;
    readonly Plan plan;
    readonly WinHost.Image image;
    readonly IChecked checks;
    A.Origin? origin;
    readonly List<(string Id,bool Terminal)> cuts=new();
    internal bool HasCut(int i,string id,bool terminal)=>!lost&&i>=0&&i<cuts.Count&&cuts[i]==(id,terminal);
    int cursor,roles,exits,stored,pending;
    bool lost,sealedCut,buffered;
    string? receipt,inventory;
    internal CollectorB(Plan plan,WinHost.Image image,IChecked checks,A audit,BRecords records){
        this.plan=plan;this.image=image;this.checks=checks;this.audit=audit;this.records=records;
    }
    public void Open(string scope,uint pid,long birth){
        Need(origin==null&&!lost);origin=new(plan,image,scope,pid,birth);
        if(audit.TypedD)records.BindOriginal(pid,birth);
    }
    internal void RequireDIdentity(string grant,uint pid,long born){
        Need(audit.TypedD&&!lost&&origin!=null&&origin.Scope==grant&&origin.Pid==pid&&origin.CreationFileTime==born);
        records.Healthy();
    }
    public void Lost(){lost=true;audit.Invalidate();}
    internal string BufferedId=>receipt??throw new InvalidDataException();
    internal string InventoryId=>inventory??throw new InvalidDataException();
    internal string Scope=>origin!.Scope;
    internal IReadOnlyList<ScopedFeed.Frame> Originals=>Array.AsReadOnly(retained.ToArray());
    static void Need(bool ok){if(!ok)throw new InvalidDataException("B original evidence HOLD");}
    string Match(string name,ulong handle){
        Need(opened.TryGetValue(name,out var entry)&&entry.h==handle);return entry.id;
    }
    string SlotName(uint kind,uint index)=>string.Concat(kind switch{
        4 when audit.TypedD && index==0=>"HelperDuplicate.",
        0=>"Port.",1=>"Process.",2=>"InnerJob.",3=>"LockedFile.",_=>throw new InvalidDataException()},
        index.ToString(System.Globalization.CultureInfo.InvariantCulture));
    void Fact(A.Fact fact){audit.Retain(origin!,cursor,fact);cursor++;}
    void Acquire(string name,ulong h,string id){
        Need(opened.TryAdd(name,(h,id)));order.Add(name);var take=new A.Take(name,id,h);
        if(Owner06&&name.StartsWith("Process.",StringComparison.Ordinal))
            take=take with {ProcessC=((Site02.CheckedD)checks).Source.Identity06(name)};
        Fact(take);
    }
    void Cut(bool bad,int seq,bool terminal,string id){
        var p=checks.Retirement(origin!,Originals,bad,seq,terminal);
        if(Owner06)((Site02.CheckedD)checks).Source.Flush06(Fact,terminal);
        audit.Seal(new A.Cut(origin!,id,bad,seq,terminal,p.Pump,p.Readers,p.Drain,p.Watchdog,p.Pipes,p.Audit,cursor));
        var a=new Dictionary<string,string>(StringComparer.Ordinal);
        var server=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(string name in order){
            var target=audit.Server(name)?server:a;
            target.Add(name,opened[name].id);
        }
        // The comparison rows below were copied from the finalized observer
        // ledger. They never populate the real acquisition or close event stream.
        var inv=new Inventory(id,p.Pump,p.Readers,p.Drain,p.Watchdog,p.Pipes,p.Audit,
            a,order.Where(slots.ContainsKey).Select(k=>slots[k]).ToArray(),image.PlannedLocks);
        records.RetainRetirement(new(Scope,inv,bad,seq,terminal,server,
            order.Where(ends.ContainsKey).Select(k=>ends[k]).ToArray()));
        if(bad)cuts.Add((id,terminal));
        sealedCut=terminal;
    }
    public void Keep(ScopedFeed.Frame f,string? reserved,out string? stream,out string? answer){
        stream=answer=null;
        Need(!lost&&!sealedCut&&origin!=null&&retained.Count==f.Position);
        if(Owner06)((Site02.CheckedD)checks).Source.Flush06(Fact,false);
        retained.Add(f);
        var bytes=f.Data;
        int n=bytes.Length;
        uint U(int i)=>BinaryPrimitives.ReadUInt32LittleEndian(bytes.Span.Slice(i,4));
        ulong Q(int i)=>BinaryPrimitives.ReadUInt64LittleEndian(bytes.Span.Slice(i,8));
        long L(int i)=>checked((long)Q(i));
        uint Word(int i)=>checked((uint)Q(i));
        string Id(int i)=>Convert.ToHexString(bytes.Span.Slice(i,32));
        bool Bit(uint v)=>v switch{0=>false,1=>true,_=>throw new InvalidDataException()};
        string Server()=>audit.TypedD ?
            (f.Role switch{1=>"DSupervisorOffer",2=>"DOwnerOffer",_=>throw new InvalidDataException()}) :
            f.Role switch{0=>"WrapperOffer",1=>"ProofOffer",_=>throw new InvalidDataException()};
        if(Owner06)Need(f.Kind is not (T.Server or T.ServerOpen or T.LedgerServer or T.Reader or T.ReaderOpen or T.Selection or T.HelperExit or T.Drained or T.Boundary06));
        if(FourOrTyped && TypedFrame(f))return;
        switch(f.Kind){
        case T.Take:
            Need(f.Role==6&&n==48);Acquire(SlotName(U(0),U(4)),Q(8),Id(16));
            if(FourOrTyped){
                if(Owner06)Need(U(0)!=4&&(U(0)!=1||U(4)<4));
                if(U(0)==1||U(0)==4)TakeD06(U(0)==4?4:checked((int)U(4)),Q(8),U(0)==4);
            }else if(U(0)==1)((Measured05)checks).OnTaken(checked((int)U(4)),Q(8));
            break;
        case T.Released:{
            Need(f.Role==6&&n==24);string k=SlotName(U(0),U(4));
            Fact(new A.Close(k,Match(k,Q(8)),Q(8),Bit(U(16)),U(20)));break;}
        case T.ServerOpen:
            Need(n==40);Acquire(Server(),Q(0),Id(8));break;
        case T.ReaderOpen:case T.Reader:{
            Need(n==(f.Kind==T.ReaderOpen?56:68));
            var key=new A.ReaderKey(Server(),Id(24),Q(0),U(8),U(12),L(16));
            if(f.Kind==T.ReaderOpen){
                Need(readers.TryAdd(Server(),key));Fact(new A.ReaderOpen(key));
            }else{
                Need(readers.TryGetValue(Server(),out var known)&&known==key);
                Fact(new A.ReaderExit(key,U(56),Bit(U(60)),U(64)));
            }
            break;}
        case T.Server:case T.LedgerServer:{
            Need(n==120&&Match(Server(),Q(0))==Id(88));
            var row=new BRecords.Pipe(Server(),Id(88),checked((int)L(8)),checked((int)L(16)),
                Bit(Word(24)),Bit(Word(32)),Word(40),Word(48),Word(56),Bit(Word(64)),Bit(Word(72)),Word(80));
            if(f.Kind==T.Server)Fact(new A.ServerEnd(row.Name,row.Original,Q(0),row.Submitted,row.Completed,
                    row.CancelAttempted,row.CancelIssued,row.CancelError,row.LastError,row.CompletionError,
                    row.CloseAttempted,row.Closed,row.CloseError));
            else{Need(!ends.TryGetValue(row.Name,out var prior)||prior==row);ends[row.Name]=row;}
            break;}
        case T.Book:{
            Need(f.Role==6&&n==64);
            string name=SlotName(Word(8),Word(16));
            if(audit.TypedD&&name=="HelperDuplicate.0")Need(L(0)==0);
            else Need(order.Where(k=>!audit.Server(k)&&k!="HelperDuplicate.0").ElementAt(checked((int)L(0)))==name);
            var row=new Slot(name,Match(name,Q(24)),Bit(Word(32)),Bit(Word(40)),Word(48));
            Need(!slots.TryGetValue(name,out var prior)||prior==row);slots[name]=row;break;}
        case T.Started:Need(n==72&&f.Role==roles&&roles<(Owner06?4:audit.TypedD?5:6));roles++;break;
        case T.Captured:Need(n==80&&f.Role==roles-1);break;
        case T.Retained:Need(n==8&&f.Role==stored&&stored<roles&&L(0)>0&&L(0)<=f.Observed);stored++;break;
        case T.Exited:
            Need(n==16&&f.Role<stored&&U(4)==(!FourOrTyped&&f.Role==2?4u:0u)&&(exits&(1<<f.Role))==0);
            exits|=1<<f.Role;break;
        case T.Boundary06:
            Need(!audit.TypedD&&n==168&&f.Role==6&&!buffered&&stored==6&&exits==63);break;
        case T.Drain02:
            Need(!buffered&&f.Role==6);
            if(FourOrTyped)((Site02.CheckedD)checks).Source.FromReaders(origin!,f);
            else ((Measured05)checks).Source.FromReaders(origin!,f);
            break;
        case T.Buffered:{
            Need(!buffered&&f.Role==6&&n>24&&n<=8216&&(Owner06?stored==4&&exits==15&&dCaptured==4:audit.TypedD?stored==5&&exits==31&&dExit&&drained:stored==6&&exits==63));
            var b=checks.Buffered(origin!,Originals);
            byte[] raw=bytes.Slice(24).ToArray();
            var c=new Capture(raw,b.Stream,L(0),L(8),L(16));
            string digest=Convert.ToHexString(SHA256.HashData(raw));
            string text=FormattableString.Invariant($"{(Owner06?"C":audit.TypedD?"D":"B")}-CAPTURE-01|{Scope}|{c.Stream}|{c.Last}|{c.OutEof}|{c.ErrEof}|{raw.Length}|{digest}");
            string typed=Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(text)));
            records.RetainOriginal(new(Scope,c,digest,typed,b.Receipt));
            if(audit.TypedD){dBuffered=c;dTyped=typed;}
            stream=c.Stream;answer=receipt=b.Receipt;buffered=true;
            break;}
        case T.Stage:
            Need(n>=40&&(n-4)%36==0&&f.Role==6&&U(0)<130);
            if(U(0)==1){
                Need(buffered&&inventory==null&&pending==0);
                inventory=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                Cut(false,0,true,inventory);answer=inventory;
            }
            break;
        case T.Adverse:
            Need(n==8&&f.Role==6&&U(0)==pending&&reserved!=null&&f.Position>0);
            var prev=retained[f.Position-1];
            Need(prev.Kind==T.Stage&&BinaryPrimitives.ReadUInt32LittleEndian(prev.Data.Span)==2+pending);
            Cut(true,pending++,Bit(U(4)),reserved!);break;
        case T.Image:case T.Modules:case T.ModulePath:case T.Offered:case T.Pump:
            break; // raw bytes go unchanged to the authoritative decoder above
        default:throw new InvalidDataException("wrong evidence profile");
        }
    }
}
