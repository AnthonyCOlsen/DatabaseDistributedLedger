#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using static BParent;

// Trusted parent only. One instance per frozen plan. Never consume observer-page
// inventory rows as an acquisition source. The collector supplies its own complete
// authenticated prefix at the cut identified by the existing reference.
internal sealed class AcquisitionAudit : BRecords.IAcquisitionAudit
{
    internal sealed record Origin(Plan Plan,WinHost.Image Image,string Scope,uint Pid,long CreationFileTime);
    internal abstract record Fact(string Name,string Token,ulong Original);
    internal sealed record Take(string Name,string Token,ulong Original):Fact(Name,Token,Original){
        // C process acquisitions carry identity from the retained original handle.
        internal (uint Pid,long Born)? ProcessC { get; init; }
    }
    internal sealed record Close(string Name,string Token,ulong Original,bool Success,uint Error)
        :Fact(Name,Token,Original);
    // Key is the retained acquisition. The outcome resolves it by token,
    // never by looking up a numeric handle after CloseHandle.
    internal sealed record ReaderKey(string Server,string Id,ulong Handle,uint Pid,uint Tid,long Created);
    internal sealed record ReaderOpen(ReaderKey Key):Fact(Key.Server,Key.Id,Key.Handle);
    internal sealed record ReaderExit(ReaderKey Key,uint Code,bool Closed,uint Error)
        :Fact(Key.Server,Key.Id,Key.Handle);
    // Raw OfferEnd from the acquired server identity. The channel binds the
    // acquisition token, not just a possibly recycled numeric handle.
    internal sealed record ServerEnd(string Name,string Token,ulong Original,int Submitted,int Completed,
        bool CancelAttempted,bool CancelIssued,uint CancelError,uint LastError,uint CompletionError,
        bool CloseAttempted,bool Closed,uint CloseError):Fact(Name,Token,Original);
    internal sealed record Cut(Origin Source,string Reference,bool Adverse,int Sequence,bool Terminal,
        string PumpJoin,string ReaderJoin,string CaptureDrain,string Watchdog,string FixturePipes,
        string AcquisitionAudit,int Count);
    readonly List<Fact> prefix=new();
    readonly Dictionary<(bool,int),BRecords.Retirement> retained=new();
    readonly Plan plan;
    readonly WinHost.Image image;
    readonly HashSet<string> used=new(StringComparer.Ordinal);
    Origin? origin;
    int next;
    bool normal,terminal,lost;
    readonly object gate=new();
    internal AcquisitionAudit(Plan plan,WinHost.Image image){
        this.plan=plan;this.image=image;
        Need(image.PlannedLocks>0);
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("B acquisition HOLD");}
    static bool Id(string text)=>text.Length==64&&text!=new string('0',64)&&
        Convert.ToHexString(Convert.FromHexString(text))==text;
    internal void Bind(Plan actual,WinHost.Image observed,string scope,uint pid,long birth){
        lock(gate)try{
            Need(!lost&&plan==actual&&image==observed&&origin==null&&Id(scope)&&pid!=0&&birth>0);
            origin=new Origin(plan,image,scope,pid,birth);
        }catch{lost=true;throw;}
    }
    static bool Index(string value,string prefix,int count){
        if(!value.StartsWith(prefix,StringComparison.Ordinal))return false;
        return int.TryParse(value.AsSpan(prefix.Length),NumberStyles.None,CultureInfo.InvariantCulture,out int n)
            &&n>=0&&n<count&&value==prefix+n.ToString(CultureInfo.InvariantCulture);
    }
    // Immutable coordinator choice, before Bind. C has synchronous creator
    // endpoints in the parent. It has no B or D offer threads in the observer.
    internal bool OwnerC { get; private init; }
    internal static AcquisitionAudit ForC(Plan p,WinHost.Image i)=>new(p,i){OwnerC=true};
    internal int ResourceCount=>OwnerC?6:8;
    internal int OfferCount=>OwnerC?0:2;

    // Record the real creator pipe at acquisition and its unique retirement
    // after the owning reader has returned. This is a separate handle table
    // from the observer (the same numeric handle may exist in both processes).
    internal sealed record CreatorKey(int Role,string Id,ulong Pipe,uint Creator,long Born);
    internal sealed record CreatorOpen(CreatorKey Key)
        :Fact("Creator."+Key.Role.ToString(CultureInfo.InvariantCulture),Key.Id,Key.Pipe);
    internal sealed record CreatorEnd(CreatorKey Key,uint Client,uint Child,long Birth,
        int Submitted,int Completed,byte Ack,long Report,byte Consumed,uint Error,
        bool CloseAttempted,bool Closed,uint CloseError)
        :Fact("Creator."+Key.Role.ToString(CultureInfo.InvariantCulture),Key.Id,Key.Pipe);
    internal bool TypedD { get; private init; }
    internal static AcquisitionAudit ForD(Plan p,WinHost.Image i)=>new(p,i){TypedD=true};
    int receiptChunks;
    internal void ReceiptBytes(int bytes){
        lock(gate)try{
            Need(TypedD&&!lost&&!terminal&&!normal&&origin!=null&&receiptChunks==0&&bytes>0&&bytes<=262144);
            receiptChunks=(bytes+1023)/1024;
        }catch{lost=true;throw;}
    }
    internal bool Server(string name)=>OwnerC ? false : TypedD ? name is "DOwnerOffer" or "DSupervisorOffer" :
                                                name is "WrapperOffer" or "ProofOffer";
    BRecords.Pipe End(ServerEnd e,bool adverse,bool final){
        // Server overhead: optional pending connect and optional pending EOF.
        // One deadline write plus read/ACK per completed wire frame.
        int transfers=e.Name=="WrapperOffer"?7:41;
        if(TypedD){
            Need(adverse||receiptChunks>0);
            // Owner: expiry, selection, ACK1, handle, ACK2, ACK5.
            // Supervisor: expiry, header, consumed, ACK3, chunks, ACK4.
            transfers=e.Name=="DOwnerOffer"?6:5+(receiptChunks==0?256:receiptChunks);
        }
        Need(e.Submitted>=0&&e.Submitted<=transfers+2&&e.Completed>=0&&
             e.Completed<=e.Submitted&&e.Submitted-e.Completed<=1);
        Need(e.CancelAttempted?(e.CancelIssued?e.CancelError==0:e.CancelError!=0):
             !e.CancelIssued&&e.CancelError==0);
        Need(e.CloseAttempted&&e.Submitted==e.Completed&&(!e.Closed||e.CloseError==0));
        if(final)Need(e.Closed&&e.CloseError==0&&e.Completed>0);
        if(!adverse)Need(e.Completed>=transfers&&!e.CancelAttempted&&e.LastError==0&&e.CompletionError==0);
        return new(e.Name,e.Token,e.Submitted,e.Completed,e.CancelAttempted,e.CancelIssued,
                   e.CancelError,e.LastError,e.CompletionError,e.CloseAttempted,e.Closed,e.CloseError);
    }
    BRecords.Retirement Fold(Cut cut,Fact[] facts){
        var acquired=new Dictionary<string,string>(StringComparer.Ordinal);
        var servers=new Dictionary<string,string>(StringComparer.Ordinal);
        var handles=new Dictionary<ulong,Fact>();
        var readers=new Dictionary<string,ReaderKey>(StringComparer.Ordinal);
        var joined=new HashSet<string>(StringComparer.Ordinal);
        var names=new List<string>();
        var tokens=new HashSet<string>(StringComparer.Ordinal);
        var slots=new Dictionary<string,Slot>(StringComparer.Ordinal);
        var pipes=new Dictionary<string,BRecords.Pipe>(StringComparer.Ordinal);
        var inputs=new Dictionary<int,CreatorKey>();
        var pipesC=new HashSet<ulong>();
        var ended=new Dictionary<int,CreatorEnd>();
        foreach(var f in facts){
            Need(f.Original!=0&&f.Original!=ulong.MaxValue&&Id(f.Token)&&!used.Contains(f.Token));
            if(f is CreatorOpen opened){
                var k=opened.Key;
                Need(OwnerC&&opened.Name=="Creator."+k.Role.ToString(CultureInfo.InvariantCulture)&&
                     opened.Token==k.Id&&opened.Original==k.Pipe&&
                     k.Role==inputs.Count&&k.Role<4&&k.Creator!=0&&k.Born>0&&
                     tokens.Add(k.Id)&&inputs.TryAdd(k.Role,k)&&pipesC.Add(k.Pipe));
                if(k.Role==0)Need(k.Creator==cut.Source.Pid&&k.Born==cut.Source.CreationFileTime);
                continue;
            }
            if(f is CreatorEnd done){
                var k=done.Key;
                Need(OwnerC&&done.Name=="Creator."+k.Role.ToString(CultureInfo.InvariantCulture)&&
                     done.Token==k.Id&&done.Original==k.Pipe&&
                     inputs.TryGetValue(k.Role,out var original)&&original==k&&
                     ended.TryAdd(k.Role,done)&&done.Client==k.Creator&&done.Child!=0&&
                     done.Child!=k.Creator&&done.Birth>=k.Born&&done.CloseAttempted&&
                     (!done.Closed||done.CloseError==0));
                // Message operations only. Ignore NOWAIT polls without data.
                // Packet, ACK, managed publisher version (roles 2/3), ACK consumed.
                int total=k.Role<2?3:4;
                Need(done.Submitted>=1&&done.Submitted<=total&&done.Completed==done.Submitted);
                if(!cut.Adverse)Need(done.Completed==total&&done.Error==0&&
                    done.Ack==k.Role+1&&done.Consumed==0xa5&&
                    (k.Role<2?done.Report==0:done.Report>0&&done.Report<(1L<<48)));
                if(done.Closed)Need(pipesC.Remove(k.Pipe));
                continue;
            }
            if(f is ReaderOpen open){
                var key=open.Key;
                Need(servers.ContainsKey(key.Server)&&!pipes.ContainsKey(key.Server)&&key.Pid==cut.Source.Pid&&
                     key.Tid!=0&&key.Created>=cut.Source.CreationFileTime&&tokens.Add(key.Id)&&
                     readers.TryAdd(key.Server,key)&&handles.TryAdd(key.Handle,open));
                continue;
            }
            if(f is ReaderExit exit){
                Need(handles.TryGetValue(f.Original,out var reader)&&reader is ReaderOpen start&&
                     start.Key==exit.Key&&joined.Add(f.Name)&&(!exit.Closed||exit.Error==0));
                if(cut.Terminal)Need(exit.Closed&&exit.Code!=uint.MaxValue&&(cut.Adverse||exit.Code==0));
                if(exit.Closed)Need(handles.Remove(f.Original));
                continue;
            }
            if(f is Take take){
                Need(Server(f.Name)||f.Name is "Port.0" or "InnerJob.0"||
                    Index(f.Name,"Process.",OwnerC?4:TypedD?5:6)||(TypedD&&f.Name=="HelperDuplicate.0")||Index(f.Name,"LockedFile.",image.PlannedLocks));
                Need(take.ProcessC.HasValue==(OwnerC&&Index(f.Name,"Process.",4)));
                Need(tokens.Add(f.Token)&&handles.TryAdd(f.Original,take));
                Need((Server(f.Name)?servers:acquired).TryAdd(f.Name,f.Token));
                names.Add(f.Name);
                continue;
            }
            Need(handles.TryGetValue(f.Original,out var held)&&held is Take&&held.Name==f.Name&&held.Token==f.Token);
            // A failed close remains in the live table. A second completion
            // cannot replace its immutable row, even across adverse snapshots.
            if(f is Close result){
                Need(!Server(f.Name)&&(!result.Success||result.Error==0));
                Need(slots.TryAdd(f.Name,new Slot(f.Name,f.Token,true,result.Success,result.Error)));
                if(result.Success)Need(handles.Remove(f.Original));
            }else if(f is ServerEnd end){
                Need((!readers.ContainsKey(f.Name)||joined.Contains(f.Name))&&Server(f.Name)&&pipes.TryAdd(f.Name,End(end,cut.Adverse,cut.Terminal)));
                if(end.Closed)Need(handles.Remove(f.Original));
            }else throw new InvalidDataException("Unknown B acquisition event");
        }
        if(cut.Terminal){
            Need(handles.Count==0&&slots.Count==acquired.Count&&pipes.Count==servers.Count);
            Need(joined.SetEquals(servers.Keys));
            if(OwnerC){
                Need(ended.Values.Select(v=>v.Child).Distinct().Count()==ended.Count);
                Need(pipesC.Count==0&&ended.Count==inputs.Count&&servers.Count==0);
                for(int i=0;i<4;i++){
                    if(!ended.TryGetValue(i,out var e)){
                        Need(cut.Adverse&&!acquired.ContainsKey("Process."+i.ToString(CultureInfo.InvariantCulture)));
                        continue;
                    }
                    Need(e.Child!=cut.Source.Pid&&e.Closed&&e.CloseError==0);
                    string name="Process."+i.ToString(CultureInfo.InvariantCulture);
                    if(acquired.ContainsKey(name)){
                        var match=facts.OfType<Take>().Single(t=>t.Name==name);
                        Need(match.ProcessC is { } actual&&actual.Pid==e.Child&&actual.Born==e.Birth);
                    }
                    if(i==0)continue;
                    Need(ended.TryGetValue(i==1?0:1,out var parent)&&
                         parent.Child==e.Key.Creator&&parent.Birth==e.Key.Born);
                }
                if(!cut.Adverse)Need(ended.Count==4&&ended[2].Report==ended[3].Report&&
                    acquired.Count==checked(image.PlannedLocks+6));
            }else if(!cut.Adverse)Need(acquired.Count==checked(image.PlannedLocks+8)&&servers.Count==2&&joined.Count==2);
            foreach(string proof in new[]{cut.PumpJoin,cut.ReaderJoin,cut.CaptureDrain,
                   cut.Watchdog,cut.FixturePipes,cut.AcquisitionAudit})
                Need(Id(proof)&&!used.Contains(proof)&&tokens.Add(proof));
        }
        // Original acquisition order, never the order in the submitted inventory.
        var rows=names.Where(slots.ContainsKey).Select(n=>slots[n]).ToArray();
        var ends=names.Where(pipes.ContainsKey).Select(n=>pipes[n]).ToArray();
        var inventory=new Inventory(cut.Reference,cut.PumpJoin,cut.ReaderJoin,cut.CaptureDrain,
            cut.Watchdog,cut.FixturePipes,cut.AcquisitionAudit,acquired,rows,image.PlannedLocks);
        return new(cut.Source.Scope,inventory,cut.Adverse,cut.Sequence,cut.Terminal,servers,ends);
    }
    internal void Healthy(){lock(gate)Need(!lost);}
    internal void Invalidate(){lock(gate)lost=true;}
    // Called only by the independent collector after its source validation and
    // authentication. Position is the zero-based offset in the acquisition stream.
    internal void Retain(Origin source,int position,Fact item){
        lock(gate)try{
            Need(!lost&&origin!=null&&source==origin&&!terminal&&!normal);
            Need(position==prefix.Count&&position<checked(2*(image.PlannedLocks+12)));
            Need(OwnerC ? item is Take or Close or CreatorOpen or CreatorEnd
                        : item is Take or Close or ServerEnd or ReaderOpen or ReaderExit);
            prefix.Add(item);
        }catch{lost=true;throw;}
    }
    // Seal from independently received evidence before the observer projection
    // is eligible for BRecords. Prior facts never get replaced or removed.
    internal void Seal(Cut cut){
        lock(gate)try{
            Need(!lost&&!terminal&&origin!=null&&cut.Source==origin&&Id(cut.Reference)&&used.Add(cut.Reference));
            Need(cut.Sequence>=0&&cut.Sequence<128&&cut.Count==prefix.Count);
            Need(cut.Adverse?cut.Sequence==next:!normal&&next==0&&cut.Sequence==0&&cut.Terminal);
            var result=Fold(cut,prefix.ToArray());
            retained.Add((cut.Adverse,cut.Sequence),result);
            if(cut.Adverse){next++;terminal=cut.Terminal;}else normal=true;
        }catch{lost=true;throw;}
    }
    public BRecords.Retirement ResolveAuthenticated(string scope,string reference,bool adverse,int sequence){
        lock(gate)try{
            Need(!lost&&origin!=null&&origin.Scope==scope);
            Need(retained.Remove((adverse,sequence),out var item)&&item.Inventory.Reference==reference);
            return item!;
        }catch{lost=true;throw;}
    }
}

