#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using static BParent;

// Parent-local index for one attempt. The writers are the existing independent
// verifier and acquisition auditor. No setter is exposed over the offer wire or
// through the observer map. No assertion, timing reconstruction or new signer.
internal sealed class BRecords
{
    internal sealed record Raw(string Scope,Capture Original,string Digest,string Typed,string Receipt);
    internal sealed record Pipe(string Name,string Original,int Submitted,int Completed,
        bool CancelAttempted,bool CancelIssued,uint CancelError,uint LastError,uint CompletionError,
        bool CloseAttempted,bool Closed,uint CloseError);
    internal sealed record Retirement(string Scope,Inventory Inventory,bool Adverse,int Sequence,bool Terminal,
        IReadOnlyDictionary<string,string> ServerAcquisitions,IReadOnlyList<Pipe> Servers);
    readonly object gate=new();
    readonly Dictionary<(bool,int),Retirement> ends=new();
    readonly HashSet<string> references=new(StringComparer.Ordinal);
    readonly Dictionary<string,string> held=new(StringComparer.Ordinal);
    readonly Dictionary<string,string> servers=new(StringComparer.Ordinal);
    readonly BParent.Plan plan;
    readonly WinHost.Image expected;
    string? context;
    Raw? capture;
    bool buffered,normal,terminal,invalid;
    int next;
    internal interface IAcquisitionAudit {
        // Independent custodian resolves the full inventory by its existing reference,
        // never from the offered rows. Must cover partial and failed acquisitions.
        Retirement ResolveAuthenticated(string scope,string reference,bool adverse,int sequence);
    }
    readonly AcquisitionAudit audit;
    readonly Dictionary<string,Slot> priorSlots=new(StringComparer.Ordinal);
    readonly Dictionary<string,Pipe> priorPipes=new(StringComparer.Ordinal);
    internal BRecords(Plan immutable,WinHost.Image fixture,AcquisitionAudit auditor){
        plan=immutable;expected=fixture;audit=auditor;
    }
    static bool Same(IReadOnlyDictionary<string,string> a,IReadOnlyDictionary<string,string> b)=>
        a.Count==b.Count && a.OrderBy(x=>x.Key,StringComparer.Ordinal).SequenceEqual(b.OrderBy(x=>x.Key,StringComparer.Ordinal));
    void Confirm(Retirement actual){
        var i=actual.Inventory;
        var signed=audit.ResolveAuthenticated(actual.Scope,i.Reference,actual.Adverse,actual.Sequence);
        var expectedInventory=signed.Inventory;
        Need(signed.Scope==actual.Scope&&signed.Adverse==actual.Adverse&&signed.Sequence==actual.Sequence&&
             signed.Terminal==actual.Terminal&&Same(actual.ServerAcquisitions,signed.ServerAcquisitions)&&
             actual.Servers.SequenceEqual(signed.Servers)&&Same(i.Acquired,expectedInventory.Acquired)&&
             i.Closed.SequenceEqual(expectedInventory.Closed)&&
             i==(expectedInventory with{Acquired=i.Acquired,Closed=i.Closed}));
    }
    static bool Id(string s)=>s.Length==64&&s!=new string('0',64)&&Convert.ToHexString(Convert.FromHexString(s))==s;
    void Need(bool ok){if(!ok||invalid){invalid=true;throw new InvalidDataException("B independent evidence HOLD");}}
    internal void Bind(string scope,Plan actual,WinHost.Image image){
        lock(gate){
            Need(context==null&&plan==actual&&image==expected&&Id(scope));
            context=scope;
        }
    }
    internal void BindOriginal(uint pid,long created){
        lock(gate)try{
            Need(context!=null&&!invalid);
            audit.Bind(plan,expected,context!,pid,created);
        }catch{invalid=true;throw;}
    }
    internal void Healthy(){lock(gate){Need(!invalid);audit.Healthy();}}
    internal void RetainOriginal(Raw raw){
        lock(gate)try{
            Need(context!=null&&context==raw.Scope&&capture==null&&!buffered&&!terminal&&next==0);
            var original=raw.Original;
            Need(original.Raw.Length is >0 and <=8192);
            byte[] bytes=(byte[])original.Raw.Clone();
            Need(Convert.ToHexString(SHA256.HashData(bytes))==raw.Digest);
            foreach(var id in new[]{original.Stream,raw.Digest,raw.Typed,raw.Receipt})Need(Id(id)&&references.Add(id));
            capture=raw with{Original=original with{Raw=bytes}};
        }catch{invalid=true;throw;}
    }
    internal string Resolve(string scope,Capture page,string typed){
        lock(gate){
            Need(!buffered&&capture!=null&&context==scope&&next==0);
            var r=capture!;
            var c=r.Original;
            Need(typed==r.Typed&&page.Stream==c.Stream&&page.Last==c.Last&&page.OutEof==c.OutEof&&
                 page.ErrEof==c.ErrEof&&CryptographicOperations.FixedTimeEquals(page.Raw,c.Raw));
            buffered=true;return r.Receipt;
        }
    }
    static Dictionary<string,string> Copy(IReadOnlyDictionary<string,string> source)=>
        new(source,StringComparer.Ordinal);
    // Snapshots never forget any acquisition. The actual acquisition stream is
    // independently reconciled by the verifier before sealing each snapshot.
    void Extend(Dictionary<string,string> prior,Dictionary<string,string> now){
        foreach(var pair in prior)Need(now.TryGetValue(pair.Key,out string? value)&&pair.Value==value);
        foreach(var pair in now){
            Need(Id(pair.Value));
            if(!prior.ContainsKey(pair.Key)){Need(references.Add(pair.Value));prior.Add(pair.Key,pair.Value);}
        }
    }
    internal void RetainRetirement(Retirement r){
        lock(gate)try{
            Need(context!=null&&r.Scope==context&&!terminal&&r.Sequence>=0&&r.Sequence<128);
            Need(r.Adverse?r.Sequence==next:!normal&&next==0&&r.Sequence==0&&r.Terminal&&capture!=null);
            var inv=r.Inventory;
            Need(inv.PlannedLocks==expected.PlannedLocks&&Id(inv.Reference)&&references.Add(inv.Reference));
            Need(inv.Acquired.Count<=expected.PlannedLocks+audit.ResourceCount&&inv.Closed.Count<=inv.Acquired.Count&&
                 r.ServerAcquisitions.Count<=audit.OfferCount&&r.Servers.Count<=r.ServerAcquisitions.Count);
            var a=Copy(inv.Acquired);
            var p=Copy(r.ServerAcquisitions);
            var rows=inv.Closed.ToArray();
            var pipes=r.Servers.ToArray();
            var frozen=r with{Inventory=inv with{Acquired=a,Closed=rows},ServerAcquisitions=p,Servers=pipes};
            Confirm(frozen);
            Extend(held,a);Extend(servers,p);
            var slots=new HashSet<string>(StringComparer.Ordinal);
            foreach(var row in rows){
                Need(slots.Add(row.Name)&&a.TryGetValue(row.Name,out var id)&&id==row.Original);
                if(priorSlots.TryGetValue(row.Name,out var earlier))Need(row==earlier);
                if(r.Terminal)Need(row.Attempted&&row.Closed&&row.Error==0);
                if(row.Attempted)priorSlots[row.Name]=row;
                else Need(!row.Closed&&row.Error==0);
            }
            foreach(var slot in priorSlots.Keys)Need(slots.Contains(slot));
            var names=new HashSet<string>(StringComparer.Ordinal);
            foreach(var item in p.Keys)Need(audit.Server(item));
            foreach(var io in pipes){
                Need(names.Add(io.Name)&&p.TryGetValue(io.Name,out string? original)&&io.Original==original);
                if(priorPipes.TryGetValue(io.Name,out var earlier))Need(io==earlier);
                if(io.CloseAttempted)priorPipes[io.Name]=io;
                else Need(!io.Closed&&io.CloseError==0);
                if(!r.Terminal)continue;
                Need(io.Submitted>0&&io.Completed==io.Submitted&&io.CloseAttempted&&io.Closed&&io.CloseError==0);
                Need(io.CancelAttempted?(io.CancelIssued?io.CancelError==0:io.CancelError!=0):!io.CancelIssued&&io.CancelError==0);
                if(!r.Adverse)Need(!io.CancelAttempted&&io.LastError==0&&io.CompletionError==0);
            }
            foreach(var name in priorPipes.Keys)Need(names.Contains(name));
            if(r.Terminal){
                Need(names.Count==p.Count&&(r.Adverse||names.Count==audit.OfferCount));
                if(audit.OwnerC&&!r.Adverse)
                    Need(a.Count==checked(expected.PlannedLocks+6));
                var distinct=new HashSet<string>(StringComparer.Ordinal);
                foreach(string proof in new[]{inv.PumpJoin,inv.ReaderJoin,inv.CaptureDrain,inv.Watchdog,
                                               inv.FixturePipes,inv.AcquisitionAudit})
                    Need(Id(proof)&&distinct.Add(proof)&&!references.Contains(proof));
            }
            ends.Add((r.Adverse,r.Sequence),r with{Inventory=inv with{Acquired=a,Closed=rows},
                     ServerAcquisitions=p,Servers=pipes});
            if(r.Adverse){next++;terminal=r.Terminal;}else normal=true;
        }catch{invalid=true;throw;}
    }
    internal Inventory Resolve(string scope,string reference,bool adverse,int sequence,bool final){
        lock(gate){
            audit.Healthy();Need(context==scope&&(adverse||buffered));
            Need(ends.Remove((adverse,sequence),out var record)&&record.Scope==scope&&
                 record.Terminal==final&&record.Inventory.Reference==reference);
            return record!.Inventory;
        }
    }
}
