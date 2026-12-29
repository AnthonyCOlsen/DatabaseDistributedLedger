#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using Pin=Site02.Authority03.Pin;
using Plan=BParent.Plan;

internal static partial class Coordinator01 {
    // Supplied by the original independent supervisor on a dedicated inherited
    // channel. These rows freeze destinations and measurements, never outcomes.
    sealed record Row05(string Label,Pin Item);
    sealed record North05(string Root,Row05[] Measures,Row05[] Custody,int Count);
    sealed record Stage05(Plan Plan,string Directory,string DirectoryId,Pin Observer,
                           Pin[] Files,int[][] Roles,North05? North);
    sealed record Dispatch05(string Workflow,string Job,string Release,string Commit,string RunId,
        string Allocation,string Machine,string JournalDirectory,string JournalId,string Context,
        Pin[] Coordinator,Row05[] Exports,Row05[] Scripts,Pin[] Package,Pin[] Registered,Row05[] Candidate,Stage05[] Stages);
    sealed record Receipt05(string Operation,string Allocation,string Release,string Digest);
    [ThreadStatic] static Launch05? current05;
    internal static void ObservedClosed05(Plan p,WinHost.Image image,WinHost host){
        var site=current05??throw new InvalidDataException();
        site.Returned(p,image,host);
    }
    sealed partial class Launch05:ILaunch02 {
        static readonly Dictionary<string,string> Expected05=new(StringComparer.Ordinal){
            ["observer/observer.exe"]="FE80D2C4475B493ACC7A83C04BE6573A757D91A2C720673EC99647F3733281FB",
            ["B.wrapper/job.exe"]="7B0A7D201F78F1B96A3D2B9F05C12818627CD7EA2F8670637C8F31B98F6ADC37",
            ["B.proof/Proof.dll"]="F465D5E2D85B92DE37666890243B601231F268458F41ABF4DB36BE4AD83B25F0",
            ["B.proof/Proof.deps.json"]="05E5275801BC5BE6A266AFAD8A896C771F761811B9672D34261220E14FFD6BBB",
            ["B.proof/Proof.runtimeconfig.json"]="C230A317A54DD960BCBEB5F347F52E18DC665A26F7EFDA2159FCED9A5AC7E097",
            ["B.probe/probe.exe"]="DC752D143CCD4FEDE4B6938661E946BAF3C37DD30CB42B528535EA8D95779497",
            ["C.wrapper/job.exe"]="812D8590D5A405B42344A836CFC9A9348B89B4A7C75BC48ED995DBD26D2A84F8",
            ["C.supervisor/Supervisor.dll"]="6F1A038D1464590D8D263D0E702A2812E5973D1ECFC10D7CA29B779C1028C83C",
            ["C.supervisor/Supervisor.deps.json"]="558F9C22F042970C5F00FFC233A655EF38D095502C17B293856C2319F03BEB5E",
            ["C.supervisor/Supervisor.runtimeconfig.json"]="C230A317A54DD960BCBEB5F347F52E18DC665A26F7EFDA2159FCED9A5AC7E097",
            ["C.owner/UserDimensions.Ledger.Tests.dll"]="7F3F0C25BF013F56835600AAA91C77C17769A64F0E580B7331BA7B258E54AE9E",
            ["C.owner/UserDimensions.Ledger.Tests.deps.json"]="C17E315DE4682C8D7C441FAF9187CA1E082D6490C1C928EA184C49993C1ABB76",
            ["C.owner/UserDimensions.Ledger.Tests.runtimeconfig.json"]="C230A317A54DD960BCBEB5F347F52E18DC665A26F7EFDA2159FCED9A5AC7E097",
            ["D.wrapper/job.exe"]="5093193F523B7FAEA4030560A16334BAF197D0D36CF3AC0F28200EBDF9380A9F",
            ["D.supervisor/Supervisor.dll"]="E73ED5591EB41D402818DF368D7588FA3F08D5D47FAE421B7C139FB51C379BAB",
            ["D.supervisor/Supervisor.deps.json"]="558F9C22F042970C5F00FFC233A655EF38D095502C17B293856C2319F03BEB5E",
            ["D.supervisor/Supervisor.runtimeconfig.json"]="C230A317A54DD960BCBEB5F347F52E18DC665A26F7EFDA2159FCED9A5AC7E097",
            ["D.owner/UserDimensions.Ledger.Tests.dll"]="1A9A28BDB7F50F785FC5898D753C32C8CA981FCF546BF60E8A272A2357521EA4",
            ["D.owner/UserDimensions.Ledger.Tests.deps.json"]="C17E315DE4682C8D7C441FAF9187CA1E082D6490C1C928EA184C49993C1ABB76",
            ["D.owner/UserDimensions.Ledger.Tests.runtimeconfig.json"]="C230A317A54DD960BCBEB5F347F52E18DC665A26F7EFDA2159FCED9A5AC7E097",
            ["C.observer/observer.exe"]="21C532D387B6E328C69978F4986526FA22CE0B27442A1451BF645BC0D4C6F770",
            ["D.observer/observer.exe"]="C5C2909892C32340A26D3F9F88A7FFFCD8C87B7E2F8881C31535C1ED7C3557AD",
        };
        readonly Peer05 peer;
        readonly Dispatch05 grant;
        readonly Locks02 locks;
        readonly byte[] immutable;
        readonly int thread=Environment.CurrentManagedThreadId;
        readonly Dictionary<string,Pin> scripts=new(StringComparer.Ordinal);
        int index;
        bool active,returned,retired,closed,complete;
        internal bool Completed=>complete&&closed&&index==3;
        Pin? profile;
        long limit;
        public string Workflow=>grant.Workflow;
        public string Job=>grant.Job;
        public string Release=>grant.Release;
        public string JournalDirectory=>grant.JournalDirectory;
        public string JournalId=>grant.JournalId;
        public string Context=>grant.Context;
        public string Commit=>grant.Commit;
        public string RunId=>grant.RunId;
        public string Allocation=>grant.Allocation;
        public byte[] ImmutablePlan=>(byte[])immutable.Clone();
        public CancellationToken Loss=>peer.Loss;
        public Plan B=>grant.Stages[0].Plan;
        public Plan C=>grant.Stages[1].Plan;
        public Plan D=>grant.Stages[2].Plan;
        public IReadOnlyDictionary<string,Pin> Scripts=>scripts;
        public IReadOnlyList<Pin> Dependencies=>grant.Package;
        internal Launch05(Peer05 owner,Dispatch05 bound){
            peer=owner;grant=bound;locks=new Locks02(CheckOriginal);
            immutable=SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(bound));
        }
        public void CheckOriginal(){
            Need(!closed&&thread==Environment.CurrentManagedThreadId&&grant.Machine==Environment.MachineName);
            peer.Verify();
            if(index<3){
                Need(Environment.TickCount64<grant.Stages[index].Plan.Until);
                if(active)Need(Environment.TickCount64<limit);
            }
        }
        void Ack(string operation,string release,object data,long end){
            string digest=Hex(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(data)));
            var r=peer.Exchange<Receipt05>(operation,new{Allocation,Release=release,Digest=digest,Data=data},end);
            Need(r==new Receipt05(operation,Allocation,release,digest));CheckOriginal();
        }
        internal void Prepare(){
            Need(current05==null&&grant.Stages.Length==3&&grant.Candidate.Length==81);
            CheckOriginal();
            var terminal=new Terminal04(Workflow,Job,Release);
            Need(terminal.Allocation==Allocation&&terminal.Release==Release&&
                Commit==Environment.GetEnvironmentVariable("GITHUB_SHA")&&RunId==Environment.GetEnvironmentVariable("GITHUB_RUN_ID"));
            Need(locks.DirectoryId(JournalDirectory)==JournalId);
            foreach(var s in grant.Stages)Need(s.Plan.Allocation==Allocation&&s.Plan.Boot==B.Boot&&
                s.Plan.RuntimePlan==B.RuntimePlan&&s.Plan.Fixture==Policy01.Fixture&&
                s.Plan.Until<s.Plan.Cleanup&&s.Plan.Cleanup<=peer.End);
            Need(B.Until<C.Until&&C.Until<D.Until&&grant.Stages[0].North==null&&
                 grant.Stages[1].North!=null&&grant.Stages[2].North!=null);
            Need(grant.Coordinator.Length==3);
            foreach(string name in new[]{"Coordinator.dll","Coordinator.deps.json","Coordinator.runtimeconfig.json"}){
                var input=grant.Coordinator.Single(p=>p.Path==Path.Combine(Path.GetDirectoryName(peer.Entry.Path)!,name));
                if(name=="Coordinator.dll")Need(input==peer.Entry);
                locks.Hold(input);
            }
            Need(grant.Exports.Length==Expected05.Count);
            foreach(var (key,hash) in Expected05){
                var item=grant.Exports.Single(e=>e.Label==key).Item;
                Need(item.Hash==hash&&Path.GetFileName(item.Path)==Path.GetFileName(key));
                locks.Hold(item);
            }
            foreach(var row in grant.Scripts){scripts.Add(row.Label,row.Item);locks.Hold(row.Item);}
            var table=new System.Text.StringBuilder();
            foreach(var row in grant.Candidate){
                locks.Hold(row.Item);
                table.Append(row.Label).Append(' ').Append(row.Item.Hash).Append("\r\n");
            }
            Need(H(table.ToString())=="0FBDA41819719DFC2E8ED180D92C70034729363AFC6C5A0D6758801E4335E689");
            Ack("BOUND_INPUTS",Release,new{Plan=Hex(immutable),Commit,RunId,Machine=grant.Machine},B.Until);
            Install();
            current05=this;
        }
        public Material02 Resolve(Plan plan,string stage,string? head,byte[]? b,byte[]? c,IDictionary installed){
            CheckOriginal();
            Need(index<3&&!active&&stage=="BCD"[index].ToString());
            var s=grant.Stages[index];Need(plan==s.Plan);
            active=true;returned=false;retired=false;
            limit=Math.Min(plan.Until,checked(Environment.TickCount64+(index==0?50000:210000)));
            Observe(installed);
            Need(locks.DirectoryId(s.Directory)==s.DirectoryId);
            Pin Export(string name)=>grant.Exports.Single(e=>e.Label==name).Item;
            Need(s.Observer==Export(index==0?"observer/observer.exe":stage+".observer/observer.exe")&&
                s.Files[s.Roles[0][0]]==Export(stage+".wrapper/job.exe"));
            void Companion(string group,string stem,string relative){
                foreach(string suffix in new[]{".dll",".deps.json",".runtimeconfig.json"})
                    Need(Export(group+"/"+stem+suffix).Path==Path.Combine(s.Directory,relative,stem+suffix));
            }
            if(index==0){
                Companion("B.proof","Proof","app");
                var probe=Export("B.probe/probe.exe");
                Need(probe.Path==Path.Combine(s.Directory,"role","probe.exe"));
                foreach(int role in new[]{3,4,5})Need(s.Files[s.Roles[role][0]]==probe);
            }else{
                Companion(stage+".owner","UserDimensions.Ledger.Tests",@"stage\app");
                Companion(stage+".supervisor","Supervisor","supervisor");
            }
            locks.Hold(s.Observer);
            foreach(var f in s.Files)locks.Hold(f);
            locks.Check();
            var image=new WinHost.Image(s.Observer.Path,s.Observer.Hash,s.Files.Length);
            if(index==0){
                Need(head==null&&b==null&&c==null);
                Ack("COMPOSED",plan.Release,new{Plan=Hex(immutable),Scripts=scripts.Count,Runtime=installed},limit);
                return new(s.Directory,s.DirectoryId,image,s.Observer,s.Files,s.Roles,null,null);
            }
            var prior=head??throw new InvalidDataException();
            var qualified=b??throw new InvalidDataException();
            Need((index==1)==(c==null)&&Hex(SHA256.HashData(c??qualified))==prior);
            var n=s.North??throw new InvalidDataException();
            var begin=peer.Exchange<Pin>("NORTH_BEGIN",new{Allocation,Stage=stage,plan.Release,Prior=prior,n.Root},limit);
            if(index==1)profile=begin;
            Need(profile==begin);
            var measures=new OrderedDictionary(StringComparer.Ordinal);
            var hashes=new OrderedDictionary(StringComparer.Ordinal);
            var paths=new OrderedDictionary(StringComparer.Ordinal);
            var originals=new OrderedDictionary(StringComparer.Ordinal);
            var targets=new OrderedDictionary(StringComparer.Ordinal);
            foreach(var r in grant.Candidate){originals.Add(r.Label,r.Item.Hash);targets.Add(r.Label,r.Item.Path);}
            foreach(var r in n.Measures)measures.Add(r.Label,r.Item.Hash);
            if(index==2)Need(measures.Keys.Cast<string>().SequenceEqual(new[]{
                "typedSource","northSource","supervisorSource","typedOwner","supervisor","helper",
                "runtimePolicyV2","runtimeObservation","fixtureInventory","package"},StringComparer.Ordinal));
            foreach(var r in n.Measures.Concat(n.Custody)){
                locks.Hold(r.Item);
                hashes.Add(r.Label,r.Item.Hash);paths.Add(r.Label,r.Item.Path);
            }
            Pin Named(string leaf)=>n.Measures.Concat(n.Custody).Single(r=>r.Item.Path==Path.Combine(s.Directory,leaf)).Item;
            string Digest(byte[] x)=>Hex(SHA256.HashData(x));
            var readEnd=Math.Min(limit,checked(Environment.TickCount64+60000));
            var stageRecord=new Stage02(stage,plan.Release,grant.Machine,n.Root,begin.Hash,
                Named(index==1?"owner-only.approved":"typed-only.approved").Hash,Digest(qualified),c==null?null:Digest(c),
                Named(@"stage\app\UserDimensions.Ledger.Tests.dll").Hash,(string)installed["framework"]!,
                Named("runtime.txt").Hash,n.Count,Allocation,plan.Fixture,plan.RuntimePlan,plan.Boot,prior,plan.Until,readEnd);
            void Add(string label,string relative,byte[] bytes){
                hashes.Add(label,Digest(bytes));paths.Add(label,Path.Combine(s.Directory,relative));
            }
            Add("journalB",@"stage\app\qualified.txt",qualified);
            if(c!=null)Add("journalC",@"stage\app\owner-pass.txt",c);
            Add("stageReceipt","stage02.input",JsonSerializer.SerializeToUtf8Bytes(stageRecord));
            void Own(string part,string release,string target,string previous,string drain,
                     IReadOnlyList<Physical06.Child02> rows,IReadOnlyList<Physical06.Child02>? children){
                CheckOriginal();
                Need(active&&previous==prior&&part==stage&&release==plan.Release&&rows.Count==6);
                // The independent custodian must compare these original IDs to its
                // own uninterrupted namespace custody before acknowledging this cut.
                Ack(children==null?"OWN_ROOTS":"OWN_TREE",release,
                   new{Stage=stage,Target=target,Prior=prior,Drain=drain,Roots=rows,Descendants=children},limit);
            }
            var inputs=new Inputs(stageRecord,measures,hashes,paths,originals,targets,Own);
            CheckOriginal();
            return new(s.Directory,s.DirectoryId,image,s.Observer,s.Files,s.Roles,inputs,begin);
        }
        internal void Returned(Plan plan,WinHost.Image image,WinHost host){
            CheckOriginal();
            var s=grant.Stages[index];
            Need(active&&!returned&&!retired&&s.Plan==plan&&s.Observer.Path==image.Absolute&&
                 s.Observer.Hash==image.Sha256&&host.FirstFailure==0&&host.Exit==0&&host.WatchJoined&&
                 host.CreatorReturned&&host.Active==0&&!host.KillRequested&&host.Closure.Count==3&&
                 host.Closure.All(x=>x.Closed&&x.Error==0));
            returned=true;
        }
        public void CheckRetired(Plan plan){
            CheckOriginal();
            Need(active&&returned&&!retired&&grant.Stages[index].Plan==plan);
            AuditLoaded();
            Ack("RETIRED",plan.Release,new{Stage=index,Image=grant.Stages[index].Observer.Hash},limit);
            retired=true;
            if(index==0){active=false;index++;}
        }
        public void FinishNorth(Plan plan){
            CheckOriginal();
            Need(index is 1 or 2&&active&&returned&&retired&&grant.Stages[index].Plan==plan);
            var p=profile??throw new InvalidDataException();
            Ack(index==1?"KEEP_PROFILE":"REMOVE_PROFILE",plan.Release,new{Profile=p,Stage=index},limit);
            if(index==2){
                try{_ = File.GetAttributes(p.Path);throw new InvalidDataException();}
                catch(FileNotFoundException){complete=true;}
            }
            active=false;index++;
        }
        public void Dispose(){
            if(closed)return;
            try{
                if(complete){AuditLoaded();peer.Verify();}
            }finally{
                closed=true;
                if(ReferenceEquals(current05,this))current05=null;
                if(resolving)AssemblyLoadContext.Default.Resolving-=Managed;
                locks.Dispose();
            }
        }
    }
}
