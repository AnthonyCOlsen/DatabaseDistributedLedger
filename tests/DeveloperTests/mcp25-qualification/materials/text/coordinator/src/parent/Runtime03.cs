#nullable enable
using System;
using System.IO;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;
using T=ScopedFeed.Tag;

internal sealed partial class Site02 {
    internal sealed partial class Authority03 {
        static readonly string[] Keys={"root","architecture","fxr","framework","policyPath","corePath","fxrPath","muxer"};
        readonly Dictionary<int,long[]> physicalEnds=new();
        public long[] Ends03(int role)=>d&&resolution!=null?(long[])physicalEnds[role].Clone():throw new InvalidDataException();
        readonly Hashtable runtime=new(StringComparer.Ordinal);
        readonly HashSet<string> refs=new(StringComparer.Ordinal);
        internal sealed record Role03(string Id,Frame Start,Frame Capture,Frame Retained,Frame[] Scan,
            string Image,string Pinned,long Reported);
        readonly List<Role03> retained=new();
        internal IReadOnlyList<Role03> Records=>retained.AsReadOnly();
        (IDictionary Plan,IDictionary[] Runtime,string[] Image,string[] Pinned)? resolution;
        void FreezeRuntime(IDictionary input){
            Need(input.Count==Keys.Length);
            foreach(string name in Keys){
                string v=(string)input[name]!;
                Need(!String.IsNullOrWhiteSpace(v));runtime.Add(name,v);
            }
            Need((string)runtime["root"]! == @"C:\Program Files\dotnet"&&(string)runtime["architecture"]! == "X64");
        }
        public void MatchRegistered(IDictionary fresh){
            Live();Need(fresh.Count==Keys.Length);
            foreach(string key in Keys)Need((string)fresh[key]! == (string)runtime[key]!);
        }
        static string Report(long version){
            Need(version>0&&version<(1L<<48));
            return FormattableString.Invariant($"{version>>32}.{(version>>16)&65535}.{version&65535}");
        }
        // This is called within the same verified prefix. No claim about
        // successful registration or private stream EOF from sampling modules.
        internal (IDictionary Plan, IDictionary[] Runtime,string[] Image,string[] Pinned)
        Resolve(Origin actor,Frame[] bytes){
            Live();Need(armed&&actor.Plan==plan&&actor.Scope==grant&&actor.Image==observerImage&&
                actor.Pid==Source.pid&&actor.CreationFileTime==Source.birth&&resolution==null&&retained.Count==0);
            var actual=new string[roles];var expected=new string[roles];
            var observed=new List<IDictionary>();
            var strict=new UnicodeEncoding(false,false,true);
            long prior=0;
            for(int i=0;i<roles;i++){
                var rows=bytes.Where(x=>x.Role==i).ToArray();
                var begin=rows.Single(x=>x.Kind==T.Started);
                var capture=rows.Single(x=>x.Kind==T.Captured);
                var retainedAt=rows.Single(x=>x.Kind==T.Retained);
                var hold=Source.births[i]??throw new InvalidDataException();
                var e=Source.endpoints[i]??throw new InvalidDataException();
                long born=0;
                Need(e.Ended&&e.Closed&&e.Error==0&&GetProcessId(hold.Process)==Q(begin,0)&&
                     GetProcessTimes(hold.Process,out born,out _,out _,out _)&&born==Q(begin,16)&&
                     Q(begin,32)==hold.Created&&Q(begin,40)==hold.Until&&prior<Q(capture,48)&&
                     Q(capture,56)<=Q(retainedAt,0)&&Q(retainedAt,0)<hold.Until&&
                     begin.Position<capture.Position&&capture.Position<retainedAt.Position);
                prior=Q(retainedAt,0);
                if(d&&!c06&&(i==2||i==3)){
                    var end=rows.Single(x=>x.Kind==T.Offered);
                    Need(end.Data.Length==48&&Q(end,0)==Q(begin,0)&&Q(end,8)==Q(begin,16)&&
                         prior<Q(end,16)&&Q(end,16)<=Q(end,24)&&Q(end,24)<=Q(end,32)&&
                         Q(end,32)<=Q(end,40)&&Q(end,40)<=end.Observed&&end.Observed<deadline);
                    physicalEnds.Add(i,new[]{Q(end,16),Q(end,24),Q(end,32),Q(end,40)});
                }
                var paths=rows.Where(x=>x.Kind==T.ModulePath).ToArray();
                int pass=paths.Max(x=>I(x,0));
                var scan=rows.Where(x=>(x.Kind==T.Modules||x.Kind==T.ModulePath)&&I(x,0)==pass).ToArray();
                var sample=scan.Where(x=>x.Kind==T.ModulePath&&I(x,4)!=0&&I(x,8)>=0).ToArray();
                Need(sample.Length==map[i].Length&&sample[0]==scan[0]&&I(sample[0],4)==-1&&I(sample[0],8)==0);
                var loaded=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
                for(int j=0;j<map[i].Length;j++){
                    var path=sample.Single(x=>I(x,8)==j);int chars=I(path,12),n=I(path,16);
                    var file=Source.lockedPins![map[i][j]];
                    var pin=pins[map[i][j]];
                    Need(chars>0&&n==chars+4&&path.Data.Length==28+2*(chars+n)+24);
                    string real=strict.GetString(path.Data.Span.Slice(28,2*chars));
                    string final=strict.GetString(path.Data.Span.Slice(28+2*chars,2*n));
                    byte[] id=new byte[24];
                    Need(real==pin.Path&&final==@"\\?\"+real&&GetFileInformationByHandleEx(file.Lock.SafeFileHandle,18,id,24)
                        &&id.AsSpan().SequenceEqual(path.Data.Span[^24..]));
                    loaded.Add(Path.GetFileName(real),real);
                    if(j==0){
                        actual[i]=Identity(file.Lock.SafeFileHandle,real);expected[i]=pin.Id;
                        Need(actual[i]==expected[i]);
                    }
                }
                long report=0;
                bool managed=i==1||d&&i==2;
                if(c06&&i==2){
                    report=(Source.physical06??throw new InvalidDataException()).Report(Q(begin,0),born,pins[map[i][0]].Path);
                }else if(managed){
                    int first=i==1?2:4, through=i==1?(d?3:5):4;
                    report=Source.endpoints[first]!.Report;
                    for(int j=first;j<=through;j++){
                        var publisher=Source.endpoints[j]!;
                        Need(publisher.Ended&&publisher.Closed&&publisher.Error==0&&
                             publisher.Report==report&&publisher.Creator==Q(begin,0)&&publisher.Birth==born);
                    }
                }
                if(map[i].Length>1){
                    string core=loaded["coreclr.dll"],policy=loaded["hostpolicy.dll"],fxr=loaded["hostfxr.dll"];
                    string fw=Path.GetDirectoryName(core)!;string fx=Path.GetDirectoryName(fxr)!;
                    Need(Path.GetDirectoryName(policy)==fw);
                    var o=new Hashtable(StringComparer.Ordinal){
                        ["root"]=Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(fx)))!,
                        ["architecture"]="X64", // observer02.live uses IsWow64Process2
                        ["corePath"]=core,["policyPath"]=policy,["fxrPath"]=fxr,
                        ["framework"]=Path.GetFileName(fw),["fxr"]=Path.GetFileName(fx)};
                    if(managed){
                        var path=loaded["dotnet.exe"];
                        Need(pins[map[i][0]].Path==path);
                        o.Add("processPath",path);
                        o.Add("muxer",(FileVersionInfo.GetVersionInfo(path).ProductVersion??"").Split(" @Commit: ",StringSplitOptions.None)[0]);
                        o.Add("reported",Report(report));
                        Need((string)o["reported"]! == (string)runtime["framework"]!);
                    }
                    foreach(string key in Keys)if(managed||key!="muxer")Need((string)o[key]! == (string)runtime[key]!);
                    if(!d){
                        var label=i switch{1=>"worker",3=>"probe0",4=>"probe3",5=>"probe4",_=>throw new InvalidDataException()};
                        uint code=uint.MaxValue;
                        Need(WaitForSingleObject(hold.Process,0)==0&&GetExitCodeProcess(hold.Process,out code)&&code==0);
                        string ends=i==1?"SHARED_OUT|SHARED_ERR":"EOF_OUT|EOF_ERR";
                        o.Add("row",FormattableString.Invariant($"{label}:{code}|{GetProcessId(hold.Process)}|{born}|{ends}|CLOSED"));
                    }
                    observed.Add(o);
                }
                var roleFrames=rows.Where(x=>x.Kind is T.Started or T.ModulePath or T.Modules or T.Image or T.Captured or T.Retained).ToArray();
                using var h=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                h.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant($"ROLE03|{grant}|{i}|{actor.Pid}|{actor.CreationFileTime}|{actual[i]}|{report}|")));
                foreach(var row in roleFrames)h.AppendData(Convert.FromHexString(row.Mac));
                string token=Hex(h.GetHashAndReset());Need(refs.Add(token));
                retained.Add(new(token,begin,capture,retainedAt,roleFrames,actual[i],expected[i],report));
            }
            Live();Need(observed.Count==(c06?3:4));
            resolution=(runtime.Clone() as IDictionary??throw new InvalidDataException(),observed.ToArray(),actual,expected);
            return resolution.Value;
        }
        public IDictionary[] ActualRows(){
            Live();var data=resolution??throw new InvalidDataException();
            return data.Runtime.Select(x=>(IDictionary)((Hashtable)x).Clone()).ToArray();
        }
    }
}
