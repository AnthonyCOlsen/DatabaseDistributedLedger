internal static partial class Coordinator01 {
    sealed record Request(int Seq,string Nonce,string Op,JsonElement Payload);
    sealed class Server(Authority authority,Dispatch05 g,Original child,North north,Locks02 held) {
        readonly HashSet<string> nonces=new(StringComparer.Ordinal);
        readonly string[] previous=new string[2];
        readonly byte[][] rows=new byte[2][];
        int seq;
        string digest="",nonce="";
        void Check(){
            authority.Recheck();child.Live();held.Check();
        }
        Request Read(params string[] allowed){
            var raw=child.Receive();
            var request=JsonSerializer.Deserialize<Request>(raw)??throw new InvalidDataException();
            Need(Json(request).AsSpan().SequenceEqual(raw)&&request.Seq==checked(++seq)&&Key(request.Nonce)&&
                 nonces.Add(request.Nonce)&&allowed.Contains(request.Op,StringComparer.Ordinal));
            digest=Hash(raw);nonce=request.Nonce;
            Check();return request;
        }
        void Answer<T>(T body){
            Check();child.Write(Json(new{Seq=seq,Nonce=nonce,Digest=digest,Body=body}));
        }
        static void Exact<T>(JsonElement row,T expected)=>Need(Json(row).AsSpan().SequenceEqual(Json(expected)));
        JsonElement Data(Request request,string release){
            var value=request.Payload.GetProperty("Data");
            Exact(request.Payload,new{g.Allocation,Release=release,Digest=Hash(Json(value)),Data=value});return value;
        }
        void Confirm(Request request,string release,JsonElement data){
            Answer(new{Operation=request.Op,g.Allocation,Release=release,Digest=Hash(Json(data))});
        }
        void Runtime(JsonElement result){
            Need(result.EnumerateObject().Count()==8&&Text(result,"root")==@"C:\Program Files\dotnet"&&
                 Text(result,"architecture")=="X64");
            string mux=Path.Combine(Text(result,"root"),"dotnet.exe");
            var expected=new[]{mux,Text(result,"fxrPath"),Text(result,"policyPath"),Text(result,"corePath")};
            var names=new[]{"dotnet.exe","hostfxr.dll","hostpolicy.dll","coreclr.dll"};
            using var process=Process.GetProcessById(checked((int)child.Pid));
            Need(process.StartTime.ToUniversalTime().ToFileTimeUtc()==child.Birth);
            var found=new HashSet<int>();
            foreach(ProcessModule module in process.Modules){
                using(module){
                    int i=Array.FindIndex(names,s=>string.Equals(s,module.ModuleName,StringComparison.OrdinalIgnoreCase));
                    if(i<0)continue;
                    string path=expected[i];
                    Need(found.Add(i)&&path==module.FileName&&g.Registered.Count(x=>x.Path==path)==1&&
                         Path.GetFileName(path)==names[i]);
                    if(i<3){
                        string? reported=FileVersionInfo.GetVersionInfo(path).ProductVersion?.Split(" @Commit: ",StringSplitOptions.None)[0];
                        Need(reported==Text(result,i==0?"muxer":i==1?"fxr":"framework"));
                    }
                }
            }
            Need(found.Count==4);child.Live();
        }
        static byte[] OneFile(string path,int limit){
            using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            Need(f.Length>0&&f.Length<=limit);
            byte[] raw=new byte[(int)f.Length];f.ReadExactly(raw);Need(f.ReadByte()==-1);return raw;
        }
        string[] JournalRow(byte[] raw,string stage,string? prior){
            string text=Encoding.ASCII.GetString(raw);
            Need(text.EndsWith('\n')&&text.IndexOf('\n')==text.Length-1);
            var p=text[..^1].Split('|');
            Need(p.Length==6&&p[0]=="HQ05"&&p[1]==g.Allocation&&p[2]==stage&&Key(p[4])&&Key(p[5])&&
                 (prior==null?Key(p[3]):p[3]==prior));
            return p;
        }
        void WitnessPredecessors(int i){
            for(int j=0;j<i;j++){
                string path=Path.Combine(g.Stages[i].Directory,"stage","app",j==0?"qualified.txt":"owner-pass.txt");
                byte[] raw=OneFile(path,4096);
                JournalRow(raw,j==0?"B":"C",j==0?null:previous[0]);
                Need(Hash(raw)==previous[j]);
                if(rows[j]!=null)Need(raw.AsSpan().SequenceEqual(rows[j]));else rows[j]=raw;
            }
        }
        internal void Exchange(){
            string plan=Hash(Json(g));
            var r=authority.Original;
            Exact(Read("BEGIN").Payload,new{Machine=g.Machine,Pid=child.Pid,Parent=Environment.ProcessId,
                ParentTime=child.ParentBirth,End=r.End});
            Answer(g);
            var bound=Read("BOUND_INPUTS");
            var input=Data(bound,g.Release);
            Exact(input,new{Plan=plan,g.Commit,g.RunId,g.Machine});
            authority.CheckInputs(g);Confirm(bound,g.Release,input);
            for(int i=0;i<3;i++){
                var s=g.Stages[i];var p=s.Plan;
                string release=p.Release;
                if(i==0){
                    var composed=Read("COMPOSED");var data=Data(composed,release);
                    var installed=data.GetProperty("Runtime");
                    Exact(data,new{Plan=plan,Scripts=g.Scripts.Length,Runtime=installed});
                    Runtime(installed);Confirm(composed,release,data);
                }else{
                    var req=Read("NORTH_BEGIN");string stage=i==1?"C":"D";
                    string prior=Text(req.Payload,"Prior");Need(Key(prior));
                    Exact(req.Payload,new{g.Allocation,Stage=stage,p.Release,Prior=prior,s.North!.Root});
                    previous[i-1]=prior;
                    // Grant access to the original profile only. No predecessor
                    // credit until the pinned parent has written the actual row.
                    Answer(north.Begin(i));
                    WitnessOwnership(i,"OWN_ROOTS");
                    WitnessOwnership(i,"OWN_TREE");
                    WitnessOwnership(i,"OWN_TREE");
                    WitnessOwnership(i,"OWN_TREE");
                }
                var retired=Read("RETIRED");var record=Data(retired,release);
                Exact(record,new{Stage=i,Image=s.Observer.Hash});
                child.Account(false);
                if(i>0)north.Gone(i);
                Confirm(retired,release,record);
                if(i>0){
                    var finish=Read(i==1?"KEEP_PROFILE":"REMOVE_PROFILE");
                    var value=Data(finish,release);Exact(value,new{Profile=north.Profile,Stage=i});
                    north.End(i);Confirm(finish,release,value);
                }
                if(i<2)child.Cut(g.Stages[i+1].Plan.Until);
            }
        }
        void WitnessOwnership(int i,string op){
            var request=Read(op);string release=g.Stages[i].Plan.Release;
            var value=Data(request,release);
            WitnessPredecessors(i);
            north.Verify(i,previous[i-1],value,op=="OWN_TREE");
            Confirm(request,release,value);
        }
        internal void Reconcile(string stdout){
            // Attempt04 authenticates the MACs with its private in-memory key.
            // Independently join original terminal, every retained row and both
            // previously copied receipts only after natural exit and all EOFs.
            authority.Recheck();Fresh(g.Stages[2].Plan.Until);
            string file=Path.Combine(g.JournalDirectory,g.Allocation+".spent");
            var raw=OneFile(file,4096);
            string[] records=Encoding.ASCII.GetString(raw).Split('\n');
            var phases=new[]{"SPENT","BOUND","B","C","D","CLOSED"};
            Need(records.Length==7&&records[^1]==""&&Encoding.ASCII.GetBytes(string.Join("\n",records)).AsSpan().SequenceEqual(raw));
            string link=new string('0',64);
            var line=new StringBuilder(string.Join("|","MCP25_LOCAL04",g.Release,g.Allocation,g.RunId,g.Job,g.Commit));
            for(int j=0;j<phases.Length;j++){
                var bytes=Encoding.ASCII.GetBytes(records[j]+"\n");
                var row=JournalRow(bytes,phases[j],link);
                if(j==0)Need(row[4]==Hash(Json(g)));
                if(j==1)Need(row[4]==g.Stages[0].Plan.Boot);
                if(j is 2 or 3)Need(bytes.AsSpan().SequenceEqual(rows[j-2]));
                link=Hash(bytes);line.Append('|').Append(phases[j]).Append('|').Append(row[4]).Append('|').Append(link);
            }
            Need(stdout==line.ToString()+"\r\n");
            north.Closed();Fresh(g.Stages[2].Plan.Until);
        }
    }
}
