using Microsoft.Win32;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Pin=Site02.Authority03.Pin;
using static System.IO.Path;

internal static partial class Coordinator01 {
    // One trusted single-file supervisor on the same disposable Windows VM.
    // No authority is received from counted roles, child arguments or their files.
    private static partial Authority AcquireOriginal(){
        var issuer=new Hosted07();
        try{issuer.Open();return issuer;}
        catch{issuer.Dispose();throw;}
    }

    sealed class Hosted07:Authority {
        const string Repo="AnthonyCOlsen/DatabaseDistributedLedger";
        const string Workflow=".github/workflows/mcp25-qualification-03.yml";
        const string Base=@"C:\Program Files\dotnet";
        const string Fixture="15607F7EAB0161B57ECE71D20A471437473E48F51FF316BB43C1C392250086D4";
        const string Candidate="0FBDA41819719DFC2E8ED180D92C70034729363AFC6C5A0D6758801E4335E689";
        const long Owner=184775404, Repository=1428503975;
        const string Branch="refs/heads/main";
        const string Login="AnthonyCOlsen";
        static readonly string[] Areas={"registry","database","service","checkpoints"};
        // Reviewed immutable references, all relative to the isolated staging
        // directory. No process ID, original handle, runtime hash or future receipt.
        sealed record Asset(string Name,string Relative,string Hash);
        sealed record Map(string Label,string Asset);
        sealed record Slot(string Release,string Directory,string Observer,string[] Files,int[][] Roles,
                           Map[] Measures,Map[] Custody,int UntilMs,int CleanupMs);
        sealed record Review(string Release,string Job,string SupervisorDigest,string CoordinatorSet,string Inputs,
            Asset[] Assets,string[] Coordinator,Map[] Exports,Map[] Scripts,string[] Package,Map[] Candidate,Slot[] Stages);

        readonly CancellationTokenSource loss=new();
        readonly Dictionary<string,Pin> assets=new(StringComparer.Ordinal);
        readonly Dictionary<string,string> roots=new(StringComparer.Ordinal);
        readonly int thread=Environment.CurrentManagedThreadId;
        readonly Locks02 locks;
        Spent? spent;
        Run? run;
        Dispatch05? layout;
        Pin? controller;
        Process? creator;
        long birth,armed,end;
        string depot="",root="",local="",immutable="";
        bool disposed;
        internal override CancellationToken Loss=>loss.Token;
        internal override Spent Reservation=>spent??throw new InvalidDataException();
        internal override Run Original=>run??throw new InvalidDataException();
        internal override Dispatch05 Layout=>layout??throw new InvalidDataException();
        internal override Pin Controller=>controller??throw new InvalidDataException();
        internal Hosted07(){locks=new Locks02(Live);}
        static string Dig(string x){Need(Key(x));return x;}
        static void Unique(JsonElement e){
            var keys=new HashSet<string>(StringComparer.Ordinal);
            if(e.ValueKind==JsonValueKind.Object)
                foreach(var pair in e.EnumerateObject()){Need(keys.Add(pair.Name));Unique(pair.Value);}
            if(e.ValueKind==JsonValueKind.Array)foreach(var member in e.EnumerateArray())Unique(member);
        }
        static JsonElement Parse(byte[] data){
            using var doc=JsonDocument.Parse(data);
            var e=doc.RootElement;Unique(e);return e.Clone();
        }
        static long Number(string s){
            Need(long.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out long n)&&n>0&&
                 n.ToString(CultureInfo.InvariantCulture)==s);return n;
        }
        static void OwnerOf(JsonElement u)=>Need(u.GetProperty("id").GetInt64()==Owner&&Text(u,"login")==Login);
        static void RepositoryOf(JsonElement r){
            Need(r.GetProperty("id").GetInt64()==Repository&&Text(r,"full_name")==Repo&&
                 !r.GetProperty("private").GetBoolean());OwnerOf(r.GetProperty("owner"));
        }
        // Same fixed public metadata as the reviewed hosted workflow and
        // outside04. Read only before child creation. No tokens or callbacks.
        JsonElement Public(HttpClient client,string suffix){
            Live();
            using var req=new HttpRequestMessage(HttpMethod.Get,"https://api.github.com/repos/"+Repo+"/"+suffix);
            req.Headers.UserAgent.ParseAdd("UDDL-coordinator-readonly");
            req.Headers.Add("X-GitHub-Api-Version","2022-11-28");
            req.Headers.CacheControl=new(){NoCache=true};
            using var response=client.Send(req,HttpCompletionOption.ResponseContentRead,Loss);
            Need(response.StatusCode==HttpStatusCode.OK&&!response.Headers.Contains("Link"));
            byte[] raw=response.Content.ReadAsByteArrayAsync(Loss).GetAwaiter().GetResult();
            Live();return Parse(raw);
        }
        static JsonElement Single(JsonElement page,string key){
            Need(page.GetProperty("total_count").GetInt32()==1);
            var arr=page.GetProperty(key);Need(arr.GetArrayLength()==1);return arr[0];
        }
        static void Literal(string body,string key,string value){
            string[] found=body.Split('\n').Select(s=>s.Trim()).Where(s=>s.StartsWith(key+":",StringComparison.Ordinal)).ToArray();
            Need(found.Length==1&&found[0]==key+": '"+value+"'");
        }
        Review Dispatch(){
            var e=Parse(ReadHeld(Env("GITHUB_EVENT_PATH"),4194304));
            RepositoryOf(e.GetProperty("repository"));OwnerOf(e.GetProperty("sender"));
            string release=CheckGuid(Env("MCP25_RELEASE")),allocation=Dig(Env("MCP25_ALLOCATION"));
            var inputs=e.GetProperty("inputs");
            Need(inputs.EnumerateObject().Count()==2&&Text(inputs,"release")==release&&Text(inputs,"allocation")==allocation&&
                 Text(e,"ref") is "main" or Branch);
            string sha=Env("GITHUB_SHA"),runId=Env("GITHUB_RUN_ID"),job=Env("GITHUB_JOB");
            long id=Number(runId);
            Need(Regex.IsMatch(sha,@"\A[0-9a-f]{40}\z")&&Env("GITHUB_REPOSITORY")==Repo&&
                 Env("GITHUB_RUN_ATTEMPT")=="1"&&Env("GITHUB_RUN_NUMBER")=="1"&&Env("GITHUB_REF")==Branch&&
                 Env("GITHUB_EVENT_NAME")=="workflow_dispatch"&&Env("GITHUB_WORKFLOW_SHA")==sha&&
                 Env("GITHUB_WORKFLOW_REF")==Repo+"/"+Workflow+"@"+Branch&&Env("GITHUB_ACTOR")==Login&&
                 Env("GITHUB_TRIGGERING_ACTOR")==Login&&Number(Env("GITHUB_ACTOR_ID"))==Owner&&
                 Env("RUNNER_ENVIRONMENT")=="github-hosted"&&Env("RUNNER_OS")=="Windows"&&Env("RUNNER_ARCH")=="X64");
            using var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,
                UseDefaultCredentials=false,Credentials=null}){Timeout=TimeSpan.FromSeconds(12),MaxResponseContentBufferSize=4194304};
            var history=Public(client,"actions/workflows/"+GetFileName(Workflow)+"/runs?per_page=2");
            var live=Single(history,"workflow_runs");
            Need(live.GetProperty("id").GetInt64()==id&&live.GetProperty("run_attempt").GetInt32()==1&&
                 live.GetProperty("run_number").GetInt32()==1&&Text(live,"event")=="workflow_dispatch"&&
                 Text(live,"status")=="in_progress"&&Text(live,"head_branch")=="main"&&
                 Text(live,"path")==Workflow&&Text(live,"head_sha")==sha&&
                 Text(live,"display_title")=="MCP25 "+allocation);
            OwnerOf(live.GetProperty("actor"));OwnerOf(live.GetProperty("triggering_actor"));
            RepositoryOf(live.GetProperty("repository"));RepositoryOf(live.GetProperty("head_repository"));
            var actual=Single(Public(client,"actions/runs/"+runId+"/attempts/1/jobs?per_page=2"),"jobs");
            Need(actual.GetProperty("run_id").GetInt64()==id&&Text(actual,"name")==job&&Text(actual,"head_sha")==sha&&
                 Text(actual,"status")=="in_progress"&&actual.GetProperty("labels").GetArrayLength()==1&&
                 actual.GetProperty("labels")[0].GetString()=="windows-2025");
            var file=Public(client,"contents/"+Workflow+"?ref="+sha);
            Need(Text(file,"path")==Workflow&&Text(file,"type")=="file"&&Text(file,"encoding")=="base64");
            byte[] workflow=Convert.FromBase64String(Text(file,"content"));
            Need(workflow.Length==file.GetProperty("size").GetInt32());
            string body=new UTF8Encoding(false,true).GetString(workflow);
            string reviewed=Dig(Env("MCP25_LAYOUT_SHA256"));
            Literal(body,"MCP25_LAYOUT_SHA256",reviewed);Literal(body,"MCP25_RELEASE_PIN",release);
            Need(Text(Public(client,"git/ref/heads/main").GetProperty("object"),"sha")==sha);
            depot=Combine(Env("RUNNER_TEMP"),"mcp25-"+release);
            locks.DirectoryId(depot);
            byte[] spec=ReadHeld(Combine(depot,"reviewed.json"),4194304);
            Need(Hash(spec)==reviewed);
            var frozen=Parse(spec).Deserialize<Review>(new JsonSerializerOptions{
                UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
            })??throw new InvalidDataException();
            Need(frozen.Release==release&&frozen.Job==job&&frozen.Stages.Length==3);
            // Projection of outside04's owner-dispatched envelope and the
            // independently reviewed public layout. The opaque allocation is
            // never reissued here. Only outside04 can join its private spent bytes.
            spent=new Spent(allocation,release,Repo,Workflow,job,sha,Hash(workflow),Dig(frozen.SupervisorDigest),
                            Dig(frozen.CoordinatorSet),Dig(frozen.Inputs));
            // The original foreground handle remains held across all stages.
            string boot=Hash(Json(new{Machine=Environment.MachineName,Creator=creator!.Id,Birth=birth,Armed=armed,Run=runId}));
            run=new Run(runId,live.GetProperty("actor").GetProperty("id").GetInt64(),
                live.GetProperty("triggering_actor").GetProperty("id").GetInt64(),Repo,Text(live,"path"),Text(actual,"name"),
                Text(live,"head_sha"),Hash(workflow),Text(live,"event"),Branch,live.GetProperty("run_number").GetInt32(),
                live.GetProperty("run_attempt").GetInt32(),Text(inputs,"release"),Text(inputs,"allocation"),Environment.MachineName,boot,armed,end);
            return frozen;
        }

        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct Entry {
            public uint Size,Usage,Id;public nuint Heap;
            public uint Module,Threads,Parent;public int Priority;public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Name;
        }
        [DllImport(K)] static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags,uint pid);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool Process32FirstW(SafeFileHandle f,ref Entry e);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool Process32NextW(SafeFileHandle f,ref Entry e);
        static int Parent(){
            using var snapshot=CreateToolhelp32Snapshot(2,0);
            var e=new Entry{Size=(uint)Marshal.SizeOf<Entry>(),Name=""};
            Need(!snapshot.IsInvalid&&Process32FirstW(snapshot,ref e));
            while(e.Id!=Environment.ProcessId)Need(Process32NextW(snapshot,ref e));
            Need(e.Parent>0&&e.Parent!=Environment.ProcessId);return checked((int)e.Parent);
        }
        void Live(){
            Need(thread==Environment.CurrentManagedThreadId&&!disposed);
            Loss.ThrowIfCancellationRequested();Fresh(end);
            var p=creator??throw new InvalidDataException();
            Need(!p.SafeHandle.IsClosed&&!p.HasExited&&p.StartTime.ToUniversalTime().ToFileTimeUtc()==birth);
        }
        void Lost(object? sender,EventArgs ignored){
            try{loss.Cancel();}catch(ObjectDisposedException)when(disposed){}
        }
        internal void Open(){
            armed=Number(Env("MCP25_ARMED_MS"));end=checked(armed+2100000);
            Need(armed<=Environment.TickCount64);Fresh(end);
            loss.CancelAfter(TimeSpan.FromMilliseconds(end-Environment.TickCount64));
            int pid=Parent();
            creator=Process.GetProcessById(pid);
            using var self=Process.GetCurrentProcess();
            birth=creator.StartTime.ToUniversalTime().ToFileTimeUtc();
            Need(!creator.SafeHandle.IsInvalid&&creator.ProcessName=="pwsh"&&creator.Id==pid&&
                 birth>0&&birth<=self.StartTime.ToUniversalTime().ToFileTimeUtc()&&Parent()==pid);
            creator.Exited+=Lost;creator.EnableRaisingEvents=true;
            var reviewed=Dispatch();
            controller=Capture(Environment.ProcessPath??throw new InvalidDataException(),reviewed.SupervisorDigest);
            Freeze(reviewed);
            Recheck();
        }
        public override void Dispose(){
            if(disposed)return;disposed=true;
            try{locks.Dispose();}
            finally{
                try{
                    if(creator!=null){
                        creator.Exited-=Lost;
                        var handle=creator.SafeHandle;
                        try{if(creator.HasExited)loss.Cancel();}
                        finally{creator.Dispose();Need(handle.IsClosed);}
                    }
                }
                finally{loss.Dispose();}
            }
        }

        [DllImport(K)] static extern bool GetFileInformationByHandle(SafeFileHandle h,[Out] uint[] info);
        Pin Capture(string path,string? expected=null){
            Live();locks.DirectoryId(GetDirectoryName(path)??throw new InvalidDataException());
            Need(GetFullPath(path)==path&&(File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
            using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            uint[] v=new uint[13];
            Need(GetFileInformationByHandle(f.SafeFileHandle,v)&&(v[0]&0x410)==0&&
                 (v[11]|v[12])!=0&&v[10]==1&&f.Length>0);
            string id=FormattableString.Invariant($"{v[7]:X8}{v[11]:X8}{v[12]:X8}{v[2]:X8}{v[1]:X8}");
            var pin=new Pin(path,f.Length,expected??Hex(SHA256.HashData(f)),id);
            // Directory chain, final name, identity and actual digest verified
            // through the continuing lock before the first reference is released.
            locks.Hold(pin);return pin;
        }
        byte[] ReadHeld(string path,int limit){
            Pin pin=Capture(path);Need(pin.Length<=limit);
            var f=locks.Hold(pin);f.Position=0;
            var raw=new byte[(int)pin.Length];f.ReadExactly(raw);
            Need(f.ReadByte()==-1&&Hash(raw)==pin.Hash);return raw;
        }
        Pin WriteOnce(string path,byte[] raw){
            Live();locks.DirectoryId(GetDirectoryName(path)!);
            using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
                f.Write(raw);f.Flush(true);
            }
            return Capture(path,Hash(raw));
        }
        string Under(string relative){
            Need(relative.Length>0&&!IsPathRooted(relative)&&!relative.Contains(':')&&!relative.Contains('/'));
            string path=Combine(depot,relative);
            Need(GetFullPath(path)==path&&path.StartsWith(depot+"\\",StringComparison.Ordinal));return path;
        }
        static string SelectVersion(string path,bool framework){
            var versions=new HashSet<Version>();
            foreach(string dir in Directory.EnumerateDirectories(path)){
                string name=GetFileName(dir);
                var v=Version.Parse(name);
                Need(v.Revision<0&&v.Build>=0&&v.ToString()==name);
                if(framework&&(v.Major!=10||v.Minor!=0))continue;
                Need(versions.Add(v));
            }
            var top=versions.Max()??throw new InvalidDataException();
            Need(top.Minor==0&&(top.Major==10&&top.Build>=16||!framework&&top.Major==11&&top.Build>=1));
            return top.ToString();
        }
        (Pin[] Core,byte[] Observation,byte[] Table,int Count) Installed(){
            using var reg=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry32);
            using var key=reg.OpenSubKey(@"SOFTWARE\dotnet\Setup\InstalledVersions\x64")??throw new InvalidDataException();
            Need(key.GetValueKind("InstallLocation")==RegistryValueKind.String&&
                 (key.GetValue("InstallLocation") as string)?.TrimEnd('\\')==Base);
            string host=Combine(Base,"host","fxr"),shared=Combine(Base,"shared","Microsoft.NETCore.App");
            locks.DirectoryId(host);locks.DirectoryId(shared);
            string fx=SelectVersion(host,false),fw=SelectVersion(shared,true),dir=Combine(shared,fw);
            locks.DirectoryId(dir);
            Pin mux=Capture(Combine(Base,"dotnet.exe")),resolver=Capture(Combine(host,fx,"hostfxr.dll")),
                policy=Capture(Combine(dir,"hostpolicy.dll")),core=Capture(Combine(dir,"coreclr.dll"));
            static string Report(Pin p){
                using var f=File.OpenRead(p.Path);
                using var pe=new System.Reflection.PortableExecutable.PEReader(f);
                Need(pe.PEHeaders.CoffHeader.Machine==System.Reflection.PortableExecutable.Machine.Amd64&&
                     pe.PEHeaders.PEHeader?.Magic==System.Reflection.PortableExecutable.PEMagic.PE32Plus);
                return (FileVersionInfo.GetVersionInfo(p.Path).ProductVersion??throw new InvalidDataException())
                    .Split(" @Commit: ",StringSplitOptions.None)[0];
            }
            string version=Report(mux);_=Report(core);
            var mv=Version.Parse(version);
            Need(mv.ToString()==version&&mv.Minor==0&&mv.Revision<0&&
                 (mv.Major==10&&mv.Build>=16||mv.Major==11&&mv.Build>=1)&&Report(resolver)==fx&&Report(policy)==fw);
            assets.Add(":muxer",mux);assets.Add(":fxr",resolver);assets.Add(":policy",policy);assets.Add(":core",core);
            var observation=Json(new{root=Base,architecture="X64",fxr=fx,framework=fw,
                policyPath=policy.Path,corePath=core.Path,fxrPath=resolver.Path,muxer=version});
            // The runtime is measured on this VM. No Microsoft file digest is an admission baseline.
            var inventory=new List<Pin>{mux,resolver};
            foreach(var path in Directory.EnumerateFiles(dir).Order(StringComparer.Ordinal))inventory.Add(Capture(path));
            string table=string.Concat(inventory.Select(p=>p.Hash+"  "+p.Path+"\r\n"));
            Need(SelectVersion(host,false)==fx&&SelectVersion(shared,true)==fw);
            return (new[]{mux,resolver,policy,core},observation,Encoding.UTF8.GetBytes(table),inventory.Count);
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Attributes {public int Size;public nint Descriptor;public int Inherit;}
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool CreateDirectoryW(string path,ref Attributes sa);
        static string[] Rules(DirectorySecurity d)=>d.GetAccessRules(true,true,typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().Select(x=>FormattableString.Invariant(
            $"{x.IdentityReference.Value}/{x.AccessControlType}/{(int)x.FileSystemRights}/{(int)x.InheritanceFlags}/{(int)x.PropagationFlags}/{x.IsInherited}"))
            .Order(StringComparer.Ordinal).ToArray();
        // Same operator-only fresh-directory mechanism as FreshDirectory and
        // Target07. Never set access rules on a preexisting directory.
        unsafe string CreateFresh(string path){
            Live();locks.DirectoryId(GetDirectoryName(path)!);
            using var account=System.Security.Principal.WindowsIdentity.GetCurrent();
            var sid=account.User??throw new InvalidDataException();
            var acl=new DirectorySecurity();acl.SetOwner(sid);acl.SetAccessRuleProtection(true,false);
            foreach(var who in new[]{sid,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)}.Distinct())
                acl.AddAccessRule(new FileSystemAccessRule(who,FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            fixed(byte* p=acl.GetSecurityDescriptorBinaryForm()){
                var sa=new Attributes{Size=sizeof(Attributes),Descriptor=(nint)p,Inherit=0};
                Need(CreateDirectoryW(path,ref sa));
            }
            string identity=locks.DirectoryId(path);
            var actual=new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
            Need(actual.AreAccessRulesProtected&&sid.Equals(actual.GetOwner(typeof(SecurityIdentifier)))&&
                 Rules(actual).SequenceEqual(Rules(acl))&&!Directory.EnumerateFileSystemEntries(path).Any());
            return identity;
        }
        static void Missing(string path){
            try{_=File.GetAttributes(path);throw new InvalidDataException();}
            catch(FileNotFoundException){}catch(DirectoryNotFoundException){}
        }
        void Remember(string path){
            string id=locks.DirectoryId(path);
            if(!roots.TryAdd(path,id))Need(roots[path]==id);
        }
        void Client(bool required){
            string app=Combine(local,"UDDL"),requests=Combine(app,"ClientRequests");
            try{_=File.GetAttributes(app);}
            catch(FileNotFoundException) when(!required&&!roots.ContainsKey(app)){Missing(requests);return;}
            Remember(app);Remember(requests);
        }
        internal override void CheckExclusive(string path,string release,string client){
            Recheck();
            Need(path==root&&local==client&&Layout.Stages.Skip(1).Count(s=>s.Plan.Release==release)==1);
            // North06 retains the machine lease across both stages. These original
            // local and protected root handles span the entire dispatch.
            Client(release==Layout.Stages[2].Plan.Release);
            foreach(var pair in roots)Need(locks.DirectoryId(pair.Key)==pair.Value);
        }
        internal override void Recheck(){
            Live();locks.Check();
            Need(Env("GITHUB_RUN_ID")==Original.Id&&Env("GITHUB_SHA")==Original.Commit&&
                 Env("MCP25_ALLOCATION")==Reservation.Allocation&&Env("MCP25_RELEASE")==Reservation.Release&&
                 Environment.ProcessPath==Controller.Path&&Environment.MachineName==Original.Machine);
            Live();
        }
        internal override void CheckInputs(Dispatch05 frozen){
            Recheck();Need(Hash(Json(frozen))==immutable&&Hash(Json(Layout))==immutable);
            var table=string.Concat(frozen.Candidate.Select(x=>x.Label+" "+x.Item.Hash+"\r\n"));
            Need(Hash(Encoding.ASCII.GetBytes(table))==Candidate);
            foreach(var pin in assets.Values)locks.Hold(pin);
            Recheck();
        }

        void Freeze(Review spec){
            // Only an immutable reviewed asset can contribute a fixture hash.
            // The reserved names below are observations made here from held files.
            foreach(var a in spec.Assets){
                Need(a.Name.Length>0&&!a.Name.StartsWith(':')&&!assets.ContainsKey(a.Name));
                assets.Add(a.Name,Capture(Under(a.Relative),Dig(a.Hash)));
            }
            Pin FileOf(string key)=>assets[key];
            Row05[] Rows(Map[] map){
                Need(map.Select(m=>m.Label).Distinct(StringComparer.Ordinal).Count()==map.Length);
                return map.Select(m=>new Row05(m.Label,FileOf(m.Asset))).ToArray();
            }
            Pin[] coordinator=spec.Coordinator.Select(FileOf).ToArray();
            Row05[] exports=Rows(spec.Exports),scripts=Rows(spec.Scripts),candidate=Rows(spec.Candidate);
            Pin[] package=spec.Package.Select(FileOf).ToArray();
            Need(coordinator.Length==3&&exports.Length==22&&scripts.Length==9&&candidate.Length==81);
            var installed=Installed();
            string runtimePlan=Hash(installed.Observation);
            var releases=spec.Stages.Select(s=>CheckGuid(s.Release)).Append(spec.Release).ToArray();
            Need(releases.Distinct(StringComparer.Ordinal).Count()==4);
            string context=Hash(Json(new{Original.Boot,Original.Allocation,Fixture,Runtime=runtimePlan,Releases=releases}));
            root=Combine(Env("RUNNER_TEMP"),"north-"+spec.Release);
            local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Need(new DriveInfo(GetPathRoot(root)!).DriveFormat=="NTFS"&&new DriveInfo(GetPathRoot(root)!).DriveType==DriveType.Fixed);
            roots.Add(root,CreateFresh(root));
            foreach(var area in Areas){
                string path=Combine(root,area);roots.Add(path,CreateFresh(path));
            }
            Remember(local);Client(false);
            string journal=Combine(Env("RUNNER_TEMP"),"journal-"+spec.Release);
            string journalId=CreateFresh(journal);
            Stage05[] stages=new Stage05[3];
            long previous=Environment.TickCount64;
            for(int i=0;i<3;i++){
                var s=spec.Stages[i];string stage="BCD"[i].ToString();
                string directory=Under(s.Directory),identity=locks.DirectoryId(directory);
                long until=checked(armed+s.UntilMs),cleanup=checked(armed+s.CleanupMs);
                Need(previous<until&&until<cleanup&&cleanup<=end);previous=until;
                Pin[] files=s.Files.Select(FileOf).ToArray();
                int[] sizes=i==0?[1,4,1,5,5,5]:i==1?[1,4,4,6]:[1,4,4,6,6];
                Need(files.Length is >0 and <=512&&s.Roles.Length==sizes.Length&&
                     files.Select(p=>p.Id[..24]).Distinct().Count()==files.Length);
                for(int j=0;j<sizes.Length;j++)
                    Need(s.Roles[j].Length==sizes[j]&&s.Roles[j].Distinct().Count()==sizes[j]&&
                         s.Roles[j].All(k=>(uint)k<(uint)files.Length));
                var observer=FileOf(s.Observer);
                Need(observer==exports.Single(x=>x.Label==(i==0?"observer/observer.exe":stage+".observer/observer.exe")).Item&&
                     files[s.Roles[0][0]]==exports.Single(x=>x.Label==stage+".wrapper/job.exe").Item);
                North05? north=null;
                if(i==0)Need(s.Measures.Length==0&&s.Custody.Length==0);
                else{
                    string app=Combine(directory,"stage","app");
                    locks.DirectoryId(app);
                    foreach(string path in new[]{Combine(directory,"stage02.input"),Combine(app,"qualified.txt"),
                            Combine(app,"owner-pass.txt"),Combine(app,s.Release+".drained.json"),
                            Combine(directory,s.Release+".binding.json")})Missing(path);
                    assets.Add(":"+stage+".runtime",WriteOnce(Combine(directory,"runtime.txt"),installed.Table));
                    if(i==2)assets.Add(":D.observed",WriteOnce(Combine(directory,"runtime.observed.json"),installed.Observation));
                    var measures=Rows(s.Measures);var custody=Rows(s.Custody);
                    var all=measures.Concat(custody).ToDictionary(x=>x.Label,x=>x.Item,StringComparer.Ordinal);
                    Need(all.Values.Single(x=>x.Path==Combine(directory,"runtime.txt"))==FileOf(":"+stage+".runtime"));
                    Need(all.Values.Count(x=>x.Path==Combine(directory,i==1?"owner-only.approved":"typed-only.approved"))==1);
                    if(i==2)Need(all["runtimeObservation"]==FileOf(":D.observed")&&all["fixtureInventory"].Hash==Fixture);
                    north=new North05(root,measures,custody,installed.Count);
                }
                string frozen=Hash(Json(new{Slot=s,DirectoryId=identity,Observer=observer,Files=files,North=north,Context=context}));
                var plan=new Plan(directory,Original.Allocation,frozen,Original.Boot,Fixture,runtimePlan,s.Release,until,cleanup);
                stages[i]=new Stage05(plan,directory,identity,observer,files,s.Roles,north);
            }
            layout=new Dispatch05(Workflow,spec.Job,spec.Release,Original.Commit,Original.Id,Original.Allocation,Original.Machine,
                journal,journalId,context,coordinator,exports,scripts,package,installed.Core,candidate,stages);
            immutable=Hash(Json(layout));CheckInputs(layout);Fresh(stages[0].Plan.Until);
        }
    }
}
