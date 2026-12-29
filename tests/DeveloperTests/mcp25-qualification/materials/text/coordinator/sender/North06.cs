using Pin=Site02.Authority03.Pin;
using System.Security.Principal;
using static System.IO.Path;

internal static partial class Coordinator01 {
    sealed class North(Authority authority,Dispatch05 g,Locks02 held,Action fresh):IDisposable {
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern bool WaitNamedPipeW(string name,uint ms);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern nint OpenSCManagerW(string? machine,string? database,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern nint OpenServiceW(nint manager,string name,uint access);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(nint service);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern SafeFileHandle CreateFileW(string path,uint access,uint share,nint sa,uint mode,uint flags,nint template);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle f,StringBuilder name,uint capacity,uint flags);
        [DllImport(K)] static extern bool GetFileInformationByHandle(SafeFileHandle f,[Out] uint[] info);
        [DllImport(K)] static extern bool SetFileInformationByHandle(SafeFileHandle f,int kind,ref byte remove,uint length);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool MoveFileExW(string from,string to,uint flags);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool CreateDirectoryW(string path,nint sa);
        sealed class Exclusion:IDisposable {
            readonly Mutex mutex;
            internal Exclusion(string name){
                string key="Global\\UDDL-"+Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(name)));
                mutex=new Mutex(false,key);
                try{Need(mutex.WaitOne(0));}catch{mutex.Dispose();throw;}
            }
            public void Dispose(){try{mutex.ReleaseMutex();}finally{mutex.Dispose();}}
        }
        const string Disposable="machine-ledger-disposable-v1";
        static readonly string[] Areas={"registry","database","service","checkpoints"};
        readonly string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string App=>Combine(local,"UDDL");
        string Requests=>Combine(App,"ClientRequests");
        string Root=>g.Stages[1].North!.Root;
        string Release=>g.Stages[stage].Plan.Release;
        Exclusion? normal;
        FileStream? original;
        Pin? published;
        internal Pin Profile=>published??throw new InvalidDataException();
        string? pipe,target,drain,lastTarget,drainId;
        int stage;
        bool removed;
        string[]? names;
        readonly Dictionary<string,string> prior=new(StringComparer.Ordinal);
        readonly Dictionary<string,string> anchors=new(StringComparer.Ordinal);
        readonly Dictionary<string,string> observed=new(StringComparer.Ordinal);
        sealed record Row(string Path,string Id,bool Directory);
        static bool Absent(string path){
            try{_=File.GetAttributes(path);return false;}
            catch(FileNotFoundException){return true;}catch(DirectoryNotFoundException){return true;}
        }
        static string Id(SafeFileHandle f,string path,bool dir){
            uint[] v=new uint[13];var name=new StringBuilder(32768);
            Need(!f.IsInvalid&&GetFileInformationByHandle(f,v)&&(v[0]&0x410)==(dir?16u:0u)&&
                 (v[11]|v[12])!=0&&(dir||v[10]==1)&&GetFinalPathNameByHandleW(f,name,32768,0) is >4 and <32768&&
                 name.ToString()==@"\\?\"+path);
            return FormattableString.Invariant($"{v[7]:X8}{v[11]:X8}{v[12]:X8}{v[2]:X8}{v[1]:X8}");
        }
        static string Sample(string path,bool dir){
            using var f=CreateFileW(path,0,7,0,3,0x02200000,0);return Id(f,path,dir);
        }
        void Vacant(){
            fresh();nint manager=OpenSCManagerW(null,null,1);Need(manager!=0);
            try{
                nint svc=OpenServiceW(manager,"UDDLLedgerService",1);
                if(svc!=0){Need(CloseServiceHandle(svc));throw new InvalidDataException();}
                Need(Marshal.GetLastPInvokeError()==1060);
            }finally{Need(CloseServiceHandle(manager));}
            foreach(var name in new[]{"uddl-ledger-service-v1",pipe??throw new InvalidDataException()}){
                bool exists=WaitNamedPipeW(@"\\.\pipe\"+name,1);
                int error=Marshal.GetLastPInvokeError();Need(!exists&&error==2);
            }
        }
        void Publish(){
            using var who=WindowsIdentity.GetCurrent();
            string sid=who.User?.Value??throw new InvalidDataException();
            var scope=Guid.NewGuid();pipe="uddl-north-"+scope.ToString("N");
            string common=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            held.DirectoryId(common);
            string folder=Combine(common,"UDDL");
            Vacant();
            if(Absent(folder))Need(CreateDirectoryW(folder,0));
            held.DirectoryId(folder);
            string profile=Combine(folder,"disposable-host.json");
            Need(Absent(profile));
            var raw=Json(new{version=1,scope_id=scope,pipe_name=pipe,service_principal=sid,root=Root});
            Need(raw.Length is >0 and <=4096);
            string temp=Combine(folder,".uddl-"+scope.ToString("N")+".tmp");
            using var write=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough);
            write.Write(raw);write.Flush(true);
            using var across=CreateFileW(temp,0,7,0,3,0x00200000,0);
            Need(Id(across,temp,false)==Id(write.SafeFileHandle,temp,false));
            write.Dispose();fresh();
            Need(MoveFileExW(temp,profile,8));
            published=new Pin(profile,raw.Length,Hash(raw),Id(across,profile,false));
            original=OpenProfile(false);
            VerifyProfile();
        }
        FileStream OpenProfile(bool delete){
            var h=CreateFileW(Profile.Path,delete?0x80010000u:0x80000000u,delete?0u:1u,0,3,0x00200000,0);
            try{
                var f=new FileStream(h,FileAccess.Read);
                try{Match(f);return f;}catch{f.Dispose();throw;}
            }catch{h.Dispose();throw;}
        }
        void Match(FileStream f){
            Need(f.Length==Profile.Length&&Id(f.SafeFileHandle,Profile.Path,false)==Profile.Id);
            f.Position=0;byte[] copy=new byte[(int)Profile.Length];f.ReadExactly(copy);
            Need(f.ReadByte()==-1&&Hash(copy)==Profile.Hash);
        }
        void VerifyProfile(){
            fresh();Need(normal!=null&&!removed&&Sample(Profile.Path,false)==Profile.Id);
            Match(original??throw new InvalidDataException());
        }
        void Anchor(string path){
            string id=held.DirectoryId(path);
            if(!anchors.TryAdd(path,id))Need(anchors[path]==id);
        }
        void CheckShared(){
            fresh();held.Check();
            Need(anchors.Count==8&&anchors.Values.Select(x=>x[..24]).Distinct().Count()==8);
            foreach(var pair in anchors)Need(Sample(pair.Key,true)==pair.Value);
        }
        internal Pin Begin(int i){
            Need(i==stage+1&&i is 1 or 2);stage=i;
            authority.CheckExclusive(Root,Release,local);
            Need(Root.StartsWith(Env("RUNNER_TEMP").TrimEnd('\\')+"\\",StringComparison.Ordinal)&&
                 GetFullPath(Root)==Root&&new DriveInfo(GetPathRoot(Root)!).DriveFormat=="NTFS");
            Anchor(Root);Anchor(local);
            foreach(var area in Areas){
                string key=Combine(Root,area);Anchor(key);Need(Absent(Combine(key,Release)));
            }
            Need(Absent(Stopped()));
            prior.Clear();observed.Clear();names=null;target=null;drain=null;drainId=null;
            if(!Absent(App)){
                Anchor(App);Anchor(Requests);
                foreach(var item in Directory.EnumerateFileSystemEntries(Requests)
                        .Concat(Directory.EnumerateFileSystemEntries(App,"client-setup-*.v1"))){
                    fresh();prior.Add(item,Sample(item,GetDirectoryName(item)==Requests));
                }
            }else Need(i==1&&Absent(Requests));
            if(i==1)normal=new Exclusion("machine-ledger-service-v1");
            using(var trial=new Exclusion(Disposable)){
                if(i==1)Publish();
                VerifyProfile();Vacant();
            }
            return Profile;
        }
        string Stopped()=>Combine(g.Stages[stage].Directory,"stage","app",Release+".drained.json");
        void CheckDrain(string value,string expected){
            using var f=new FileStream(Stopped(),FileMode.Open,FileAccess.Read,FileShare.Read);
            string id=Id(f.SafeFileHandle,Stopped(),false);drainId??=id;Need(id==drainId);
            Need(f.Length is >0 and <=65536);var raw=new byte[(int)f.Length];f.ReadExactly(raw);
            Need(Hash(raw)==value&&f.ReadByte()==-1);
            using var doc=JsonDocument.Parse(raw);Need(Text(doc.RootElement,"target")==expected);
        }
        internal void Verify(int i,string head,JsonElement data,bool complete){
            Need(stage==i&&Text(data,"Stage")== (i==1?"C":"D")&&Text(data,"Prior")==head&&
                 data.EnumerateObject().Count()==6);
            authority.CheckExclusive(Root,Release,local);VerifyProfile();
            string goal=Text(data,"Target"),stamp=Text(data,"Drain");
            Need(goal.Length==64&&Convert.ToHexStringLower(Convert.FromHexString(goal))==goal&&Key(stamp));
            CheckDrain(stamp,goal);
            var roots=data.GetProperty("Roots").Deserialize<Row[]>()??throw new InvalidDataException();
            var more=data.GetProperty("Descendants").Deserialize<Row[]>();
            Need(roots.Length==6&&complete==(more!=null));
            if(!complete){
                Need(names==null&&goal!=lastTarget);
                Anchor(App);Anchor(Requests);
                names=Areas.Select(a=>Combine(Root,a,Release)).Append(Combine(Requests,goal))
                     .Append(Combine(App,"client-setup-"+goal+".v1")).ToArray();
                Need(!prior.ContainsKey(names[4])&&!prior.ContainsKey(names[5]));
                target=goal;drain=stamp;
            }
            Need(target==goal&&drain==stamp);CheckShared();
            var actual=new Dictionary<string,string>(StringComparer.Ordinal);
            var listed=roots.Concat(more??Array.Empty<Row>()).ToDictionary(x=>x.Path,StringComparer.Ordinal);
            var ids=new HashSet<string>(StringComparer.Ordinal);
            var queue=new Queue<string>(names!);
            while(queue.TryDequeue(out var path)){
                fresh();var item=listed[path];
                bool dir=(File.GetAttributes(path)&FileAttributes.Directory)!=0;
                Need(dir==item.Directory&&Sample(path,dir)==item.Id&&ids.Add(item.Id[..24]));
                if(names!.Contains(path))Need(roots.Contains(item)&&dir==(path!=names![5]));
                actual.Add(path,item.Id);
                if(complete&&dir)foreach(string child in Directory.EnumerateFileSystemEntries(path)){
                    Need(GetDirectoryName(child)==path);queue.Enqueue(child);
                }
            }
            Need(actual.Count==listed.Count);
            if(observed.Count>6)Need(actual.Count==observed.Count);
            foreach(var pair in observed)Need(actual[pair.Key]==pair.Value);
            foreach(var pair in actual)observed[pair.Key]=pair.Value;
            authority.CheckExclusive(Root,Release,local);
        }
        internal void Gone(int i){
            Need(i==stage&&observed.Count>6&&names!.All(Absent));
            authority.CheckExclusive(Root,Release,local);CheckShared();VerifyProfile();
            foreach(var pair in prior)Need(Sample(pair.Key,GetDirectoryName(pair.Key)==Requests)==pair.Value);
            CheckDrain(drain!,target!);Vacant();
        }
        internal void End(int i){
            Gone(i);lastTarget=target;
            if(i!=2)return;
            using var trial=new Exclusion(Disposable);
            VerifyProfile();Vacant();
            original!.Dispose();original=null;
            using(var remove=OpenProfile(true)){
                fresh();byte yes=1;
                Need(SetFileInformationByHandle(remove.SafeFileHandle,4,ref yes,1));
            }
            Need(Absent(Profile.Path));CheckShared();Vacant();removed=true;
        }
        internal void Closed(){
            Need(stage==2&&removed&&Absent(Profile.Path)&&names!.All(Absent));CheckShared();Vacant();
        }
        public void Dispose(){try{original?.Dispose();}finally{normal?.Dispose();}}
    }
}
