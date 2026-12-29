using System.Diagnostics;
using System.Text.Json;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using static System.IO.Path;

internal static class Supervisor
{
    // Release-only successor. No user switches or environment override.
    static string Machine=>Stage02.Active.Machine;
    static string Release=>Stage02.Active.Release;
    static string Qualification=>Stage02.Active.Qualification;
    static string Profile=>Stage02.Active.Profile;
    static string Root=>Stage02.Active.Root;
    static string Approval=>Stage02.Active.Approval;
    static string Owner=>Stage02.Active.Owner;
    static string OwnerReceipt=>Stage02.Active.OwnerReceipt!;
    const string Dotnet=@"C:\Program Files\dotnet\dotnet.exe";
    static string App=>GetFullPath(@"stage\app");
    static string Writer=>GetFullPath(@"stage\writer");
    static string Db=>Combine(Root,"database",Release,"North","ABC");
    static string ProfilePath=>Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"UDDL","disposable-host.json");
    static readonly List<FileStream> pins=[];
    static readonly List<(string path,string hash)> files=[];
    static readonly Stopwatch total=Stopwatch.StartNew();
    static volatile string stage="entry";
    static int winner;
    static void Need(bool yes){if(!yes)throw new InvalidDataException();}
    static void Step(string label){stage=label;Console.WriteLine(label);}
    static void Fail()
    {
        if(Interlocked.CompareExchange(ref winner,1,0)==0)
        {
            Console.Error.WriteLine("HOLD "+stage);
            Environment.Exit(81); // outer native job owns any outstanding launch and both children
        }
        Thread.Sleep(Timeout.Infinite);
    }
    static void Phase(int seconds,Action action)
    {
        long start=total.ElapsedMilliseconds;
        var work=Task.Run(action);
        if(!work.Wait(seconds*1000) || total.ElapsedMilliseconds-start>=seconds*1000) Fail();
        Step("phase_"+seconds+"_"+(total.ElapsedMilliseconds-start));
    }
    static string Hash(string path)
    {
        using var f=File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(f));
    }
    static void Safe(string path)
    {
        for(string? p=GetFullPath(path);p!=null;p=GetDirectoryName(p))
            Need((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
    }
    static void Lock(string path,string hash)
    {
        Safe(path);
        pins.Add(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read));
        Need(hash.Length==64 && Hash(path)==hash);
        files.Add((path,hash));
    }
    static void Inventory()
    {
        var expected=files.Select(x=>x.path).Where(x=>x.StartsWith(GetFullPath("stage")+DirectorySeparatorChar,StringComparison.Ordinal)).ToHashSet(StringComparer.Ordinal);
        var dirs=expected.Select(p=>GetDirectoryName(p)!).ToHashSet(StringComparer.Ordinal);
        void Visit(string dir){
            Safe(dir);
            foreach(string p in Directory.EnumerateFileSystemEntries(dir)){
                if(Directory.Exists(p)){Need(dirs.Remove(p));Visit(p);}
                else Need(expected.Remove(p));
            }
        }
        Visit(GetFullPath("stage"));
        Need(expected.Count==0&&dirs.Count==0);
    }
    static string Local=>Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    static string Client=>Combine(Local,"UDDL");
    static readonly Dictionary<string,string> identities=new(StringComparer.Ordinal);
    static readonly List<Microsoft.Win32.SafeHandles.SafeFileHandle> directories=[];
    [DllImport("kernel32",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path,uint access,
        FileShare share,IntPtr security,FileMode mode,uint flags,IntPtr template);
    [DllImport("kernel32",ExactSpelling=true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,
        [Out] uint[] info);
    [DllImport("kernel32",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle file,
        System.Text.StringBuilder buffer,uint length,uint flags);
    static void BindDirectory(string path,bool capture)
    {
        Need(IsPathFullyQualified(path)&&GetFullPath(path)==path);
        Safe(path);
        var handle=CreateFileW(path,0,FileShare.ReadWrite,IntPtr.Zero,FileMode.Open,0x02200000,IntPtr.Zero);
        directories.Add(handle);
        uint[] info=new uint[13]; // BY_HANDLE_FILE_INFORMATION, 13 DWORDs
        Need(!handle.IsInvalid&&GetFileInformationByHandle(handle,info)&&(info[0]&0x410)==0x10);
        var resolved=new System.Text.StringBuilder(32768);
        uint length=GetFinalPathNameByHandleW(handle,resolved,32768,0);
        Need(length is >0 and <32768 && resolved.ToString()==@"\\?\"+path);
        Need((info[11]|info[12])!=0);
        string key=$"{info[7]:X8}{info[11]:X8}{info[12]:X8}{info[2]:X8}{info[1]:X8}";
        if(capture)identities.Add(path,key);else Need(identities[path]==key);
    }
    static void BindProfile()
    {
        Need(new FileInfo(ProfilePath).Length is >0 and <=4096);
        var profile=JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(ProfilePath),
            new JsonSerializerOptions{AllowDuplicateProperties=false});
        Need(profile.GetProperty("version").GetInt32()==1 && S(profile,"root")==Root);
        BindDirectory(Root,true);
        foreach(string name in new[]{"registry","database","service","checkpoints"})
            BindDirectory(Combine(Root,name),true);
        BindDirectory(Local,true);
        if(Directory.EnumerateFileSystemEntries(Local,"UDDL").Any()) BindClient();
    }
    static void BindClient()
    {
        BindDirectory(Client,true);
        BindDirectory(Combine(Client,"ClientRequests"),true);
    }
    static bool existingClient;
    static void BeforeWriter()
    {
        existingClient=identities.ContainsKey(Client);
        if(!existingClient)BindClient();
        Need(identities.Count==8 && identities.Values.Distinct().Count()==8);
        foreach(string path in identities.Keys) BindDirectory(path,false);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(new{release=Release,machine=Machine,root=Root,
            profilePath=ProfilePath,profile=Profile,local=Local,existingClient,identities});
        string pathOut=Release+".binding.json";
        using(var output=new FileStream(pathOut,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
            output.Write(bytes);output.Flush(true);
        }
        Lock(pathOut,Convert.ToHexString(SHA256.HashData(bytes)));
    }
    static void Gate()
    {
        Step("preflight");
        using var self=Process.GetCurrentProcess();
        Need(IsProcessInJob(self.Handle,IntPtr.Zero,out bool member)&&member);
        Need(OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture==Architecture.X64 &&
            Environment.Version.ToString()==Stage02.Active.Framework && Environment.ProcessPath==Dotnet &&
            Environment.MachineName==Machine && Guid.TryParseExact(Release,"N",out var id) && id!=Guid.Empty &&
            IsPathFullyQualified(Root) && Root==GetFullPath(Root));
        Lock("typed-only.approved",Approval); Lock(Combine(App,"owner-pass.txt"),OwnerReceipt);
        Lock(Combine(App,"qualified.txt"),Qualification);
        Lock(ProfilePath,Profile);
        BindProfile();
        Lock("runtime.txt",Stage02.Active.RuntimeInventory);
        Lock("inventory.txt","12F5A4655E65E6BDFB3F62E22BF8EADAEC4B5A48EE31B62E5E6B380A6419476E");
        foreach(string line in File.ReadAllLines("runtime.txt")) Lock(line[66..],line[..64]);
        Need(files.Count==6+Stage02.Active.Count);
        foreach(string line in File.ReadAllLines("inventory.txt"))
        {
            string path=GetFullPath(line[66..]);
            bool test=path==Combine(App,"UserDimensions.Ledger.Tests.dll");
            if(test)Need(Owner==Hash(path) && Owner!=line[..64]);
            Lock(path,test?Owner:line[..64]);
        }
        Need(files.Count==38+Stage02.Active.Count);
        Inventory();
        using var use=new FileStream(Release+".started",FileMode.CreateNew,FileAccess.Write,FileShare.None);
        use.Flush(true);
    }
    [DllImport("kernel32",SetLastError=true)]
    static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool member);
    sealed class Child
    {
        readonly Process process;
        readonly Stream input,output,error;
        readonly string role;
        public readonly long before=Stopwatch.GetTimestamp();
        public Child(bool owner)
        {
            role=owner?"owner":"writer";
            Step(role+"_start");
            var info=new ProcessStartInfo(owner?Dotnet:Combine(Writer,"snapshot-seed.exe")){
                WorkingDirectory=owner?App:Writer,UseShellExecute=false,CreateNoWindow=true,
                StandardInputEncoding=new System.Text.UTF8Encoding(false),RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
            string[] args=owner?["exec","UserDimensions.Ledger.Tests.dll"]:
                [Db+".DLDB","writer",Combine(Writer,"sqlite3.dll")];
            foreach(var arg in args)info.ArgumentList.Add(arg);
            foreach(string k in info.Environment.Keys.ToArray())
                if(k.StartsWith("DOTNET_",StringComparison.OrdinalIgnoreCase)||
                   k.StartsWith("CORECLR_",StringComparison.OrdinalIgnoreCase)||
                   k.StartsWith("COR_",StringComparison.OrdinalIgnoreCase))info.Environment.Remove(k);
            info.Environment["DOTNET_ROOT"]=GetDirectoryName(Dotnet)!;
            info.Environment["DOTNET_GENERATE_ASPNET_CERTIFICATE"]="false";
            info.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"]="1";
            process=Process.Start(info)??throw new IOException();
            Creator02.Publish(owner?2:3,process.SafeHandle,Stopwatch.GetTimestamp(),System.Threading.CancellationToken.None);
            Need(IsProcessInJob(process.Handle,IntPtr.Zero,out bool member)&&member);
            Step(role+"_member_"+process.Id);
            input=process.StandardInput.BaseStream;
            output=process.StandardOutput.BaseStream;
            error=process.StandardError.BaseStream;
            if(owner) Stage02.Forward(input);
        }
        public string Line(bool diagnostic=false)
        {
            Step(role+(diagnostic?"_diagnostic":"_line"));
            Stream s=diagnostic?error:output;
            var line=new System.Text.StringBuilder();
            for(int i=0;i<512;i++){
                int b=s.ReadByte();
                if(b==13){Need(s.ReadByte()==10);return line.ToString();}
                if(b==10)return line.ToString();
                Need(b>=32&&b<=126);line.Append((char)b);
            }
            throw new InvalidDataException();
        }
        public void Modules(params string[] paths){
            process.Refresh();
            var loaded=process.Modules.Cast<ProcessModule>().Select(m=>m.FileName).ToArray();
            foreach(string path in paths){
                Need(loaded.Single(x=>string.Equals(GetFileName(x),GetFileName(path),StringComparison.OrdinalIgnoreCase))==path);
                Need(files.Any(f=>f.path==path));
            }
            Step(role+"_modules");
        }
        public void Expect(string token){Need(Line()==token);Step(role+"_"+token);}
        public void Send(string token){
            Step(role+"_send_"+token);
            input.Write(System.Text.Encoding.ASCII.GetBytes(token+"\n"));input.Flush();
        }
        public void Success(){Need(Line(true)=="native 0/0 not an error");Step("native_ok");}
        public long OriginalId=>process.Id;
        public long OriginalBirth=>process.StartTime.ToUniversalTime().ToFileTimeUtc();
        public void Alive(){Need(!process.HasExited);}
        public void End()
        {
            Step(role+"_exit");
            process.StandardInput.Dispose();
            int k03=role=="owner"?0:6;
            ends03[k03]=process.Id;ends03[k03+1]=OriginalBirth;
            Need(output.ReadByte()==-1);ends03[k03+2]=Stopwatch.GetTimestamp();
            Need(error.ReadByte()==-1);ends03[k03+3]=Stopwatch.GetTimestamp();
            process.WaitForExit();ends03[k03+4]=Stopwatch.GetTimestamp();
            Need(process.HasExited && process.ExitCode==0);
            process.StandardOutput.Dispose();
            process.StandardError.Dispose();
            process.Dispose();ends03[k03+5]=Stopwatch.GetTimestamp();
            Step(role+"_closed");
        }
    }
    static void Clock(string line,long before,long now,long frequency)
    {
        var parts=line.Split(' ');
        Need(parts.Length==3&&parts[0]=="open-clock");
        foreach(var x in parts[1..])Need(Regex.IsMatch(x,@"\A[1-9][0-9]{0,18}\z"));
        long value=long.Parse(parts[1]);
        Need(value>=before && value<=now && long.Parse(parts[2])==frequency);
    }
    static void WriterStart(Child a,Child b)
    {
        string line=b.Line();
        long now=Stopwatch.GetTimestamp();
        Clock(line,b.before,now,Stopwatch.Frequency);
        Step($"counter {b.before} {now} {Stopwatch.Frequency}");
        Step(line);
        var initial=b.Line();
        if(initial=="reconstruct")
        {
            Need(b.Line(true)=="native 5/5 UDDL: REPLAY_IN_PROGRESS");
            Step("native_reconstruct");
            a.Send("reconstruct");a.Expect("ALLOW_READY");b.Send("ready");b.Expect("opened");
        }
        else Need(initial=="opened");
        b.Success();
        b.Modules(Combine(Writer,"snapshot-seed.exe"),Combine(Writer,"sqlite3.dll"),Combine(@"C:\Program Files\dotnet\shared\Microsoft.NETCore.App",Stage02.Active.Framework,"coreclr.dll"));
        a.Send("opened");
        a.Expect("ALLOW_SEED");b.Send("seed");b.Expect("schema");b.Success();a.Send("schema");
        a.Expect("ALLOW_INSERT");b.Send("insert");b.Expect("inserted");b.Success();a.Send("inserted");
        a.Expect("SIGNED_ACK_READY");
    }
    static string S(JsonElement p,string k)=>p.GetProperty(k).GetString()??throw new InvalidDataException();
    static Guid Id(JsonElement p,string k){
        Guid g=p.GetProperty(k).GetGuid();Need(g!=Guid.Empty);return g;
    }
    static readonly long[] ends03=new long[12];
    static long arm,authorized,checkedAt,allowFinish,writerAlive,writerId,writerBirth;
    static void Typed(JsonElement t,string target)
    {
        // Preserve the parent's original locked file, strict JSON and digest checks.
        void Shape(JsonElement item,string names) =>
            Need(item.EnumerateObject().Select(x=>x.Name).SequenceEqual(names.Split(' ')));
        Shape(t,"before preCall postCall hz observed");
        var x=t.GetProperty("observed");
        Shape(x,"profile target activation replacement hostRun feed ordinal input callbackBytes returnedBytes calls occupied released finalSlots call callback awaited retirement returned delivery stale guards");
        Need(S(x,"profile")=="D_BEHAVIORAL_V2" && S(x,"target")==target &&
            Id(x,"activation")!=Id(x,"replacement") && x.GetProperty("ordinal").GetInt64()>0);
        Id(x,"hostRun"); Id(x,"feed");
        Need(S(x,"guards")=="CURRENT|UNCANCELLED|CONSUMED|OLD_DENIED_BOTH|FRESH_ORIGINAL");
        foreach(var k in new[]{"calls","occupied","released","finalSlots"})
            Need(x.GetProperty(k).GetInt32()==(k is "calls" or "occupied" ? 1 : 0));
        foreach(var k in new[]{"input","callbackBytes","returnedBytes"}){
            var hex=S(x,k);
            Need(hex.Length==(k=="input"?110:180) && Regex.IsMatch(hex,@"\A[0-9A-F]+\z"));
            Need(Convert.ToHexString(SHA256.HashData(Convert.FromHexString(hex)))==(k=="input"?
                "D51AE1B45974C403E66DFB07593E77F6030B01DFA6AB37ED4B772EC94D425766":
                "3B91B51F790D894DE097A7082D8AD43A3021C39CDE2F90835E67047BA1A5CE13"));
        }
        long prior=t.GetProperty("before").GetInt64();
        Need(t.GetProperty("hz").GetInt64()==Stopwatch.Frequency && prior>0 && prior<arm && arm<authorized);
        prior=t.GetProperty("preCall").GetInt64();
        Need(authorized<prior);
        foreach(var k in "call callback awaited retirement returned delivery stale".Split(' ')){
            long now=x.GetProperty(k).GetInt64();
            Need(prior<now); prior=now;
        }
        long post=t.GetProperty("postCall").GetInt64();
        Need(prior<post && post<checkedAt && checkedAt<allowFinish &&
             Stopwatch.GetElapsedTime(arm,allowFinish)<TimeSpan.FromSeconds(15));
    }
    static long finish05,drain05,verified05;
    static void Receipt()
    {
        Step("postverify");
        string spent=Combine(App,Release+".spent"), receipt=Combine(App,Release+".drained.json");
        Lock(spent,Convert.ToHexString(SHA256.HashData(Array.Empty<byte>())));
        Safe(receipt);
        Need(new FileInfo(receipt).Length is >0 and <=262144);
        string digest=Hash(receipt);Lock(receipt,digest);
        byte[] locked=File.ReadAllBytes(receipt);
        Need(locked.Length is >0 and <=262144 && Convert.ToHexString(SHA256.HashData(locked))==digest);
        var r=JsonSerializer.Deserialize<JsonElement>(locked,new JsonSerializerOptions{AllowDuplicateProperties=false});
        string target=S(r,"target");
        Typed(r.GetProperty("typed"),target);
        Need(Regex.IsMatch(target,@"\A[a-f0-9]{64}\z") && S(r,"release")==Release &&
            S(r,"profile")==Profile && r.GetProperty("cleanShutdown").GetBoolean());
        Need(S(r,"clientParentsBefore")== (existingClient?"existing":"absent"));
        string parent=Client;
        string spool=Combine(parent,"ClientRequests",target);
        Lock(Combine(Root,"registry",Release,"registry.json"),S(r,"registry"));
        Lock(Combine(Db,"ABC.DLDB.uddl-endpoint.json"),S(r,"endpoint"));
        Lock(Combine(Db,"instance.identity.json"),S(r,"identity"));
        Lock(Combine(parent,"client-setup-"+target+".v1"),S(r,"setup"));
        Lock(Combine(spool,"binding"),S(r,"clientBinding"));
        var p=r.GetProperty("provision");
        Need(p.GetProperty("ok").GetBoolean() && S(p,"operation")=="service.client-provision" &&
            S(p,"target_digest")==target && S(p,"outcome")=="provisioned_and_read_back" && S(p,"submission")=="not_started");
        var requests=r.GetProperty("requests").EnumerateArray().Select(v=>v.GetGuid()).ToArray();
        Need(requests.Length==2 && requests[0]!=Guid.Empty && requests[0].CompareTo(requests[1])<0);
        var pending=requests.ToHashSet();
        var closed=Id(r,"closedWriter");Id(r,"location");
        var frozen=r.GetProperty("frozenHashes");
        Need(frozen.EnumerateObject().Count()==2);
        int ordinal=0;var blocks=new HashSet<Guid>();
        foreach(var ack in r.GetProperty("acknowledgements").EnumerateArray())
        {
            Guid request=Id(ack,"request");
            Need(pending.Remove(request) && Id(ack,"serviceId")==closed);
            Id(ack,"attempt");Id(ack,"fork");Id(ack,"conn");
            string pair=S(frozen,request.ToString("D"));
            string slot=Combine(spool,"intents",request.ToString("N"));
            Lock(Combine(slot,"manifest"),pair[..64]);Lock(Combine(slot,"payload"),pair[64..]);
            var manifest=ack.GetProperty("manifest");
            int n=manifest.EnumerateObject().Count();
            Need(n is >0 and <=32 && (ordinal++==0||n==3));
            for(int i=1;i<=n;i++)Need(blocks.Add(Id(manifest,i.ToString())));
            var seen=new HashSet<int>();
            foreach(var box in ack.GetProperty("validated").EnumerateArray()){
                Id(box,"id");
                foreach(var range in box.GetProperty("ranges").EnumerateArray()){
                    int lo=range[0].GetInt32(),hi=range[1].GetInt32();
                    Need(range.GetArrayLength()==2 && lo>=1 && lo<=hi && hi<=n);
                    for(int i=lo;i<=hi;i++)seen.Add(i);
                }
            }
            Need(seen.Count==n);
        }
        var cp=r.GetProperty("baseline");
        Id(cp,"Id");Id(cp,"Generation");
        var history=r.GetProperty("history").EnumerateArray().Select(x=>x.GetString()!).ToArray();
        Need(pending.Count==0 && ordinal==2 && history.Length==blocks.Count+1 &&
            history.Distinct().Count()==history.Length && history.All(h=>Regex.IsMatch(h,@"\A[a-f0-9]{128}\z")) &&
            cp.GetProperty("AppliedEventCount").GetInt32()==blocks.Count && S(cp,"HistoryRevision").Length>0);
        Inventory();
        foreach(var f in files)Need(Hash(f.path)==f.hash);
        foreach(string path in identities.Keys) BindDirectory(path,false);
        // These are the four existing event samples, never the send/receipt clocks.
        // Transfer only to the pre-reserved external observer, still under all locks.
        using(var channel=new DOffer())
        {
            byte[] header=[..BitConverter.GetBytes(arm),..BitConverter.GetBytes(authorized),
                ..BitConverter.GetBytes(checkedAt),..BitConverter.GetBytes(allowFinish),
                ..BitConverter.GetBytes(Stopwatch.Frequency),..BitConverter.GetBytes((long)locked.Length),
                ..Convert.FromHexString(digest),..BitConverter.GetBytes(writerAlive),
                ..BitConverter.GetBytes(writerId),..BitConverter.GetBytes(writerBirth)];
            channel.Send([..header,..System.Runtime.InteropServices.MemoryMarshal.AsBytes(ends03.AsSpan()).ToArray()],3,CancellationToken.None).GetAwaiter().GetResult();
            channel.Send(locked,4,CancellationToken.None).GetAwaiter().GetResult();
        }
        foreach(var handle in directories)handle.Dispose();
        foreach(var pin in pins)pin.Dispose();
        Step("DRAIN_DIGEST_"+digest);verified05=Stopwatch.GetTimestamp();
    }
    public static int Main(string[] args)
    {
        try{
            Need(args.SequenceEqual(new[]{"reviewed-north-typed"}));
            Child a=null!,b=null!;
            Phase(60,()=>{Stage02.Read(Console.OpenStandardInput(),"stage02.input","D");Gate();a=new(true);a.Expect("ALLOW_WRITER");a.Modules(Dotnet,Combine(@"C:\Program Files\dotnet\shared\Microsoft.NETCore.App",Stage02.Active.Framework,"coreclr.dll"));});
            Phase(90,()=>{BeforeWriter();b=new(false);WriterStart(a,b);});
            Phase(15,()=>{
                a.Expect("TYPED_WAIT");
                b.Alive();
                arm=Stopwatch.GetTimestamp();
                Step("typed_timer_armed");
                authorized=Stopwatch.GetTimestamp();
                a.Send("typed_once");
                a.Expect("TYPED_CHECKED");
                checkedAt=Stopwatch.GetTimestamp();
                Need(Stopwatch.GetElapsedTime(arm)<TimeSpan.FromSeconds(15));
                Step("typed_timer_checked");
                a.Expect("ALLOW_FINISH");
                allowFinish=Stopwatch.GetTimestamp();
                Need(Stopwatch.GetElapsedTime(arm)<TimeSpan.FromSeconds(15));
                b.Alive();
                writerAlive=Stopwatch.GetTimestamp();
                writerId=b.OriginalId;
                writerBirth=b.OriginalBirth;
                Need(allowFinish<writerAlive && writerId>0 && writerBirth>0 &&
                     Stopwatch.GetElapsedTime(arm,writerAlive)<TimeSpan.FromSeconds(15));
            });
            Phase(30,()=>{
                b.Send("finish");b.Expect("finished");finish05=Stopwatch.GetTimestamp();b.End();
                a.Send("writer_exited_clean");a.Expect("DRAINED_REQUIRE_EXTERNAL_CLEANUP");drain05=Stopwatch.GetTimestamp();a.End();
                Receipt();
            });
            Need(total.ElapsedMilliseconds<195000);
            Step("HOLD_FOR_JOB_AND_ARTIFACT_AUDIT");
            long final05=Stopwatch.GetTimestamp();
            Console.WriteLine(FormattableString.Invariant($"CUT05 {finish05} {drain05} {verified05} {final05} {Stopwatch.Frequency}"));
            Console.Out.Flush();
            Need(total.ElapsedMilliseconds<195000);
            return 0;
        }catch{Fail();return 81;}
    }
}
