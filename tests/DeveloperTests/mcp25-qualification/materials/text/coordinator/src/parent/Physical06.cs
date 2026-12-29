#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Frame=ScopedFeed.Frame;
using T=ScopedFeed.Tag;
using static System.IO.Path;

// Independent parent reader. Prepare07 creates only fresh protected fixture directories. No traversal for deletion,
// file writes, loaded product code or database opens. Every open is single-use.
internal sealed partial class Physical06:IDisposable {
    [DllImport("kernel32",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern nint CreateFileW(string path,uint access,uint share,nint sa,uint mode,uint flags,nint template);
    [DllImport("kernel32",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(nint file,StringBuilder path,uint length,uint flags);
    [DllImport("kernel32",SetLastError=true)] static extern bool GetFileInformationByHandle(nint h,[Out] uint[] info);
    [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(nint h);
    sealed class Held(string name,nint handle,bool directory) {
        internal readonly string Name=name;
        internal readonly nint Handle=handle;
        internal readonly bool Dir=directory;
        internal bool Tried,Closed;
        internal int Error;
        internal string Id="";
    }
    readonly List<Held> handles=new();
    readonly Dictionary<string,Held> permanent=new(StringComparer.Ordinal);
    readonly Dictionary<string,Held> roots=new(StringComparer.Ordinal);
    readonly Dictionary<string,Held> owned=new(StringComparer.Ordinal);
    readonly Dictionary<string,string> shared=new(StringComparer.Ordinal),privateNames=new(StringComparer.Ordinal);
    readonly Dictionary<string,string> expected=new(StringComparer.Ordinal);
    readonly Dictionary<string,Held> inputs=new(StringComparer.Ordinal);
    readonly Dictionary<string,string> inventory=new(StringComparer.Ordinal);
    readonly Dictionary<string,Held> outputs=new(StringComparer.Ordinal);
    readonly HashSet<string> ids=new(StringComparer.Ordinal);
    readonly OrderedDictionary baseline=new(StringComparer.Ordinal),pre=new(StringComparer.Ordinal),
        initial=new(StringComparer.Ordinal),again=new(StringComparer.Ordinal);
    readonly string root,dir,profileFile,local;
    readonly int thread=Environment.CurrentManagedThreadId;
    readonly BParent.Plan plan;
    readonly long limit;
    readonly bool existing;
    bool bound,started,projected,measured,released,checkedGone,disposed,fault;
    Site02.Authority03? authority;
    byte[]? original;
    Held? stopped;
    string? prefix;
    public string Stage{get;}
    public string Head{get;}
    public string Release=>plan.Release;
    public string Profile{get;}
    public string North{get;}
    public string Drain=>original!=null?Hex(original):throw new InvalidDataException();
    void Need(bool ok){
        if(!ok){fault=true;throw new InvalidDataException("physical06");}
    }
    bool retiring;
    void Live()=>Need(!fault&&!disposed&&thread==Environment.CurrentManagedThreadId&&
        (retiring?Environment.TickCount64<plan.Cleanup:Environment.TickCount64<plan.Until&&Stopwatch.GetTimestamp()<limit));
    static string Hex(byte[] b)=>Convert.ToHexString(SHA256.HashData(b));
    static bool Key(string s)=>s.Length==64&&s!=new string('0',64)&&Convert.ToHexString(Convert.FromHexString(s))==s;
    void PathCheck(string s)=>Need(s.Length>3&&IsPathFullyQualified(s)&&GetFullPath(s)==s&&
        s[1]==':'&&s[2]=='\\'&&!s.AsSpan(2).Contains(':')&&!EndsInDirectorySeparator(s));
    string Identify(Held h){
        var path=new StringBuilder(32768);uint[] info=new uint[13];
        Need(!h.Tried&&GetFinalPathNameByHandleW(h.Handle,path,32768,0) is >4 and <32768&&
            path.ToString()==@"\\?\"+h.Name&&GetFileInformationByHandle(h.Handle,info)&&
            (info[0]&0x410)==(h.Dir?16u:0u)&&(info[11]|info[12])!=0&&(h.Dir||info[10]==1));
        return $"{info[7]:X8}{info[11]:X8}{info[12]:X8}{info[2]:X8}{info[1]:X8}";
    }
    void Close(Held h){
        if(h.Tried)return;
        h.Tried=true;h.Closed=CloseHandle(h.Handle);
        h.Error=h.Closed?0:Marshal.GetLastWin32Error();
        if(!h.Closed)fault=true;
    }
    Held? Open(string path,bool folder,bool missing=false,bool content=false){
        Live();PathCheck(path);
        nint h=CreateFileW(path,content?0x80000000u:0u,folder?3u:1u,0,3,0x02200000,0);
        int error=h==-1?Marshal.GetLastWin32Error():0;
        if(h==-1){
            Need(missing&&(error==2||error==3));return null;
        }
        Need(h!=0);
        var held=new Held(path,h,folder);handles.Add(held);
        held.Id=Identify(held);
        return held;
    }
    void Missing(string path,bool dir){
        var h=Open(path,dir,true);
        if(h!=null){Close(h);Need(false);}
    }
    void Ancestors(string file){
        string? parent=GetDirectoryName(file);
        if(parent==null||parent.Length<=3||permanent.ContainsKey(parent))return;
        Ancestors(parent);permanent.Add(parent,Open(parent,true)!);
    }
    string Sample(Held h){
        Need(Identify(h)==h.Id);
        var check=Open(h.Name,h.Dir)!;
        try{Need(check.Id==h.Id);return check.Id;}
        finally{Close(check);Need(check.Closed);}
    }
    byte[] Read(Held held,int max){
        Live();Sample(held);
        using var h=new SafeFileHandle(held.Handle,false);
        var n=RandomAccess.GetLength(h);
        Need(n>0&&n<=max);
        var b=new byte[checked((int)n)];
        for(int i=0;i<n;){int got=RandomAccess.Read(h,b.AsSpan(i),i);Need(got>0);i+=got;}
        Need(RandomAccess.GetLength(h)==n&&Identify(held)==held.Id);return b;
    }
    string Digest(Held h){
        Live();Sample(h);
        using var f=new SafeFileHandle(h.Handle,false);
        long len=RandomAccess.GetLength(f);
        Need(len>0&&len<=1073741824);
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer=new byte[65536];
        for(long off=0;off<len;){
            Live();int n=RandomAccess.Read(f,buffer.AsSpan(0,(int)Math.Min(buffer.Length,len-off)),off);
            Need(n>0);hash.AppendData(buffer,0,n);off+=n;
        }
        Need(RandomAccess.GetLength(f)==len&&Identify(h)==h.Id);
        return Convert.ToHexString(hash.GetHashAndReset());
    }
    static JsonElement Json(byte[] b)=>JsonSerializer.Deserialize<JsonElement>(b,
        new JsonSerializerOptions{AllowDuplicateProperties=false,MaxDepth=24});
    static string S(JsonElement row,string name)=>row.GetProperty(name).GetString()??throw new InvalidDataException();
    void Root(string name){
        var h=Open(shared[name],true)!;
        Need(ids.Add(h.Id[..24]));roots.Add(name,h);pre.Add(name,h.Id);
    }
    internal Physical06(string stage,BParent.Plan frozen,string prior,string directory,string disposable,
        string profile,string north,long untilQpc,IDictionary reviewed,IDictionary paths,
        IDictionary approved81,IDictionary files81){
        Stage=stage;plan=frozen;Head=prior;dir=directory;root=disposable;
        Profile=profile;North=north;limit=untilQpc;
        local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        profileFile=Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"UDDL","disposable-host.json");
        try{
            Live();PathCheck(dir);PathCheck(root);
            Need(stage is "C" or "D"&&Key(Head)&&Key(profile)&&Key(north)&&
                 Regex.IsMatch(Release,@"\A[a-f0-9]{32}\z"));
            Ancestors(profileFile);Ancestors(dir);Ancestors(root);
            var f=Open(profileFile,false,content:true)!;var bytes=Read(f,4096);
            var cfg=Json(bytes);profile07=cfg;
            Need(Hex(bytes)==Profile&&cfg.GetProperty("version").GetInt32()==1&&S(cfg,"root")==root);
            shared.Add("root",root);
            foreach(string n in new[]{"registry","database","service","checkpoints"})shared.Add(n+"Parent",Combine(root,n));
            shared.Add("local",local);shared.Add("app",Combine(local,"UDDL"));
            shared.Add("requests",Combine(shared["app"],"ClientRequests"));
            foreach(string n in shared.Keys.Take(6)){Ancestors(shared[n]);Root(n);}
            var priorClient=Open(shared["app"],true,true);existing=priorClient!=null;
            if(existing){Root("app");Root("requests");}
            else Missing(shared["requests"],true);
            foreach(string n in new[]{"registry","database","service","checkpoints"})
                privateNames.Add(n=="database"?"north":n,Combine(shared[n+"Parent"],Release));
            foreach(var path in privateNames.Values)Missing(path,true);
            Ancestors(StoppedPath);Ancestors(BindingPath);Missing(StoppedPath,false);Missing(BindingPath,false);
            // Manifest keys and paths originate in the reviewed freeze, never in the stopped file.
            // These are product outputs and test inputs, not a hash allowlist for installed .NET.
            Need(approved81.Count==81&&files81.Count==81&&reviewed.Count==paths.Count&&reviewed.Count is >0 and <=128);
            void Admit(IDictionary spec,IDictionary names,Dictionary<string,string> hashes,Dictionary<string,Held> locks){
                foreach(string label in spec.Keys){
                    string path=(string)names[label]!,pin=(string)spec[label]!;
                    Need(Key(pin)&&!string.IsNullOrEmpty(label));PathCheck(path);Ancestors(path);
                    var held=Open(path,false,content:true)!;
                    Need(Digest(held)==pin&&locks.Values.All(other=>other.Id[..24]!=held.Id[..24]));
                    hashes.Add(label,pin);locks.Add(label,held);
                }
            }
            var lines=new StringBuilder();
            foreach(var (group,count) in new[]{("PACKAGE",17),("PROOF",28),("NORTH",32),("WRAPPER",4)})
                for(int ordinal=1;ordinal<=count;ordinal++){
                    string label=FormattableString.Invariant($"{group} {ordinal}");
                    lines.Append(label).Append(' ').Append((string)approved81[label]!).Append("\r\n");
                }
            Need(Hex(Encoding.ASCII.GetBytes(lines.ToString()))=="0FBDA41819719DFC2E8ED180D92C70034729363AFC6C5A0D6758801E4335E689");
            Admit(approved81,files81,inventory,outputs);
            Admit(reviewed,paths,expected,inputs);
        }catch{Dispose();throw;}
    }
    string BindingPath=>Combine(dir,Release+".binding.json");
    string StoppedPath=>Combine(dir,"stage","app",Release+".drained.json");
    internal void Bind(Site02.Authority03 site,string stage,string head,string working,BParent.Plan p){
        Live();Need(!bound&&stage==Stage&&head==Head&&working==dir&&plan==p);
        bound=true;authority=site;
    }
    internal void Capture(Frame[] rows,byte[] raw){
        Live();Need(bound&&Bound07&&owned.Count==4&&!started);started=true;
        stopped=Open(StoppedPath,false,content:true)!;
        original=Read(stopped,65536);
        string[] sig=Encoding.Latin1.GetString(raw).Split('\n').Select(x=>x.TrimEnd('\r'))
            .Where(x=>x.StartsWith("DRAIN_DIGEST_",StringComparison.Ordinal)).ToArray();
        Need(sig.Length==1&&sig[0]=="DRAIN_DIGEST_"+Drain);
        if(Stage=="D"){
            var packet=rows.Single(x=>x.Kind==T.Drained&&x.Role==1).Data;
            Need(packet.Length>104&&packet.Span[104..].SequenceEqual(original));
        }
        var record=Json(original);
        Need(S(record,"release")==Release&&S(record,"profile")==Profile&&S(record,"target")==Target&&
             record.GetProperty("cleanShutdown").GetBoolean()&&
             S(record,"clientParentsBefore")== (existing?"existing":"absent"));
        var binding=Json(Read(Open(BindingPath,false,content:true)!,65536));
        Need(S(binding,"release")==Release&&S(binding,"machine")==Environment.MachineName&&
             S(binding,"root")==root&&S(binding,"profilePath")==profileFile&&S(binding,"profile")==Profile&&
             S(binding,"local")==local&&binding.GetProperty("existingClient").GetBoolean()==existing);
        if(!existing){Root("app");Root("requests");}
        var rootsSeen=binding.GetProperty("identities");
        Need(rootsSeen.EnumerateObject().Count()==8);
        foreach(var (name,h) in roots){
            var id=S(rootsSeen,h.Name);
            Need(Sample(h)==id);baseline.Add(name,id);
        }
        foreach(var (key,path) in privateNames){
            if(owned.TryGetValue(key,out var first)){
                Need(first.Name==path&&Sample(first)==(string)initial[key]!);continue;
            }
            Need(key is "spool" or "reservation");
            var h=Open(path,key!="reservation")!;
            Need(ids.Add(h.Id[..24]));owned.Add(key,h);initial.Add(key,h.Id);
        }
        Corroborate07(rows,record);
        Live();
    }
    internal long Report(long pid,long birth,string process){
        Live();Need(Stage=="C");
        var info=Json(original!).GetProperty("runtime06");
        string report=S(info,"version");var v=Version.Parse(report);
        Need(info.GetProperty("pid").GetInt64()==pid&&info.GetProperty("birth").GetInt64()==birth&&
            S(info,"image")==process&&v.ToString(3)==report&&v.Major==10&&v.Minor==0&&v.Build is >=0 and <=65535);
        return ((long)v.Major<<32)|((long)v.Minor<<16)|(uint)v.Build;
    }
    internal void Project(Site02.Authority03 source,Frame[] rows){
        Live();Need(started&&!projected&&ReferenceEquals(authority,source));projected=true;
        using var mac=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach(var row in rows)mac.AppendData(Convert.FromHexString(row.Mac));
        prefix=Convert.ToHexString(mac.GetHashAndReset());
    }
    public IDictionary Measured06(string head,string? digest){
        Live();Need(projected&&!measured&&head==Head&&prefix!=null&&
            (Stage=="C"?string.IsNullOrEmpty(digest):digest==prefix));
        measured=true;
        var labels=projection03??throw new InvalidDataException();
        var observed=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(var (name,h) in inputs){
            string actual=Digest(h);Need(actual==expected[name]);observed.Add(name,actual);
        }
        foreach(var (name,h) in outputs)Need(Digest(h)==inventory[name]);
        var result=new OrderedDictionary(StringComparer.Ordinal);
        foreach(string label in labels)result.Add(label,observed[label]);
        Live();return result;
    }
    // The reviewed disposable custodian receives exactly these six names and
    // original IDs. No permission for deletion follows from this reader.
    public object[] ReleaseForCleanup06(string stage,string release,string head,string drain,string frameHash){
        Live();Need(measured&&!released&&stage==Stage&&release==Release&&head==Head&&
            drain==Drain&&frameHash==prefix&&owned.Count==6&&roots.Count==8);
        released=true;
        var rows=new List<object>();
        foreach(var (key,h) in owned){
            string id=Sample(h);again.Add(key,id);
            rows.Add(new Hashtable(StringComparer.Ordinal){{"name",key},{"path",h.Name},{"id",id},{"directory",h.Dir}});
        }
        RetainUntilCleanup07();
        foreach(var h in owned.Values)Close(h);
        Live();return rows.ToArray();
    }
    public IDictionary ConfirmGone06(){
        Live();Need(released&&!checkedGone&&again.Count==6);
        var after=new OrderedDictionary(StringComparer.Ordinal);
        var gone=new OrderedDictionary(StringComparer.Ordinal);
        foreach(var (key,h) in roots)after.Add(key,Sample(h));
        foreach(var (name,h) in owned){
            Need(h.Tried&&h.Closed&&h.Error==0);
            Missing(h.Name,h.Dir);
            gone.Add(name,"ABSENT_BEFORE|OWNED|"+h.Id+"|ABSENT_AFTER");
        }
        byte[] second=Read(stopped!,65536);
        Need(second.AsSpan().SequenceEqual(original)&&S(Json(second),"target")==Target);
        var data=new OrderedDictionary(StringComparer.Ordinal){
            {"pre",pre},{"post",after},{"owned",initial},{"gone",gone},{"baseline",baseline},{"observed",again}};
        Dispose();
        Need(!fault&&handles.All(h=>h.Closed&&h.Tried&&h.Error==0));
        var time=Stopwatch.GetTimestamp();Need(time<limit&&Environment.TickCount64<plan.Until);
        checkedGone=true;
        return new OrderedDictionary(StringComparer.Ordinal){
            {"stage",Stage},{"release",Release},{"head",Head},{"drain",Drain},{"prefix",prefix},{"north",North},
            {"cleanup",data},{"completed",time},{"receipt",second}};
    }
    // Only on the irreversible rejection path. No claim of a clean tree
    // from a successful observer shutdown alone.
    internal void RetireAdverse06(){
        if(disposed){Need(checkedGone&&Closed06);return;}
        try{
            Need(!started&&!fault&&thread==Environment.CurrentManagedThreadId&&Environment.TickCount64<plan.Cleanup);
            retiring=true;
            // An unfinished setup or unknown client route cannot certify retirement.
            Need(!preparing07||Bound07);
            foreach(var (name,h) in roots)Need(Sample(h)==(string)pre[name]!);
            if(!existing){Missing(shared["app"],true);Missing(shared["requests"],true);}
            foreach(var (key,path) in privateNames)Missing(path,key!="reservation");
        }finally{Dispose();}
        Need(Closed06&&Environment.TickCount64<plan.Cleanup);
    }
    internal bool Reconciled06=>checkedGone&&Closed06;
    internal bool Closed06=>disposed&&!fault&&handles.All(h=>h.Tried&&h.Closed&&h.Error==0);
    public void Dispose(){
        if(disposed)return;disposed=true;
        for(int i=handles.Count-1;i>=0;i--)Close(handles[i]);
    }
}
