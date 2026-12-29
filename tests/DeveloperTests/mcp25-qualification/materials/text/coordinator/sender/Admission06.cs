global using System.Buffers.Binary;
global using System.Diagnostics;
global using System.Runtime.InteropServices;
global using System.Security.Cryptography;
global using System.Text;
global using System.Text.Json;
global using Microsoft.Win32.SafeHandles;
using Pin=Site02.Authority03.Pin;
[assembly:System.Runtime.Versioning.SupportedOSPlatform("windows")]

internal static class Site02 {
    internal static class Authority03 {
        internal sealed record Pin(string Path,long Length,string Hash,string Id);
    }
}
internal static partial class Coordinator01 {
    const string K="kernel32.dll";
    static void Need([System.Diagnostics.CodeAnalysis.DoesNotReturnIf(false)]bool ok){if(!ok)throw new InvalidDataException();}
    static string Hex(byte[] bytes)=>Convert.ToHexString(bytes);
    static string Hash(byte[] bytes)=>Hex(SHA256.HashData(bytes));
    static byte[] Json<T>(T x)=>JsonSerializer.SerializeToUtf8Bytes(x);
    static string Env(string name)=>Environment.GetEnvironmentVariable(name)??throw new InvalidDataException();
    static bool Key(string s)=>s.Length==64 && s!=new string('0',64)&&Hex(Convert.FromHexString(s))==s;
    static string Text(JsonElement row,string name)=>row.GetProperty(name).GetString()??throw new InvalidDataException();
    static string CheckGuid(string value){
        Need(Guid.TryParseExact(value,"N",out var id)&&id!=Guid.Empty&&id.ToString("N")==value);return value;
    }
    sealed record Plan(string Root,string Allocation,string Frozen,string Boot,string Fixture,
                       string RuntimePlan,string Release,long Until,long Cleanup);
    sealed record Row05(string Label,Pin Item);
    sealed record North05(string Root,Row05[] Measures,Row05[] Custody,int Count);
    sealed record Stage05(Plan Plan,string Directory,string DirectoryId,Pin Observer,Pin[] Files,int[][] Roles,North05? North);
    sealed record Dispatch05(string Workflow,string Job,string Release,string Commit,string RunId,
        string Allocation,string Machine,string JournalDirectory,string JournalId,string Context,
        Pin[] Coordinator,Row05[] Exports,Row05[] Scripts,Pin[] Package,Pin[] Registered,Row05[] Candidate,Stage05[] Stages);

    // The original independent allocation ledger and first hosted run are two
    // separate inputs. The workflow-specific host binding must authenticate both.
    sealed record Spent(string Allocation,string Release,string Repo,string Workflow,string Job,string Commit,
                        string WorkflowDigest,string SupervisorDigest,string CoordinatorSet,string Inputs);
    sealed record Run(string Id,long Actor,long Trigger,string Repo,string Workflow,string Job,string Commit,
                      string WorkflowDigest,string Event,string Ref,int Number,int Attempt,string Release,string Allocation,
                      string Machine,string Boot,long Armed,long End);
    abstract class Authority:IDisposable {
        internal abstract Spent Reservation {get;}
        internal abstract Run Original {get;}
        internal abstract Dispatch05 Layout {get;}
        internal abstract Pin Controller {get;}
        internal abstract CancellationToken Loss {get;}
        // Held workflow, issuer, ACL-protected scratch and exclusive namespaces.
        internal abstract void Recheck();
        internal abstract void CheckExclusive(string root,string release,string local);
        internal abstract void CheckInputs(Dispatch05 frozen);
        public abstract void Dispose();
    }
    // Required non-void partial method. A directory, CLI data, environment,
    // test output, self-minted nonce or local spend marker is not an issuer.
    private static partial Authority AcquireOriginal();
    static void Fresh(long end){Need(end>Environment.TickCount64);}
    static Dispatch05 Admit(Authority lease,Locks02 held){
        lease.Recheck();
        var a=lease.Reservation;var r=lease.Original;
        Need(lease.Loss.CanBeCanceled&&!lease.Loss.IsCancellationRequested&&r.Actor==184775404&&r.Trigger==184775404&&
             r.Repo=="AnthonyCOlsen/DatabaseDistributedLedger"&&r.Event=="workflow_dispatch"&&r.Ref=="refs/heads/main"&&
             r.Number==1&&r.Attempt==1&&r.Machine==Environment.MachineName&&r.Armed>0&&
             r.Armed<=Environment.TickCount64&&r.End<=checked(r.Armed+2100000));
        Fresh(r.End);
        var raw=Json(lease.Layout);
        var g=JsonSerializer.Deserialize<Dispatch05>(raw)??throw new InvalidDataException();
        Need(Json(g).AsSpan().SequenceEqual(raw)&&r.Allocation==a.Allocation&&Key(a.Allocation)&&
             r.Release==CheckGuid(a.Release)&&r.Repo==a.Repo&&r.Workflow==a.Workflow&&r.Job==a.Job&&
             r.Commit==a.Commit&&Key(a.WorkflowDigest)&&r.WorkflowDigest==a.WorkflowDigest&&
             a.Release==g.Release&&a.Allocation==g.Allocation&&a.Job==g.Job&&a.Workflow==g.Workflow&&
             r.Id==g.RunId&&r.Commit==g.Commit&&g.Machine==r.Machine&&
             Env("GITHUB_REPOSITORY")==r.Repo&&Env("GITHUB_REF")==r.Ref&&Env("GITHUB_EVENT_NAME")==r.Event&&
             Env("GITHUB_SHA")==r.Commit&&Env("GITHUB_WORKFLOW_SHA")==r.Commit&&Env("GITHUB_JOB")==r.Job&&
             Env("GITHUB_WORKFLOW_REF")==r.Repo+"/"+r.Workflow+"@"+r.Ref&&Env("GITHUB_RUN_ID")==r.Id&&
             Env("GITHUB_RUN_NUMBER")=="1"&&Env("GITHUB_RUN_ATTEMPT")=="1"&&Env("GITHUB_ACTOR_ID")=="184775404"&&
             Env("GITHUB_ACTOR")=="AnthonyCOlsen"&&Env("GITHUB_TRIGGERING_ACTOR")=="AnthonyCOlsen"&&
             Env("RUNNER_ENVIRONMENT")=="github-hosted"&&Env("RUNNER_OS")=="Windows"&&Env("RUNNER_ARCH")=="X64"&&
             Env("MCP25_RELEASE")==a.Release&&Env("MCP25_ALLOCATION")==a.Allocation);
        Need(lease.Controller.Path==Environment.ProcessPath&&lease.Controller.Hash==a.SupervisorDigest&&
             Path.GetFileName(lease.Controller.Path)=="DirectSupervisor06.exe");
        held.Hold(lease.Controller);
        Need(held.DirectoryId(g.JournalDirectory)==g.JournalId&&!Directory.EnumerateFileSystemEntries(g.JournalDirectory).Any());
        Need(g.Stages.Length==3&&g.Registered.Length==4&&g.Coordinator.Length==3&&g.Exports.Length==22&&
             g.Candidate.Length==81&&g.Scripts.Length==9&&g.Stages[0].North==null&&
             g.Stages[1].North!.Root==g.Stages[2].North!.Root);
        static object Index(Row05[] rows)=>rows.Select(x=>new{x.Label,x.Item.Hash}).ToArray();
        Need(Hash(Json(g.Coordinator.Select(x=>new{Name=Path.GetFileName(x.Path),x.Hash})))==a.CoordinatorSet&&
             Hash(Json(new{Exports=Index(g.Exports),Scripts=Index(g.Scripts),Candidate=Index(g.Candidate),
                  Package=g.Package.Select(x=>new{Name=Path.GetFileName(x.Path),x.Hash})}))==a.Inputs);
        var names=new HashSet<string>(StringComparer.Ordinal){a.Release};
        foreach(var p in g.Coordinator.Concat(g.Registered).Concat(g.Package).Concat(
                    g.Exports.Concat(g.Scripts).Concat(g.Candidate).Select(x=>x.Item)))held.Hold(p);
        Need(g.Stages[0].Plan.Fixture=="15607F7EAB0161B57ECE71D20A471437473E48F51FF316BB43C1C392250086D4");
        long last=Environment.TickCount64;
        foreach(var s in g.Stages){
            var p=s.Plan;
            Need(names.Add(CheckGuid(p.Release))&&p.Boot==r.Boot&&p.Allocation==a.Allocation&&
                 last<p.Until&&p.Until<p.Cleanup&&p.Cleanup<=r.End&&held.DirectoryId(s.Directory)==s.DirectoryId);
            last=p.Until;held.Hold(s.Observer);
            foreach(var item in s.Files)held.Hold(item);
            if(s.North is North05 north)foreach(var x in north.Measures.Concat(north.Custody))held.Hold(x.Item);
        }
        lease.CheckInputs(g);
        held.Check();lease.Recheck();Fresh(g.Stages[0].Plan.Until);
        return g;
    }
    static string Once(Dispatch05 g,Run original){
        // A second, local consumption fence. Never reopens Attempt04's private journal.
        string path=Path.Combine(g.JournalDirectory,g.Allocation+".supervised");
        byte[] raw=Json(new{Run=original,Plan=Hash(Json(g))});
        using var f=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough);
        f.Write(raw);f.Flush(true);f.Position=0;
        byte[] copy=new byte[raw.Length];f.ReadExactly(copy);Need(copy.AsSpan().SequenceEqual(raw)&&f.ReadByte()==-1);
        return Hash(raw);
    }
    public static int Main(string[] args){
        if(args.Length!=0||!OperatingSystem.IsWindows()||RuntimeInformation.ProcessArchitecture!=Architecture.X64)return 1;
        try{
            string result;long cap;CancellationToken loss;
            using(var lease=AcquireOriginal()){
                var original=lease.Original;loss=lease.Loss;cap=original.End;
                void Current(){lease.Loss.ThrowIfCancellationRequested();Fresh(original.End);}
                using var held=new Locks02(Current);
                var g=Admit(lease,held);
                string mark=Once(g,original);
                using var custody=new Original(original.End,lease.Loss);
                using var north=new North(lease,g,held,Current);
                custody.Start(g,lease.Controller,original.Armed);
                var server=new Server(lease,g,custody,north,held);
                server.Exchange();
                string line=custody.Finish();
                server.Reconcile(line);
                held.Check();lease.Recheck();Current();
                string path=Path.Combine(g.JournalDirectory,g.Allocation+".supervised");
                using(var local=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                    Need(local.Length>0&&local.Length<=4096&&Hex(SHA256.HashData(local))==mark);
                }
                result=line;cap=g.Stages[2].Plan.Until;
            }
            Fresh(cap);loss.ThrowIfCancellationRequested();
            Console.Out.Write(result);Console.Out.Flush();Fresh(cap);return 0;
        }catch{return 1;}
    }
}
