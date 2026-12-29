#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Management.Automation.Security;
using System.Security.Cryptography;
using System.Threading;
using Pin=Site02.Authority03.Pin;
using Plan=BParent.Plan;

internal static partial class Coordinator01 {
    // Destination-dependent values come only from a reviewed in-process
    // custodian. No file parser, CLI, counted code or environment fallback.
    sealed record Material02(string Directory,string DirectoryId,WinHost.Image Image,
        Pin Observer,Pin[] Files,int[][] Roles,Inputs? North,Pin? Reservation);
    interface ILaunch02:IDisposable {
        string Workflow{get;} string Job{get;} string Release{get;} string Context{get;}
        string JournalDirectory{get;} string JournalId{get;} string Commit{get;}
        string RunId{get;} string Allocation{get;} byte[] ImmutablePlan{get;}
        CancellationToken Loss{get;}
        Plan B{get;} Plan C{get;} Plan D{get;}
        IReadOnlyDictionary<string,Pin> Scripts{get;}
        IReadOnlyList<Pin> Dependencies{get;}
        // Recheck the independent dispatch, original process and machine,
        // active reservation, original plan and loss signal. Never self-issue.
        void CheckOriginal();
        // Only the exact reviewed, already measured 7.6 assemblies. No search.
        IReadOnlyDictionary<string,Type> Cmdlets{get;}
        Type FileSystemProvider{get;}
        // The approved frozen layout and runtime/approval inputs only.
        // Parent writes the predecessor and Stage02 files itself after resolution.
        Material02 Resolve(Plan plan,string stage,string? head,byte[]? b,byte[]? c,IDictionary installed);
        void CheckRetired(Plan plan);
        // Called only after the confirmed stage, physical reconciliation and
        // stage lock retirement. C retains the original profile for D. D must
        // prove endpoint vacancy and retire only the original reservation.
        void FinishNorth(Plan plan);
    }
    // A separately reviewed, compiled parent startup must transfer its already
    // authenticated lease on this thread. A bare Main call cannot enroll itself.
    [ThreadStatic] static ILaunch02? original03;
    static int spent03;
    static int BindLaunch03(ILaunch02 original,string[] args){
        // The reviewed bootstrap owns disposal until this single transfer.
        Need(Interlocked.Exchange(ref spent03,1)==0&&original03==null);
        original03=original;
        try{return Main(args);}
        finally{Interlocked.Exchange(ref original03,null)?.Dispose();}
    }
    static void AcquireLaunch02(ref ILaunch02? launch){
        Need(launch==null);
        launch=Interlocked.Exchange(ref original03,null)??throw new InvalidDataException();
        launch.CheckOriginal();
        // Destination02.Authenticate and the original Terminal04 perform
        // plan and workflow comparisons. Neither creates an allocation.
        Need(launch.Loss.CanBeCanceled);
        launch.Loss.ThrowIfCancellationRequested();
    }
    static partial void OpenReviewed(ref IOriginals? original){
        Need(original==null);
        ILaunch02? candidate=null;
        try{
            AcquireLaunch02(ref candidate);
            var host=new Destination02(candidate??throw new InvalidDataException());
            candidate=null; // host now owns adverse as well as normal retirement
            try{host.Prepare();original=host;}catch{host.Dispose();throw;}
        }finally{candidate?.Dispose();}
    }
    sealed partial class Destination02: IOriginals {
        readonly ILaunch02 launch;
        readonly Locks02 common;
        readonly Dictionary<string,FileStream> scripts=new(StringComparer.Ordinal);
        readonly int owner=Environment.CurrentManagedThreadId;
        readonly string allocation,commit,run;
        readonly byte[] original;
        Locks02? locks;
        Stage? stage;
        int index;
        bool disposed,failed;
        long limit;
        public string Workflow{get;} public string Job{get;} public string Release{get;}
        public string JournalDirectory{get;} public string Context{get;}
        public byte[] ImmutablePlan=>(byte[])original.Clone();
        public CancellationToken Loss{get;}
        public Plan B{get;} public Plan C{get;} public Plan D{get;}
        public InitialSessionState Session{get;private set;}=null!;
        public IReadOnlyDictionary<string,FileStream> Policies=>scripts;
        internal Destination02(ILaunch02 source){
            launch=source;Workflow=source.Workflow;Job=source.Job;Release=source.Release;
            Context=source.Context;JournalDirectory=source.JournalDirectory;
            allocation=source.Allocation;commit=source.Commit;run=source.RunId;
            original=(byte[])source.ImmutablePlan.Clone();Loss=source.Loss;
            B=source.B;C=source.C;D=source.D;
            common=new Locks02(Check);
        }
        void Check(){
            Need(!failed&&!disposed&&owner==Environment.CurrentManagedThreadId&&Loss.CanBeCanceled);
            Loss.ThrowIfCancellationRequested();
            if(index<3){
                var p=index==0?B:index==1?C:D;
                Need(Environment.TickCount64<p.Until&&(limit==0||Stopwatch.GetTimestamp()<limit));
            }
        }
        void Authenticate(){
            Check();launch.CheckOriginal();
            Need(launch.Allocation==allocation&&launch.Commit==commit&&launch.RunId==run&&
                 launch.Release==Release&&launch.B==B&&launch.C==C&&launch.D==D&&
                 launch.Loss==Loss&&CryptographicOperations.FixedTimeEquals(original,launch.ImmutablePlan)&&
                 Environment.GetEnvironmentVariable("GITHUB_RUN_ID")==run&&
                 Environment.GetEnvironmentVariable("GITHUB_SHA")==commit&&
                 Environment.GetEnvironmentVariable("MCP25_ALLOCATION")==allocation&&
                 Environment.GetEnvironmentVariable("MCP25_RELEASE")==Release);
            Check();
        }
        internal void Prepare(){
            Authenticate();
            Need(original.Length==32&&B.Allocation==allocation&&C.Allocation==allocation&&D.Allocation==allocation&&
                 common.DirectoryId(JournalDirectory)==launch.JournalId);
            foreach(var pair in launch.Scripts)scripts.Add(pair.Key,common.Hold(pair.Value));
            var names=new HashSet<string>(StringComparer.Ordinal);
            foreach(var pin in launch.Dependencies){common.Hold(pin);Need(names.Add(pin.Path));}
            // Preserve host policy. Never promote a constrained runspace.
            Need(OperatingSystem.IsWindows()&&SystemPolicy.GetSystemLockdownPolicy()
                 is SystemEnforcementMode.None or SystemEnforcementMode.Audit);
            var session=InitialSessionState.Create();
            session.ThrowOnRunspaceOpenError=true;
            session.LanguageMode=PSLanguageMode.FullLanguage;
            session.Variables.Add(new SessionStateVariableEntry("IsWindows",OperatingSystem.IsWindows(),
                string.Empty,ScopedItemOptions.ReadOnly|ScopedItemOptions.AllScope));
            void Registered(Type type)=>Need(names.Contains(type.Assembly.Location));
            Registered(typeof(PowerShell));
            var provider=launch.FileSystemProvider;Registered(provider);
            session.Providers.Add(new SessionStateProviderEntry("FileSystem",provider,string.Empty));
            foreach(var (name,type) in launch.Cmdlets){
                Registered(type);
                var cmd=type.GetCustomAttributes(typeof(CmdletAttribute),false).Cast<CmdletAttribute>().Single();
                Need(typeof(Cmdlet).IsAssignableFrom(type)&&cmd.VerbName+"-"+cmd.NounName==name);
                session.Commands.Add(new SessionStateCmdletEntry(name,type,string.Empty));
            }
            Session=session;
            RequireHeld();
        }
        public void RequireHeld(){
            Authenticate();common.Check();locks?.Check();profileLocks03?.Check();Check();
        }
        public Stage OpenB(IDictionary installed)=>Open(B,"B",null,null,null,installed).Stage;
        public (Stage Stage,Inputs Inputs) OpenNorth(Plan plan,string part,string previous,
                                                    byte[] b,byte[]? c,IDictionary installed){
            Need(part is "C" or "D"&&(part=="C")==(c==null)&&b.Length!=0&&
                Hex(SHA256.HashData(c??b))==previous);
            var pair=Open(plan,part,previous,b,c,installed);
            return(pair.Stage,pair.North??throw new InvalidDataException());
        }
        (Stage Stage,Inputs? North) Open(Plan plan,string part,string? head,
                                        byte[]? b,byte[]? c,IDictionary installed){
            RequireHeld();
            Need(stage==null&&locks==null&&index<3&&part==(index==0?"B":index==1?"C":"D")&&
                 plan==(index==0?B:index==1?C:D));
            long start=Stopwatch.GetTimestamp();
            limit=checked(start+(index==0?50L:210L)*Stopwatch.Frequency);
            var now=new Locks02(Check);locks=now;
            var m=launch.Resolve(plan,part,head,b?.ToArray(),c?.ToArray(),installed);
            Check();
            Need((index==0)==(m.North==null)&&now.DirectoryId(m.Directory)==m.DirectoryId&&
                 m.Observer.Path==m.Image.Absolute&&m.Observer.Hash==m.Image.Sha256);
            now.Hold(m.Observer);
            Inputs? resolved=null;
            Need((m.Reservation==null)==(m.North==null));
            if(m.North is Inputs x){
                var r=x.Receipt;
                Need(r.Stage==part&&r.Prior==head&&r.Release==plan.Release&&r.Fixture==plan.Fixture&&
                     r.Allocation==allocation&&r.Boot==plan.Boot&&r.RuntimePlan==plan.RuntimePlan&&
                     r.Until==plan.Until&&r.Qualification==Hex(SHA256.HashData(b!))&&
                     r.OwnerReceipt==(c==null?null:Hex(SHA256.HashData(c))));
                resolved=BindNorth03(x,m.Reservation!);
                var raw=System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(r);
                Need(Stage02.Parse(raw,part)==r);
                void WriteOriginal(string relative,byte[] bytes){
                    Check();Stage02.Remaining(r.ReadUntil);
                    string path=Path.Combine(m.Directory,relative);
                    string key=x.Paths.Keys.Cast<string>().Single(k=>(string)x.Paths[k]! == path);
                    Need((string)x.Expected[key]! == Hex(SHA256.HashData(bytes)));
                    now.DirectoryId(Path.GetDirectoryName(path)??throw new InvalidDataException());
                    var output=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,
                                              FileShare.None,4096,FileOptions.WriteThrough);
                    Microsoft.Win32.SafeHandles.SafeFileHandle? handle=null;
                    try{
                        handle=output.SafeFileHandle;
                        output.Write(bytes);output.Flush(true);output.Position=0;
                        var copy=new byte[bytes.Length];output.ReadExactly(copy);
                        Need(output.ReadByte()==-1&&CryptographicOperations.FixedTimeEquals(bytes,copy));
                    }finally{output.Dispose();Need(handle!=null&&handle.IsClosed);}
                    Check();Stage02.Remaining(r.ReadUntil);
                }
                WriteOriginal(@"stage\app\qualified.txt",b!);
                if(c!=null)WriteOriginal(@"stage\app\owner-pass.txt",c);
                WriteOriginal("stage02.input",raw);
            }
            var pins=m.Files.ToArray();
            var files=pins.Select(pin=>new Measured05.FilePin(now.Hold(pin),pin.Path,pin.Hash)).ToArray();
            var result=new Stage(plan,m.Image,m.Directory,pins,files,
                Array.ConvertAll(m.Roles,x=>x.ToArray()),start,limit);
            stage=result;RequireHeld();
            return(result,resolved);
        }
        public void Retire(Stage value){
            RequireHeld();Need(ReferenceEquals(stage,value));
            launch.CheckRetired(value.Plan);
            RequireHeld();
            var owned=locks??throw new InvalidDataException();
            locks=null;
            try{
                owned.Dispose();Check();
                if(index!=0){
                    EndNorth03(value.Plan);
                    launch.FinishNorth(value.Plan);
                }
                Authenticate();
            }
            catch{failed=true;throw;}
            stage=null;limit=0;index++;
        }
        public void Dispose(){
            if(!disposed){
                disposed=true;
                try{locks?.Dispose();}catch{failed=true;}
                try{profileLocks03?.Dispose();}catch{failed=true;}
                try{common.Dispose();}catch{failed=true;}
                try{launch.Dispose();}catch{failed=true;}
            }
            Need(!failed);
        }
    }
}
