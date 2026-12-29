#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management.Automation.Runspaces;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Plan=BParent.Plan;
using Authority=Site02.Authority03;

// Parent process only. A reviewed site is compiled in, never obtained through
// reflection, runner-supplied evidence, arguments, child output or a retry.
internal static partial class Coordinator01 {
    internal sealed record Stage(Plan Plan,WinHost.Image Image,string Directory,
        Authority.Pin[] Pins,Measured05.FilePin[] Held,int[][] Roles,long Armed,long Limit);
    internal sealed record Inputs(Stage02 Receipt,IDictionary Measurements,IDictionary Expected,
        IDictionary Paths,IDictionary Approved81,IDictionary Paths81,Physical06.Owned02 Ownership);
    internal interface IOriginals : IDisposable {
        string Workflow{get;} string Job{get;} string Release{get;} string JournalDirectory{get;}
        string Context{get;} byte[] ImmutablePlan{get;} CancellationToken Loss{get;}
        Plan B{get;} Plan C{get;} Plan D{get;}
        InitialSessionState Session{get;}
        IReadOnlyDictionary<string,FileStream> Policies{get;}
        void RequireHeld();
        // Arm at original budgets. Resolve actual locked files and host observation.
        Stage OpenB(IDictionary installed);
        // Materialize immutable stage files from these journal records only.
        // Neither North target is an input. Do not open D before C confirmation.
        (Stage Stage,Inputs Inputs) OpenNorth(Plan plan,string stage,string previous,
                                            byte[] b,byte[]? c,IDictionary installed);
        // Must prove independent retirement before advancing. Dispose throws
        // on incomplete closure, including all common dependency locks.
        void Retire(Stage stage);
    }
    // Destination02 admits only a bound parent launch. No alternate entry.
    static partial void OpenReviewed(ref IOriginals? original);
    public static int Main(string[] args){
        try {
            Need(args.Length==0 && OperatingSystem.IsWindows() && Environment.Is64BitProcess);
            IOriginals? site=null;
            OpenReviewed(ref site);
            using var host=site??throw new InvalidOperationException();
            Run(host);
            return 0;
        } catch { return 1; }
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("coordinator HOLD");}
    static string Hex(byte[] v)=>Convert.ToHexString(v);
    static string H(string v)=>Hex(SHA256.HashData(Encoding.ASCII.GetBytes(v)));
    static void Fresh(IOriginals s,Plan p){
        s.Loss.ThrowIfCancellationRequested();s.RequireHeld();
        Need(Environment.TickCount64<p.Until && p.Until<p.Cleanup);
    }
    static void Window(IOriginals s,Stage a,Plan expected,string image,int seconds){
        Fresh(s,expected);
        long now=Stopwatch.GetTimestamp();
        Need(a.Plan==expected&&a.Image.Sha256==image&&a.Armed>0&&a.Armed<=now&&now<a.Limit&&
             a.Limit<=checked(a.Armed+seconds*Stopwatch.Frequency)&&
             a.Pins.Length==a.Image.PlannedLocks&&a.Held.Length==a.Pins.Length);
    }
    static Physical06 Physical(Inputs x,Stage a,string previous,string part,string owner,string supervisor){
        var v=x.Receipt;
        Need(v.Stage==part&&v.Owner==owner&&v.Prior==previous&&v.Fixture==Policy01.Fixture);
        var supervisorPath=Path.Combine(a.Directory,"supervisor","Supervisor.dll");
        Need(x.Paths.Keys.Cast<string>().Any(k=>(string)x.Paths[k]! == supervisorPath&&
              (string)x.Expected[k]! == supervisor));
        if(part=="D")Need((string)x.Measurements["typedOwner"]! == owner &&
            (string)x.Measurements["supervisor"]! == supervisor &&
            (string)x.Measurements["fixtureInventory"]! == Policy01.Fixture &&
            (string)x.Measurements["runtimePolicyV2"]! == Policy01.Runtime);
        var physical=new Physical06(part,a.Plan,previous,a.Directory,v.Root,v.Profile,Policy01.North,a.Limit,
                              x.Expected,x.Paths,x.Approved81,x.Paths81);
        try{physical.BindCustody02(x.Ownership);return physical;}
        catch{physical.Dispose();throw;}
    }
    static Hashtable Frozen(Stage02 v,IDictionary pins)=>new(StringComparer.Ordinal){
        ["stage"]=v.Stage,["release"]=v.Release,["allocation"]=v.Allocation,["runBoot"]=v.Boot,
        ["profile"]=v.Profile,["north"]=Policy01.North,["pins"]=pins};
    static void Run(IOriginals site){
        site.RequireHeld();
        var admission=new Terminal04(site.Workflow,site.Job,site.Release);
        var b=site.B;var c=site.C;var d=site.D;
        var ctx=site.Context;var loss=site.Loss;
        var plans=new[]{b,c,d};
        Need(loss.CanBeCanceled && plans.All(p=>p.Allocation==admission.Allocation&&
            p.Boot==b.Boot&&p.RuntimePlan==b.RuntimePlan&&p.Fixture==Policy01.Fixture)&&
            plans.Select(p=>p.Release).Append(admission.Release).Distinct(StringComparer.Ordinal).Count()==4);
        using var policy=new Policy01(site.Policies,site.Session,site.RequireHeld,loss);
        var key=RandomNumberGenerator.GetBytes(32);
        var tickets=RandomNumberGenerator.GetBytes(32);
        try{
            using var journal=Attempt04.Open04(admission,site.JournalDirectory,site.ImmutablePlan,key);
            try {
                Fresh(site,b);
                var bound=journal.Accept("BOUND",Convert.FromHexString(b.Boot),journal.Head,b.Until);
                var state=new Hashtable(StringComparer.Ordinal){
                    ["ctx"]=ctx,["key"]=tickets,["profile"]="D_BEHAVIORAL_V2",["boundD"]=null,
                    ["index"]=0,["busy"]=false,["allocation"]=b.Allocation,["runBoot"]=b.Boot,
                    ["releases"]=plans.Select(p=>p.Release).ToArray(),["previous"]=Hex(bound)};
                var installed=policy.Registered();
                var one=site.OpenB(installed);
                Window(site,one,b,"FE80D2C4475B493ACC7A83C04BE6573A757D91A2C720673EC99647F3733281FB",50);
                string immutable=H(FormattableString.Invariant($"B-PLAN-01|{b.Allocation}|{b.Frozen}|{b.Fixture}|{b.RuntimePlan}|{b.Release}|{b.Until}|{b.Cleanup}"));
                var authB=new Authority(false,journal,b,one.Image,Hex(bound),H($"B-GRANT-01|{immutable}|{b.Boot}|{Hex(bound)}"),
                    one.Directory,one.Pins,one.Roles,one.Armed,one.Limit,installed);
                var measured=new Measured05(authB.Source,b,one.Image,Hex(bound),one.Directory,one.Held,one.Roles,
                    one.Limit,(o,p,t)=>policy.Buffered(authB,o,p,t));
                byte[] returned=LocalB.Run(journal,b,bound,one.Image,new Collector02(journal,b,one.Image,bound,measured),loss);
                site.Retire(one);Fresh(site,b);
                Need(CryptographicOperations.FixedTimeEquals(returned,journal.Head));
                string bHead=Hex(returned);
                var bReceipt=journal.Receipts02(c,"C");
                Need(bReceipt.C==null&&Hex(SHA256.HashData(bReceipt.B))==bHead);
                // Ticket covers the original verifier's committed B evidence.
                var fields=Encoding.ASCII.GetString(bReceipt.B).TrimEnd('\n').Split('|');
                Need(fields.Length==6&&fields[0]=="HQ05"&&fields[1]==b.Allocation&&fields[2]=="B"&&fields[3]==Hex(bound));
                policy.TakeB(state,fields[4]);
                Fresh(site,c);
                installed=policy.Registered();
                var (two,x)=site.OpenNorth(c,"C",bHead,bReceipt.B,null,installed);
                Window(site,two,c,"21C532D387B6E328C69978F4986526FA22CE0B27442A1451BF645BC0D4C6F770",210);
                string cHead;
                using(var physical=Physical(x,two,bHead,"C","7F3F0C25BF013F56835600AAA91C77C17769A64F0E580B7331BA7B258E54AE9E",
                                                         "6F1A038D1464590D8D263D0E702A2812E5973D1ECFC10D7CA29B779C1028C83C")){
                    journal.Bind02(c,physical,x.Receipt,x.Measurements);
                    var owner=new Owner06(journal,c,two.Image,bHead,ctx,two.Directory,two.Pins,two.Held,two.Roles,
                                          two.Armed,two.Limit,installed,physical,loss);
                    var cut=policy.Site(state,owner,bHead,Frozen(x.Receipt,x.Measurements),physical);
                    cHead=BParent.C05.Run(journal,c,d,bHead,ctx,owner,link=>policy.C(cut,link),loss);
                    Need(physical.Reconciled06&&cHead==Hex(journal.Head));
                }
                site.Retire(two);Fresh(site,c);
                var confirmed=journal.Receipts02(d,"D");
                var record=confirmed.C??throw new InvalidDataException();
                Need(Hex(SHA256.HashData(record))==cHead&&CryptographicOperations.FixedTimeEquals(bReceipt.B,confirmed.B));
                string ticket=(string)state["previous"]!;
                Fresh(site,d);installed=policy.Registered();
                var (three,y)=site.OpenNorth(d,"D",cHead,confirmed.B,record,installed);
                Window(site,three,d,"C5C2909892C32340A26D3F9F88A7FFFCD8C87B7E2F8881C31535C1ED7C3557AD",210);
                using(var physical=Physical(y,three,cHead,"D","1A9A28BDB7F50F785FC5898D753C32C8CA981FCF546BF60E8A272A2357521EA4",
                                                             "E73ED5591EB41D402818DF368D7588FA3F08D5D47FAE421B7C139FB51C379BAB")){
                    journal.Bind02(d,physical,y.Receipt,y.Measurements);
                    var scope=BParent.D07.Grant(d,cHead,ctx,ticket);
                    var authority=new Authority(true,journal,d,three.Image,cHead,scope,three.Directory,
                                                three.Pins,three.Roles,three.Armed,three.Limit,installed);
                    authority.BindPhysical06(physical);
                    var decoder=new Site02.CheckedD(authority.Source,d,three.Image,cHead,scope,
                                                    three.Directory,three.Held,three.Roles,three.Limit,loss);
                    var cut=policy.Site(state,authority,cHead,Frozen(y.Receipt,y.Measurements),physical);
                    var pair=policy.D(cut,state);
                    admission.RunDAndPublish(journal,d,three.Image,cHead,ctx,ticket,authority,decoder,
                        link=>policy.Submit(pair,link),head=>policy.Rejected(pair,head),loss,()=>{
                            Need(physical.Reconciled06&&(int)state["index"]! ==3);
                            site.Retire(three);Fresh(site,d);
                            policy.Dispose();
                        });
                }
            }catch{journal.VetoProgression();throw;}
        } finally {
            CryptographicOperations.ZeroMemory(tickets);CryptographicOperations.ZeroMemory(key);
        }
    }
}
