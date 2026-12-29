#nullable enable
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

// Parent-only. The independent coordinator must first confirm the actual return.
// Capture the checked bytes from WriteRecord, without exporting the HMAC key.
internal sealed partial class Attempt04 {
    byte[]? recordB02,recordC02;
    BParent.Plan? prepared02;
    byte[]? wait02;
    long readCut03;
    bool cIssued02,dIssued02;
    internal (byte[] B,byte[]? C) Receipts02(BParent.Plan plan,string stage){
        lock(gate)try{
            Fresh07(plan.Until);
            Check07(bPlan04!=null&&bPlan04.Allocation==plan.Allocation&&bPlan04.Boot==plan.Boot&&
                    bPlan04.Fixture==plan.Fixture&&plan.Release!=bPlan04.Release&&enteredB&&recordB02!=null);
            if(stage=="C")Check07(index==3&&!cIssued02&&recordC02==null&&
                SHA256.HashData(recordB02!).AsSpan().SequenceEqual(link));
            else Check07(stage=="D"&&index==4&&confirmed07&&!consumed07&&!dIssued02&&
                plan==dPlan07&&recordC02!=null&&cHead07==Digest(link)&&
                SHA256.HashData(recordC02!).AsSpan().SequenceEqual(link));
            return ((byte[])recordB02!.Clone(),stage=="D"?(byte[])recordC02!.Clone():null);
        }catch{poisoned=true;throw;}
    }
    // Called after genuine B or C return, on original parent only. Physical06
    // locks the create-new reviewed envelope and the real evidence before arm.
    internal void Bind02(BParent.Plan plan,Physical06 site,Stage02 expected,System.Collections.IDictionary frozenPins){
        lock(gate)try{
            var r=Receipts02(plan,site.Stage);
            Check07(wait02==null&&prepared02==null&&expected.Prior==Digest(link));
            wait02=site.Match02(plan,expected,r.B,r.C,frozenPins);
            Stage02.Remaining(expected.ReadUntil);
            readCut03=expected.ReadUntil;
            prepared02=plan;
            Fresh07(plan.Until);
        }catch{poisoned=true;throw;}
    }
    internal byte[] Take02(BParent.Plan plan,string stage,string previous){
        lock(gate)try{
            Fresh07(plan.Until);
            Check07(plan==prepared02&&wait02!=null&&previous==Digest(link));
            if(stage=="C"){Check07(index==3&&!cIssued02);cIssued02=true;}
            else {Check07(stage=="D"&&index==4&&confirmed07&&consumed07&&
                           cIssued02&&!dIssued02&&plan==dPlan07&&previous==cHead07);dIssued02=true;}
            Stage02.Remaining(readCut03);
            var result=wait02!;wait02=null;prepared02=null;return result;
        }catch{poisoned=true;throw;}
    }
}
internal sealed partial class Physical06 {
    private string[]? projection03;
    private static readonly string[] DFields03={
        "typedSource","northSource","supervisorSource","typedOwner","supervisor","helper",
        "runtimePolicyV2","runtimeObservation","fixtureInventory","package"};
    // expected is supplied from independently frozen stage approval and the
    // installed runtime measurement. It must never be parsed from the input under test.
    internal byte[] Match02(BParent.Plan p,Stage02 expectedStage,byte[] b,byte[]? c,System.Collections.IDictionary frozenPins){
        Live();
        Need(!started&&p==plan&&expectedStage.Stage==Stage&&expectedStage.Release==Release&&
             expectedStage.Profile==Profile&&expectedStage.Root==root&&expectedStage.Prior==Head&&
             p.Boot==expectedStage.Boot&&p.Fixture==expectedStage.Fixture&&p.RuntimePlan==expectedStage.RuntimePlan&&
             p.Until==expectedStage.Until&&p.Allocation==expectedStage.Allocation);
        Need(projection03==null&&frozenPins.Count>0);
        var labels=frozenPins.Keys.Cast<string>().ToArray();
        if(Stage=="D")Need(labels.SequenceEqual(DFields03,StringComparer.Ordinal));
        var report=new System.Collections.Generic.HashSet<string>(labels,StringComparer.Ordinal);
        Need(report.Count==labels.Length);
        foreach(var label in labels)Need(expected.TryGetValue(label,out var pin)&&
            frozenPins[label] is string approved&&approved==pin);
        var custody=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
        Held Pin(string relative,string hash){
            var pair=inputs.Single(f=>f.Value.Name==Path.Combine(dir,relative));
            var file=pair.Value;
            Need(Sample(file)==file.Id&&Digest(file)==hash&&expected[pair.Key]==hash);
            if(!report.Contains(pair.Key))Need(custody.Add(pair.Key));
            return file;
        }
        var raw=JsonSerializer.SerializeToUtf8Bytes(expectedStage);
        var held=Pin("stage02.input",Hex(raw));
        Need(Stage02.Parse(Read(held,8192),Stage)==expectedStage&&Hex(b)==expectedStage.Qualification);
        Pin(@"stage\app\qualified.txt",Hex(b));
        if(Stage=="D"){
            Need(c!=null&&Hex(c)==expectedStage.OwnerReceipt);
            Pin(@"stage\app\owner-pass.txt",Hex(c!));
        } else Need(c==null);
        Pin(Stage=="D"?"typed-only.approved":"owner-only.approved",expectedStage.Approval);
        Pin("runtime.txt",expectedStage.RuntimeInventory);
        var app=Pin(@"stage\app\UserDimensions.Ledger.Tests.dll",expectedStage.Owner);
        if(Stage=="D"){
            Need(ReferenceEquals(app,inputs["typedOwner"]));
            var sup=Pin(@"supervisor\Supervisor.dll",expected["supervisor"]);
            Need(ReferenceEquals(sup,inputs["supervisor"]));
        }
        Need(inputs.Count==report.Count+custody.Count&&
             inputs.Keys.All(k=>report.Contains(k)||custody.Contains(k)));
        Live();projection03=labels;return SHA256.HashData(raw);
    }
}
