#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

// In the existing independent parent only. No execution or journal reopen path.
internal sealed partial class Attempt04
{
    private bool exported04;
    private BParent.Plan? bPlan04;
    internal void BindB04(BParent.Plan b){
        lock(gate){
            if(poisoned||failed||writing||enteredB||index!=2||bPlan04!=null||
               b.Allocation!=admission||Environment.TickCount64>=b.Until)
                throw new InvalidDataException();
            bPlan04=b;
        }
    }
    // One frozen coordinator process. The caller supplies the actual approved
    // binder digest and its ephemeral local journal key as for Attempt04.
    internal static Attempt04 Open04(Terminal04 admission04,string root,ReadOnlySpan<byte> plan,ReadOnlySpan<byte> key)
        =>new Attempt04(root,Convert.FromHexString(admission04.Allocation),plan,key);
    internal string CloseEvidence04(byte[] returned, string expectedAllocation, BParent.Plan stageD)
    {
        lock(gate){
            long until=stageD.Until;
            if(!confirmed07||!consumed07||dPlan07!=stageD||cPlan07==null||bPlan04==null||
               bPlan04.Boot!=stageD.Boot||stageD.Allocation!=admission||
               bPlan04.Release==stageD.Release||bPlan04.Release==cPlan07.Release||exported04 || index!=Order.Length || failed || writing || awaitingB || !enteredB ||
               !poisoned || admission!=expectedAllocation || Environment.TickCount64>=until ||
               !CryptographicOperations.FixedTimeEquals(link,returned)) throw new InvalidDataException();
            exported04=true;
            try{
                // Inspect the original open file, before erasing the one-run key.
                file.Flush(true);
                long length=file.Length;
                if(length<=0 || length>4096 || length!=file.Position)throw new InvalidDataException();
                file.Position=0;
                byte[] raw=new byte[checked((int)length)];
                file.ReadExactly(raw);
                if(file.Length!=length || file.Position!=length)throw new InvalidDataException();
                string[] rows=Encoding.ASCII.GetString(raw).Split('\n');
                if(rows.Length!=Order.Length+1 || rows[^1]!="")throw new InvalidDataException();
                byte[] prior=new byte[32];
                var output=new StringBuilder();
                for(int i=0;i<Order.Length;i++){
                    var fields=rows[i].Split('|');
                    if(fields.Length!=6 || fields[0]!="HQ05" || fields[1]!=admission ||
                       fields[2]!=Order[i] || fields[3]!=Convert.ToHexString(prior) ||
                       Digest(Convert.FromHexString(fields[4]))!=fields[4] || fields[5].Length!=64)
                        throw new InvalidDataException();
                    var body=Encoding.ASCII.GetBytes(rows[i][..^65]);
                    var tag=HMACSHA256.HashData(key,body);
                    if(!CryptographicOperations.FixedTimeEquals(tag,Convert.FromHexString(fields[5])))
                        throw new InvalidDataException();
                    prior=SHA256.HashData(Encoding.ASCII.GetBytes(rows[i]+"\n"));
                    // Emit only stage names and opaque digests. No tags, secrets or role data.
                    output.Append('|').Append(Order[i]).Append('|').Append(fields[4]).Append('|').Append(Digest(prior));
                }
                if(!CryptographicOperations.FixedTimeEquals(prior,link))throw new InvalidDataException();
                return output.ToString();
            }finally{Dispose();}
        }
    }
}

internal sealed class Terminal04
{
    static string Env(string k)=>Environment.GetEnvironmentVariable(k)??throw new InvalidDataException();
    static void Need(bool ok){if(!ok)throw new InvalidDataException();}
    readonly string prefix;
    internal readonly string Allocation,Release;
    internal Terminal04(string reviewedPath,string jobKey,string frozenRelease){
        const string repo="AnthonyCOlsen/DatabaseDistributedLedger";
        const string branch="refs/heads/main";
        string run=Env("GITHUB_RUN_ID"),commit=Env("GITHUB_SHA");
        Allocation=Env("MCP25_ALLOCATION");Release=Env("MCP25_RELEASE");
        Need(Regex.IsMatch(run,@"\A[1-9][0-9]{0,18}\z")&&
             Regex.IsMatch(jobKey,@"\A[A-Za-z_][A-Za-z0-9_-]{0,79}\z")&&
             Regex.IsMatch(reviewedPath,@"\A\.github/workflows/[A-Za-z0-9_-]+\.yml\z")&&
             Regex.IsMatch(commit,@"\A[0-9a-f]{40}\z")&&
             Regex.IsMatch(Release,@"\A[a-f0-9]{32}\z")&&Release!=new string('0',32)&&Release==frozenRelease&&
             Regex.IsMatch(Allocation,@"\A[A-F0-9]{64}\z")&&Allocation!=new string('0',64));
        Need(Env("GITHUB_REPOSITORY")==repo&&Env("GITHUB_REF")==branch&&Env("GITHUB_JOB")==jobKey&&
             Env("GITHUB_WORKFLOW_REF")==repo+"/"+reviewedPath+"@"+branch&&Env("GITHUB_WORKFLOW_SHA")==commit&&
             Env("GITHUB_EVENT_NAME")=="workflow_dispatch"&&Env("GITHUB_RUN_NUMBER")=="1"&&
             Env("GITHUB_RUN_ATTEMPT")=="1"&&Env("GITHUB_ACTOR_ID")=="184775404"&&
             Env("GITHUB_ACTOR")=="AnthonyCOlsen"&&Env("GITHUB_TRIGGERING_ACTOR")=="AnthonyCOlsen"&&
             Env("RUNNER_ENVIRONMENT")=="github-hosted"&&Env("RUNNER_OS")=="Windows"&&Env("RUNNER_ARCH")=="X64");
        prefix=String.Join("|","MCP25_LOCAL04",Release,Allocation,run,jobKey,commit);
    }
    // Use directly in place of the last D07.Run invocation at the trusted entry.
    // The parent alone owns the call and the original return. No caller-supplied
    // head, journal recovery, late success, fabricated acknowledgment or replay.
    internal void RunDAndPublish(Attempt04 owner,BParent.Plan frozen,WinHost.Image image,
        string previous,string ctx,string cTicket,Site02.Authority03 original,Site02.CheckedD source,
        Func<BParent.D07,byte[]> submit,Action<byte[]> rejected,System.Threading.CancellationToken stop,Action beforeExport){
        try {
            stop.ThrowIfCancellationRequested();
            Need(frozen.Allocation==Allocation);
            var returned=BParent.D07.Run(owner,frozen,image,previous,ctx,cTicket,original,source,submit,rejected,stop);
            stop.ThrowIfCancellationRequested();
            string evidence=owner.CloseEvidence04(returned,Allocation,frozen);
            stop.ThrowIfCancellationRequested();
            beforeExport();
            stop.ThrowIfCancellationRequested();
            Need(Environment.TickCount64<frozen.Until&&System.Diagnostics.Stopwatch.GetTimestamp()<source.QpcLimit);
            Console.Out.WriteLine(prefix+evidence);
            Console.Out.Flush();
            stop.ThrowIfCancellationRequested();
            Need(Environment.TickCount64<frozen.Until&&System.Diagnostics.Stopwatch.GetTimestamp()<source.QpcLimit);
        }catch{
            owner.VetoProgression();
            throw;
        }
    }
}
