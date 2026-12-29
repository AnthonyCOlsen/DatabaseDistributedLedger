#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Management.Automation.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

// Parent holds the named files and their ancestry through runspace disposal.
// PowerShell must authorize and read the actual files under their original names.
internal sealed class Policy01 : IDisposable {
    internal const string Fixture="15607F7EAB0161B57ECE71D20A471437473E48F51FF316BB43C1C392250086D4";
    internal const string Runtime="C38502B3B82F191BB66BADA5E6AC19CDF82A66BB62ACE3DF316AF8978C9971AB";
    internal const string North="12F5A4655E65E6BDFB3F62E22BF8EADAEC4B5A48EE31B62E5E6B380A6419476E";
    static readonly (string Name,string Pin)[] Files={
        ("installed/Policy.ps1",Runtime),
        ("D/policy.ps1","EFEB783E9C98CB96EEB6655B1DB4705E5EE11979354B55260D56C030E70B5376"),
        ("B/BufferedB.ps1","C3384C68D02C25E1E6B1F1E01F5FFE6ABBDB4617B797E1B7FA399E32AB816CDA"),
        ("B/Join05.ps1","749F424720AB57F7C68C6DA9921FC2B8DAAA764D511BEA89F146620BE79AAA02"),
        ("Verify03.ps1","33E575A4868E75122A0D1A27C57B4AB2530730D8D218909D7E68767DCB0DFD6E"),
        ("D/JoinOwner.ps1","4F8E9D31EA6A5F0009EF2C4A8737CCF95732EF32A02941624CA401C78B225FFF"),
        ("D/Timing.ps1","0A1E53D6EDA6C5DCDFD83AEBF10B187D756AFC29F6363C5C21D0202431497539"),
        ("D/JoinD03.ps1","DAECDFC7C09295DE572B737FD529BC555BCA834DFA305B5FF4C308AFFE21A03E"),
        ("Site05.ps1","AFA2222FD25DEF4AA2F03060FA61D82A57C6039A7C76D4FE3410302888CDACD5")
    };
    readonly int owner=Environment.CurrentManagedThreadId;
    readonly Runspace run;
    readonly CancellationToken stop;
    readonly Action checkLocks;
    bool busy,disposed,failed;
    internal Policy01(IReadOnlyDictionary<string,FileStream> held,InitialSessionState restricted,
                      Action verifyOriginals,CancellationToken loss){
        checkLocks=verifyOriginals;stop=loss;
        if(!loss.CanBeCanceled||held.Count!=Files.Length)throw new InvalidDataException();
        checkLocks();
        // No default wildcard script or application entries. Complete the
        // held-file checks before opening the runspace or admitting any script.
        var paths=new List<string>(Files.Length);
        foreach(var f in Files){
            stop.ThrowIfCancellationRequested();
            var stream=held.Single(k=>String.Equals(k.Key,f.Name,StringComparison.Ordinal)).Value;
            string path=stream.Name; // literal path, never a PowerShell wildcard or escape
            if(!Path.IsPathFullyQualified(path)||Path.GetFullPath(path)!=path||
                Path.GetExtension(path)!=".ps1"||WildcardPattern.ContainsWildcardCharacters(path)||
                path.Contains((char)96)||path.AsSpan(2).Contains(':')||
                !stream.CanRead||stream.CanWrite||
                SystemPolicy.GetFilePolicyEnforcement(stream.Name,stream) is not
                   (SystemScriptFileEnforcement.None or SystemScriptFileEnforcement.Allow
                    or SystemScriptFileEnforcement.AllowConstrainedAudit))throw new InvalidDataException();
            stream.Position=0;
            var bytes=new byte[checked((int)stream.Length)];
            stream.ReadExactly(bytes);
            if(stream.ReadByte()!=-1||Convert.ToHexString(SHA256.HashData(bytes))!=f.Pin)
                throw new InvalidDataException();
            _=new UTF8Encoding(false,true).GetCharCount(bytes);
            paths.Add(path);
        }
        stop.ThrowIfCancellationRequested();checkLocks();
        foreach(string path in paths)restricted.Commands.Add(new SessionStateScriptEntry(path));
        run=RunspaceFactory.CreateRunspace(restricted);
        try{
            run.ThreadOptions=PSThreadOptions.UseCurrentThread;
            run.Open();
            if(run.SessionStateProxy.LanguageMode!=PSLanguageMode.FullLanguage||
               run.SessionStateProxy.GetVariable("IsWindows") is not true||!OperatingSystem.IsWindows())
                throw new InvalidDataException();
            run.SessionStateProxy.SetVariable("ErrorActionPreference",ActionPreference.Stop);
            run.SessionStateProxy.SetVariable("PSModuleAutoLoadingPreference","None");
            foreach(string path in paths)Call(path,false,0);
        }catch{Dispose();throw;}
    }
    object? Call(string script,bool inline,int count,params object[] args){
        if(busy||disposed||failed||Environment.CurrentManagedThreadId!=owner)throw new InvalidOperationException();
        busy=true;
        try{
            stop.ThrowIfCancellationRequested();checkLocks();
            using var ps=PowerShell.Create();
            ps.Runspace=run;
            if(inline)ps.AddScript(script,useLocalScope:true); // fixed parent callbacks only
            else ps.AddCommand(script,useLocalScope:false); // held .ps1, no text fallback
            foreach(var arg in args)ps.AddArgument(arg);
            var result=ps.Invoke();
            if(ps.HadErrors||ps.Streams.Error.Count!=0||result.Count!=count||
               ps.InvocationStateInfo.State!=PSInvocationState.Completed)throw new InvalidDataException();
            stop.ThrowIfCancellationRequested();checkLocks();
            if(count==0)return null;
            var v=result[0];
            return v.BaseObject is PSCustomObject ? v : v.BaseObject;
        }catch{failed=true;throw;}finally{busy=false;}
    }
    T One<T>(string script,params object[] args) where T:class =>
        Call(script,true,1,args) as T??throw new InvalidDataException();
    internal IDictionary Registered()=>One<IDictionary>("Get-RPInstalled");
    internal object Buffered(Site02.Authority03 authority,object original,byte[] packet,byte[] timing)=>
        One<IDictionary>("param($a,$o,$p,$t) Read-Buffered03 $a $o $p $t",authority,original,packet,timing);
    internal void TakeB(IDictionary state,string facts){
        Call("param($s,$f) $t=Get-StageTicket $s.key $s.ctx B $s.releases[0] $s.previous $f; "+
             "Take-Stage $s B $s.releases[0] $f $t",true,0,state,facts);
    }
    internal object Site(IDictionary state,object actor,string head,IDictionary frozen,Physical06 physical)=>
        One<object>("param($s,$a,$h,$f,$p,$r) New-MeasuredSite06 $s $a $h $f $p $r",
                    state,actor,head,frozen,physical,(Action<object[]>)physical.RetireOwned01);
    internal byte[] C(object site,object link)=>
        One<byte[]>("param($s,$l) Submit-C05 $s $l",site,link);
    internal object D(object site,IDictionary state)=>
        One<object>("param($s,$st) New-D07Policy $s $st",site,state);
    internal byte[] Submit(object pair,BParent.D07 link)=>
        One<byte[]>("param($p,$l) return ,($p.Submit.Invoke($l))",pair,link);
    internal void Rejected(object pair,byte[] head)=>
        Call("param($p,$h) $p.Rejected.Invoke($h)",true,0,pair,head);
    public void Dispose(){
        if(disposed)return;
        disposed=true;
        try{
            run.Close();
            if(run.RunspaceStateInfo.State!=RunspaceState.Closed)throw new InvalidDataException();
        }finally{run.Dispose();}
    }
}
