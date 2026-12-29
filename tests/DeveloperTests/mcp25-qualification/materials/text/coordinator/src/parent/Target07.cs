#nullable enable
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Frame=ScopedFeed.Frame;
using T=ScopedFeed.Tag;
using static System.IO.Path;

internal sealed partial class Physical06 {
    [StructLayout(LayoutKind.Sequential)]
    struct Attributes07 { public uint Size; public nint Descriptor; public int Inherit; }
    [DllImport("kernel32",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateDirectoryW(string path,ref Attributes07 security);
    [DllImport("kernel32",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
    static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32")] static extern uint WaitForSingleObject(SafeProcessHandle p,uint ms);
    [DllImport("kernel32")] static extern uint GetProcessId(SafeProcessHandle p);
    [DllImport("kernel32")] static extern bool GetProcessTimes(SafeProcessHandle p,out long birth,out long end,out long kernel,out long user);
    JsonElement profile07;
    bool preparing07,prepared07,binding07;
    Held? north07,db07,identity07,registry07;
    string? target07,identityHash07,registryHash07;
    long ownerPid07,ownerBirth07,boundAt07;
    public string Target=>Bound07?target07!:throw new InvalidDataException("North target unavailable");
    internal bool Bound07{get;private set;}
    public string TargetFor07(object actor){
        Live();Need(Stage=="D"&&projected&&ReferenceEquals(actor,authority));
        return Target;
    }
    string Db07=>Combine(north07!.Name,"ABC");
    string Registry07=>Combine(privateNames["registry"],"registry.json");
    string Endpoint07=>Combine(Db07,"ABC.DLDB.uddl-endpoint.json");

    // Only the newly created disposable directories use this descriptor.
    // CreateDirectoryW refuses existing names. Never adopt, repair or remove.
    unsafe Held Empty07(string path,DirectorySecurity security){
        Live();Missing(path,true);
        byte[] descriptor=security.GetSecurityDescriptorBinaryForm();
        fixed(byte* p=descriptor){
            var a=new Attributes07{Size=(uint)sizeof(Attributes07),Descriptor=(nint)p,Inherit=0};
            Need(CreateDirectoryW(path,ref a));
        }
        var h=Open(path,true)!;
        var access=AccessControlSections.Owner|AccessControlSections.Access;
        var actual=new DirectoryInfo(path).GetAccessControl(access);
        static string[] Rules(DirectorySecurity d)=>d.GetAccessRules(true,true,typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().Select(r=>$"{r.IdentityReference.Value}/{r.AccessControlType}/{(int)r.FileSystemRights}/{(int)r.InheritanceFlags}/{(int)r.PropagationFlags}/{r.IsInherited}")
            .Order(StringComparer.Ordinal).ToArray();
        Need(ids.Add(h.Id[..24])&&actual.AreAccessRulesProtected&&
            actual.GetOwner(typeof(SecurityIdentifier))!.Equals(security.GetOwner(typeof(SecurityIdentifier)))&&
            Rules(actual).SequenceEqual(Rules(security))&&
            !Directory.EnumerateFileSystemEntries(path).Any()&&Sample(h)==h.Id);
        return h;
    }
    internal void Prepare07(){
        Live();Need(bound&&!preparing07&&!started&&privateNames.Count==4);
        preparing07=true;
        using var current=WindowsIdentity.GetCurrent();
        var sid=current.User??throw new InvalidDataException();
        Need(S(profile07,"service_principal")==sid.Value);
        var security=new DirectorySecurity();
        security.SetOwner(sid);security.SetAccessRuleProtection(true,false);
        foreach(var trustee in new[]{sid,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                                       new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)}.Distinct())
            security.AddAccessRule(new FileSystemAccessRule(trustee,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        foreach(var h in roots.Values)Sample(h);
        foreach(var name in privateNames.Values)Missing(name,true);
        Missing(StoppedPath,false);Missing(BindingPath,false);
        foreach(var (k,path) in privateNames){
            var h=Empty07(path,security);owned.Add(k,h);initial.Add(k,h.Id);
        }
        north07=Empty07(Combine(privateNames["north"],"North"),security);
        foreach(var k in new[]{"registry","service","checkpoints"})
            Need(!Directory.EnumerateFileSystemEntries(privateNames[k]).Any());
        Need(Directory.EnumerateFileSystemEntries(privateNames["north"]).Single()==north07.Name);
        Live();prepared07=true;
    }
    static string Part07(JsonElement row,string name,int bytes){
        var s=S(row,name);
        if(s.Length!=bytes*2||Convert.ToHexStringLower(Convert.FromHexString(s))!=s)
            throw new InvalidDataException();
        return s;
    }
    string Derive07(JsonElement m){
        var id=m.GetProperty("instance_guid").GetGuid();
        Need(m.EnumerateObject().Count()==6&&S(m,"format")=="UDDL-INSTANCE-IDENTITY"&&
            m.GetProperty("version").GetInt32()==2&&id!=Guid.Empty&&S(m,"instance_guid")==id.ToString("D")&&
            S(m,"key_file")=="signing-key.v1.json");
        var ledger=m.GetProperty("ledger_binding");
        var signer=Part07(m,"public_key_hex",32);
        var key=Part07(ledger,"ledger_id_hex",32);
        var genesis=Part07(ledger,"genesis_sha512",64);
        Need(ledger.EnumerateObject().Count()==2&&key==signer);
        using var bytes=new MemoryStream();
        using var w=new BinaryWriter(bytes,new UTF8Encoding(false,true),true);
        w.Write("UDDL-DATABASE-BINDING-v1"u8);
        w.Write(Db07+".DLDB");w.Write(Db07);w.Write(id.ToByteArray(bigEndian:true));
        w.Write(Convert.FromHexString(signer));w.Write(Convert.FromHexString(key));
        w.Write(Convert.FromHexString(genesis));w.Flush();
        return Convert.ToHexStringLower(SHA256.HashData(bytes.ToArray()));
    }
    // Same serial poll as creator custody. Missing readiness is the only wait.
    // The unchanged C and D owners publish the endpoint after durable genesis,
    // then publish and retain registry.json before calling client-provision.
    internal void Observe07(SafeProcessHandle owner){
        Live();Need(prepared07&&!binding07&&!started&&WaitForSingleObject(owner,0)==258);
        uint attr=GetFileAttributesW(Endpoint07);
        if(attr==uint.MaxValue){
            int e=Marshal.GetLastWin32Error();Need(e is 2 or 3);return;
        }
        binding07=true;
        Need((attr&0x410)==0);
        ownerPid07=GetProcessId(owner);
        Need(GetProcessTimes(owner,out ownerBirth07,out _,out _,out _));
        Need(ownerPid07>0&&ownerBirth07>0);
        foreach(var h in owned.Values)Sample(h);
        Sample(north07!);db07=Open(Db07,true)!;
        Need(ids.Add(db07.Id[..24]));
        identity07=Open(Combine(Db07,"instance.identity.json"),false,content:true)!;
        var raw=Read(identity07,4096);identityHash07=Hex(raw);
        string digest=Derive07(Json(raw));
        foreach(var h in roots.Values)Sample(h);
        if(!existing){Missing(shared["app"],true);Missing(shared["requests"],true);}
        privateNames.Add("spool",Combine(shared["requests"],digest));
        privateNames.Add("reservation",Combine(shared["app"],"client-setup-"+digest+".v1"));
        Missing(privateNames["spool"],true);Missing(privateNames["reservation"],false);
        Missing(Combine(shared["app"],".confirm-"+GetFileName(privateNames["reservation"])),false);
        // Latch once, before the last absence proof. Expose only on success.
        target07=digest;
        boundAt07=Stopwatch.GetTimestamp();
        Missing(Registry07,false);
        Live();Need(WaitForSingleObject(owner,0)==258);
        Bound07=true;
    }
    void Corroborate07(Frame[] rows,JsonElement record){
        Live();Need(Bound07&&owned.Count==6);
        static long Q(Frame row,int offset)=>BinaryPrimitives.ReadInt64LittleEndian(row.Data.Span[offset..]);
        var owner=rows.Single(x=>x.Kind==T.Started&&x.Role==2);
        var writer=rows.Single(x=>x.Kind==T.Started&&x.Role==3);
        Need(Q(owner,0)==ownerPid07&&Q(owner,16)==ownerBirth07&&
            Q(owner,32)<=boundAt07&&boundAt07<Q(writer,32));
        var identity=Read(identity07!,4096);var originalId=Json(identity);
        var ledger=originalId.GetProperty("ledger_binding");
        Need(Hex(identity)==identityHash07&&S(record,"identity")==identityHash07&&Derive07(originalId)==Target);
        registry07=Open(Registry07,false,content:true)!;
        var bytes=Read(registry07,65536);registryHash07=Hex(bytes);var r=Json(bytes);
        Need(S(record,"registry")==registryHash07&&S(r,"format")=="UDDL-SERVICE-REGISTRY"&&
            r.GetProperty("version").GetInt32()==4&&S(r,"registry_id")==S(profile07,"scope_id")&&
            S(r,"service_principal")==S(profile07,"service_principal")&&
            S(r.GetProperty("endpoint"),"pipe_name")==S(profile07,"pipe_name"));
        var item=r.GetProperty("databases").EnumerateArray().Single();var t=item.GetProperty("target");
        Need(S(item,"service_root")==Combine(privateNames["service"],"instance")&&
            S(item,"checkpoint_root")==Combine(privateNames["checkpoints"],"instance")&&
            S(t,"database_path")==Db07+".DLDB"&&S(t,"instance_root")==Db07&&
            S(t,"instance_id")==S(originalId,"instance_guid")&&S(t,"signer")==S(originalId,"public_key_hex")&&
            S(t,"ledger_id")==S(ledger,"ledger_id_hex")&&S(t,"genesis_hash")==S(ledger,"genesis_sha512")&&
            record.GetProperty("history").EnumerateArray().Count(x=>x.GetString()==S(t,"genesis_hash"))==1&&
            S(record.GetProperty("provision"),"target_digest")==Target);
        foreach(var (path,key) in new[]{(Endpoint07,"endpoint"),(privateNames["reservation"],"setup"),
                                         (Combine(privateNames["spool"],"binding"),"clientBinding")}){
            var h=Open(path,false,content:true)!;
            try{Need(Digest(h)==S(record,key));}finally{Close(h);Need(h.Closed);}
        }
        Live();
    }
    void RetainUntilCleanup07(){
        Sample(north07!);Sample(db07!);
        Need(Bound07&&Digest(identity07!)==identityHash07&&Digest(registry07!)==registryHash07&&
            privateNames["spool"]==Combine(shared["requests"],Target)&&
            privateNames["reservation"]==Combine(shared["app"],"client-setup-"+Target+".v1"));
        CaptureChildren02();
        foreach(var h in new[]{registry07!,identity07!,db07!,north07!}){Close(h);Need(h.Closed);}
    }
}
