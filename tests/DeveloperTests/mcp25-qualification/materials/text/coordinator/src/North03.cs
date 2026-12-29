#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Pin=Site02.Authority03.Pin;
using Plan=BParent.Plan;
using static System.IO.Path;

internal static partial class Coordinator01 {
    sealed partial class Destination02 {
        // Consumer of the trusted foreground reservation only. Its publisher
        // retains the normal-host exclusion and original profile through C/D.
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern bool WaitNamedPipeW(string name,uint timeout);
        Locks02? profileLocks03;
        Pin? originalProfile03;
        string? root03,pipe03,targetC03;
        bool witnessed03;

        void Vacant03(){
            foreach(string name in new[]{"uddl-ledger-service-v1",pipe03??throw new InvalidDataException()}){
                Check();
                bool ready=WaitNamedPipeW(@"\\.\pipe\"+name,1);
                int error=Marshal.GetLastPInvokeError();
                Need(!ready&&error==2);
            }
        }
        Inputs BindNorth03(Inputs x,Pin profile){
            Authenticate();
            var r=x.Receipt;
            string path=Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData,
                Environment.SpecialFolderOption.DoNotVerify),"UDDL","disposable-host.json");
            Need(profile.Path==path&&profile.Hash==r.Profile&&profile.Length is >0 and <=4096);
            if(index==1){
                Need(profileLocks03==null&&originalProfile03==null);
                profileLocks03=new Locks02(Check);
                originalProfile03=profile;
                root03=r.Root;
            }
            var custody=profileLocks03??throw new InvalidDataException();
            Need(profile==originalProfile03&&r.Root==root03);
            var stream=custody.Hold(profile);
            var bytes=new byte[checked((int)profile.Length)];
            stream.Position=0;stream.ReadExactly(bytes);
            Need(stream.ReadByte()==-1&&Hex(SHA256.HashData(bytes))==r.Profile);
            using var doc=JsonDocument.Parse(bytes);
            var p=doc.RootElement;
            Need(p.EnumerateObject().Count()==5&&p.GetProperty("version").GetInt32()==1&&
                 p.GetProperty("root").GetString()==r.Root&&p.GetProperty("scope_id").GetGuid()!=Guid.Empty);
            using var current=WindowsIdentity.GetCurrent();
            Need(current.User is SecurityIdentifier who&&who.IsAccountSid()&&
                 p.GetProperty("service_principal").GetString()==who.Value);
            string pipe=p.GetProperty("pipe_name").GetString()??throw new InvalidDataException();
            Need(Regex.IsMatch(pipe,@"\A[a-z0-9][a-z0-9_-]{0,95}\z")&&pipe!="uddl-ledger-service-v1");
            if(index==1)pipe03=pipe;
            Need(pipe==pipe03);
            var drive=new DriveInfo(GetPathRoot(r.Root)??throw new InvalidDataException());
            Need(drive.DriveType==DriveType.Fixed&&drive.DriveFormat=="NTFS");
            custody.DirectoryId(r.Root);
            foreach(var area in new[]{"registry","database","service","checkpoints"})
                custody.DirectoryId(Combine(r.Root,area));
            Vacant03();
            witnessed03=false;
            string? targetSeen=null,drainSeen=null;
            var observed=new Dictionary<string,string>(StringComparer.Ordinal);
            void Witness(string stage,string release,string target,string head,string drain,
                         IReadOnlyList<Physical06.Child02> rows,IReadOnlyList<Physical06.Child02>? descendants){
                RequireHeld();
                Need(ReferenceEquals(custody,profileLocks03)&&this.stage?.Plan==(index==1?C:D)&&
                     stage==r.Stage&&release==r.Release&&head==r.Prior&&rows.Count==6&&
                     Regex.IsMatch(target,@"\A[a-f0-9]{64}\z")&&Regex.IsMatch(drain,@"\A[A-F0-9]{64}\z"));
                // Only after Owner07 established the post-genesis identity.
                if(targetSeen==null){
                    if(index==1)targetC03=target;
                    else Need(targetC03!=null&&targetC03!=target);
                    targetSeen=target;drainSeen=drain;
                }
                Need(target==targetSeen&&drain==drainSeen);
                string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string app=Combine(local,"UDDL"),requests=Combine(app,"ClientRequests");
                custody.DirectoryId(requests);
                var exact=new Dictionary<string,bool>(StringComparer.Ordinal){
                    [Combine(r.Root,"registry",release)]=true,[Combine(r.Root,"database",release)]=true,
                    [Combine(r.Root,"service",release)]=true,[Combine(r.Root,"checkpoints",release)]=true,
                    [Combine(requests,target)]=true,[Combine(app,"client-setup-"+target+".v1")]=false};
                foreach(var row in rows){
                    Need(exact.Remove(row.Path,out var directory)&&directory==row.Directory);
                    if(!witnessed03)observed.Add(row.Path,row.Id);
                    Need(observed[row.Path]==row.Id);
                }
                Need(exact.Count==0);
                if(descendants!=null){
                    // Join every physical child to an original directory, including
                    // intermediate parents. No string-prefix or wildcard adoption.
                    var objects=rows.Concat(descendants).ToDictionary(v=>v.Path,StringComparer.Ordinal);
                    var ids=new HashSet<string>(StringComparer.Ordinal);
                    foreach(var item in objects.Values){
                        Check();Need(item.Id.Length==40&&ids.Add(item.Id[..24]));
                        if(observed.ContainsKey(item.Path))continue;
                        string parent=GetDirectoryName(item.Path)??throw new InvalidDataException();
                        Need(objects.TryGetValue(parent,out var dir)&&dir.Directory);
                    }
                }
                // This check cannot be inferred from names or ACLs. The
                // original custodian must still own the exclusive lifetime.
                x.Ownership(stage,release,target,head,drain,rows,descendants);
                custody.Check();Authenticate();witnessed03=true;
            }
            return x with {Ownership=Witness};
        }
        void EndNorth03(Plan plan){
            Need(witnessed03&&plan==(index==1?C:D));
            var held=profileLocks03??throw new InvalidDataException();
            held.Check();Vacant03();Check();
            if(index==2){
                // Only the original publisher can remove the original file
                // after reacquiring the disposable exclusion even on success.
                profileLocks03=null;held.Dispose();Check();
            }
        }
    }
}
