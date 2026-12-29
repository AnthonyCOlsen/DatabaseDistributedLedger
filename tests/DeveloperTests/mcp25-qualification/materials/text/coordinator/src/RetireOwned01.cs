#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using static System.IO.Path;

// Coordinator only. The sole caller is the existing New-MeasuredSite06 audit
// after the original cut and ReleaseForCleanup06. No path-based delete or retry.
internal sealed partial class Physical06 {
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    static extern bool SetFileInformationByHandle(nint file,int infoClass,ref byte disposition,uint size);
    // Kept only in the original coordinator. The disposable custodian must
    // have covered these fresh namespaces from creation through verified drain.
    internal readonly record struct Child02(string Path,string Id,bool Directory);
    internal delegate void Owned02(string stage,string release,
        string target,string head,string drain,IReadOnlyList<Child02> originals,IReadOnlyList<Child02>? descendants);
    Owned02? custody02;
    internal void BindCustody02(Owned02 receipt){
        Live();Need(!started&&!released&&custody02==null&&receipt!=null);
        custody02=receipt;
    }
    readonly Dictionary<string,Child02> children02=new(StringComparer.Ordinal);
    bool captured02;
    void Exclusive02(bool complete=true){
        Live();Need(prepared07&&Bound07&&measured&&owned.Count==6&&roots.Count==8&&
                    original!=null&&Read(stopped!,65536).AsSpan().SequenceEqual(original));
        var six=owned.Values.Select(h=>new Child02(h.Name,h.Id,h.Dir)).ToArray();
        var witness=custody02??throw new InvalidDataException("missing owner cut");
        witness(Stage,Release,Target,Head,Drain,Array.AsReadOnly(six),
                complete?Array.AsReadOnly(children02.Values.ToArray()):null);
        Shared01();
    }
    // Called only by RetainUntilCleanup07 while all originals are still held.
    // Snapshot membership is useful only with continuous exclusive custody
    // since the original empty/absent checks, including the client namespace.
    void CaptureChildren02(){
        Live();Need(!captured02);Exclusive02(false);
        var acquired=new List<Held>();
        var parents=new Queue<Held>(owned.Values);
        try {
            while(parents.TryDequeue(out var parent)){
                Live();Need(Sample(parent)==parent.Id);
                if(!parent.Dir)continue;
                foreach(string path in Directory.EnumerateFileSystemEntries(parent.Name)){
                    Live();Need(GetDirectoryName(path)==parent.Name);
                    var attr=File.GetAttributes(path);
                    Need((attr&FileAttributes.ReparsePoint)==0);
                    var child=Open(path,(attr&FileAttributes.Directory)!=0)!;
                    acquired.Add(child);
                    Need(children02.TryAdd(path,new Child02(path,child.Id,child.Dir)));
                    parents.Enqueue(child);
                }
            }
            Exclusive02();
        }finally{
            for(int i=acquired.Count-1;i>=0;i--)Close(acquired[i]);
        }
        Live();captured02=true;
    }
    bool spentRetire01;
    void Shared01(){
        Live();
        Need(roots.Count==8 && roots.All(pair=>Sample(pair.Value)==(string)pre[pair.Key]!));
    }
    internal void RetireOwned01(object[] entries){
        Live();
        Need(!spentRetire01 && !retiring && !checkedGone && released && measured && projected &&
             Bound07 && owned.Count==6 && entries.Length==6 && again.Count==6 && original!=null &&
             Read(stopped!,65536).AsSpan().SequenceEqual(original));
        spentRetire01=true;
        var acquired=new List<Held>();
        var names=new HashSet<string>(StringComparer.Ordinal);
        var seen=new HashSet<string>(StringComparer.Ordinal);
        var expected01=new Dictionary<string,string>(StringComparer.Ordinal){
            ["registry"]=Combine(shared["registryParent"],Release),
            ["north"]=Combine(shared["databaseParent"],Release),
            ["service"]=Combine(shared["serviceParent"],Release),
            ["checkpoints"]=Combine(shared["checkpointsParent"],Release),
            ["spool"]=Combine(shared["requests"],Target),
            ["reservation"]=Combine(shared["app"],"client-setup-"+Target+".v1")};
        // No adoption of a discovered path. A missing parent custody cut,
        // a stale descendant or a foreign name prevents every disposition.
        Need(captured02);
        var children=new Dictionary<string,Child02>(children02,StringComparer.Ordinal);
        void Acquire01(string path,bool folder,string required){
            Live();PathCheck(path);
            // DELETE + READ_ATTRIBUTES, no write/delete sharing. Pin every parent
            // before opening a child and keep it through final child closure.
            var h=CreateFileW(path,0x10080,1,0,3,0x02200000,0);
            Need(h!=0&&h!=-1);
            var item=new Held(path,h,folder);
            handles.Add(item);acquired.Add(item);
            item.Id=Identify(item);
            Need(seen.Add(item.Id[..24])&&item.Id==required);
        }
        try {
            Shared01();
            foreach(object value in entries){
                Live();
                var row=(IDictionary)value;
                var name=(string)row["name"]!;
                Need(names.Add(name)&&expected01.ContainsKey(name)&&row.Count==4);
                var h=owned[name];
                Need(h.Tried&&h.Closed&&h.Error==0&&h.Name==expected01[name]&&
                     h.Name==privateNames[name]&&h.Dir==(name!="reservation")&&
                     h.Id==(string)initial[name]!&&h.Id==(string)again[name]!&&
                     h.Name==(string)row["path"]!&&h.Id==(string)row["id"]!&&h.Dir==(bool)row["directory"]!);
                Acquire01(h.Name,h.Dir,h.Id);
            }
            Exclusive02();
            // Physical06.ids also contains the original North and ABC identities.
            // Match those explicitly, including creation time, before any disposition.
            for(int i=0;i<acquired.Count;i++){
                Live();var h=acquired[i];if(!h.Dir)continue;
                Need(Identify(h)==h.Id);
                foreach(string child in Directory.EnumerateFileSystemEntries(h.Name)){
                    Live();Need(GetDirectoryName(child)==h.Name);
                    var attrs=File.GetAttributes(child);
                    Need((attrs&FileAttributes.ReparsePoint)==0);
                    string? id=child==north07!.Name?north07.Id:child==db07!.Name?db07.Id:
                               child==identity07!.Name?identity07.Id:child==registry07!.Name?registry07.Id:null;
                    bool dir=(attrs&FileAttributes.Directory)!=0;
                    Need(children.Remove(child,out var proof)&&proof.Directory==dir&&proof.Id.Length==40&&
                         (id==null?!ids.Contains(proof.Id[..24]):proof.Id==id));
                    Acquire01(child,dir,proof.Id);
                }
            }
            Need(children.Count==0&&seen.Contains(north07!.Id[..24])&&seen.Contains(db07!.Id[..24])&&
                 seen.Contains(identity07!.Id[..24])&&seen.Contains(registry07!.Id[..24]));
            Shared01();
            // Recheck the complete set before even the first disposition.
            var paths=acquired.ToDictionary(h=>h.Name,StringComparer.Ordinal);
            foreach(var h in acquired){
                Live();Need(Identify(h)==h.Id);
                if(h.Dir)foreach(string path in Directory.EnumerateFileSystemEntries(h.Name)){
                    Live();Need(GetDirectoryName(path)==h.Name&&paths.ContainsKey(path));
                }
            }
            Exclusive02();
            for(int i=acquired.Count-1;i>=0;i--){
                Live();var h=acquired[i];
                if(h.Dir)Need(!Directory.EnumerateFileSystemEntries(h.Name).Any());
                Live();Need(Identify(h)==h.Id);
                byte remove=1; // FILE_DISPOSITION_INFO.DeleteFile is BOOLEAN
                if(!SetFileInformationByHandle(h.Handle,4,ref remove,1))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                Close(h);Need(h.Closed&&h.Error==0);
                Missing(h.Name,h.Dir);
            }
            Shared01();
        }catch{fault=true;throw;}
        finally {
            for(int i=acquired.Count-1;i>=0;i--)if(!acquired[i].Tried)Close(acquired[i]);
        }
        // Existing host callback now runs ConfirmGone06 under the same deadline.
        Live();
    }
}
