#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;
using T=ScopedFeed.Tag;
using FilePin=Measured05.FilePin;

internal sealed partial class Site02 {
    // Instantiated by the independent parent from the *accepted* projection of
    // the original binder, never populated from the arriving observer packet.
    internal sealed partial class Authority03 {
        internal sealed record Pin(string Path,long Length,string Hash,string Id);
        readonly BParent.Plan plan;
        readonly WinHost.Image observerImage;
        readonly Attempt04 journal;
        readonly string previous,grant,dir;
        readonly Pin[] pins;
        readonly int[][] map;
        readonly long deadline,origin;
        readonly bool d;
        internal readonly bool c06;
        readonly int roles;
        internal readonly Site02 Source;
        bool armed,terminalSeen,finished;
        int callbacks;
        long last;
        readonly List<Frame[]> cuts=new();
        internal readonly List<Closed> FinalHandles=new();
        internal readonly List<(int Role,long Armed,long Sample,long Until)> Deadlines=new();
        static string Hex(byte[] value)=>Convert.ToHexString(value);
        static long Add(long start,long ms)=>checked(start+(long)((Int128)ms*Stopwatch.Frequency/1000));
        void Live(){Need(!finished&&Environment.TickCount64<plan.Until&&Stopwatch.GetTimestamp()<deadline);}
        internal Authority03(bool typedStage,Attempt04 attempt,BParent.Plan frozen,WinHost.Image image,
             string confirmedHead,string frozenScope,string directory,Pin[] files,int[][] roleMap,
             long armedAt,long qpcEnd,IDictionary registeredRuntime,bool ownerOnly06=false){
            c06=ownerOnly06;Need(!c06||typedStage);d=typedStage;roles=c06?4:d?5:6;plan=frozen;observerImage=image;journal=attempt;
            previous=confirmedHead;grant=frozenScope;dir=directory;
            pins=(Pin[])files.Clone();map=Array.ConvertAll(roleMap,m=>(int[])m.Clone());
            deadline=qpcEnd;origin=armedAt;
            Need(origin>0&&origin<=Stopwatch.GetTimestamp()&&deadline<=Add(origin,d?210000:50000)
                &&map.Length==roles&&files.Length>0&&files.Length<=512&&files.Length==image.PlannedLocks
                &&Digest02(grant)&&Digest02(previous)&&previous==Hex(journal.Head)
                &&Path.IsPathFullyQualified(dir)&&Path.GetFullPath(dir)==dir);
            FreezeRuntime(registeredRuntime);
            Source=d?new Site02{VerifyPrearm=Prearm,RoleUntil=Until,VerifyExposure=Exposure,JoinSources=Join}
                :new Site02(Resolve,JoinB){VerifyPrearm=Prearm,RoleUntil=Until,VerifyExposure=Exposure,JoinSources=Join};
            Source.forC06=c06;Source.authority03=this;Live();
        }
        [DllImport("kernel32",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,[Out]uint[] info);
        [DllImport("kernel32",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder value,uint capacity,uint flags);
        static string Identity(SafeFileHandle h,string path){
            uint[] a=new uint[13];var s=new StringBuilder(32768);
            uint n=GetFinalPathNameByHandleW(h,s,32768,0);
            Need(n>4&&n<32768&&s.ToString()==@"\\?\"+path&&GetFileInformationByHandle(h,a)&&
                 (a[0]&0x410)==0&&(a[11]|a[12])!=0);
            return FormattableString.Invariant($"{a[7]:X8}{a[11]:X8}{a[12]:X8}{a[2]:X8}{a[1]:X8}");
        }
        void CheckFile(FilePin file,Pin pin,bool full){
            var h=file.Lock.SafeFileHandle;
            Need(file.Path==pin.Path&&file.Lock.Name==pin.Path&&file.Lock.CanRead&&!file.Lock.CanWrite&&
                 !h.IsClosed&&!h.IsInvalid&&file.ObservedSha256==pin.Hash&&Digest02(pin.Hash)&&
                 pin.Length>0&&RandomAccess.GetLength(h)==pin.Length&&Identity(h,pin.Path)==pin.Id);
            if(!full)return;
            using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buf=new byte[65536];
            for(long offset=0;offset<pin.Length;){
                Live();
                int n=RandomAccess.Read(h,buf.AsSpan(0,(int)Math.Min(buf.Length,pin.Length-offset)),offset);
                Need(n>0);hash.AppendData(buf,0,n);offset=checked(offset+n);
            }
            Need(RandomAccess.GetLength(h)==pin.Length&&Hex(hash.GetHashAndReset())==pin.Hash);
        }
        void Prearm(BParent.Plan p,WinHost.Image image,string head,string scope,string directory,
            FilePin[] locked,int[][] assigned,long limit){
            Live();
            Need(!armed&&p==plan&&image==observerImage&&head==previous&&head==Hex(journal.Head)&&
                grant==scope&&directory==dir&&limit==deadline&&assigned.Length==roles&&locked.Length==pins.Length&&
                Source.forD==d&&plan.Cleanup>plan.Until&&Digest02(plan.Allocation)&&Digest02(plan.Boot)&&
                Digest02(plan.Frozen)&&Digest02(plan.RuntimePlan)&&Digest02(plan.Fixture));
            armed=true;
            int[] sizes=c06?new[]{1,4,4,6}:d?new[]{1,4,4,6,6}:new[]{1,4,1,5,5,5};
            var paths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ids=new HashSet<string>(StringComparer.Ordinal);
            for(int i=0;i<locked.Length;i++){
                CheckFile(locked[i],pins[i],true);
                Need(paths.Add(pins[i].Path)&&ids.Add(pins[i].Id));
            }
            for(int i=0;i<roles;i++)
                Need(map[i].Length==sizes[i]&&map[i].SequenceEqual(assigned[i])&&
                     map[i].Distinct().Count()==sizes[i]&&map[i].All(x=>(uint)x<(uint)pins.Length));
            Live();
        }
        long Until(int i,long sample){
            Live();Need(armed&&i==Deadlines.Count&&i<roles);
            var e=Source.endpoints[i]??throw new InvalidDataException();
            Need(e.Consumed&&e.Packet[6]==sample&&origin<=e.Armed&&e.Armed<=sample&&sample<=Stopwatch.GetTimestamp());
            // arm is before creator ACK and therefore before creation of the next child.
            // If the role publishes a tighter original cutoff, it always wins.
            long end=deadline;
            if(i>0)end=Math.Min(end,Deadlines[i==1?0:d&&i==4?2:1].Until);
            if(i==1)end=Math.Min(end,Add(e.Armed,d?195000:45000));
            if(!d&&i>=2)Need(e.Packet[7]>0);
            if(d&&i==4){
                // Query is armed before helper creation. Selection is an upper
                // bound only; require original test owner's deadline as well.
                Need(e.Packet[7]>0);
            }
            Need(e.Packet[7]>=0);
            if(!(d&&i==1)&&e.Packet[7]!=0){Need(e.Packet[7]<=Add(sample,15000));end=Math.Min(end,e.Packet[7]);}
            Need(end>Stopwatch.GetTimestamp());
            Deadlines.Add((i,e.Armed,sample,end));return end;
        }
        void Exposure(Origin actor,IReadOnlyList<Frame> rows,bool adverse,int seq,bool terminal){
            Need(armed&&!finished&&!terminalSeen&&seq==callbacks++&&actor.Scope==grant&&actor.Plan==plan&&
                actor.Image==observerImage&&Source.pid==actor.Pid&&Source.birth==actor.CreationFileTime&&
                Environment.TickCount64<(adverse?plan.Cleanup:plan.Until)&&rows.Count>0);
            if(!adverse)Live();
            int saved=cuts.Count==0?0:cuts[^1].Length;
            Need(rows.Count>saved);
            for(int n=0;n<saved;n++)Need(ReferenceEquals(rows[n],cuts[^1][n]));
            for(int n=saved;n<rows.Count;n++){
                var row=rows[n];Need(row.Position==n&&Digest02(row.Mac)&&row.Observed>=last);
                last=row.Observed;
            }
            cuts.Add(rows.ToArray());
            if(!terminal)return;
            terminalSeen=true;
            Need(Source.taken==Source.count&&Deadlines.Count==Source.count&&Source.issued==Source.count);
            for(int i=0;i<roles;i++){
                var e=Source.endpoints[i];
                if(i<Source.count){
                    var hold=Source.births[i]??throw new InvalidDataException();
                    Need(e!=null&&e.Consumed&&Source.compared[i]&&e.Packet[4]==GetProcessId(hold.Process)
                         &&hold.Created==Deadlines[i].Sample&&hold.Until==Deadlines[i].Until);
                    if(!adverse)Need(e!.Ack&&e.Ended&&e.Attempted&&e.Closed&&e.Error==0);
                }else Need(adverse&&(e==null||!e.Consumed));
            }
            if(!adverse){
                Need(Source.count==roles&&Source.comparedOffer==(d&&!c06)&&Source.originalRows!=null&&
                    rows.Count(x=>x.Kind==T.Captured)==roles&&rows.Count(x=>x.Kind==T.Retained)==roles&&
                    rows.Count(x=>x.Kind==T.Drain02)==1&&rows.Any(x=>x.Kind==T.Take)&&
                    rows.Any(x=>x.Kind==T.Released)&&rows.Any(x=>x.Kind==T.Pump)&&
                    rows.All(x=>x.Kind!=T.Adverse)&&resolution!=null);
            }
        }
        void Join(string? proposal,long end,IReadOnlyList<Closed> handles){
            Need(!finished);finished=true;
            FinalHandles.AddRange(handles);
            // Loss records all actual attempts, even failed or partial ones.
            // No confirmation follows, and no second close is attempted.
            if(proposal==null){Need(Source.lost&&end==plan.Cleanup);return;}
            Need((!d||Source.physical06?.Reconciled06==true)&&end==plan.Until&&proposal==Hex(journal.Head)&&terminalSeen&&Source.normal&&Source.sealedCut&&
                 Source.validated!=null&&Source.evidence.ContainsKey(Source.validated!)&&(!d||sent)&&
                 Source.evidence.Count>=7&&Source.count==roles&&handles.Count==(c06?8:roles+6)&&
                 handles.All(c=>c.Role>=0&&c.Role<roles&&c.Success&&c.Error==0&&c.Handle!=0&&c.Handle!=-1));
            for(int i=0;i<roles;i++){
                var e=Source.endpoints[i]??throw new InvalidDataException();
                Need(e.Connected&&e.Consumed&&e.Ack&&e.Ended&&e.Attempted&&e.Closed&&e.Error==0&&
                    Source.attempted[i]&&Source.births[i]!.Process.IsClosed&&
                    handles.Count(c=>c.Role==i&&!c.Comparison&&c.Handle==Source.handles[i])==1&&
                    handles.Count(c=>c.Role==i&&c.Comparison)==(d&&i==4?2:1));
            }
            for(int i=0;i<pins.Length;i++)CheckFile(Source.lockedPins![i],pins[i],false);
            Need(Environment.TickCount64<end&&Stopwatch.GetTimestamp()<deadline);
        }
    }
}
