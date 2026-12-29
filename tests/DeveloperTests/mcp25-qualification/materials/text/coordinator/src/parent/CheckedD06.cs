#nullable enable
using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Diagnostics;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using T=ScopedFeed.Tag;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;
using static BParent;

internal sealed partial class Site02 {
    bool forD,comparedOffer;
    // Only the coordinator's serialized D path uses this adapter. RecordCreation,
    // CloseOriginals, reconciliation, retirement cuts and loss stay at Site02.
    internal sealed class CheckedD : CollectorB.ICheckedD06 {
        readonly Site02 site;
        readonly string previous,grant;
        readonly Measured05.FilePin[][] pins;
        readonly CancellationToken stop;
        readonly long cutoff;
        readonly byte[][][] locked;
        internal const int Offset=33579008+1024*1024-128;
        nint cell;
        bool creatorIssued;
        int takes,closes;
        bool attached,consumed,answered;
        Drain? drain;
        Frame[]? prefix;
        string? receipt;
        internal sealed record Drain(Origin Actor,string Stream,byte[] Raw,byte[] Err,long Last,long Out,long Error);
        [DllImport("kernel32",EntryPoint="GetFileInformationByHandleEx")]
        static extern bool FileId(SafeFileHandle h,int kind,[Out]byte[] result,uint bytes);
        static byte[] Id(Measured05.FilePin pin){
            var id=new byte[24];
            Need(pin.Lock.CanRead&&!pin.Lock.CanWrite&&pin.Lock.Name==pin.Path&&
                FileId(pin.Lock.SafeFileHandle,18,id,24)&&BitConverter.ToUInt64(id)!=0&&
                id.AsSpan(8).IndexOfAnyExcept((byte)0)>=0);
            return id;
        }
        internal CheckedD(Site02 s,Plan p,WinHost.Image image,string head,string scope,string dir,
                         Measured05.FilePin[] files,int[][] roles,long until,CancellationToken loss){
            Need(!s.forD&&s.bound==null&&s.count==0&&!s.lost&&files.Length==image.PlannedLocks&&
                 files.Length is >0 and <=512&&roles.Select(x=>x.Length).SequenceEqual(s.forC06?new[]{1,4,4,6}:new[]{1,4,4,6,6}));
            site=s;s.forD=true;s.typed=this;previous=head;grant=scope;stop=loss;cutoff=until;
            var held=(Measured05.FilePin[])files.Clone();
            var map=Array.ConvertAll(roles,x=>(int[])x.Clone());
            pins=Array.ConvertAll(map,row=>Array.ConvertAll(row,k=>held[k]));
            // Authenticate must check exact signed plan, paths, frozen role map, hashes,
            // QPC cutoff and held file objects. Shared authority, no acceptance bit.
            Need(loss.CanBeCanceled&&!loss.IsCancellationRequested);
            s.RequireBound(p,image,head,scope,dir,held,map,until);
            locked=Array.ConvertAll(pins,row=>Array.ConvertAll(row,Id));
            foreach(var row in locked)Need(row.Select(id=>Convert.ToHexString(id)).Distinct().Count()==row.Length);
            Live();
        }
        internal Site02 Source=>site;
        public long QpcLimit=>cutoff;
        void Live(){
            Need(!stop.IsCancellationRequested&&!site.lost&&site.bound!=null&&
                 Environment.TickCount64<site.bound!.Until&&Stopwatch.GetTimestamp()<cutoff);
        }
        internal unsafe void Map(nint page){
            Live();Need(!attached&&cell==0&&page!=0&&ScopedFeed.Bytes>=Offset+128&&IntPtr.Size==8&&BitConverter.IsLittleEndian);
            cell=page+Offset;Need(new ReadOnlySpan<byte>((void*)cell,128).IndexOfAnyExcept((byte)0)<0);
        }
        // The same serialized coordinator must detach before unmapping on
        // every path. An event arriving after loss cannot use an old view.
        internal void BeforeUnmap(){cell=0;}
        public void VerifyFrozen(Plan p,WinHost.Image image,string scope,string prior,SafeProcessHandle actor){
            Live();Need(cell!=0&&!attached&&p==site.bound&&image==site.expected&&scope==grant&&
                        scope==site.scope&&prior==previous&&cutoff==site.limit);
            site.BindObserver(actor);attached=true;
        }
        // Prearmed creator path only. Remote sourceValue is the still-held
        // creator handle in North. Keep that lease through the live comparison.
        internal unsafe void RecordHelper(uint north,nint sourceValue,uint child,long born,long created,long until){
            Live();Need(attached&&!creatorIssued&&takes==4&&closes==4&&cell!=0&&sourceValue>0&&
                (ulong)sourceValue<=uint.MaxValue&&created>0&&created<until&&until<=cutoff);
            creatorIssued=true;
            site.RecordCreation(4,north,sourceValue,child,born,created,until);
            var v=(long*)(cell+64);
            Need(v[0]==0);
            v[1]=sourceValue;v[2]=child;v[3]=born;v[4]=created;v[5]=until;v[6]=north;
            Live();Need(Stopwatch.GetTimestamp()<until);
            Volatile.Write(ref *(int*)v,1);
        }
        public Measured05.Birth Original(int role){
            Live();Need(attached&&takes==closes&&takes<(site.forC06?4:6)&&role==Math.Min(takes,4));
            if(role==4)Need(creatorIssued);
            if(++takes<=5)return site.Original(role);
            // HelperDuplicate.0 must compare to the very same held creator copy.
            Need(site.taken==5&&site.compared[4]&&!site.attempted[4]&&!site.comparedOffer);
            return site.births[4]??throw new InvalidDataException();
        }
        public void RecordClose(int role,nint copy,bool ok,int error){
            if(takes<=5)site.RecordClose(role,copy,ok,error);
            else{
                site.closed.Add(new(role,copy,true,ok,error));
                Need(role==4&&closes==5&&!site.comparedOffer&&copy!=0&&copy!=-1&&ok&&error==0);
                site.comparedOffer=true;
            }
            Need(++closes==takes);
        }
        internal unsafe void PublishBase(int role,long[] v,long cutoff){
            Live();Need(role>=0&&role<4&&cell!=0&&attached);
            var slot=(long*)(cell-640+128*role);
            Need(new ReadOnlySpan<byte>(slot,128).IndexOfAnyExcept((byte)0)<0);
            slot[1]=v[3];slot[2]=v[4];slot[3]=v[5];slot[4]=v[6];slot[5]=cutoff;slot[6]=v[1];slot[7]=v[2];slot[10]=role==1?v[7]:0;
            Volatile.Write(ref *(int*)slot,1);
        }
        internal unsafe void ConfirmBase(int role,ulong remote,Measured05.Birth held){
            Live();Need(role>=0&&role<4&&attached&&cell!=0&&ReferenceEquals(site.births[role],held));
            var slot=(long*)(cell-640+128*role);
            Need(slot[0]==1&&slot[8]==0&&slot[9]==0&&Stopwatch.GetTimestamp()<held.Until);
            slot[9]=checked((long)remote);
            Volatile.Write(ref *(int*)(slot+8),1);
        }
        // The release-store follows VerifyTake06, including comparison-handle closure.
        internal unsafe void PublishCompared(ulong remote,Measured05.Birth held,long selected,bool offer){
            Live();Need(cell!=0&&takes==(offer?6:5)&&closes==takes&&ReferenceEquals(held,site.births[4])&&
                        selected>0&&selected<held.Created&&Stopwatch.GetTimestamp()<held.Until);
            var v=(long*)cell;
            if(offer){
                Need(v[0]==1&&v[6]==0&&v[7]==0&&checked((long)remote)!=v[1]&&site.comparedOffer);
                v[7]=checked((long)remote);
                Volatile.Write(ref *(int*)(v+6),1);
                return;
            }
            Need(v[0]==0);Need(GetProcessTimes(held.Process,out long born,out _,out _,out _));
            v[1]=checked((long)remote);v[2]=GetProcessId(held.Process);v[3]=born;
            v[4]=held.Created;v[5]=held.Until;
            Live();Need(Stopwatch.GetTimestamp()<held.Until);
            Volatile.Write(ref *(int*)v,1);
        }
        // Sole independent observed drain. Never infer empty stderr from Buffered.
        // Called once by the original physical stream owner after both EOFs.
        internal void RetainDrain(Drain d){
            Live();Check(d.Actor);
            Need(drain==null&&!answered&&d.Raw.Length is >0 and <=8192&&d.Err.Length==0&&
                 d.Last>0&&d.Out>=d.Last&&d.Error>0&&Math.Max(d.Out,d.Error)<=Stopwatch.GetTimestamp()&&
                 d.Stream.Length==64&&Convert.ToHexString(Convert.FromHexString(d.Stream))==d.Stream&&
                 d.Stream!=new string('0',64));
            drain=d with {Raw=(byte[])d.Raw.Clone(),Err=(byte[])d.Err.Clone()};
        }
        void Check(Origin x)=>Need(attached&&x.Scope==grant&&x.Plan==site.bound&&x.Image==site.expected&&
                                   x.Pid==site.pid&&x.CreationFileTime==site.birth);
        public (string Stream,string Receipt) Buffered(Origin actor,IReadOnlyList<Frame> rows){
            Live();Check(actor);
            Need(!answered&&(site.forC06?takes==4&&closes==4&&!site.comparedOffer:takes==6&&closes==6&&site.comparedOffer)&&rows.Count>0);
            answered=true;
            var d=drain??throw new InvalidDataException("missing original D streams");
            prefix=rows.ToArray();
            var f=prefix[^1];var b=f.Data.Span;
            Need(d.Actor==actor&&f.Kind==T.Buffered&&b.Length==24+d.Raw.Length&&
                BitConverter.ToInt64(b)==d.Last&&BitConverter.ToInt64(b[8..])==d.Out&&
                BitConverter.ToInt64(b[16..])==d.Error&&b[24..].SequenceEqual(d.Raw)&&
                d.Err.Length==0&&Math.Max(d.Out,d.Error)<=f.Observed);
            VerifyRows(prefix);
            (site.physical06??throw new InvalidDataException()).Capture(prefix,d.Raw);
            (site.authority03??throw new InvalidDataException()).Resolve(actor,prefix);
            // Provisional cut key only. The single D03 behavioral join and
            // reconciliation happen later, against this same retained prefix.
            using var h=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            h.AppendData(Encoding.ASCII.GetBytes($"{(site.forC06?"C06":"D06")}|{grant}|{previous}|{d.Stream}|"));
            foreach(var row in prefix)h.AppendData(Convert.FromHexString(row.Mac));
            receipt=Convert.ToHexString(h.GetHashAndReset());
            site.evidence.Add(receipt,(prefix,site.closed.ToArray()));
            site.originalRows=prefix;site.validated=receipt;
            Live();return(d.Stream,receipt);
        }
        public CollectorB.Proofs Retirement(Origin actor,IReadOnlyList<Frame> rows,bool adverse,int seq,bool terminal){
            Check(actor);
            if(!adverse){
                Live();Need(prefix!=null&&receipt!=null&&rows.Count>prefix.Length&&
                     rows.Take(prefix.Length).SequenceEqual(prefix)&&site.evidence[receipt].Rows==prefix);
            }
            return site.Retirement(actor,rows,adverse,seq,terminal);
        }
        internal byte[] ErrorBytes(Capture c,string id){
            Live();var d=drain??throw new InvalidDataException();
            Need(!consumed&&site.sealedCut&&site.normal&&id==receipt&&d.Stream==c.Stream&&
                 d.Raw.AsSpan().SequenceEqual(c.Raw)&&d.Out==c.OutEof&&d.Error==c.ErrEof&&c.Last==d.Last);
            consumed=true;return (byte[])d.Err.Clone();
        }

        // Decode only the D process evidence here. Feed checks MAC/sequence,
        // CollectorB checks creator identities, Audit03 owns the close ledger.
        static int Word(ReadOnlySpan<byte> b,int p)=>BinaryPrimitives.ReadInt32LittleEndian(b[p..]);
        static long Long(ReadOnlySpan<byte> b,int p)=>BinaryPrimitives.ReadInt64LittleEndian(b[p..]);
        static readonly UnicodeEncoding Strict=new(false,false,true);
        static readonly string[] Special={"hostfxr.dll","hostpolicy.dll","coreclr.dll","nethost.dll","sqlite3.dll"};
        void VerifyRows(Frame[] source){
            var q=new Queue<Frame>(source.Where(f=>f.Kind is T.Started or T.Modules or T.ModulePath or
                                 T.Image or T.Captured or T.Retained));
            for(int i=0;i<pins.Length;i++){
                var role=pins[i];var ids=locked[i];
                Frame Next(T kind){
                    Live();var row=q.Dequeue();Need(row.Kind==kind&&row.Role==i);return row;
                }
                var st=Next(T.Started).Data.Span;
                var roleHandle=source.Single(f=>f.Kind==T.Take&&Word(f.Data.Span,0)==(i==4?4:1)&&
                                              Word(f.Data.Span,4)==(i==4?0:i));
                Need(st.Length==72&&Long(st,48)==Long(roleHandle.Data.Span,8));
                void PathRow(int pass,int ordinal,long module,ref int mask){
                    var bytes=Next(T.ModulePath).Data.Span;
                    int k=Word(bytes,8),n=Word(bytes,12),m=Word(bytes,16);
                    Need(Word(bytes,0)==pass&&Word(bytes,4)==ordinal&&Long(bytes,20)==module&&
                         n is >0 and <32768&&m is >=0 and <32768&&k>=-1&&k<role.Length&&
                         bytes.Length==28+2*n+2*m+(k<0?0:24));
                    string path=Strict.GetString(bytes.Slice(28,2*n));
                    Need(!path.Contains('\0')&&Path.IsPathFullyQualified(path)&&Path.GetFileName(path).Length!=0);
                    if(k<0){
                        Need(ordinal>0&&m==0&&!Special.Concat(role.Select(p=>Path.GetFileName(p.Path)))
                             .Contains(Path.GetFileName(path),StringComparer.OrdinalIgnoreCase));
                        return;
                    }
                    Need((ordinal<=0?k==0:k>0)&&path==role[k].Path&&
                         Strict.GetString(bytes.Slice(28+2*n,2*m))==@"\\?\"+path&&bytes[^24..].SequenceEqual(ids[k]));
                    if(ordinal>=0){Need((mask&(1<<k))==0);mask|=1<<k;}
                }
                int full=(1<<role.Length)-1;
                for(int pass=0;;pass++){
                    Need(pass<128);int seen=0;
                    PathRow(pass,-1,0,ref seen);
                    if(role.Length==1)break;
                    var modules=Next(T.Modules).Data.Span;
                    Need(Word(modules,0)==pass&&Word(modules,4)==0&&Word(modules,8)==modules.Length-12&&
                         modules.Length is >=20 and <=4108&&(modules.Length-12)%8==0);
                    var unique=new HashSet<long>();
                    for(int k=0;k<(modules.Length-12)/8;k++){
                        long h=Long(modules,12+k*8);Need(h!=0&&unique.Add(h));PathRow(pass,k,h,ref seen);
                    }
                    var again=Next(T.Modules).Data.Span;
                    Need(Word(again,0)==pass&&Word(again,4)==1&&again[8..].SequenceEqual(modules[8..]));
                    if(seen==full)break;
                }
                for(int k=0;k<role.Length;k++){
                    var row=Next(T.Image).Data.Span;
                    Need(Word(row,0)==k&&row[4..].SequenceEqual(ids[k])&&Id(role[k]).AsSpan().SequenceEqual(ids[k]));
                }
                var end=Next(T.Captured).Data.Span;
                var saved=Next(T.Retained).Data.Span;
                Need(end.Length==80&&saved.Length==8&&st[..48].SequenceEqual(end[..48])&&
                     Long(end,32)<Long(end,48)&&Long(end,48)<=Long(end,56)&&
                     Long(end,56)<=Long(saved,0)&&Long(saved,0)<Long(end,40)&&
                     Long(end,64)==full&&Long(end,72)==role.Length);
            }
            Need(q.Count==0);
        }
    }
}
