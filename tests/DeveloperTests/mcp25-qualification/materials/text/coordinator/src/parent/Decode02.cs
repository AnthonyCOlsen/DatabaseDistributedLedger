#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Frame=ScopedFeed.Frame;
using T=ScopedFeed.Tag;
using Origin=AcquisitionAudit.Origin;

internal sealed partial class Site02
{
    // Fixed inputs from the trusted witness. Only the existing measured-policy
    // adapter may supply observations and join05.resolve, never the observer.
    readonly Func<Origin,Frame[],(IDictionary Plan, IDictionary[] Runtime,string[] Image,string[] Pinned)>? observations;
    readonly Func<Origin,Frame[],object,object,string>? join05;
    internal Site02(){}
    internal Site02(Func<Origin,Frame[],(IDictionary Plan, IDictionary[] Runtime,string[] Image,string[] Pinned)> actual,
                    Func<Origin,Frame[],object,object,string> resolver){
        observations=actual;join05=resolver;
    }
    Frame[]? originalRows;
    object? hq;
    string? streamId;
    Origin? capturedBy;
    bool submitted;
    string? validated;
    Measured05.FilePin[]? lockedPins;
    int[][]? rolePins;
    static bool Digest02(string? s)=>s is {Length:64}&&s!=new string('0',64)&&
        Convert.ToHexString(Convert.FromHexString(s))==s;
    [DllImport("kernel32",SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,
        int type,[Out] byte[] id,uint length);
    static int I(Frame f,int p)=>BitConverter.ToInt32(f.Data.Span.Slice(p,4));
    static long Q(Frame f,int p)=>BitConverter.ToInt64(f.Data.Span.Slice(p,8));
    // Replay pinned physical module paths against still-held local files. Keep
    // both address lists and all path rows for Observer03's independent replay.
    void Pins02(int role,Frame[] frames,Frame captured){
        var pins=rolePins![role];
        var images=frames.Where(x=>x.Kind==T.Image).ToArray();
        Need(images.Length==pins.Length&&Q(captured,72)==pins.Length&&Q(captured,64)==(1L<<pins.Length)-1);
        var ids=new byte[pins.Length][];
        for(int k=0;k<pins.Length;k++){
            var pin=lockedPins![pins[k]];
            var id=ids[k]=new byte[24];
            Need(images[k].Data.Length==28&&I(images[k],0)==k&&images[k].Position<captured.Position&&
                 GetFileInformationByHandleEx(pin.Lock.SafeFileHandle,18,id,24)&&
                 images[k].Data.Span[4..].SequenceEqual(id));
        }
        int pass=-1;
        var mask=0;
        foreach(var f in frames.Where(x=>x.Kind==T.ModulePath)){
            Need(f.Data.Length>=30&&f.Position<captured.Position);
            int j=I(f,0),ord=I(f,4),k=I(f,8),n=I(f,12),m=I(f,16);
            Need(j>=0&&j<128&&n>0&&n<32768&&m>=0&&m<32768&&k>=-1&&k<pins.Length&&
                 f.Data.Length==28+2*(n+m)+(k<0?0:24));
            if(j!=pass){Need(j==pass+1&&ord==-1&&k==0);pass=j;mask=0;}
            var data=f.Data.Span;
            string observed=Encoding.Unicode.GetString(data.Slice(28,2*n));
            Need(observed.Length==n&&!observed.Contains('\0'));
            if(k==-1){
                Need(m==0&&ord>0&&Q(f,20)!=0);
                foreach(var ix in pins)Need(!String.Equals(Path.GetFileName(lockedPins![ix].Path),
                    Path.GetFileName(observed),StringComparison.OrdinalIgnoreCase));
                continue;
            }
            Need(observed==lockedPins![pins[k]].Path&&Encoding.Unicode.GetString(data.Slice(28+2*n,2*m))==@"\\?\"+observed&&
                 data[^24..].SequenceEqual(ids[k])&&
                 (ord==-1?k==0&&mask==0&&Q(f,20)==0:ord>=0&&Q(f,20)!=0&&
                    (ord==0?k==0&&mask==1:k!=0&&(mask&(1<<k))==0)));
            mask|=1<<k;
        }
        Need(pass>=0&&mask==Q(captured,64));
    }
    static string[] Samples02(Frame stage,Frame timing,int bytes){
        var result=new string[4];
        var row=MemoryMarshal.Cast<byte,uint>(stage.Data.Span);
        Need(stage.Role==6&&stage.Data.Length>=40&&(stage.Data.Length-4)%36==0&&row[0]==0);
        uint broken=0,total=0;
        for(int j=1;j<row.Length;j+=9){
            if(row[j]==1&&row[j+2]==9){
                if(row[j+3]!=0){Need(row[j+4]==0&&row[j+5]!=0);total=checked(total+row[j+5]);}
                else{Need(row[j+4]==109&&row[j+5]==0);broken++;}
            }
            if(row[j]!=3)continue;
            int a=checked((int)row[j+1]);
            Need(a<2&&result[a+2]==null&&row[j+2]==11&&row[j+3]!=0&&row[j+4]==0);
            result[a+2]=FormattableString.Invariant($"OK|{row[j+5]}|{row[j+6]}|{row[j+7]}|{row[j+8]}");
        }
        Need(broken==2&&total==bytes&&result[2]!=null&&result[3]!=null);
        for(int i=0;i<2;i++){
            int offset=144+12*i,word=I(timing,offset);
            Need((word>>24)==1);
            result[i]=FormattableString.Invariant($"OK|{(word>>8)&65535}|{word&255}|{I(timing,offset+4)}|{I(timing,offset+8)}");
        }
        return result;
    }
    public partial object DecodeOriginals(Origin actor,ReadOnlySpan<Frame> frozen){
        Need(!lost&&!sealedCut&&originalRows==null&&actor.Plan==bound&&actor.Image==expected&&
             actor.Scope==scope&&actor.Pid==pid&&actor.CreationFileTime==birth&&count==6&&taken==6&&
             compared.All(t=>t)&&frozen.Length>3&&Stopwatch.GetTimestamp()<limit);
        var rows=originalRows=frozen.ToArray();
        capturedBy=actor;
        var timing=rows[^3];var stage=rows[^2];var packet=rows[^1];
        Need(timing.Kind==T.Boundary06&&timing.Data.Length==168&&stage.Kind==T.Stage&&
             packet.Kind==T.Buffered&&packet.Data.Length is >24 and <=8216);
        var start=new long[8];
        for(int i=0;i<8;i++)start[i]=Q(timing,8*i);
        var raw=packet.Data[24..].ToArray();
        var samples=Samples02(stage,timing,raw.Length);
        long last=Q(packet,0),outEnd=Q(packet,8),errEnd=Q(packet,16);
        var match=Regex.Match(Encoding.Latin1.GetString(raw),
            @"\nJOB_CLOCK ([0-9]{1,19}) ([0-9]{1,19}) ([0-9]{1,19})\r?\n\z",RegexOptions.CultureInvariant);
        long Clock(int i)=>long.Parse(match.Groups[i].Value,NumberStyles.None,CultureInfo.InvariantCulture);
        Need(match.Success&&Clock(3)==Stopwatch.Frequency);
        var drain=physical??throw new InvalidDataException();
        Need(!forD&&drain.Actor==actor&&drain.Raw.AsSpan().SequenceEqual(raw)&&
             drain.Out==outEnd&&drain.Error==errEnd&&drain.Last==last&&drain.Err.Length==0);
        var live=(observations??throw new InvalidDataException())(actor,(Frame[])rows.Clone());
        Need(live.Runtime.Length==4&&live.Image.Length==6&&live.Pinned.Length==6&&Digest02(drain.Stream));
        streamId=drain.Stream;
        string[] names={"wrapper","worker","helper","probe0","probe3","probe4"};
        var outer=new string[6];
        var timeline=new Hashtable[6];
        for(int i=0;i<6;i++){
            var group=rows.Where(x=>x.Role==i).ToArray();
            Frame One(T tag)=>group.Single(x=>x.Kind==tag);
            var s=One(T.Started);var c=One(T.Captured);var r=One(T.Retained);var e=One(T.Exited);
            Need(s.Data.Length==72&&c.Data.Length==80&&r.Data.Length==8&&e.Data.Length==16&&
                 s.Data.Span[..48].SequenceEqual(c.Data.Span[..48])&&
                 s.Position<c.Position&&c.Position<r.Position&&r.Position<e.Position&&
                 Q(s,32)<Q(c,48)&&Q(c,48)<=Q(c,56)&&Q(c,56)<=Q(r,0)&&Q(r,0)<Q(s,40)&&
                 BitConverter.ToUInt32(e.Data.Span)==Q(s,0)&&Q(e,8)<=e.Observed&&Q(e,8)>Q(s,32));
            var proc=births[i]!.Process;
            uint actual=uint.MaxValue;
            Need(WaitForSingleObject(proc,0)==0&&GetExitCodeProcess(proc,out actual)&&
                 actual==BitConverter.ToUInt32(e.Data.Span[4..])&&actual==(i==2?4u:0u));
            Pins02(i,group,c);
            long exited=i==0?start[6]:Q(timing,64+8*(i-1));
            long closedAt=i==0?start[7]:Q(timing,104+8*(i-1));
            Need(Q(r,0)<exited&&exited<=closedAt&&closedAt<=timing.Observed);
            var offered=group.Where(x=>x.Kind==T.Offered).ToArray();
            long Offer(int kind){
                var a=offered.Single(x=>x.Data.Length==12&&I(x,0)==kind);
                long stamp=Q(a,4);Need(stamp>Q(s,32)&&stamp<=a.Observed);return stamp;
            }
            Need(i<2?offered.Length==0:offered.Length==3&&Offer(3)==closedAt);
            string ends=i==1?"SHARED_OUT|SHARED_ERR":"EOF_OUT|EOF_ERR";
            outer[i]=FormattableString.Invariant($"{names[i]}:{actual}|{Q(s,0)}|{Q(s,16)}|{ends}|CLOSED");
            var t=timeline[i]=new Hashtable{
                ["row"]=outer[i],["image"]=live.Image[i],["pinned"]=live.Pinned[i],
                ["created"]=Q(s,32),["exited"]=exited,["closed"]=closedAt,
                ["outEOF"]=i==1?null:(i==0?outEnd:Offer(1)),
                ["errEOF"]=i==1?null:(i==0?errEnd:Offer(2))};
            if(i==0){t["jobBegin"]=Clock(1);t["jobRecord"]=Clock(2);t["jobReceived"]=last;}
        }
        Need(Stopwatch.GetTimestamp()<limit);
        // stage-unit.c:b_completed_streams publishes Buffered only for zero
        // stderr bytes. Two completed pipe EOFs + exact total independently
        // corroborate this. No placeholder on an absent or failed packet.
        return hq=new Hashtable{
            ["raw"]=raw,["err"]=(byte[])drain.Err.Clone(),["lastRead"]=last,["outEnd"]=outEnd,["errEnd"]=errEnd,
            ["samples"]=samples,["start"]=start,["hz"]=Stopwatch.Frequency,["outer"]=outer,
            ["inner"]=outer[1..],["timeline"]=timeline,["plan"]=live.Plan,["observations"]=live.Runtime};
    }
    public partial (string Stream,string Receipt) ResolveAndRetain(Origin actor,object originals,object authoritativeProjection){
        Need(!lost&&!submitted&&actor==capturedBy&&ReferenceEquals(originals,hq)&&authoritativeProjection!=null&&
             streamId!=null&&originalRows!=null&&Stopwatch.GetTimestamp()<limit);
        submitted=true;
        string id=(join05??throw new InvalidDataException())(actor,(Frame[])originalRows!.Clone(),originals,authoritativeProjection!);
        Need(Digest02(id)&&id!=streamId&&Stopwatch.GetTimestamp()<limit);
        evidence.Add(id,(originalRows!,closed.ToArray()));
        validated=id;
        return (streamId!,id);
    }
}
