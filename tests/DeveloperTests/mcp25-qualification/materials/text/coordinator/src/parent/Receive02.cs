#nullable enable
using System;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

internal sealed partial class Site02
{
    [DllImport("kernel32",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern nint CreateNamedPipeW(string path,uint mode,uint flags,uint count,uint sent,uint received,uint timeout,nint security);
    [DllImport("kernel32",SetLastError=true)] static extern bool ConnectNamedPipe(nint h,nint overlapped);
    [DllImport("kernel32",SetLastError=true)] static extern bool GetNamedPipeClientProcessId(nint h,out uint pid);
    [DllImport("kernel32",SetLastError=true)] static extern bool WriteFile(nint h,byte[] data,uint cb,out uint size,nint ov);
    [DllImport("kernel32",SetLastError=true)] static extern bool ReadFile(nint h,[Out] long[] data,uint cb,out uint size,nint ov);
    sealed class Endpoint {
        internal nint Pipe;
        internal uint Creator,Client06;
        internal AcquisitionAudit.CreatorKey? Key06;
        internal int Submitted06,Completed06;
        internal byte Ack06,Consumed06;
        internal long Birth,Armed,Report;
        internal long[] Packet=new long[8];
        internal bool Connected,Consumed,Ack,Ended,Attempted,Closed;
        internal int Error;
    }
    readonly Endpoint?[] endpoints=new Endpoint?[6];
    CheckedD? typed;
    // Supplied by the original immutable role budget. Do not restart a clock
    // on receipt. The supervisor and individual fixture timers remain armed.
    internal required Func<int,long,long> RoleUntil {private get;init;}
    void ArmCreator(int role,SafeProcessHandle creator){
        Need(endpoints[role]==null&&observer!=null&&!lost&&Stopwatch.GetTimestamp()<limit);
        var s=endpoints[role]=new Endpoint();
        s.Creator=GetProcessId(creator);
        Need(s.Creator!=0&&WaitForSingleObject(creator,0)==258&&GetProcessTimes(creator,out s.Birth,out _,out _,out _)&&s.Birth>0);
        string path=FormattableString.Invariant($@"\\.\pipe\UDDL-Origin02-{s.Creator:X8}-{s.Birth:X16}-{role}");
        // Duplex, first and only instance, message mode, NOWAIT, reject remote clients.
        s.Pipe=CreateNamedPipeW(path,0x80003,0xf,1,64,64,0,0);
        Need(s.Pipe!=0&&s.Pipe!=-1);
        s.Armed=Stopwatch.GetTimestamp();
        if(forC06){
            s.Key06=new(role,Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
                     checked((ulong)s.Pipe),s.Creator,s.Birth);
            facts06.Enqueue(new AcquisitionAudit.CreatorOpen(s.Key06));
        }
        // Initial FALSE/PIPE_LISTENING is expected. No overlapped I/O survives a poll.
        bool open=ConnectNamedPipe(s.Pipe,0);
        int error=open?0:Marshal.GetLastWin32Error();
        Need(open||error==536||error==535);
        s.Connected=error==535;
    }
    void CompleteEndpoint(Endpoint s){
        if(s.Pipe==0||s.Pipe==-1||s.Attempted)return;
        s.Attempted=true;
        s.Closed=CloseHandle(s.Pipe);
        if(!s.Closed)s.Error=Marshal.GetLastWin32Error();
        if(forC06&&s.Key06!=null){
            if(!s.Consumed||s.Client06==0||!s.Ended||s.Submitted06!=s.Completed06)uncertain06=true;
            else facts06.Enqueue(new AcquisitionAudit.CreatorEnd(s.Key06,s.Client06,
                checked((uint)s.Packet[4]),s.Packet[5],s.Submitted06,s.Completed06,s.Ack06,s.Report,
                s.Consumed06,0,s.Attempted,s.Closed,checked((uint)s.Error)));
        }
    }
    void EndSources(bool success){
        foreach(var s in endpoints)if(s!=null)CompleteEndpoint(s);
        if(success)for(int i=0;i<(forC06?4:forD?5:6);i++){
            var s=endpoints[i]??throw new InvalidDataException();
            Need(s.Connected&&s.Consumed&&s.Ack&&s.Ended&&s.Attempted&&s.Closed&&s.Error==0);
        }
    }
    // On the same serialized parent pump before reading authenticated records.
    // Creator PID is obtained from the local kernel and matched to the retained
    // live parent. No worker can publish into the observer's authenticated feed.
    internal void Harvest(){
        Need(!lost&&bound!=null&&Environment.TickCount64<bound!.Until&&Stopwatch.GetTimestamp()<limit);
        for(int i=0;i<(forC06?4:forD?5:6);i++){
            var s=endpoints[i];if(s==null||s.Ended)continue;
            if(!s.Connected){
                if(!ConnectNamedPipe(s.Pipe,0)){
                    int error=Marshal.GetLastWin32Error();
                    if(error==536)continue;
                    Need(error==535);
                }
                s.Connected=true;
            }
            bool proof=!forD&&i>=2;
            uint expectedBytes=(proof||forD)?64u:56u;
            var v=s.Consumed?new long[8]:s.Packet;
            if(!ReadFile(s.Pipe,v,expectedBytes,out var n,0)){
                int error=Marshal.GetLastWin32Error();
                if(error==232)continue;
                throw new IOException("creator disconnected before settlement");
            }
            if(forC06){s.Submitted06++;s.Completed06++;}
            if(s.Consumed){
                if(i>=2&&s.Report==0){
                    Need(s.Ack&&n==8&&v[0]>0&&v[0]<(1L<<48));
                    s.Report=v[0];i--;continue; // only one extra message per managed creator
                }
                Need(s.Ack&&n==1&&v[0]==0xa5);
                s.Consumed06=checked((byte)v[0]);s.Ended=true;CompleteEndpoint(s);Need(s.Closed);continue;
            }
            Need(n==expectedBytes&&i==issued);
            Need(GetNamedPipeClientProcessId(s.Pipe,out uint creator)&&creator==s.Creator&&
                v[0]==i&&v[1]==creator&&v[2]==s.Birth&&v[3]>0&&v[3]<=uint.MaxValue&&
                v[4]>0&&v[4]<=uint.MaxValue&&v[5]>0&&s.Armed<=v[6]&&v[6]<=Stopwatch.GetTimestamp());
            if(forD){
                if(i==1)Need(v[7]>0&&v[7]<=uint.MaxValue);
                else if(i==4)Need(checked(v[7]-15L*Stopwatch.Frequency)>=s.Armed&&v[7]>v[6]&&v[7]-15L*Stopwatch.Frequency<=v[6]);
                else Need(v[7]==0);
            }
            s.Client06=creator;s.Consumed=true;
            long cutoff=RoleUntil(i,v[6]);
            if(proof){
                // The original role epoch precedes scheduling and handle observation.
                long start=checked(v[7]-15L*Stopwatch.Frequency);
                Need(cutoff<=limit&&s.Armed<=start&&start<=v[6]&&v[6]<v[7]);
                cutoff=Math.Min(cutoff,v[7]);
                Need(v[6]<cutoff&&Stopwatch.GetTimestamp()<cutoff);
            }
            if(forD&&i==4)(typed??throw new InvalidDataException()).RecordHelper(
                creator,(nint)v[3],(uint)v[4],v[5],v[6],cutoff);
            else RecordCreation(i,creator,(nint)v[3],(uint)v[4],v[5],v[6],cutoff);
            if(forD&&i<4)(typed??throw new InvalidDataException()).PublishBase(i,v,cutoff);
            var h=births[i]!.Process;
            if(i==0)ArmCreator(1,h);
            if(i==1)for(int k=2;k<(forD?4:6);k++)ArmCreator(k,h);
            if(forD&&!forC06&&i==2)ArmCreator(4,h);
            Need(Stopwatch.GetTimestamp()<cutoff&&Environment.TickCount64<bound!.Until);
            byte ack06=checked((byte)(i+1));
            if(forC06)s.Submitted06++;
            Need(WriteFile(s.Pipe,new byte[]{ack06},1,out uint sent,0)&&sent==1);
            if(forC06){s.Completed06++;s.Ack06=ack06;}
            s.Ack=true;
            if(proof||forD)Need(Stopwatch.GetTimestamp()<cutoff&&Environment.TickCount64<bound!.Until);
        }
        if(forD&&count>=3){
            var physical=physical06??throw new InvalidDataException();
            if(!physical.Bound07){
                Need(count==3);
                physical.Observe07((births[2]??throw new InvalidDataException()).Process);
            }
        }
    }
}
