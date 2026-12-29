// #error PRIVATE_LOCAL_TEST_CREATOR_PUBLICATION_UNBOUND
#nullable enable
using System;
using System.Runtime.InteropServices;
using System.IO;
using System.Threading;
using System.Diagnostics;
using Microsoft.Win32.SafeHandles;

// Test fixture source only. One small message per creator and role. No
// credential, persisted state, ambient configuration or inherited pipe.
internal static class Creator02
{
    [DllImport("kernel32",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern nint CreateFileW(string path,uint access,uint share,nint security,uint how,uint flags,nint template);
    [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(nint h);
    [DllImport("kernel32",SetLastError=true)] static extern bool WriteFile(nint p,long[] b,uint len,out uint n,nint ov);
    [DllImport("kernel32",SetLastError=true)] static extern bool ReadFile(nint p,[Out] byte[] b,uint len,out uint n,nint ov);
    [DllImport("kernel32")] static extern bool GetProcessTimes(nint process,out long creation,out long end,out long k,out long u);
    [DllImport("kernel32")] static extern uint GetProcessId(nint process);
    [DllImport("kernel32")] static extern bool SetNamedPipeHandleState(nint h,ref uint mode,nint count,nint timeout);
    [DllImport("kernel32",EntryPoint="WriteFile",SetLastError=true)]
    static extern bool WriteFileAck(nint p,byte[] b,uint len,out uint n,nint ov);
    internal static void Publish(int role,SafeHandle h,long observed,CancellationToken stop,long until){
        void Current(){
            stop.ThrowIfCancellationRequested();
            if(Stopwatch.GetTimestamp()>=until)throw new TimeoutException();
        }
        if(role<2||role>5||observed<=0||until<=observed||
           until-observed>checked(15L*Stopwatch.Frequency))throw new InvalidDataException();
        Current();
        bool held=false;
        try{
            h.DangerousAddRef(ref held);
            if(!held||h.IsInvalid)throw new IOException();
            var child=h.DangerousGetHandle();
            uint pid=GetProcessId(child);
            if(pid==0||!GetProcessTimes(-1,out long creator,out _,out _,out _)||
               !GetProcessTimes(child,out long born,out _,out _,out _))throw new IOException();
            string name=FormattableString.Invariant($@"\\.\pipe\UDDL-Origin02-{Environment.ProcessId:X8}-{creator:X16}-{role}");
            Current();
            var pipe=CreateFileW(name,0xc0000000,0,0,3,0x100000,0);
            if(pipe==-1)throw new IOException();
            try{
                uint mode=1;
                long[] packet={role,Environment.ProcessId,creator,(long)child,pid,born,observed,until};
                Current();
                if(!SetNamedPipeHandleState(pipe,ref mode,0,0)||!WriteFile(pipe,packet,64,out uint n,0)||n!=64)
                    throw new IOException();
                var ack=new byte[1];
                while(Stopwatch.GetTimestamp()<until){
                    stop.ThrowIfCancellationRequested();
                    if(ReadFile(pipe,ack,1,out n,0)){
                        if(n!=1||ack[0]!=role+1)throw new IOException();
                        Current();
                        var ver=Environment.Version;
                        if(ver.Major<1||ver.Major>65535||ver.Minor<0||ver.Minor>65535||ver.Build<0||ver.Build>65535||ver.Revision>=0)
                            throw new InvalidDataException();
                        long encoded=((long)ver.Major<<32)|((long)ver.Minor<<16)|(uint)ver.Build;
                        if(!WriteFile(pipe,new long[]{encoded},8,out uint sent,0)||sent!=8)throw new IOException();
                        if(!WriteFileAck(pipe,new byte[]{0xa5},1,out uint final,0)||final!=1)throw new IOException();
                        Current();
                        return;
                    }
                    if(Marshal.GetLastWin32Error()!=232)throw new IOException();
                    Thread.Sleep(1);
                }
                throw new TimeoutException();
            }finally{if(!CloseHandle(pipe))throw new IOException();}
        }finally{if(held)h.DangerousRelease();}
    }
}
