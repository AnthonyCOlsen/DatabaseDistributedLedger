#nullable enable
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;

using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using Pin=Site02.Authority03.Pin;

// Dedicated reviewed controller creates all pipes and the suspended original
// process. Its only control input to the coordinator is the inherited stdin.
// No URL, named listener, path argument, output of a role or approval file.
internal static class Startup05 {
    public static int Main(string[] args){
        if(args.Length!=0||!OperatingSystem.IsWindows()||
           RuntimeInformation.ProcessArchitecture!=Architecture.X64)return 1;
        try{return Coordinator01.Start05();}
        catch{return 1;}
    }
}
internal static partial class Coordinator01 {
    sealed record Origin05(long ControllerHandle,long ResponseHandle,uint ControllerPid,long ControllerBirth,
                           int ChildPid,long ChildBirth,Pin Controller,Pin Entry,long Armed,long Until);
    sealed class Peer05:IDisposable {
        const string K="kernel32.dll";
        [DllImport(K)] static extern nint GetStdHandle(int id);
        [DllImport(K)] static extern bool GetNamedPipeClientProcessId(SafeFileHandle h,out uint pid);
        [DllImport(K)] static extern bool GetNamedPipeServerProcessId(SafeFileHandle h,out uint pid);
        [DllImport(K)] static extern bool SetHandleInformation(nint h,uint mask,uint value);
        [DllImport(K)] static extern uint GetProcessId(SafeProcessHandle h);
        [DllImport(K)] static extern bool GetProcessTimes(SafeProcessHandle h,out long created,out long finish,out long kernel,out long user);
        [DllImport(K)] static extern uint WaitForSingleObject(SafeProcessHandle h,uint ms);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool QueryFullProcessImageNameW(SafeProcessHandle h,uint flags,System.Text.StringBuilder b,ref uint n);
        [DllImport(K)] static extern bool PeekNamedPipe(SafeFileHandle h,nint data,uint len,nint read,out uint bytes,nint rem);
        readonly int thread=Environment.CurrentManagedThreadId;
        readonly CancellationTokenSource loss=new();
        SafeFileHandle? input,output;
        SafeProcessHandle? supervisor;
        FileStream? reader,writer;
        Origin05? origin;
        Locks02? locks;
        RegisteredWaitHandle? wait;
        sealed class OriginalWait(nint handle):WaitHandle {
            // This wrapper borrows the held original until unregister completes.
            internal OriginalWait Attach(){SafeWaitHandle=new SafeWaitHandle(handle,false);return this;}
        }
        OriginalWait? signal;
        long until;
        int sequence;
        bool failed,closed;
        internal CancellationToken Loss=>loss.Token;
        internal uint Controller=>origin!.ControllerPid;
        internal long Birth=>origin!.ControllerBirth;
        internal long End=>until;
        internal Pin Entry=>origin!.Entry;
        static int Remaining(long deadline){
            long left=deadline-Environment.TickCount64;
            Need(left>0&&left<=int.MaxValue);return (int)left;
        }
        internal void Live(){
            Need(!failed&&!closed&&thread==Environment.CurrentManagedThreadId);
            Loss.ThrowIfCancellationRequested();_=Remaining(until);
            Need(WaitForSingleObject(supervisor!,0)==258&&PeekNamedPipe(input!,0,0,0,out _,0));
        }
        internal void Verify(){
            Live();locks!.Check();
            Need(GetProcessId(supervisor!)==Controller&&GetProcessTimes(supervisor!,out long t,out _,out _,out _)&&t==Birth);
            Live();
        }
        // Outer supervisor must enforce its prearmed deadline from before creation.
        // Timeout never grants ownership/retirement credit or starts a second read.
        void Io(long deadline,Action action){
            int ms=Remaining(Math.Min(until,deadline));
            var task=Task.Factory.StartNew(action,CancellationToken.None,
                        TaskCreationOptions.LongRunning|TaskCreationOptions.DenyChildAttach,TaskScheduler.Default);
            try{task.WaitAsync(TimeSpan.FromMilliseconds(ms),Loss).GetAwaiter().GetResult();
                _=Remaining(Math.Min(until,deadline));}
            catch{failed=true;loss.Cancel();throw;}
        }
        T Receive<T>(long deadline,int max) where T:class {
            byte[]? raw=null;
            Io(deadline,()=>{
                byte[] size=new byte[4];reader!.ReadExactly(size);
                int n=BinaryPrimitives.ReadInt32LittleEndian(size);Need(n>0&&n<=max);
                var bytes=new byte[n];reader.ReadExactly(bytes);raw=bytes;
            });
            T value=JsonSerializer.Deserialize<T>(raw!)??throw new InvalidDataException();
            Need(JsonSerializer.SerializeToUtf8Bytes(value).AsSpan().SequenceEqual(raw!));
            return value;
        }
        static string FrozenController(){
            // Binary resource, exactly 32 bytes. Embedded in the approved parent
            // before its measurement. Never resolve from launch-supplied metadata.
            using var s=typeof(Startup05).Assembly.GetManifestResourceStream("ApprovedController05")
                         ??throw new InvalidDataException();
            byte[] expected=new byte[32];s.ReadExactly(expected);
            Need(s.ReadByte()==-1&&expected.Any(x=>x!=0));return Hex(expected);
        }
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct ProcEntry {
            public uint Size,Usage,Id;
            public nuint Heap;
            public uint Mod,Threads,Parent;
            public int Priority;
            public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Name;
        }
        [DllImport(K)] static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags,uint pid);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool Process32FirstW(SafeFileHandle h,ref ProcEntry p);
        [DllImport(K,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool Process32NextW(SafeFileHandle h,ref ProcEntry p);
        static void Parent(uint sender){
            using var snap=CreateToolhelp32Snapshot(2,0);Need(!snap.IsInvalid);
            var p=new ProcEntry{Size=(uint)Marshal.SizeOf<ProcEntry>(),Name=""};
            Need(Process32FirstW(snap,ref p));
            while(p.Id!=Environment.ProcessId)Need(Process32NextW(snap,ref p));
            Need(p.Parent==sender);
        }
        internal void Open(){
            Need(input==null&&!closed);
            string anchor=FrozenController();
            using var self=Process.GetCurrentProcess();
            long born=self.StartTime.ToUniversalTime().ToFileTimeUtc();
            until=checked(Environment.TickCount64+2100000); // only caps bootstrap I/O
            input=new SafeFileHandle(GetStdHandle(-10),true);
            Need(!input.IsInvalid&&SetHandleInformation(input.DangerousGetHandle(),1,0));
            Need(GetNamedPipeClientProcessId(input,out uint sender)&&sender>0&&sender!=Environment.ProcessId);
            Parent(sender);
            reader=new FileStream(input,FileAccess.Read,4096,false);
            var o=Receive<Origin05>(until,8192);origin=o;
            Need(o.ChildPid==Environment.ProcessId&&o.ChildBirth==born&&o.ControllerPid==sender&&
                 o.ControllerBirth>0&&o.ControllerBirth<=born&&o.Controller.Hash==anchor&&o.Entry.Path==typeof(Startup05).Assembly.Location&&
                 o.Armed>0&&o.Armed<=Environment.TickCount64&&o.Until<=checked(o.Armed+2100000)&&o.Until<=until&&o.ControllerHandle>0&&o.ResponseHandle>0&&o.ControllerHandle!=o.ResponseHandle&&
                 o.ControllerHandle!=input.DangerousGetHandle().ToInt64()&&o.ResponseHandle!=input.DangerousGetHandle().ToInt64());
            until=o.Until;
            supervisor=new SafeProcessHandle((nint)o.ControllerHandle,true);
            output=new SafeFileHandle((nint)o.ResponseHandle,true);
            Need(SetHandleInformation((nint)o.ControllerHandle,1,0)&&SetHandleInformation((nint)o.ResponseHandle,1,0));
            Need(GetNamedPipeServerProcessId(output,out uint other)&&other==sender&&GetProcessId(supervisor)==sender&&
                 GetProcessTimes(supervisor,out long start,out _,out _,out _)&&start==o.ControllerBirth);
            var path=new System.Text.StringBuilder(32768);uint length=32768;
            Need(QueryFullProcessImageNameW(supervisor,0,path,ref length)&&path.ToString()==o.Controller.Path);
            writer=new FileStream(output,FileAccess.Write,4096,false);
            locks=new Locks02(Live);locks.Hold(o.Controller);locks.Hold(o.Entry);
            // The creator remains waitable by original handle. It owns the pipe
            // ends exclusively and must close or exit on dispatch/custody loss.
            signal=new OriginalWait(supervisor.DangerousGetHandle()).Attach();
            wait=ThreadPool.RegisterWaitForSingleObject(signal,static (s,_)=>((CancellationTokenSource)s!).Cancel(),
                    loss,Remaining(until),true);
            Verify();
        }
        sealed record Reply<T>(int Seq,string Nonce,string Digest,T Body) where T:class;
        internal T Exchange<T>(string op,object payload,long cut) where T:class {
            try{
                Verify();
                int seq=checked(++sequence);
                string nonce=Hex(RandomNumberGenerator.GetBytes(32));
                var bytes=JsonSerializer.SerializeToUtf8Bytes(new{Seq=seq,Nonce=nonce,Op=op,Payload=payload});
                var digest=Hex(SHA256.HashData(bytes));
                Io(cut,()=>{
                    byte[] size=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(size,bytes.Length);
                    writer!.Write(size);writer.Write(bytes);writer.Flush();
                });
                var ack=Receive<Reply<T>>(cut,4*1024*1024);
                Verify();_=Remaining(cut);
                Need(ack.Seq==seq&&ack.Nonce==nonce&&ack.Digest==digest);
                return ack.Body??throw new InvalidDataException();
            }catch{failed=true;loss.Cancel();throw;}
        }
        public void Dispose(){
            if(closed)return;closed=true;
            bool bad=false;
            void End(Action a){try{a();}catch{bad=true;}}
            if(wait!=null)End(()=>{
                using var done=new ManualResetEvent(false);
                Need(wait.Unregister(done)&&done.WaitOne(Remaining(until))&&!loss.IsCancellationRequested);
            });
            End(()=>signal?.Dispose());End(()=>locks?.Dispose());
            End(()=>writer?.Dispose());End(()=>reader?.Dispose());
            End(()=>input?.Dispose());End(()=>output?.Dispose());End(()=>supervisor?.Dispose());
            End(()=>loss.Dispose());
            Need(!bad&&input?.IsClosed!=false&&output?.IsClosed!=false&&supervisor?.IsClosed!=false);
        }
    }
    internal static int Start05(){
        using var peer=new Peer05();
        peer.Open();
        var grant=peer.Exchange<Dispatch05>("BEGIN",new{Machine=Environment.MachineName,Pid=Environment.ProcessId,
            Parent=peer.Controller,ParentTime=peer.Birth,End=peer.End},peer.End);
        using var lease=new Launch05(peer,grant);
        lease.Prepare();
        int result=Enter05(lease);
        Need(result==0&&lease.Completed);
        return result;
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Enter05(Launch05 site){
        site.CheckOriginal();
        return BindLaunch03(site,Array.Empty<string>());
    }
}
