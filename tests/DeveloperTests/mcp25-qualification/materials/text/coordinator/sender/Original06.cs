using Pin=Site02.Authority03.Pin;
internal static partial class Coordinator01 {
    sealed unsafe class Original:IDisposable {
        [StructLayout(LayoutKind.Sequential)] struct PI {public nint Process,Thread;public uint Pid,Tid;}
        [StructLayout(LayoutKind.Explicit,Size=112)] struct Startup {
            [FieldOffset(0)] public uint Size;
            [FieldOffset(60)] public uint Flags;
            [FieldOffset(80)] public nint Input;
            [FieldOffset(88)] public nint Output;
            [FieldOffset(96)] public nint Error;
            [FieldOffset(104)] public nint List;
        }
        [DllImport(K)] static extern bool CreatePipe(out nint read,out nint write,nint sa,uint size);
        [DllImport(K)] static extern bool SetHandleInformation(nint h,uint mask,uint flags);
        [DllImport(K)] static extern bool DuplicateHandle(nint owner,nint source,nint target,out nint copy,uint access,bool inherit,uint options);
        [DllImport(K,SetLastError=true)] static extern bool InitializeProcThreadAttributeList(nint list,int count,int flags,ref nuint bytes);
        [DllImport(K)] static extern bool UpdateProcThreadAttribute(nint list,uint flags,nuint attribute,void* value,nuint size,nint old,nint prior);
        [DllImport(K)] static extern void DeleteProcThreadAttributeList(nint list);
        [DllImport(K,ExactSpelling=true,CharSet=CharSet.Unicode)]
        static extern bool CreateProcessW(string image,char* command,nint pa,nint ta,bool inherit,uint flags,char* env,string dir,ref Startup si,out PI pi);
        [DllImport(K,ExactSpelling=true)] static extern nint CreateJobObjectW(nint security,nint name);
        [DllImport(K)] static extern bool SetInformationJobObject(nint job,int info,void* bytes,uint length);
        [DllImport(K)] static extern bool QueryInformationJobObject(nint job,int info,void* bytes,uint length,out uint returned);
        [DllImport(K)] static extern bool TerminateJobObject(nint job,uint code);
        [DllImport(K)] static extern bool IsProcessInJob(nint proc,nint job,out bool member);
        [DllImport(K)] static extern uint GetProcessId(nint h);
        [DllImport(K)] static extern uint GetThreadId(nint h);
        [DllImport(K)] static extern uint GetProcessIdOfThread(nint h);
        [DllImport(K)] static extern bool GetProcessTimes(nint h,out long created,out long ended,out long kernel,out long user);
        [DllImport(K,ExactSpelling=true)] static extern bool QueryFullProcessImageNameW(nint h,uint flags,char* path,ref uint size);
        [DllImport(K)] static extern uint ResumeThread(nint thread);
        [DllImport(K)] static extern uint WaitForSingleObject(nint h,uint milliseconds);
        [DllImport(K)] static extern bool GetExitCodeProcess(nint h,out uint exit);
        [DllImport(K)] static extern bool CloseHandle(nint h);
        [DllImport(K,SetLastError=true)] static extern bool ReadFile(nint h,byte* b,uint size,out uint read,nint op);
        [DllImport(K)] static extern bool WriteFile(nint h,byte* b,uint size,out uint wrote,nint op);
        readonly HashSet<nint> handles=new();
        readonly object fence=new();
        readonly ManualResetEventSlim armed=new(),done=new();
        readonly CancellationToken loss;
        readonly Thread guard;
        readonly List<Thread> drains=new();
        readonly long end;
        long until;
        bool watching,finished;volatile bool failed,closeFailed;
        nint job,send,receive;
        PI pi;
        long birth;
        byte[]? stdout,stderr;
        uint lastTotal;
        internal uint Pid=>pi.Pid;
        internal long Birth=>birth;
        internal long ParentBirth {get;private set;}
        internal Original(long last,CancellationToken stop){
            end=until=last;loss=stop;
            guard=new Thread(Watch){IsBackground=true};
        }
        int Left(){long n=Volatile.Read(ref until)-Environment.TickCount64;Need(n>0&&n<=2100000);return (int)n;}
        void Timely(){Need(!failed&&!loss.IsCancellationRequested);_=Left();}
        void Reject(){
            lock(fence){
                failed=true;
                if(job!=0&&!TerminateJobObject(job,0x41006))closeFailed=true;
            }
        }
        void Watch(){
            try{
                armed.Set();
                while(!done.IsSet){
                    loss.ThrowIfCancellationRequested();
                    done.Wait(Math.Min(Left(),50),loss);
                }
            }catch{Reject();}
        }
        internal void Cut(long deadline){
            lock(fence){Timely();Need(deadline<=end);Volatile.Write(ref until,deadline);Timely();}
        }
        nint Take(nint h){Need(h!=0&&h!=-1&&handles.Add(h));return h;}
        void Drop(nint h){
            Need(handles.Remove(h));
            if(!CloseHandle(h)){closeFailed=true;throw new IOException();}
        }
        nint Pipe(bool input,out nint local){
            Need(CreatePipe(out var r,out var w,0,0));
            Take(r);Take(w);local=input?w:r;
            nint remote=input?r:w;Need(SetHandleInformation(remote,1,1));return remote;
        }
        internal void Live(){
            lock(fence)Timely();
            Need(WaitForSingleObject(pi.Process,0)==258&&GetProcessId(pi.Process)==pi.Pid&&
                 GetProcessTimes(pi.Process,out long value,out _,out _,out _)&&value==birth&&
                 IsProcessInJob(pi.Process,job,out bool member)&&member);
        }
        static string Block(){
            string[] keys={"SystemRoot","WINDIR","SystemDrive","ProgramData","ProgramFiles","ProgramFiles(x86)","ProgramW6432",
                "USERPROFILE","LOCALAPPDATA","APPDATA","TEMP","TMP","COMSPEC","GITHUB_REPOSITORY","GITHUB_REF",
                "GITHUB_JOB","GITHUB_EVENT_NAME","GITHUB_RUN_NUMBER","GITHUB_RUN_ATTEMPT","GITHUB_WORKFLOW_REF",
                "GITHUB_SHA","GITHUB_WORKFLOW_SHA","GITHUB_RUN_ID","GITHUB_ACTOR_ID","GITHUB_ACTOR","GITHUB_TRIGGERING_ACTOR",
                "RUNNER_ENVIRONMENT","RUNNER_OS","RUNNER_ARCH","RUNNER_TEMP","MCP25_RELEASE","MCP25_ALLOCATION"};
            var values=keys.Select(k=>k+"="+Env(k)).Concat(new[]{
                "DOTNET_CLI_TELEMETRY_OPTOUT=1","POWERSHELL_TELEMETRY_OPTOUT=1","VSCMD_SKIP_SENDTELEMETRY=1",
                @"PATH="+Env("SystemRoot")+@"\System32"}).Order(StringComparer.OrdinalIgnoreCase);
            return string.Join("\0",values)+"\0\0";
        }
        internal void Start(Dispatch05 g,Pin controller,long gStart){
            var entry=g.Coordinator.Single(x=>Path.GetFileName(x.Path)=="Coordinator.dll");
            var mux=g.Registered.Single(x=>x.Path==@"C:\Program Files\dotnet\dotnet.exe");
            string dir=Path.GetDirectoryName(entry.Path)!;
            Need(!entry.Path.Contains('"')&&Path.IsPathFullyQualified(entry.Path));
            job=Take(CreateJobObjectW(0,0));
            byte* limits=stackalloc byte[144];new Span<byte>(limits,144).Clear();*(uint*)(limits+16)=0x2000;
            Need(SetInformationJobObject(job,9,limits,144));
            nint input=Pipe(true,out send),reply=Pipe(false,out receive);
            nint output=Pipe(false,out var std),error=Pipe(false,out var err);
            Need(DuplicateHandle(-1,-1,-1,out nint owner,0x101000,true,0));Take(owner);
            Need(GetProcessTimes(-1,out long born,out _,out _,out _));
            ParentBirth=born;
            nint* allow=stackalloc nint[5]{input,reply,output,error,owner};
            var si=new Startup{Size=112,Flags=0x100,Input=input,Output=output,Error=error};
            nuint size=0;
            Need(!InitializeProcThreadAttributeList(0,2,0,ref size)&&Marshal.GetLastPInvokeError()==122&&size>0&&size<=65536);
            si.List=Marshal.AllocHGlobal(checked((int)size));
            bool ready=false;
            try{
                Need(InitializeProcThreadAttributeList(si.List,2,0,ref size));ready=true;
                nint domain=job;
                Need(UpdateProcThreadAttribute(si.List,0,0x20002,allow,40,0,0)&&
                     UpdateProcThreadAttribute(si.List,0,0x2000D,&domain,8,0,0));
                guard.Start();watching=true;Need(armed.Wait(Left(),loss));
                Cut(g.Stages[0].Plan.Until);
                fixed(char* args=("\""+mux.Path+"\" \""+entry.Path+"\"\0").ToCharArray())
                fixed(char* block=Block()){
                    Need(CreateProcessW(mux.Path,args,0,0,true,0x08080404,block,dir,ref si,out PI child));
                    pi=child;Take(child.Process);Take(child.Thread);
                }
            }finally{
                if(ready)DeleteProcThreadAttributeList(si.List);
                Marshal.FreeHGlobal(si.List);
            }
            // Retain the inherited numeric values for Origin, never use them locally again.
            long remoteOwner=(long)owner,remoteReply=(long)reply;
            for(int i=0;i<5;i++)Drop(allow[i]);
            uint length=32768;char* path=stackalloc char[32768];
            Need(pi.Pid>0&&pi.Tid>0&&GetThreadId(pi.Thread)==pi.Tid&&GetProcessIdOfThread(pi.Thread)==pi.Pid&&
                 GetProcessTimes(pi.Process,out birth,out _,out _,out _)&&birth>=born&&
                 QueryFullProcessImageNameW(pi.Process,0,path,ref length)&&new string(path,0,(int)length)==mux.Path);
            Live();
            Capture(std,true);Capture(err,false);
            lock(fence){Timely();Need(ResumeThread(pi.Thread)==1);}
            Live();
            Write(Json(new{ControllerHandle=remoteOwner,ResponseHandle=remoteReply,ControllerPid=Environment.ProcessId,
                ControllerBirth=born,ChildPid=pi.Pid,ChildBirth=birth,Controller=controller,Entry=entry,Armed=gStart,Until=end}));
        }
        static int Read(nint h,Span<byte> destination){
            fixed(byte* p=destination){
                if(ReadFile(h,p,(uint)destination.Length,out uint n,0)){Need(n>0);return checked((int)n);}
                if(Marshal.GetLastPInvokeError()==109)return 0;
                throw new IOException();
            }
        }
        static byte[] Exact(nint h,int length){
            var result=new byte[length];
            for(int i=0;i<length;){
                int n=Read(h,result.AsSpan(i));Need(n>0);i+=n;
            }
            return result;
        }
        internal byte[] Receive(){
            Live();int n=BinaryPrimitives.ReadInt32LittleEndian(Exact(receive,4));
            Need(n>0&&n<=4194304);var bytes=Exact(receive,n);Live();return bytes;
        }
        internal void Write(byte[] bytes){
            Live();Need(bytes.Length>0&&bytes.Length<=4194304);
            byte[] packet=new byte[bytes.Length+4];BinaryPrimitives.WriteInt32LittleEndian(packet,bytes.Length);
            bytes.CopyTo(packet,4);
            fixed(byte* p=packet)Need(WriteFile(send,p,(uint)packet.Length,out uint n,0)&&n==packet.Length);
            lock(fence)Timely();
        }
        void Capture(nint h,bool output){
            var reader=new Thread(()=>{
                try{
                    byte[] buffer=new byte[8193];int count=0;
                    while(true){
                        int n=Read(h,buffer.AsSpan(count));if(n==0)break;
                        count+=n;Need(count<buffer.Length&&output);
                    }
                    if(output)stdout=buffer[..count];else stderr=buffer[..count];
                }catch{Reject();}
            }){IsBackground=true};
            reader.Start();drains.Add(reader);
        }
        internal void Account(bool terminal){
            byte* info=stackalloc byte[48];
            Need(QueryInformationJobObject(job,1,info,48,out var size)&&size==48&&
                 *(uint*)(info+40)==(terminal?0u:1u)&&*(uint*)(info+44)==0&&(terminal?*(uint*)(info+36)==lastTotal:*(uint*)(info+36)>lastTotal));
            lastTotal=*(uint*)(info+36);
            if(!terminal)Live();
        }
        internal string Finish(){
            Need(WaitForSingleObject(pi.Process,(uint)Left())==0&&GetExitCodeProcess(pi.Process,out uint rc)&&rc==0&&
                 WaitForSingleObject(pi.Thread,0)==0);
            foreach(var reader in drains)Need(reader.Join(Left()));
            Need(drains.Count==2&&stdout!=null&&stderr?.Length==0&&Read(receive,new byte[1])==0);
            Account(true);
            lock(fence){Timely();finished=true;}
            return new UTF8Encoding(false,true).GetString(stdout!);
        }
        int Budget()=>checked((int)Math.Clamp(end-Environment.TickCount64,0,2100000));
        public void Dispose(){
            if(!finished)Reject();
            done.Set();
            if(watching)Need(guard.Join(Budget()));
            if(!finished&&pi.Process!=0){
                if(WaitForSingleObject(pi.Process,(uint)Budget())!=0||!GetExitCodeProcess(pi.Process,out _))closeFailed=true;
                byte* counts=stackalloc byte[48];
                if(!QueryInformationJobObject(job,1,counts,48,out uint got)||got!=48||*(uint*)(counts+40)!=0)closeFailed=true;
            }
            foreach(var reader in drains)Need(reader.Join(Budget()));
            foreach(var h in handles.Where(h=>h!=job).ToArray())try{Drop(h);}catch{closeFailed=true;}
            if(job!=0)try{Drop(job);}catch{closeFailed=true;}
            done.Dispose();armed.Dispose();
            Need(finished&&!failed&&!closeFailed&&handles.Count==0);Fresh(end);
        }
    }
}
