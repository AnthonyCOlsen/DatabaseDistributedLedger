using System.Runtime.InteropServices;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private static MutationDatabaseTarget PushTarget(Guid fixture)
    {
        using var key = new SigningIdentity(fixture, new byte[32]); // synthetic only
        string root = Path.Combine(Repository(), "local", "push-" + fixture.ToString("N"));
        return new(Path.Combine(root,"sample.DLDB"), Path.Combine(root,"sample"), fixture,
            Binary.Hex(key.PublicKey), new string('b',64), new string('c',128));
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int CheckSession(IntPtr generation, IntPtr hash);

    [DllImport("ProjectionPushControls.dll", CallingConvention=CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
    private static extern int ProjectionControl([MarshalAs(UnmanagedType.LPUTF8Str)]string path,
        [MarshalAs(UnmanagedType.LPUTF8Str)]string image, byte[] identity, byte[] generation,
        byte[] hash, CheckSession check, int mode);

    [DllImport("ProjectionPushControls.dll", CallingConvention=CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
    private static extern int TestImage([Out]byte[] output, int capacity, byte[] map, int length, int value);

    private static readonly string[] NativeCases = ["idle", "unstepped", "cursor", "lost", "advance", "reopened", "deferred",
        "nomem-reset", "nomem-finalize"];

    [SupportedOSPlatform("windows")]
    internal static void PushNative()
    {
        foreach (var mode in NativeCases.Where(m => m != "reopened").Append("history-swap"))
            Check("native " + mode, () => ExercisePush(mode).GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("windows")]
    internal static int ProjectionPushReader(Guid fixture, int native=-1)
    {
        var target = PushTarget(fixture);
        string name = "uddl-test-" + fixture.ToString("N");
        using var key = new SigningIdentity(fixture, new byte[32]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var session = new ProjectionSession(target);
        using var pin = new FileStream(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf),
            FileMode.Open, FileAccess.Read, FileShare.Read);
        var pipe = new MutationPipeClient(target, new(key,target), name);
        MutationPipeReply reply;
        try { reply = session.Open(pipe, Guid.NewGuid(), deadline.Token).GetAwaiter().GetResult(); }
        catch(LedgerException error)
        {
            Console.WriteLine("OPEN threw "+error.Code);
            return 1;
        }
        if(!reply.Retrieved)
        {
            var rc=MutationNativeBridge.ProjectionRefusal(reply.Code,false,reply.PossibleSubmission,reply.ReplayNativeExtendedCode);
            Console.WriteLine($"OPEN {rc} {reply.Code}");
            Assert(!session.Retired && reply.ProjectionRead is null && !reply.PossibleSubmission);
            Assert(session.Acquire(Guid.NewGuid(),Guid.NewGuid(),()=>{}) is null);
            return 0;
        }
        Assert(reply.Retrieved && reply.ProjectionRead is not null, reply.Code);
        Guid generation = reply.ProjectionRead!.Generation;
        int checks = 0;
        for(int i=0;i<32;i++)
            Assert(session.Acquire(Guid.NewGuid(),generation,()=>checks++)?.Generation == generation);
        Assert(checks == 32);
        Console.WriteLine("ADMITTED " + generation);
        if(native>=0)
        {
            pin.Dispose(); // native operations now own their own real pins
            int Verify(IntPtr pointer, IntPtr hash)
            {
                try
                {
                    byte[] id = new byte[16];
                    Marshal.Copy(pointer,id,0,16);
                    var read = session.Acquire(Guid.NewGuid(),new Guid(id,true),()=>{},
                        () => new MutationPipeClient(target, new(key,target), name+"-refresh"), deadline.Token);
                    if (read is null)
                    {
                        byte[] result = new byte[136];
                        int code=MutationNativeBridge.UnavailableProjection(session,result);
                        if (!result.AsSpan(56).StartsWith(code==4 ? "REPLAY_REOPEN_REQUIRED\0"u8 : "READ_BARRIER_UNAVAILABLE\0"u8))
                            return 10;
                        return code;
                    }
                    Marshal.Copy(Convert.FromHexString(read.ImageHash!),0,hash,64);
                    return 0;
                }
                catch { return 10; }
            }
            int line = ProjectionControl(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf),
                target.DatabasePath, ProjectionReadFence.Identity(target)[8..], Binary.GuidBytes(generation),
                Convert.FromHexString(reply.ProjectionRead.ImageHash!), Verify, native);
            Assert(line==0,"Native control failed on line "+line);
            if(native is 7 or 8) Assert(session.Retired);
            return 0;
        }
        string? command = Console.In.ReadLineAsync(deadline.Token).AsTask().GetAwaiter().GetResult();
        if(command is "accept-defer" or "accept-replay" or "accept-unknown")
        {
            int calls=0;
            MutationRoutedProjectionRead? Again() => session.Acquire(Guid.NewGuid(),generation,()=>{},
                () => new MutationPipeClient(target,new(key,target),name+"-"+(++calls)),deadline.Token);
            Assert(Again() is null && calls==1);
            bool retired=command=="accept-replay";
            Assert(session.Retired==retired);
            Assert(MutationNativeBridge.UnavailableProjection(session,new byte[136])==(retired ? 4 : 5));
            if(command=="accept-defer")
            {
                Console.WriteLine("DEFERRED");
                Assert(Console.In.ReadLineAsync(deadline.Token).AsTask().GetAwaiter().GetResult()=="next");
                Assert(Again()?.Generation==generation && calls==2);
                Assert(Again()?.Generation==generation && calls==2);
            }
            else Assert(Again() is null && session.Retired==retired && calls==1);
            return 0;
        }
        if(command is "config" or "history" or "history-retire" or "refresh-loss")
        {
            int calls=0;
            MutationRoutedProjectionRead? CheckAgain() => session.Acquire(Guid.NewGuid(),generation,()=>{},
                () => new MutationPipeClient(target,new(key,target),name+"-"+(++calls)),deadline.Token);
            if(command!="config")
            {
                Assert(CheckAgain() is null && !session.Retired && calls==1);
                if(command=="refresh-loss")
                {
                    Assert(CheckAgain() is null && !session.Retired && calls==1);
                    return 0;
                }
                Console.WriteLine("DEFERRED");
                Assert(Console.In.ReadLineAsync(deadline.Token).AsTask().GetAwaiter().GetResult()=="next");
            }
            if(command=="history-retire")
            {
                Assert(CheckAgain() is null && session.Retired && calls==2);
                Assert(CheckAgain() is null && session.Retired && calls==2);
            }
            else
            {
                Assert(CheckAgain()?.Generation==generation && !session.Retired);
                Assert(CheckAgain()?.Generation==generation && calls==(command=="config"?1:2));
            }
            return 0;
        }
        if(command == "miss")
        {
            pin.Dispose();
            Console.WriteLine("UNPINNED");
            Assert(Console.In.ReadLineAsync(deadline.Token).AsTask().GetAwaiter().GetResult() == "resume");
            using var next = new FileStream(Path.Combine(target.InstanceRoot, ProjectionReadFence.Leaf),
                FileMode.Open, FileAccess.Read, FileShare.Read);
            Assert(session.Acquire(Guid.NewGuid(), generation, ()=>{}) is null);
        }
        else
        {
            Assert(command is "retire" or "wrong");
            Assert(session.Acquire(Guid.NewGuid(),command == "wrong" ? Guid.NewGuid() : generation,()=>{}) is null);
        }
        Assert(session.Acquire(Guid.NewGuid(),generation,()=>{}) is null);
        return 0;
    }

    [SupportedOSPlatform("windows")]
    internal static void RunProjectionPush()
    {
        Check("initial and unconfirmed projection refuse registration", () =>
        {
            var cold = new ProjectionReconstruction(PushTarget(Guid.NewGuid()));
            using var unbound = new ProjectionReadiness.Subscription(Stream.Null);
            Throws("REPLAY_IN_PROGRESS", () => cold.Subscribe(unbound,long.MinValue));
            Assert(MutationNativeBridge.ProjectionRefusal("REPLAY_IN_PROGRESS",false,false)==5);
            Assert(ProjectionReadiness.Observe(Stream.Null)==ProjectionReadiness.State.Unknown);
        });
        Check("interrupted recovery keeps an uncertain image unavailable", () =>
        {
            var fixture=new ProjectionReconstruction(PushTarget(Guid.NewGuid()));
            var owner=new ProjectionApplicationContext();
            var prior=new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(),Guid.NewGuid(),
                new string('a',128), new string('b',128),0,new Dictionary<Guid,string>(),0);
            fixture.RestoreVerified(owner,prior);
            using(fixture.BeginDrain(recovering:true)) Assert(!fixture.Observe().Ready);
            Assert(!fixture.Observe().Ready);
            Throws("PROJECTOR_CONTEXT_UNAVAILABLE",()=>{ using var denied=fixture.Enter(); });
            using(fixture.BeginDrain(recovering:true))
            {
                fixture.RestoreAppend(owner,prior,true);
                Assert(!fixture.Observe().Ready);
            }
            Assert(fixture.Observe().Ready);
            Throws("REPLAY_REOPEN_REQUIRED",()=>fixture.RequireSameGeneration(Guid.NewGuid()));
        });
        Check("age crossing inside prior cut expires observation, later suffix does not", () =>
        {
            SignedBlock E(long t) => new(new string('b',64),Guid.NewGuid(),t,[],0,new(0x11),[],[(byte)t]);
            var middle=E(20); var first=E(10); var suffix=E(30);
            var progress = new ProjectionStagingWriter.VerifiedProgress(Guid.NewGuid(),Guid.NewGuid(),
                new string('a',128), new string('b',128),0,new Dictionary<Guid,string>{{middle.Id,middle.Hash}},0);
            Assert(MutationService.ReadHorizon([first,middle,suffix],progress,1)==(20L,1010L));
            Assert(MutationService.ReadHorizon([middle,suffix],progress,1)==(20L,long.MaxValue));
            Throws("REPLAY_IN_PROGRESS",()=>MutationService.ReadHorizon([suffix],progress,1));
        });
        foreach(string mode in new[]{"held","miss","identical","disconnect","wrong","owner","reconcile","drain","changed","miss-identical","missing","config","history","history-retire","refresh-loss",
            "accept-defer","accept-replay","accept-unknown","fresh-replay"})
            Check("two-process projection push " + mode, () => ExercisePush(mode).GetAwaiter().GetResult());
    }

    [SupportedOSPlatform("windows")]
    private static async Task ExercisePush(string mode, Guid? reuse = null,
        ProjectionReconstruction? restored = null, ProjectionStagingWriter.VerifiedProgress? next = null)
    {
        Guid fixture = reuse ?? Guid.NewGuid();
        var target = PushTarget(fixture);
        var files = new DurableFiles();
        Directory.CreateDirectory(target.InstanceRoot);
        int native = Array.IndexOf(NativeCases,mode=="history-swap" ? "unstepped" : mode);
        Guid generation = next?.Generation ?? Guid.NewGuid();
        var table = new ProjectionIdentityMap.TableAddress(2,Guid.NewGuid(),[Guid.NewGuid()],[(1,Guid.NewGuid())]);
        byte[] Database(Guid gen, int value)
        {
            var map=ProjectionIdentityMap.Encode(target,gen,2,[table]);
            byte[] output = new byte[65536];
            int n=TestImage(output,output.Length,map,map.Length,value);
            Assert(n>0,"test image "+n);
            return output[..n];
        }
        byte[] bytes = native<0 ? new byte[512] :
            reuse is null ? Database(generation,42) : File.ReadAllBytes(target.DatabasePath);
        if (reuse is null)
        {
            files.Publish(target.DatabasePath,bytes);
            using (ProjectionReadFence.AcquireWriter(target, files)) { }
        }
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var host = new MutationHost([]);
        var owner = new ProjectionApplicationContext();
        var coordinator = restored ?? new ProjectionReconstruction(target);
        ProjectionStagingWriter.VerifiedProgress Image() => new(generation,Guid.NewGuid(),
            Binary.Hex(SHA512.HashData(bytes)),new string('d',128),0,new Dictionary<Guid,string>(),0);
        var image = next ?? Image();
        if (next is null) coordinator.RestoreVerified(owner,image);
        ProjectionStagingWriter.VerifiedProgress? successor = null;
        using var listener = new MutationPipeServer(host,"uddl-test-"+fixture.ToString("N")).Bind();
        using var subscription = new ProjectionReadiness.Subscription(listener);
        var accept = listener.WaitForConnectionAsync(stop.Token);
        var start = new ProcessStartInfo("dotnet") { UseShellExecute=false, RedirectStandardInput=true,
            RedirectStandardOutput=true, CreateNoWindow=true };
        start.ArgumentList.Add(typeof(Tests).Assembly.Location);
        start.ArgumentList.Add(native>=0 ? "--projection-push-native-reader" : "--projection-push-reader");
        start.ArgumentList.Add(fixture.ToString("N"));
        if(native>=0)start.ArgumentList.Add(native.ToString());
        using var reader = Process.Start(start)!;
        try
        {
            await accept;
            // Synthetic service boundary. Use the real checked client, signed challenge,
            // verified reply codec, coordinator and transport rather than setting a flag.
            async Task Serve(NamedPipeServerStream listener, ProjectionReadiness.Subscription subscription, Guid? previous, byte? control=null)
            {
                using var challenges = new MutationAuthenticatedCall.Challenges();
                for(int i=0;i<2;i++)
                {
                    var call = MutationPipeProtocol.Decode(await MutationPipeProtocol.Read(listener,stop.Token));
                    Assert(call.Challenge == (i==0) && call.Operation == MutationCallOperation.AcquireProjectionRead &&
                        call.Position == MutationCallBinding.SubscribePinned && call.Target == target && call.ProjectionGeneration == previous);
                    var binding = MutationCallBinding.Create(target,call.Operation,call.Request,position:call.Position,projectionGeneration:previous)
                        with {Diagnostic=call.Diagnostic};
                    object data;
                    if(i==0) data = challenges.Issue(binding);
                    else
                    {
                        _ = challenges.Consume(binding,call.Proof!);
                        if(previous is {} original)
                        {
                            try
                            {
                                coordinator.RequireSameGeneration(original);
                                Errors.Require(coordinator.Observe().Ready,"REPLAY_IN_PROGRESS",4,"Pending.");
                            }
                            catch(LedgerException e) when(e.Code is "REPLAY_IN_PROGRESS" or "REPLAY_REOPEN_REQUIRED")
                            {
                                await MutationPipeProtocol.Write(listener,JsonSerializer.SerializeToUtf8Bytes(new {
                                    version=1,request_id=call.Request,operation=(int)call.Operation,
                                    binding=MutationPipeProtocol.ReplyBinding(call),ok=false,data=(object?)null,
                                    error=new {code=e.Code,possible_submission=false,next=MutationPipeProtocol.DiagnosticNext(call.Operation)}
                                }),stop.Token);
                                return;
                            }
                        }
                        var selected = coordinator.Subscribe(subscription,10);
                        Assert(coordinator.IsLaterEvent(new(target.LedgerId,Guid.NewGuid(),11,[],0,new(0x11),[],[])));
                        Assert(!coordinator.IsLaterEvent(new(target.LedgerId,Guid.NewGuid(),10,[],0,new(0x11),[],[])));
                        Assert(!coordinator.IsLaterEvent(new(target.LedgerId,Guid.NewGuid(),11,[],0,new(0x20),[],[])));
                        data = new MutationRoutedProjectionRead(target,call.Request,selected.Generation,false,selected.ImageHash)
                            { ValidBeforeUtcMs = long.MaxValue };
                    }
                    var body=JsonSerializer.SerializeToUtf8Bytes(new {
                        version=1, request_id=call.Request,operation=(int)call.Operation,
                        binding=MutationPipeProtocol.ReplyBinding(call),ok=true,data,error=(object?)null
                    });
                    if(i==1 && control is byte signal)
                    {
                        // Queue the exact reply and control together, with no scheduling race.
                        using var frame=new MemoryStream();
                        await MutationPipeProtocol.Write(frame,body,stop.Token);
                        frame.WriteByte(signal);
                        await listener.WriteAsync(frame.ToArray(),stop.Token);
                    }
                    else await MutationPipeProtocol.Write(listener,body,stop.Token);
                }
                subscription.Published();
            }
            if(mode=="fresh-replay")
            {
                // A fresh handle has no prior generation to retire or refresh.
                await Serve(listener,subscription,null,(byte)ProjectionReadiness.State.Replay);
                string? response=await reader.StandardOutput.ReadLineAsync(stop.Token);
                Console.WriteLine($"fresh-replay {response}");
                Assert(response=="OPEN 5 REPLAY_IN_PROGRESS","fresh OPEN returned "+response);
                await reader.WaitForExitAsync(stop.Token);
                Assert(reader.ExitCode==0);
                using var writer=ProjectionReadFence.AcquireWriter(target,files,true);
                return;
            }
            await Serve(listener,subscription,null);
            var extra = listener.ReadAsync(new byte[1],stop.Token).AsTask();
            Assert(await reader.StandardOutput.ReadLineAsync(stop.Token) == "ADMITTED "+image.Generation);
            Assert(!extra.IsCompleted,"unexpected client bytes after registration");
            async Task Refresh(string suffix,string command,bool disconnect=false,byte? control=null)
            {
                using var pipe=new MutationPipeServer(host,"uddl-test-"+fixture.ToString("N")+"-"+suffix).Bind();
                using var updated=new ProjectionReadiness.Subscription(pipe);
                var waiting=pipe.WaitForConnectionAsync(stop.Token);
                await reader.StandardInput.WriteLineAsync(command);
                await waiting;
                if(disconnect) pipe.Disconnect();
                else await Serve(pipe,updated,image.Generation,control);
                // Like MutationStreamServer, leave an unbound refusal readable
                // until the client closes. Disconnect can discard the queued reply.
                if(control.HasValue || (!disconnect && !updated.Bound))
                    Assert(await pipe.ReadAsync(new byte[1],stop.Token)==0);
                else if(updated.Bound) await reader.WaitForExitAsync(stop.Token);
            }
            if(mode is "accept-defer" or "accept-replay" or "accept-unknown")
            {
                coordinator.RevalidateReaders();
                byte signal=mode switch {
                    "accept-defer" => (byte)ProjectionReadiness.State.Revalidate,
                    "accept-replay" => (byte)ProjectionReadiness.State.Replay,
                    _ => 255
                };
                await Refresh("1",mode,control:signal);
                if(mode=="accept-defer")
                {
                    Assert(await reader.StandardOutput.ReadLineAsync(stop.Token)=="DEFERRED");
                    await Refresh("2","next");
                }
            }
            else if(mode is "config" or "history" or "history-retire" or "refresh-loss")
            {
                coordinator.RevalidateReaders();
                if(mode!="config") coordinator.RequireReconciliation(revalidateReaders:true);
                await Refresh("1",mode,mode=="refresh-loss");
                if(mode is "history" or "history-retire")
                {
                    Assert(await reader.StandardOutput.ReadLineAsync(stop.Token)=="DEFERRED");
                    Throws("REPLAY_IN_PROGRESS",()=>{using var blocked=ProjectionReadFence.AcquireWriter(target,files,true);});
                    if(mode=="history") coordinator.RestoreAppend(owner,image,true);
                    else coordinator.FenceForReplay();
                    await Refresh("2","next");
                }
            }
            else if(native>=0)
            {
                if(mode!="reopened")
                {
                    bool memoryFault = mode is "nomem-reset" or "nomem-finalize";
                    Assert(await reader.StandardOutput.ReadLineAsync(stop.Token)==
                        (memoryFault ? "NATIVE_NOMEM_READY" : "NATIVE_READY"));
                    Assert(!extra.IsCompleted);
                    if(mode=="history-swap")
                    {
                        coordinator.RevalidateReaders();
                        coordinator.FenceForReplay();
                        using(ProjectionReadFence.AcquireWriter(target,files,true))
                        {
                            var attempt=coordinator.Acquire(owner,Guid.NewGuid());
                            generation=attempt.Generation;
                            Assert(generation!=image.Generation);
                            bytes=Database(generation,84);
                            files.Publish(target.DatabasePath+".test-stage",bytes);
                            files.Move(target.DatabasePath+".test-stage",target.DatabasePath,replace:true);
                            successor=Image();
                            coordinator.CompleteVerified(attempt,owner,generation,successor.ImageHash,successor);
                        }
                        await Refresh("refresh","x");
                    }
                    else if(mode=="lost") listener.Dispose();
                    else if(mode is "advance" or "deferred")
                    {
                        using(coordinator.BeginDrain())
                        {
                            Assert(!coordinator.Observe().Ready);
                            Throws("REPLAY_IN_PROGRESS",()=>{using var denied=coordinator.Enter(generation);});
                            if(mode=="deferred")
                                Throws("REPLAY_IN_PROGRESS",()=>{using var blocked=ProjectionReadFence.AcquireWriter(target,files,true);});
                            else
                            {
                                using var writer=ProjectionReadFence.AcquireWriter(target,files,true);
                                bytes=Database(generation,84);
                                coordinator.AdvanceVerified(owner,image,()=>{
                                    files.Publish(target.DatabasePath+".test-stage",bytes);
                                    files.Move(target.DatabasePath+".test-stage",target.DatabasePath,replace:true);
                                    return Image();
                                });
                                Assert(!coordinator.Observe().Ready);
                            }
                        }
                        Assert(coordinator.Observe().Ready);
                        using var nextPipe=new MutationPipeServer(host,"uddl-test-"+fixture.ToString("N")+"-refresh").Bind();
                        using var updated=new ProjectionReadiness.Subscription(nextPipe);
                        var waiting=nextPipe.WaitForConnectionAsync(stop.Token);
                        await reader.StandardInput.WriteLineAsync("x");
                        await waiting;
                        await Serve(nextPipe,updated,generation);
                        await reader.WaitForExitAsync(stop.Token);
                    }
                    else coordinator.FenceForReplay();
                    if(mode is not ("advance" or "deferred" or "history-swap")) await reader.StandardInput.WriteLineAsync("x");
                    if(memoryFault)
                        Assert(await reader.StandardOutput.ReadLineAsync(stop.Token)==
                            (mode=="nomem-reset" ? "NOMEM_RESET_CLOSED" : "NOMEM_FINALIZE_CLOSED"));
                }
            }
            else if(mode is "miss" or "identical" or "changed" or "miss-identical" or "missing")
            {
                await reader.StandardInput.WriteLineAsync("miss");
                Assert(await reader.StandardOutput.ReadLineAsync(stop.Token)=="UNPINNED");
                // "changed" deliberately omits the push to check image evidence.
                // "identical" makes only the authenticated generation change observable.
                if(mode is "miss" or "identical")coordinator.FenceForReplay();
                using(var writer=ProjectionReadFence.AcquireWriter(target,files,true))
                {
                    if(mode is "miss" or "changed") bytes[0]=1;
                    var stage=target.DatabasePath+".test-stage";
                    files.Publish(stage,bytes);
                    files.Move(stage,target.DatabasePath,replace:true);
                    var verified=Image();
                    Assert(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath,verified.ImageHash));
                    if(mode=="missing") files.Move(target.DatabasePath,stage,replace:false);
                    if(mode is "miss" or "identical")
                    {
                        var attempt=coordinator.Acquire(owner,Guid.NewGuid());
                        successor=verified with { Generation=attempt.Generation };
                        Assert(successor.Generation!=image.Generation);
                        coordinator.CompleteVerified(attempt,owner,successor.Generation,successor.ImageHash,successor);
                    }
                }
                await reader.StandardInput.WriteLineAsync("resume");
            }
            else
            {
                if(mode=="owner") owner.Disconnect();
                if(mode=="reconcile") coordinator.RequireReconciliation();
                if(mode=="disconnect" || mode=="fresh") listener.Dispose();
                if(mode=="drain")
                {
                    using var drain=coordinator.BeginDrain();
                    Assert(!coordinator.Observe().Ready);
                    Throws("REPLAY_IN_PROGRESS",()=> { using var blocked=ProjectionReadFence.AcquireWriter(target,files,true); });
                    Throws("REPLAY_IN_PROGRESS",()=> { using var late=coordinator.Enter(); });
                }
                if(mode=="held")
                {
                    coordinator.FenceForReplay();
                    Throws("REPLAY_IN_PROGRESS",()=>{ using var denied=coordinator.Enter(); });
                    Throws("REPLAY_REOPEN_REQUIRED",()=>coordinator.RequireSameGeneration(generation));
                    Throws("REPLAY_IN_PROGRESS",()=> { using var blocked=ProjectionReadFence.AcquireWriter(target,files,true); });
                }
                await reader.StandardInput.WriteLineAsync(mode=="wrong" ? "wrong" : "retire");
            }
            await reader.WaitForExitAsync(stop.Token);
            Assert(reader.ExitCode==0);
            try { Assert(await extra==0); }
            catch(IOException) when(mode!="wrong") {}
            catch(ObjectDisposedException) when(mode is "disconnect" or "fresh" or "lost") {}
            using(ProjectionReadFence.AcquireWriter(target,files,true))
            {
                if(mode=="idle")
                {
                    var attempt=coordinator.Acquire(owner,Guid.NewGuid());
                    generation=attempt.Generation;
                    bytes=Database(generation,84);
                    files.Publish(target.DatabasePath+".test-stage",bytes);
                    files.Move(target.DatabasePath+".test-stage",target.DatabasePath,replace:true);
                    successor=Image();
                    coordinator.CompleteVerified(attempt,owner,generation,successor.ImageHash,successor);
                }
            }
            Console.WriteLine($"PUSH {mode} authenticated_open=1 local_reads=32 healthy_extra_rpc=0 exclusive_after_release=true");
        }
        finally
        {
            if(!reader.HasExited) { reader.Kill(); await reader.WaitForExitAsync(); }
        }
        if(successor is not null)
        {
            listener.Dispose();
            await ExercisePush(native>=0 ? "reopened":"fresh",fixture,coordinator,successor);
        }
    }
}
