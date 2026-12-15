using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    // Component comparison only. Same synthetic closed bytes and physical
    // fence, with a signed acquire/release pair vs a local recheck. Neither
    // includes the installed original-key read, history discovery or SQL.
    [SupportedOSPlatform("windows")]
    internal static async Task PushCost()
    {
        foreach (int size in new[]{512,4<<20,32<<20})
        {
            var fixture=Guid.NewGuid();
            var target=PushTarget(fixture);
            Directory.CreateDirectory(target.InstanceRoot);
            var files=new DurableFiles();
            byte[] bytes=new byte[size];
            var hash=Binary.Hex(SHA512.HashData(bytes));
            files.Publish(target.DatabasePath,bytes);
            using (ProjectionReadFence.AcquireWriter(target, files)) { }
            using var pin=new FileStream(Path.Combine(target.InstanceRoot,ProjectionReadFence.Leaf),
                FileMode.Open,FileAccess.Read,FileShare.Read);
            using var key=new SigningIdentity(fixture,new byte[32]);
            using var user=WindowsIdentity.GetCurrent();
            using var host=new MutationHost([]);
            using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var owner=new ProjectionApplicationContext();
            var generation=Guid.NewGuid();
            var coordinator=new ProjectionReconstruction(target);
            coordinator.RestoreVerified(owner,new(generation,Guid.NewGuid(),hash,new string('d',128),0,new Dictionary<Guid,string>(),0));
            var leases=new ProjectionReadLeases(coordinator);
            string name="uddl-test-"+fixture.ToString("N");
            using var server=new MutationPipeServer(host,name).Bind();
            using var original=new MutationPipeClient(target,new(key,target),user.User!.Value,name);
            using var dedicated=new MutationPipeServer(host,name+"-new").Bind();
            using var sub=new ProjectionReadiness.Subscription(dedicated);
            using var session=new ProjectionSession(target);
            async Task Respond(NamedPipeServerStream channel,int count,bool subscribe)
            {
                await channel.WaitForConnectionAsync(stop.Token);
                using var challenges=new MutationAuthenticatedCall.Challenges();
                for(int i=0;i<count*2;i++)
                {
                    var call=MutationPipeProtocol.Decode(await MutationPipeProtocol.Read(channel,stop.Token));
                    bool release=call.Operation==MutationCallOperation.ReleaseProjectionRead;
                    Assert(call.Target==target && call.Challenge==(i%2==0) &&
                        call.ProjectionGeneration==(subscribe ? null : generation) &&
                        call.Position==(subscribe ? MutationCallBinding.SubscribePinned : -1));
                    var binding=MutationCallBinding.Create(target,call.Operation,call.Request,
                        position:call.Position,projectionGeneration:call.ProjectionGeneration) with { Diagnostic=call.Diagnostic };
                    object data;
                    if(call.Challenge) data=challenges.Issue(binding);
                    else
                    {
                        _=challenges.Consume(binding,call.Proof!);
                        if(release) leases.Release(owner,new(call.Request,generation));
                        else
                        {
                            Assert(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath,hash));
                            if(subscribe) coordinator.Subscribe(sub,10);
                            else leases.Acquire(owner,generation,call.Request);
                        }
                        data=new MutationRoutedProjectionRead(target,call.Request,generation,release,release?null:hash)
                            { ValidBeforeUtcMs=subscribe ? long.MaxValue : null };
                    }
                    await MutationPipeProtocol.Write(channel,JsonSerializer.SerializeToUtf8Bytes(new{
                        version=1,request_id=call.Request,operation=(int)call.Operation,
                        binding=MutationPipeProtocol.ReplyBinding(call),ok=true,data,error=(object?)null
                    }),stop.Token);
                }
            }
            const int rounds=11;
            var serving=Respond(server,rounds*2,false);
            var registration=Respond(dedicated,1,true);
            Assert((await session.Open(new(target,new(key,target),user.User.Value,name+"-new"),Guid.NewGuid(),stop.Token)).Retrieved);
            await registration;
            sub.Published();
            var local=new List<double>();var remote=new List<double>();var scan=new List<double>();
            for(int i=0;i<rounds;i++)
            {
                var id=Guid.NewGuid();
                long started=Stopwatch.GetTimestamp();
                Assert((await original.ProjectionRead(id,generation,false,-1,stop.Token)).Retrieved);
                Assert((await original.ProjectionRead(id,generation,true,-1,stop.Token)).Retrieved);
                double pair=Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                started=Stopwatch.GetTimestamp();
                Assert(session.Acquire(Guid.NewGuid(),generation,()=>{}) is not null);
                double gate=Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                started=Stopwatch.GetTimestamp();
                Assert(ProjectionImageInstaller.MatchesClosedImage(target.DatabasePath,hash));
                double read=Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                if(i>=2){local.Add(gate);remote.Add(pair);scan.Add(read);}
            }
            await serving;
            Console.WriteLine($"bytes={size} n=9 median_ms signed_pair_with_scan={remote.Order().ElementAt(4):F3} local_with_scan={local.Order().ElementAt(4):F3} scan_only={scan.Order().ElementAt(4):F3}");
        }
    }
}
