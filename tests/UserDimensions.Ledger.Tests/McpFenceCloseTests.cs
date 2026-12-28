#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
using System.Buffers.Binary;
using UserDimensions.Ledger;
using Expected = UserDimensions.Ledger.MutationHost.McpReadExpectation;

internal static partial class Tests
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task FenceCloseChecks(MutationDatabaseTarget target, McpModulePins pins)
    {
        static void Check(bool ok, string name)
        {
            if (!ok) throw new InvalidOperationException(name);
            Console.WriteLine("PASS fence " + name);
        }

        var grant = new MutationRoutedProjectionRead(target,
            Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"),
            Guid.Parse("fedcba98-7654-3210-0123-456789abcdef"), false, new string('a',128));
        const long owner = 0x123456789abcdef;
        var pair = Convert.FromHexString("00112233445566778899AABBCCDDEEFFFEDCBA98765432100123456789ABCDEF");
        byte[] Frame(int op, int length)
        {
            var frame = new byte[32+length];
            "UDDLNA01"u8.CopyTo(frame);
            frame[8] = (byte)op;
            BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(12), owner);
            frame[28] = (byte)length;
            return frame;
        }
        var release = Frame(18,32);
        pair.CopyTo(release,32);
        var close = Frame(10,56);
        "UDDLCLS1"u8.CopyTo(close.AsSpan(32));
        pair.CopyTo(close,40);
        close[72] = 7;
        var reply = new byte[136];
        "UDDLNR01"u8.CopyTo(reply);
        BinaryPrimitives.WriteInt64LittleEndian(reply.AsSpan(20),owner);
        "CONNECTION_CLOSED"u8.CopyTo(reply.AsSpan(56));

        using var sink = new MemoryStream();
        var receipt = new McpFenceClose(owner, grant);
        Check(receipt.Release(release) && receipt.Terminal(close) &&
            receipt.Seal(reply, Task.CompletedTask, sink), "positive committed");
        byte[] positive = sink.ToArray();
        Check(positive.Length == 40 && positive.AsSpan(8).SequenceEqual(pair) &&
            !receipt.Seal(reply, Task.CompletedTask, sink) && sink.Length == 40, "single report");
        foreach (var step in new[] {release,close,reply})
        {
            for (int i=0;i<step.Length;i++)
            {
                var bad = step.ToArray();
                bad[i] ^= 1;
                using var output = new MemoryStream();
                var current = new McpFenceClose(owner,grant);
                bool accepted = current.Release(step==release ? bad : release) &&
                    current.Terminal(step==close ? bad : close) &&
                    current.Seal(step==reply ? bad : reply, Task.CompletedTask,output);
                Check(!accepted && !current.Release(release) && !current.Terminal(close) &&
                    !current.Seal(reply, Task.CompletedTask, output) && output.Length==0,
                    $"negative {step.Length} byte {i}");
            }
        }
        foreach (string mode in new[]{"missing-release","duplicate-release","missing-terminal","duplicate-terminal",
            "pending-disposal","failed-disposal","pending-reply","old-frame","extra-byte"})
        {
            using var output = new MemoryStream();
            var current = new McpFenceClose(owner,grant);
            if (mode!="missing-release") current.Release(release);
            if (mode=="duplicate-release") current.Release(release);
            if (mode!="missing-terminal") current.Terminal(mode switch {
                "old-frame" => Frame(10,0), "extra-byte" => [..close,0], _ => close });
            if (mode=="duplicate-terminal") current.Terminal(close);
            var disposal = new TaskCompletionSource();
            if (mode=="failed-disposal") { disposal.SetException(new IOException()); _ = disposal.Task.Exception; }
            else if (mode!="pending-disposal") disposal.SetResult();
            byte[] response=reply.ToArray();
            if (mode=="pending-reply") "CLOSE_PENDING"u8.CopyTo(response.AsSpan(56));
            bool accepted=current.Seal(response,disposal.Task,output);
            disposal.TrySetResult();
            Check(!accepted && !current.Seal(reply,Task.CompletedTask,output) && output.Length==0,mode);
        }

        foreach (string mode in new[]{"valid","canceled","missing","duplicate","truncated","lease","generation","unrelated"})
        {
            var bytes = positive.ToArray();
            switch (mode)
            {
                case "missing": bytes=[]; break;
                case "duplicate": bytes=[..positive,..positive]; break;
                case "truncated": bytes=positive[..^1]; break;
                case "lease": bytes[8]^=1; break;
                case "generation": bytes[24]^=1; break;
                case "unrelated": bytes[0]^=1; break;
            }
            var root=Path.GetDirectoryName(target.InstanceRoot)!;
            using var isolated=new MutationHost([new MutationDatabaseRegistration(target,
                Path.Combine(root,"service"),Path.Combine(root,"checkpoints"))]);
            using var observer=isolated.TryAttachMcp()!;
            var key=new McpObservationKey(observer.Activation,observer.Capture()!.Registrations.Single());
            int attempts=0;
            Task<bool> Attempt()=>Expected.RunHelperAsync(isolated,observer,key,pins.Helper,default,(_,_)=>{
                if (++attempts>1) return Task.FromResult<Expected.Child?>(null);
                var channel=new MemoryStream();
                return Task.FromResult<Expected.Child?>(new(channel,new MemoryStream(),
                    pins with { Reader=pins.Bridge },async ()=>{
                        channel.Dispose();
                        using var reports=new MemoryStream(bytes);
                        await McpFenceClose.ConfirmAsync(reports,grant);
                        return mode=="canceled" ? Expected.Retirement.Aborted : Expected.Retirement.Clean;
                    }));
            },(_,_)=>throw new InvalidOperationException());
            if (mode is "valid" or "canceled")
                Check(!await Attempt() && !await Attempt() && attempts==2,"cleanup restored "+mode);
            else
            {
                try { await Attempt(); throw new InvalidOperationException(); }
                catch(McpCleanupFailure) { }
                try { await Attempt(); throw new InvalidOperationException(); }
                catch(LedgerException e) when(e.Code=="BUSY"){Check(attempts==1,"cleanup held "+mode);}
            }
        }
    }
}
#endif
