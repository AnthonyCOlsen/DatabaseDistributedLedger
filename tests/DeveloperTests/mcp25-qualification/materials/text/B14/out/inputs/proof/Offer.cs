// #error UNBOUND_B_FIXTURE_OFFER_ONLY
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

static partial class Proof
{
    // No authority data in this process. Pipe handle is non-inheritable.
    static readonly SemaphoreSlim offerLock = new(1,1);
    static NamedPipeClientStream? channel;
    static CancellationToken roleToken;
    static long end;
    static int failed;
    static async Task<ulong> ReadNumber(NamedPipeClientStream pipe,CancellationToken token){
        var a=new byte[8];
        await pipe.ReadExactlyAsync(a.AsMemory(),token).ConfigureAwait(false);
        return BinaryPrimitives.ReadUInt64LittleEndian(a);
    }
    // Single owner before ready. Does not publish an offer or change the wire.
    static async Task ConnectB(CancellationToken stop){
        try{
            Need(channel==null);
                using var self=Process.GetCurrentProcess();
                long birth=self.StartTime.ToUniversalTime().ToFileTimeUtc();
                string name=$"UDDL-B-{Environment.ProcessId:X8}-{birth:X16}";
                channel=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Anonymous,HandleInheritability.None);
                channel.Connect(0); // one pre-reserved instance, never wait for creation
                end=checked((long)await ReadNumber(channel,stop).ConfigureAwait(false));
            }
        catch{
            Interlocked.Exchange(ref failed,1);
            channel?.Dispose();channel=null;throw;
        }
    }
    static async Task<bool> ExchangeB(int role,int kind,ulong handle,long tick,CancellationToken stop){
        if(Volatile.Read(ref failed)!=0)return false;
        await offerLock.WaitAsync(stop).ConfigureAwait(false);
        try{
            if(Volatile.Read(ref failed)!=0)return false;
            var current=channel ?? throw new InvalidDataException();
            long left=end-Environment.TickCount64;
            Need(left>0&&left<=50000);
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(stop);
            limit.CancelAfter(TimeSpan.FromMilliseconds(left));
            var data=new byte[48];
            BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(),checked((ulong)role));
            BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(8),checked((ulong)kind));
            BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(24),handle);
            BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(40),tick);
            await current.WriteAsync(data.AsMemory(),limit.Token).ConfigureAwait(false);
            Need(await ReadNumber(current,limit.Token).ConfigureAwait(false)==(ulong)(8*role+kind));
            if(role==5&&kind==3){current.Dispose();channel=null;}
            Need(!limit.IsCancellationRequested&&Environment.TickCount64<end);
            return true;
        }catch{
            Interlocked.Exchange(ref failed,1);
            channel?.Dispose();channel=null;throw;
        }finally{offerLock.Release();}
    }
    private static partial bool Offer(int role,SafeHandle original,long tick,CancellationToken stop){
        bool held=false;
        try{
            roleToken=stop;
            original.DangerousAddRef(ref held);
            return ExchangeB(role,0,checked((ulong)original.DangerousGetHandle().ToInt64()),tick,stop)
                .GetAwaiter().GetResult();
        }catch{Interlocked.Exchange(ref failed,1);return false;}
        finally{if(held)original.DangerousRelease();}
    }
    private static partial bool StreamFact(int role,int stream,long tick){
        try{return ExchangeB(role,stream,0,tick,roleToken).GetAwaiter().GetResult();}
        catch{Interlocked.Exchange(ref failed,1);return false;}
    }
}
