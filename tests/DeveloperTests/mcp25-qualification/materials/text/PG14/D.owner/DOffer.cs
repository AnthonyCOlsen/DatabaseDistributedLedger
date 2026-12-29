using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

// Compile into both private fixtures. No journal, keys or public endpoint.
// Reserve the original peer instance before its phase. No fallback or retry.
internal sealed class DOffer : IDisposable
{
    readonly NamedPipeClientStream pipe;
    readonly long until;
    public DOffer()
    {
        using var self=Process.GetCurrentProcess();
        long birth=self.StartTime.ToUniversalTime().ToFileTimeUtc();
        string name=$"UDDL-B-{Environment.ProcessId:X8}-{birth:X16}"; // Channel03 offer_name
        pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous,
            TokenImpersonationLevel.Anonymous,HandleInheritability.None);
        try
        {
            pipe.Connect(0);
            var b=new byte[8];
            using var timer=new CancellationTokenSource(TimeSpan.FromSeconds(15));
            pipe.ReadExactlyAsync(b.AsMemory(),timer.Token).AsTask().GetAwaiter().GetResult();
            until=BinaryPrimitives.ReadInt64LittleEndian(b);
            _=Left();
        }
        catch { pipe.Dispose();throw; }
    }
    int Left()
    {
        long left=checked(until-Environment.TickCount64);
        return left is >0 and <=50000 ? (int)left : throw new InvalidDataException();
    }
    internal async Task Send(byte[] b,long ack,CancellationToken stop)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(Left());
        for(int i=0;i<b.Length;i+=1024)
            await pipe.WriteAsync(b.AsMemory(i,Math.Min(1024,b.Length-i)),limit.Token).ConfigureAwait(false);
        var response=new byte[8];
        await pipe.ReadExactlyAsync(response.AsMemory(),limit.Token).ConfigureAwait(false);
        limit.Token.ThrowIfCancellationRequested();
        _=Left();
        if(BinaryPrimitives.ReadInt64LittleEndian(response)!=ack)throw new InvalidDataException();
    }
    public void Dispose()
    {
        Microsoft.Win32.SafeHandles.SafePipeHandle h;
        try { h=pipe.SafePipeHandle; }
        finally { pipe.Dispose(); }
        if(!h.IsClosed)throw new IOException();
    }
}
