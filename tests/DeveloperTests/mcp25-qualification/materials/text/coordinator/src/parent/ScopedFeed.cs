#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// One producer (supervised observer), one parent reader. No fixture sees the
// two handles, commissioning bytes or the authenticated records. Same VM only.
internal sealed unsafe class ScopedFeed : IDisposable
{
    internal const int Base=16384, Header=8192, Cap=32<<20, Bytes=Base+Header+Cap+1048576;
    internal enum Tag : uint { Image=1,Modules,ModulePath,Captured,Retained,Offered,Exited,
        Buffered,Book,Server,Reader,Pump,Stage,Adverse,Selection,HelperExit,Drained,Started,
        Take,Released,ReaderOpen,ServerOpen,LedgerServer,Boundary06,Drain02 }
    internal sealed record Frame(Tag Kind,int Role,int Position,long Observed,ReadOnlyMemory<byte> Data,string Mac);
    internal interface IReader {
        void Open(string scope,uint observer,long birth);
        // Persist deep copies, then call the existing verifier once per barrier.
        // Return both receipts only for Buffered and the inventory only at cut 1.
        void Keep(Frame frame,string? reserved,out string? stream,out string? receipt);
        void Lost();
    }
    [DllImport("kernel32.dll")] static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(SafeProcessHandle process,out long b,out long x,out long k,out long u);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeProcessHandle process,uint ms);
    readonly IReader reader;
    readonly Action harvest;
    readonly byte[] key=new byte[32],previous=new byte[32];
    readonly byte[] scope;
    readonly string[] ids=new string[128];
    readonly long end,cleanup;
    readonly uint actor,stage;
    readonly nint p;
    int seen,at,answered,next;
    long last;
    bool lost,disposed;
    static void Need(bool ok){if(!ok)throw new InvalidDataException("evidence custody HOLD");}
    Span<byte> Part(int offset,int n)=>new((void*)(p+offset),n);
    ref int Cell(int offset)=>ref *(int*)(p+offset);
    static void Set(Span<byte> dest,string? id){
        Need(id!=null&&id.Length==64&&id!=new string('0',64));
        byte[] bytes=Convert.FromHexString(id!);Need(Convert.ToHexString(bytes)==id);
        bytes.CopyTo(dest);
    }
    internal ScopedFeed(nint page,SafeProcessHandle child,string grant,char part,long until,long retirement,IReader sink,Site02 site)
        :this(page,child,grant,part,until,retirement,sink,site.Harvest,false){}
    internal ScopedFeed(nint page,SafeProcessHandle child,string grant,char part,long until,long retirement,IReader sink,Action readC)
        :this(page,child,grant,part,until,retirement,sink,readC,true){}
    private ScopedFeed(nint page,SafeProcessHandle child,string grant,char part,long until,long retirement,IReader sink,Action read,bool owner05){
        Need((part=='C')==owner05);
        harvest=read??throw new InvalidDataException();
        if (!(page!=0&&child!=null&&!child.IsInvalid&&!child.IsClosed&&part is 'B' or 'C' or 'D')) throw new InvalidDataException("evidence custody HOLD");
        p=page+Base;stage=part;end=until;cleanup=retirement;reader=sink;
        scope=Convert.FromHexString(grant);actor=GetProcessId(child);
        Need(scope.Length==32&&actor!=0&&actor!=Environment.ProcessId&&
             WaitForSingleObject(child,0)==258&&Environment.TickCount64<end&&end<cleanup);
        Need(GetProcessTimes(child,out long birth,out _,out _,out _)&&birth>0);
        Need(Part(0,Header).IndexOfAnyExcept((byte)0)<0);
        try{
            reader.Open(grant,actor,birth);
            scope.CopyTo(Part(48,32));
            for(int i=0;i<ids.Length;i++){
                Span<byte> id=Part(176+32*i,32);
                RandomNumberGenerator.Fill(id);ids[i]=Convert.ToHexString(id);
            }
            Cell(4272)=part;Cell(4276)=unchecked((int)actor);
            RandomNumberGenerator.Fill(key);key.CopyTo(Part(16,32));
            Thread.MemoryBarrier();
        }catch{Fail();Dispose();throw;}
    }
    internal void Fail(){
        lost=true;Interlocked.CompareExchange(ref Cell(8),2,0);
        reader.Lost();
    }
    internal void Poll(bool adverse=false){
        try{
            Need(!lost&&!disposed&&Volatile.Read(ref Cell(8))==0);
            if(!adverse&&answered==0)harvest();
            int count=Volatile.Read(ref Cell(0)),limit=Volatile.Read(ref Cell(4));
            Need(count>=seen&&count<=131072&&limit>=at&&limit<=Cap);
            while(seen<count){
                Need(Environment.TickCount64<(adverse?cleanup:end)&&at<=limit-128);
                int n=BinaryPrimitives.ReadInt32LittleEndian(Part(Header+at,4));
                Need(n>0&&n<=524288&&n<=limit-at-128);
                // Never validate mutable bytes and then parse the mapped region.
                byte[] frozen=Part(Header+at,n+128).ToArray();
                uint U(int i)=>BinaryPrimitives.ReadUInt32LittleEndian(frozen.AsSpan(i,4));
                var tag=(Tag)U(8);
                long tick=BinaryPrimitives.ReadInt64LittleEndian(frozen.AsSpan(24,8));
                Need(U(0)==n&&U(4)==seen+1&&Enum.IsDefined(tag)&&U(12)<=6&&U(16)==stage&&U(20)==actor&&
                     tick>0&&tick>=last&&tick<=Stopwatch.GetTimestamp()&&scope.AsSpan().SequenceEqual(frozen.AsSpan(32,32))&&
                     CryptographicOperations.FixedTimeEquals(previous,frozen.AsSpan(64,32)));
                byte[] mac=HMACSHA256.HashData(key,frozen.AsSpan(0,n+96));
                Need(CryptographicOperations.FixedTimeEquals(mac,frozen.AsSpan(n+96,32)));
                string? reserved=null;
                if(tag==Tag.Adverse){
                    if(!adverse&&Volatile.Read(ref Cell(-Base))>0)return;
                    Need(adverse&&next<128&&n==8&&U(96)==next&&U(100)<=1);
                    reserved=ids[next++];
                }
                var record=new Frame(tag,(int)U(12),seen,tick,new ReadOnlyMemory<byte>(frozen,96,n),Convert.ToHexString(mac));
                reader.Keep(record,reserved,out string? stream,out string? receipt);
                mac.CopyTo(previous,0);at+=n+128;seen++;last=tick;
                Need(Environment.TickCount64<(adverse?cleanup:end)&&Volatile.Read(ref Cell(8))==0);
                if(!adverse&&tag==Tag.Buffered){
                    Need(answered==0&&stream!=receipt);
                    Set(Part(80,32),stream);Set(Part(112,32),receipt);
                    Volatile.Write(ref Cell(12),++answered);
                }else if(!adverse&&tag==Tag.Stage&&n>=4&&U(96)==1){
                    Need(answered==1&&stream==null);
                    Set(Part(144,32),receipt);
                    Volatile.Write(ref Cell(12),++answered);
                }else Need(stream==null&&receipt==null);
            }
        }catch{Fail();throw;}
    }
    // Only after parent witnessed the original process's signalled exit.
    internal void Complete(){
        Poll();
        Need(answered==2&&seen==Volatile.Read(ref Cell(0))&&at==Volatile.Read(ref Cell(4))&&
             next==0&&Part(16,32).IndexOfAnyExcept((byte)0)<0);
    }
    public void Dispose(){
        if(disposed)return;
        disposed=true;CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(Part(16,32));
    }
}
