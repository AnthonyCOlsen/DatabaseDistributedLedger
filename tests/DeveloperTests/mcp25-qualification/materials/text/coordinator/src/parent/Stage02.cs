#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

// Same bytes consumed by the independent parent, supervisor and North owner.
// Never a parameter, sidecar-supplied expected hash, or environment override.
internal sealed record Stage02(string Stage,string Release,string Machine,string Root,
    string Profile,string Approval,string Qualification,string? OwnerReceipt,
    string Owner,string Framework,string RuntimeInventory,int Count,
    string Allocation,string Fixture,string RuntimePlan,string Boot,string Prior,long Until,long ReadUntil)
{
    static Stage02? loaded;
    static byte[]? seal;
    internal static Stage02 Active=>loaded??throw new InvalidDataException();
    static void Need(bool ok){if(!ok)throw new InvalidDataException("stage input");}
    static bool Key(string s)=>s!=null && Regex.IsMatch(s,@"\A[0-9A-F]{64}\z") && s!=new string('0',64);
    internal static Stage02 Parse(byte[] bytes,string role){
        Need(bytes.Length is >0 and <=8192);
        var v=JsonSerializer.Deserialize<Stage02>(bytes)??throw new InvalidDataException();
        Need(bytes.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(v)));
        Need(role is "C" or "D" && role==v.Stage && v.Machine==Environment.MachineName &&
            Guid.TryParseExact(v.Release,"N",out var id)&&id!=Guid.Empty&&v.Release==id.ToString("N")&&
            Path.IsPathFullyQualified(v.Root)&&Path.GetFullPath(v.Root)==v.Root&&
            v.Count>0&&v.Count<int.MaxValue-38 && v.ReadUntil<=v.Until);
        Remaining(v.ReadUntil);
        foreach(string key in new[]{v.Allocation,v.Fixture,v.RuntimePlan,v.Boot,v.Prior,v.Qualification,
                                      v.Owner,v.Profile,v.Approval,v.RuntimeInventory})Need(Key(key));
        Need(role=="C"?v.OwnerReceipt==null&&v.Prior==v.Qualification:
             v.OwnerReceipt!=null&&Key(v.OwnerReceipt)&&v.Prior==v.OwnerReceipt&&v.Prior!=v.Qualification);
        Need(Version.TryParse(v.Framework,out var f)&&f.Major==10&&f.Minor==0&&
             f.Build>=16&&f.Revision==-1&&f.ToString()==v.Framework);
        return v;
    }
    // The independent parent fixes this once at staging, capped by the
    // original 60-second startup budget and stage deadline. Neither reader
    // nor forwarding creates another window or relies on cooperative pipe cancellation.
    internal static int Remaining(long cut){
        long now=Environment.TickCount64;
        Need(now<cut&&cut-now<=60000);
        return checked((int)(cut-now));
    }
    static void Bounded(long cut,Action action){
        Remaining(cut);
        var io=Task.Factory.StartNew(()=>{
            Remaining(cut);
            action();
            Remaining(cut);
        },CancellationToken.None,TaskCreationOptions.LongRunning|TaskCreationOptions.DenyChildAttach,TaskScheduler.Default);
        // Abandoning a blocked operation never publishes state. The parent
        // must still prove the original process exited and retire all handles.
        Need(io.Wait(Remaining(cut)));
        io.GetAwaiter().GetResult();
        Remaining(cut);
    }
    internal static void Read(Stream original,string file,string role){
        Need(loaded==null&&seal==null);
        string path=Path.GetFullPath(file);
        for(string? p=path;p!=null;p=Path.GetDirectoryName(p))
            Need((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0);
        using var held=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        Need(held.Length is >0 and <=8192);
        var bytes=new byte[checked((int)held.Length)];held.ReadExactly(bytes);
        Need(held.ReadByte()==-1);
        // Before authentication, use only bounded integers as refusal limits.
        using var fields=JsonDocument.Parse(bytes);
        long cut=fields.RootElement.GetProperty("ReadUntil").GetInt64();
        Need(cut<=fields.RootElement.GetProperty("Until").GetInt64());
        byte[] expected=new byte[32];
        Bounded(cut,()=>original.ReadExactly(expected));
        Need(CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(bytes)));
        var value=Parse(bytes,role);
        Need(Environment.Version.ToString()==value.Framework);
        Need(value.ReadUntil==cut);
        Remaining(cut);
        loaded=value;seal=expected;
    }
    internal static void Forward(Stream original){
        var digest=seal??throw new InvalidDataException();
        Bounded(Active.ReadUntil,()=>{original.Write(digest);original.Flush();});
    }
}
