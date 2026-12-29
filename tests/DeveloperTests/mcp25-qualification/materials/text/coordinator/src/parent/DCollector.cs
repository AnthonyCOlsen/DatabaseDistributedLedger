#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Buffers.Binary;

// Keep these bytes in the coordinator. JoinD03 is the single timing and
// behavioral authority. No inference of private EOF and no independent ticket.
internal sealed class DCollector : ScopedFeed.IReader
{
    readonly ScopedFeed.IReader common;
    byte[]? selection,observed,header,locked;
    int state;
    internal DCollector(ScopedFeed.IReader verifiedCommon){common=verifiedCommon;}
    static void Need(bool yes){if(!yes)throw new InvalidDataException("D trace HOLD");}
    public void Open(string scope,uint actor,long birth){Need(state==0);common.Open(scope,actor,birth);state=1;}
    public void Lost(){state=-1;common.Lost();}
    public void Keep(ScopedFeed.Frame f,string? reserved,out string? stream,out string? receipt){
        Need(state>0&&state<=4);
        var b=f.Data.Span;
        switch(f.Kind){
        case ScopedFeed.Tag.Selection:
            Need(state==1&&f.Role==2&&b.Length==88);selection=b.ToArray();state=2;break;
        case ScopedFeed.Tag.HelperExit:
            Need(state==2&&f.Role==4&&b.Length==88);observed=b.ToArray();state=3;break;
        case ScopedFeed.Tag.Drained:
            Need(state==3&&f.Role==1&&b.Length>104&&b.Length<=104+262144&&
               BinaryPrimitives.ReadInt64LittleEndian(b.Slice(40,8))==b.Length-104&&
               CryptographicOperations.FixedTimeEquals(b.Slice(48,32),SHA256.HashData(b[104..])));
            header=b[..104].ToArray();locked=b[104..].ToArray();state=4;break;
        case ScopedFeed.Tag.Buffered:Need(state==4);break;
        }
        common.Keep(f,reserved,out stream,out receipt);
    }
    internal (byte[] selection,byte[] observed,byte[] header,byte[] locked) Original(){
        Need(state==4);return ((byte[])selection!.Clone(),(byte[])observed!.Clone(),
            (byte[])header!.Clone(),(byte[])locked!.Clone());
    }
}
