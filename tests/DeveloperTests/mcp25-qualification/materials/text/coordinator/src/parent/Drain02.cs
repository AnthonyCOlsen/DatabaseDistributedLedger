#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;

internal sealed partial class Site02
{
    CheckedD.Drain? physical;
    internal void FromReaders(Origin actor, Frame f){
        var bytes=f.Data.Span;
        Need(!lost&&physical==null&&actor.Plan==bound&&actor.Image==expected&&actor.Scope==scope&&
            actor.Pid==pid&&actor.CreationFileTime==birth&&f.Role==6&&f.Kind==ScopedFeed.Tag.Drain02&&
            bytes.Length is >56 and <=8248&&Q(f,0)>0&&Q(f,8)>0&&Q(f,0)!=Q(f,8)&&
            Q(f,16)==bytes.Length-56&&Q(f,24)==0&&Q(f,32)>0&&Q(f,32)<Q(f,40)&&
            Q(f,48)>0&&Math.Max(Q(f,40),Q(f,48))<=f.Observed);
        string token=Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(
            FormattableString.Invariant($"DRAIN02|{scope}|{pid}|{birth}|{Q(f,0)}|{Q(f,8)}|{f.Mac}"))));
        physical=new(actor,token,bytes.Slice(56,checked((int)Q(f,16))).ToArray(),
            bytes.Slice(56+checked((int)Q(f,16)),checked((int)Q(f,24))).ToArray(),Q(f,32),Q(f,40),Q(f,48));
        if(forD)(typed??throw new InvalidDataException()).RetainDrain(physical);
    }
}
