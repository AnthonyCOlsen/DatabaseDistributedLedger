#nullable enable
using System;
using System.IO;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using Frame=ScopedFeed.Frame;
using Origin=AcquisitionAudit.Origin;
using T=ScopedFeed.Tag;

internal sealed partial class Site02
{
    // Bind the existing approved supervisor, never a stage-supplied flag.
    // Synchronous on its serialized parent, within the unextended clocks.
    // These three host services require the original independent state.
    internal required Action<BParent.Plan,WinHost.Image,string,string,string,
        Measured05.FilePin[],int[][],long> VerifyPrearm {private get;init;}
    internal required Action<Origin,IReadOnlyList<Frame>,bool,int,bool> VerifyExposure {private get;init;}
    internal required Action<string?,long,IReadOnlyList<Closed>> JoinSources {private get;init;}
    private partial void Authenticate(BParent.Plan p,WinHost.Image image,string head,string grant,
        string dir,Measured05.FilePin[] locked,int[][] roles,long cutoff){
        Need(p==bound&&image==expected&&scope==grant&&limit==cutoff&&p.Until<p.Cleanup&&
             Digest02(head)&&Digest02(grant)&&roles.Length==(forC06?4:forD?5:6)&&locked.Length==image.PlannedLocks&&locked.Length>0);
        lockedPins=(Measured05.FilePin[])locked.Clone();
        rolePins=Array.ConvertAll(roles,x=>(int[])x.Clone());
        VerifyPrearm(p,image,head,grant,dir,locked,roles,cutoff);
        Need(Stopwatch.GetTimestamp()<cutoff&&Environment.TickCount64<p.Until);
    }
    // Retain all previously completed slot outcomes, including failed closes.
    // Attempts added during retirement may append but never replace an outcome.
    readonly Dictionary<(int,int),byte[]> published=new();
    private partial void ReconcileOriginalResources(Origin actor,IReadOnlyList<Frame> rows,bool adverse,int seq,bool terminal){
        Need(!lost&&sequence==seq&&rows.Count>0&&actor.Scope==scope&&
             (adverse||terminal&&physical!=null&&originalRows!=null&&validated!=null&&
              (forD?typed!=null&&(forC06?!comparedOffer:comparedOffer)&&evidence[validated].Rows==originalRows:submitted&&hq!=null)));
        if(originalRows!=null){
            Need(rows.Count>originalRows.Length);
            for(int k=0;k<originalRows.Length;k++)Need(ReferenceEquals(originalRows[k],rows[k]));
        }
        foreach(var snapshot in rows.Where(x=>x.Kind==T.Stage)){
            Need(snapshot.Role==6&&snapshot.Data.Length>=40&&(snapshot.Data.Length-4)%36==0);
            var seen=new HashSet<(int,int)>();
            for(int i=4;i<snapshot.Data.Length;i+=36){
                int kind=I(snapshot,i),index=I(snapshot,i+4);
                Need(kind>=1&&kind<=7&&index>=0&&seen.Add((kind,index)));
                if(kind==7)continue; // aggregate progress, not an acquired slot
                var bytes=snapshot.Data.Slice(i,36);
                if(published.TryGetValue((kind,index),out var first))
                    Need(bytes.Span.SequenceEqual(first));
                else published.Add((kind,index),bytes.ToArray());
            }
            // Each new snapshot includes every previously completed call.
            // Historical snapshots can be shorter than later ones.
            if(snapshot.Position==rows.Count-(adverse?2:1))
                Need(published.Keys.All(seen.Contains));
        }
        if(terminal){
            foreach(var kv in published){
                var (kind,index)=kv.Key;
                var data=kv.Value;
                if(kind==2&&index>=3||kind==6||kind==1&&BitConverter.ToInt32(data,8)==8)
                    Need(BitConverter.ToUInt32(data,12)!=0&&BitConverter.ToUInt32(data,16)==0);
            }
            Need(!closed.Exists(x=>!x.Success||x.Error!=0));
        }
        // Must resolve actual resources even for a partial adverse prefix.
        // Audit03's separate raw acquisition replay follows this call.
        VerifyExposure(actor,rows,adverse,seq,terminal);
    }
    private partial void FinishIndependentSources(string? proposal,long absoluteEnd){
        // On loss ask for actual retirement even if already expired. Late
        // cleanup cannot establish positive admission. No retry on loss.
        JoinSources(proposal,absoluteEnd,Array.AsReadOnly(closed.ToArray()));
        if(proposal==null)return;
        Need(Digest02(proposal)&&sealedCut&&normal&&closed.Count==(forC06?8:forD?11:12)&&
             closed.TrueForAll(x=>x.Success&&x.Error==0)&&validated!=null&&
             Environment.TickCount64<absoluteEnd&&Stopwatch.GetTimestamp()<limit);
    }
}
