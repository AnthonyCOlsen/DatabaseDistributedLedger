#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using static BParent;
using T=ScopedFeed.Tag;

// Extension of the original serialized reader. Only Collector01's ScopedFeed
// can supply frames in this composition. DCollector retains the four blobs.
internal sealed partial class CollectorB
{
    internal interface ICheckedD06 : IChecked,Measured05.IOriginal06 {
        void VerifyFrozen(Plan plan,WinHost.Image image,string scope,string previous,SafeProcessHandle observer);
        long QpcLimit {get;}
    }
    readonly Measured05.Birth?[] births06=new Measured05.Birth?[5];
    int helperMask06;
    SafeProcessHandle? observer06;
    long bound06;
    internal void AttachD06(SafeProcessHandle observer,string grant,string previous){
        Need(FourOrTyped&&observer06==null);
        var trusted=(ICheckedD06)checks;
        trusted.VerifyFrozen(plan,image,grant,previous,observer);
        bound06=trusted.QpcLimit;
        Need(bound06>System.Diagnostics.Stopwatch.GetTimestamp());
        observer06=observer;
    }
    void TakeD06(int role,ulong h,bool helper){
        Need(role>=0&&role<5&&observer06!=null&&(!helper||role==4));
        if(role==4){
            int bit=helper?2:1;
            Need(selected>0&&helperMask06==(helper?1:0)&&roles==4);
            helperMask06|=bit;
        }else Need(roles==role&&births06[role]==null);
        var parent=role==0?observer06!:births06[role==1?0:role==4?2:1]!.Process;
        var held=Measured05.VerifyTake06((ICheckedD06)checks,observer06!,parent,role,h,bound06);
        Need(births06[role]==null||births06[role]==held);
        births06[role]=held;
        if(role==4)((Site02.CheckedD)checks).PublishCompared(h,held,selected,helper);
        else ((Site02.CheckedD)checks).ConfirmBase(role,h,held);
    }
    Capture? dBuffered;
    string? dTyped;
    readonly long[] dPid=new long[5],dBirth=new long[5],dCreated=new long[5];
    int dCaptured;
    bool duplicateRetired;
    long selected,dRetained,dExitAt;
    bool dExit,drained,dCut;
    internal long HelperRetained=>dRetained;
    bool TypedFrame(ScopedFeed.Frame frame){
        var data=frame.Data;
        int i=frame.Role,n=data.Length;
        long Q(int k)=>BinaryPrimitives.ReadInt64LittleEndian(data.Span.Slice(k,8));
        uint U(int k)=>BinaryPrimitives.ReadUInt32LittleEndian(data.Span.Slice(k,4));
        switch(frame.Kind){
        case T.Released:
            if(n==24&&U(0)==4){
                Need(!duplicateRetired&&U(4)==0);
                duplicateRetired=U(16)==1&&U(20)==0;
            }
            break;
        case T.Selection:
            Need(selected==0&&i==2&&n==88&&roles==4&&stored==4&&exits==0);
            selected=frame.Observed;return true;
        case T.Started:
            Need(n==72&&i==stored&&i==roles&&i<5&&Q(0)>0&&Q(16)>0&&Q(32)>0&&
                 Q(32)<Q(40)&&Q(32)<=frame.Observed);
            if(i==4)Need(helperMask06==3);
            else Need(opened.TryGetValue("Process."+i.ToString(System.Globalization.CultureInfo.InvariantCulture),out var h06)&&
                      h06.h==unchecked((ulong)Q(48)));
            Measured05.Match06(births06[i]??throw new InvalidDataException(),frame.Data.Span);
            Need(Q(32)<frame.Observed&&frame.Observed<Q(40));
            if(i>0){
                int parent=i==1?0:i==4?2:1;
                Need(Q(8)==dPid[parent]&&Q(24)==dBirth[parent]);
            }
            if(i==4)Need(selected>0&&selected<Q(32)&&opened.TryGetValue("HelperDuplicate.0",out var dup)&&
                       !duplicateRetired&&dup.h==unchecked((ulong)Q(48)));
            dPid[i]=Q(0);dBirth[i]=Q(16);dCreated[i]=Q(32);break;
        case T.Captured:
            Need(n==80&&i<5&&i==dCaptured&&i==roles-1&&Q(0)==dPid[i]&&Q(16)==dBirth[i]&&
                 Q(32)==dCreated[i]&&Q(56)<=frame.Observed);
            if(i==4)Need(Q(8)==dPid[2]&&Q(24)==dBirth[2]&&Q(64)==63&&Q(72)==6);
            dCaptured++;break;
        case T.Retained:
            Need(i==dCaptured-1&&n==8);
            if(i==4)dRetained=Q(0);
            break;
        case T.HelperExit:
            Need(i==4&&n==88&&stored==5&&duplicateRetired&&!dExit&&exits==0&&
                Q(0)==dPid[4]&&Q(8)==dBirth[4]&&Q(16)==dPid[2]&&Q(24)==dBirth[2]&&
                Q(32)==dCreated[4]&&Q(40)==dRetained&&dRetained>Q(32)&&Q(48)>dRetained&&
                Q(56)>=Q(48)&&Q(56)<=frame.Observed&&Q(64)==0&&Q(72)==dPid[1]&&Q(80)==dBirth[1]);
            dExitAt=Q(48);dExit=true;exits|=16;return true;
        case T.Exited:
            if(Owner06)Need(i<4&&n==16&&Q(8)<births06[i]!.Until);
            Need(i<4&&n==16&&U(0)==dPid[i]&&Q(8)>dCreated[i]&&Q(8)<=frame.Observed);
            break;
        case T.Drained:
            Need(dExit&&!drained&&i==1&&n>104&&Q(88)==dPid[3]&&Q(96)==dBirth[3]&&
                Q(0)<Q(8)&&Q(8)<selected&&dExitAt<Q(16)&&Q(16)<Q(24)&&
                Q(24)<Q(80)&&Q(80)<=frame.Observed);
            audit.ReceiptBytes(n-104);drained=true;return true;
        case T.Buffered:
            foreach(var row in retained)if(row.Kind==T.Started)
                Measured05.Match06(births06[row.Role]??throw new InvalidDataException(),row.Data.Span);
            if(Owner06){Need(!buffered&&!drained&&readers.Count==0&&helperMask06==0);break;}
            Need(!buffered&&drained&&readers.Count==2&&readers["DOwnerOffer"].Tid==readers["DSupervisorOffer"].Tid&&
                 readers["DOwnerOffer"].Created==readers["DSupervisorOffer"].Created);
            break;
        }
        return false; // original shared frame decoder and authenticated cuts
    }

    internal void CompareD07(ReadOnlySpan<byte> raw,string stream,long last,long outEnd,long errEnd){
        var original=dBuffered??throw new InvalidDataException();
        Need(!lost&&audit.TypedD&&buffered&&sealedCut&&pending==0&&original.Stream==stream&&
            original.Last==last&&original.OutEof==outEnd&&original.ErrEof==errEnd&&
            raw.SequenceEqual(original.Raw));
    }
    internal Capture ResolveD(){
        Need(audit.TypedD&&!lost&&buffered&&sealedCut&&!dCut&&pending==0&&dBuffered!=null&&
             dTyped!=null&&inventory!=null&&receipt!=null);
        dCut=true;
        records.Healthy();
        Need(records.Resolve(Scope,dBuffered!,dTyped!)==receipt);
        var inv=records.Resolve(Scope,inventory!,false,0,true);
        BParent.CheckInventory(inv,inventory!,false,true);
        return dBuffered!;
    }
}

// Coordinator owns this alongside the one BoundD and original Attempt04.
// Uses the existing checked decoder for original stream, module, acquisition
// and cut evidence. No signer, alternate journal, process owner or poller.
internal sealed class RetainedD
{
    readonly CollectorB common;
    readonly DCollector sink;
    readonly Plan plan;
    readonly BRecords records;
    readonly CancellationToken lost;
    readonly string scope,previous;
    readonly BoundD gateway;
    readonly Site02.CheckedD decoder;
    int spent,attach;
    readonly WinHost.Image pinned;
    WinHost? owner;
    SafeProcessHandle? suspended;
    internal WinHost CreateHost(){
        Live();
        if(owner!=null||attach!=0)throw new InvalidDataException();
        return owner=new WinHost(plan,pinned,records,lost,this);
    }
    internal void RequireHost(WinHost caller,BRecords prior,string grant){
        Live();
        if(!ReferenceEquals(caller,owner)||!ReferenceEquals(prior,records)||scope!=grant||attach!=0)
            throw new InvalidDataException();
    }
    internal void RequireObserver(WinHost caller,SafeProcessHandle peer,uint pid,long born){
        Live();
        if(!ReferenceEquals(caller,owner)||!ReferenceEquals(peer,suspended)||attach!=1)
            throw new InvalidDataException();
        common.RequireDIdentity(scope,pid,born);
    }
    internal RetainedD(Plan verified,WinHost.Image image,Site02.CheckedD checkedD,
        string grant,string confirmedC,BoundD stage,CancellationToken stop){
        pinned=image;plan=verified;lost=stop;scope=grant;previous=confirmedC;
        Live();
        gateway=stage;decoder=checkedD;
        byte[] prior=Convert.FromHexString(confirmedC);
        if(Convert.ToHexString(prior)!=confirmedC||grant.Length!=64||
           Convert.ToHexString(Convert.FromHexString(grant))!=grant||grant==new string('0',64))
            throw new InvalidDataException("D claim identity");
        var audit=AcquisitionAudit.ForD(verified,image);
        records=new BRecords(plan,image,audit);
        records.Bind(scope,plan,image);
        common=new CollectorB(plan,image,checkedD,audit,records);
        sink=new DCollector(common);
        gateway.Claim(verified,prior); // before supervised creation
    }
    internal ScopedFeed Attach(nint mapping,SafeProcessHandle observer){
        try{
            Live();
            if(Interlocked.Exchange(ref attach,1)!=0)throw new InvalidDataException("D attach");
            decoder.Map(mapping);
            common.AttachD06(observer,scope,previous);
            (decoder.Source.authority03??throw new InvalidDataException()).TransferD(mapping,observer);
            if(owner==null)throw new InvalidDataException();
            suspended=observer;return new ScopedFeed(mapping,observer,scope,'D',plan.Until,plan.Cleanup,sink,decoder.Source);
        }catch{gateway.Invalidate();throw;}
    }
    void Live(){
        if(!lost.CanBeCanceled||lost.IsCancellationRequested||Environment.TickCount64>=plan.Until||
           plan.Until>=plan.Cleanup)throw new InvalidDataException("D expired");
    }
    // Called only on the serialized parent, after both local cuts, before
    // proposal. The parent still requires ACK, exit, Feed.Complete and closure.
    public byte[][] Take(object stage,string cHead,string grant,string receipt,string inventory,long retained,string release){
        if(Interlocked.Exchange(ref spent,1)!=0)throw new InvalidDataException("D consumed");
        Live();
        if(!ReferenceEquals(stage,gateway)||attach!=1||plan.Release!=release||cHead!=previous||
           grant!=scope||common.Scope!=scope||receipt!=common.BufferedId||
           inventory!=common.InventoryId||retained!=common.HelperRetained)
            throw new InvalidDataException("D substituted");
        var capture=common.ResolveD();
        var b=sink.Original();
        Live();
        return new byte[][]{b.selection,b.observed,b.header,b.locked,(byte[])capture.Raw.Clone(),
            BitConverter.GetBytes(capture.Last),BitConverter.GetBytes(capture.OutEof),BitConverter.GetBytes(capture.ErrEof),decoder.ErrorBytes(capture,receipt)};
    }
    internal CollectorB Evidence=>common;
}
