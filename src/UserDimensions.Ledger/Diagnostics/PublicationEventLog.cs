using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Diagnostic identity of an existing logical observation envelope. This neither
// creates acknowledgments nor changes the events the existing envelope confirms.
internal sealed record PublicationEventLog(Guid AckId,int Required,IReadOnlyList<PublicationEventLog.Range> Ranges)
{
    internal sealed record Range(int First,int Last,Guid? Event);
    // Called only after the existing original publication/namespace confirmation
    // and retained-history completion have returned. It does not confirm custody.
    internal static EventDiagnosticObligation? PrepareDurable(MutationDatabaseTarget target, FrozenIntent intent, int position) =>
        EventDiagnostics.Current?.Prepare("PUBLICATION_DURABLE", request:intent.Request,
            recovery:ServiceLogRecovery.For("PUBLICATION", target, intent, position));
    internal static void Durable(Guid request,Guid block,int position,int required,bool retained,
        EventDiagnosticObligation? obligation=null)
    {
        var details=new {
            event_guid=block.ToString("D"),ordinal=position+1,
            required_count=EventLogSchema.Number(required),ack_id=(string?)null,
            coverage_first=(int?)null,coverage_last=(int?)null,
            origin=retained?"RETAINED_RECONCILIATION":"NEW_PUBLICATION"
        };
        if(obligation is not null)obligation.Complete(details);
        else EventDiagnostics.Emit("PUBLICATION_DURABLE",details,request:request);
        EventDiagnostics.RequireHealthy();
    }

    internal static PublicationEventLog? Observe(MutationRequestObservation observation)
    {
        try
        {
            var events=observation.Events.OrderBy(e=>e.Position).ToArray();
            if(events.Length==0||events.Length>FrozenIntent.MaxEvents||
               !events.Select(e=>e.Position).SequenceEqual(Enumerable.Range(0,events.Length)))return null;
            var durable=events.Where(e=>e.RecordedDurable && e.Hash is not null && e.RetainedStatus=="retained").ToArray();
            if(durable.Length==0)return null;
            var ranges=new List<Range>();
            int first=durable[0].Position,last=first;Guid single=durable[0].Block;
            foreach(var e in durable.Skip(1))
            {
                if(e.Position==last+1){last=e.Position;continue;}
                ranges.Add(new(first+1,last+1,first==last?single:null));
                first=last=e.Position;single=e.Block;
            }
            ranges.Add(new(first+1,last+1,first==last?single:null));
            // Deterministic private UUID for the same verified logical envelope,
            // including its immutable manifest and observed custody/publication facts.
            // No path, credential or key enters this correlation derivation.
            var canonical=StrictJson.Write(new {
                domain="UDDL-PUBLICATION-ACK-v1",request=observation.Request,
                observation.PreparationConfirmed,observation.AcceptanceConfirmed,
                observation.PublicationComplete,observation.Code,
                events=events.Select(e=>new{e.Position,e.Block,e.Hash,e.RecordedDurable,e.RetainedStatus}).ToArray()
            });
            var digest=SHA256.HashData(canonical);digest[6]=(byte)((digest[6]&15)|128);digest[8]=(byte)((digest[8]&63)|128);
            return new(new Guid(digest.AsSpan(0,16),bigEndian:true),events.Length,ranges);
        }catch{return null;}
    }
    internal static PublicationEventLog? ObserveEvent(MutationPublishedEvent e,int? required)
    {
        try {
            if(required is not {} total || total<1 || total>FrozenIntent.MaxEvents ||
                e.Position<0 || e.Position>=total || e.RetainedStatus!="retained")return null;
            var digest=SHA256.HashData(StrictJson.Write(new {
                domain="UDDL-EVENT-ACK-v1",e.Request,e.Position,e.Block,e.Hash,e.RetainedStatus,required=total
            }));
            digest[6]=(byte)((digest[6]&15)|128);digest[8]=(byte)((digest[8]&63)|128);
            return new(new Guid(digest.AsSpan(0,16),bigEndian:true),total,[new(e.Position+1,e.Position+1,e.Block)]);
        }catch{return null;}
    }
    internal object Detail(Range r)=>new {
        event_guid=r.Event?.ToString("D"),ordinal=r.Event is null?(int?)null:r.First,
        required_count=EventLogSchema.Number(Required),ack_id=AckId.ToString("D"),
        coverage_first=r.First,coverage_last=r.Last,
        origin="RETAINED_RECONCILIATION"
    };
    internal IReadOnlyList<EventDiagnosticObligation>? PrepareSend(EventDiagnosticContext? context,Guid request)
    {
        if(context is null)return null;
        return Ranges.Select(_=>context.Prepare("PUBLICATION_ACK_SENT",request:request)).ToArray();
    }
    internal void CompleteSend(IReadOnlyList<EventDiagnosticObligation>? observations,EventDiagnosticContext? context)
    {
        if(observations is null)return;
        if(observations.Count!=Ranges.Count)throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        for(int i=0;i<Ranges.Count;i++)observations[i].Complete(Detail(Ranges[i]));
        context?.RequireHealthy();
    }
    internal void Sent(EventDiagnosticContext? context,Guid request)
    {
        if(context is null)return;
        foreach(var range in Ranges)context.Emit("PUBLICATION_ACK_SENT",Detail(range),request:request);
    }
    internal void Received(MutationDatabaseTarget target,EventCallCorrelation? call,Guid request,Guid? location)
    {
        if(call is null)return;
        foreach(var range in Ranges)NativeEventLog.Emit("PUBLICATION_ACK_RECEIVED",Detail(range),target,
            new(LocationId:location,ConnectionId:call.Connection,StatementId:call.Statement,
                AttemptId:call.Attempt,RequestId:request));
    }
}
