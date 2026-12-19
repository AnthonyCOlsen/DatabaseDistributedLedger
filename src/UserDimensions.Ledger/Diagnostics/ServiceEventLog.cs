using System.Runtime.Versioning;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Private diagnostic provisioning is separate from mutation authority and custody.
// The marker is created only by the existing explicit offline registry publication.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class ServiceEventLog : IDisposable
{
    private readonly EventLogWriter writer;
    private readonly ServiceLogLifetime? lifetime;
    private readonly string root;
    private readonly Dictionary<string,Guid> locations;
    internal bool StartupAvailable {get;} = true;
    private ServiceEventLog(Action<string> fallback, ServiceLogLifetime? lifetime)
    {
        this.lifetime = lifetime;
        StartupAvailable=false;root="";locations=new(StringComparer.Ordinal);
        writer=new("LEDGER_SERVICE",null,fallback,unavailableAtStart:true);
    }
    private ServiceEventLog(string root,Dictionary<string,Guid> locations,Action<string> fallback,bool start, ServiceLogLifetime? lifetime)
    {
        this.lifetime = lifetime;
        this.root=root;this.locations=locations;
        writer=new("LEDGER_SERVICE",null,fallback);
        try {if(start)Emit("COMPONENT_STARTED",new{reason="PROCESS_START"});}
        catch {Dispose();throw;}
    }
    private static string Marker(string registry)=>Path.Combine(Path.GetDirectoryName(registry)!,"eventlog-host.v1.json");
    internal static void Provision(MutationRegistry registry,string registryPath,Action<string> fallback)
    {
        try
        {
            string parent=Path.GetDirectoryName(Paths.Absolute(registryPath))!;
            MutationServiceStorage.ValidatePrivateRoot(parent,requireProtected:true);
            // Explicit host/target separation, not merely a permissive path check.
            foreach(var r in registry.Databases)
                foreach(var p in new[]{r.Target.DatabasePath,r.Target.InstanceRoot,r.ServiceRoot,r.CheckpointRoot})
                    RequireSeparate(parent,p);
            if(registry.AutomaticLocations is {} auto)
            { RequireSeparate(parent,auto.ServiceParent);RequireSeparate(parent,auto.CheckpointParent); }
            string marker=Marker(registryPath);
            if(Paths.ExistsOrRefuse(marker))
            {
                using var existing=Read(registry,registryPath,fallback,start:false);
                return;
            }
            var bytes=StrictJson.Write(new {
                format="UDDL-EVENTLOG-HOST",version=1,registry_id=registry.Id.ToString("D"),
                service_principal=registry.ServicePrincipal,
                locations=registry.Databases.Select(r=>new{
                    target_digest=MutationCallBinding.TargetDigest(r.Target),location_id=Guid.NewGuid().ToString("D")
                }).ToArray()
            });
            using (var logs = new EventLogDirectory(Path.Combine(parent, "eventlog"), Guid.NewGuid()))
                logs.EnsureRoot();
            new DurableFiles().Publish(marker,bytes);
        }
        catch { try{fallback("EVENT_LOG_UNAVAILABLE");}catch{} }
    }
    private static void RequireSeparate(string a,string b)
    {
        a=Path.TrimEndingDirectorySeparator(Path.GetFullPath(a));
        b=Path.TrimEndingDirectorySeparator(Path.GetFullPath(b));
        if(a.Equals(b,Paths.Comparison)||a.StartsWith(b+Path.DirectorySeparatorChar,Paths.Comparison)||
           b.StartsWith(a+Path.DirectorySeparatorChar,Paths.Comparison))
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
    }
    internal static ServiceEventLog Read(MutationRegistry registry,string registryPath,Action<string> fallback,bool start=true,
        ServiceLogLifetime? lifetime=null)
    {
        string parent=Path.GetDirectoryName(Paths.Absolute(registryPath))!;
        MutationServiceStorage.ValidatePrivateRoot(parent,requireProtected:true);
        string path=Marker(registryPath);MutationServiceStorage.ValidatePrivateFile(path);
        using var doc=StrictJson.Parse(Paths.ReadBounded(path,65536),65536);
        var v=doc.RootElement;StrictJson.Fields(v,"format","version","registry_id","service_principal","locations");
        if(StrictJson.Text(v,"format")!="UDDL-EVENTLOG-HOST"||StrictJson.Integer(v,"version")!=1||
           StrictJson.Uuid(StrictJson.Text(v,"registry_id"))!=registry.Id||
           StrictJson.Text(v,"service_principal")!=registry.ServicePrincipal)
            throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        var map=new Dictionary<string,Guid>(StringComparer.Ordinal);
        foreach(var row in v.GetProperty("locations").EnumerateArray())
        {
            StrictJson.Fields(row,"target_digest","location_id");
            string digest=StrictJson.Text(row,"target_digest");
            _=StrictJson.Hex(digest,32);
            var id=StrictJson.Uuid(StrictJson.Text(row,"location_id"));
            if(id==Guid.Empty||map.ContainsValue(id)||!map.TryAdd(digest,id)||map.Count>64)
                throw new EventLogFailure("EVENT_LOG_UNAVAILABLE");
        }
        foreach(var r in registry.Databases)
            foreach(var p in new[]{r.Target.DatabasePath,r.Target.InstanceRoot,r.ServiceRoot,r.CheckpointRoot})
                RequireSeparate(parent,p);
        if(registry.AutomaticLocations is {} auto)
        { RequireSeparate(parent,auto.ServiceParent);RequireSeparate(parent,auto.CheckpointParent); }
        return new(Path.Combine(parent,"eventlog"),map,fallback,start,lifetime);
    }
    internal static ServiceEventLog TryOpen(MutationRegistry registry,string path,TextWriter stderr,
        ServiceLogLifetime? lifetime=null)
    {
        try{return Read(registry,path,token=>stderr.WriteLine(token),lifetime:lifetime);}
        catch
        {
            try{stderr.WriteLine("EVENT_LOG_PERSISTENCE_FAILED");}catch{}
            // Registry and OS endpoint qualification are still mandatory. The
            // host may answer authenticated errors, but never activate a target
            // or claim readiness with unqualified diagnostic custody.
            return new(token=>stderr.WriteLine(token),lifetime);
        }
    }
    internal EventDiagnosticContext ForTarget(MutationDatabaseTarget target)
    {
        var digest=MutationCallBinding.TargetDigest(target);
        return Context(new(DatabaseId:target.InstanceId,
            LocationId:locations.TryGetValue(digest,out var id)?id:null));
    }
    internal EventDiagnosticContext For(MutationCallBinding call)
    {
        var digest=MutationCallBinding.TargetDigest(call.Target);
        var exchange=PublicationExchange.For(call.Operation);
        return Context(new(DatabaseId:call.Target.InstanceId,
            LocationId:locations.TryGetValue(digest,out var id)?id:null,
            AttemptId:call.Diagnostic?.Attempt ?? (exchange is not null || call.Operation==MutationCallOperation.Configure ? Guid.NewGuid() : null),
            StatementId:call.Diagnostic?.Statement,
            RequestId:call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or
                MutationCallOperation.Resume or MutationCallOperation.Lookup or MutationCallOperation.ReadEvent or
                MutationCallOperation.Cancel ? call.Request:null)) with { Exchange=exchange };
    }
    private EventDiagnosticContext Context(EventLogSchema.Correlation correlation)
    {
        var context=new EventDiagnosticContext(writer,root,"SERVICE",correlation);
        if(!StartupAvailable)context.Failed(new EventLogFailure("EVENT_LOG_UNAVAILABLE"));
        return context;
    }
    internal void Emit(string name,object details)
    { writer.Emit(name,details,new(),root,"SERVICE"); }
    public void Dispose()
    {
        if (lifetime is null) writer.Dispose();
        else lifetime.Complete(writer);
    }
}
