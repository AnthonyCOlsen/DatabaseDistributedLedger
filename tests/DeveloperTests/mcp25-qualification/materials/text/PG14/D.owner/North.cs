using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using static System.IO.Path;
using Op = UserDimensions.Ledger.MutationCallOperation;

[SupportedOSPlatform("windows")]
internal sealed class North
{
    // Authenticated stage inputs only. No command line override.
    static string Machine=>Stage02.Active.Machine;
    static string Release=>Stage02.Active.Release;
    static string Qualification=>Stage02.Active.Qualification;
    static string Profile=>Stage02.Active.Profile;
    static string OwnerReceipt=>Stage02.Active.OwnerReceipt!;
    static readonly bool Typed=true;
    static void Need(bool value) { if(!value) throw new InvalidDataException(); }
    static string Digest(byte[] data)=>Convert.ToHexString(SHA256.HashData(data));
    static string Hash(string path)=>Digest(Paths.ReadBounded(path, 2*1024*1024));
    static void New(string file,byte[] data)
    {
        using var f=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        f.Write(data); f.Flush(true);
    }
    static void Empty(string path)
    {
        MutationServiceStorage.ValidatePrivateRoot(path,requireProtected:true);
        Need(!Directory.EnumerateFileSystemEntries(path).Any());
    }
    static void Missing(string path)
    {
        Need(!Paths.ExistsOrRefuse(path) && !Paths.ExistsOrRefuse(Combine(GetDirectoryName(path)!,".confirm-"+GetFileName(path))));
    }
    static JsonElement Call(bool admin,params string[] args)
    {
        using var output=new StringWriter(); using var error=new StringWriter();
        int rc=admin ? LedgerServiceManagement.Run(args,output,error,CancellationToken.None)
                     : Management.Run(args,output,error);
        Need(rc==0 && error.ToString()=="");
        var result=JsonSerializer.Deserialize<JsonElement>(output.ToString());
        Need(result.GetProperty("ok").GetBoolean());
        return admin ? result : result.GetProperty("data");
    }

    readonly CancellationTokenSource budget=new(TimeSpan.FromSeconds(195));
    readonly List<IDisposable> pins=[];
    readonly List<object> acknowledgements=[];
    ProjectionStatusCheckpoint baseline=null!;
    string clientParentsBefore="";
    readonly Dictionary<string,string> hashes=new();
    readonly byte[] qualification;
    readonly MutationDisposableHost profile;
    readonly string registry,root,db,endpoint,service,checkpoints;
    MutationDatabaseTarget target=null!;
    MutationRegistry catalog=null!;
    MutationHost host=null!;
    MutationHost.Session session=null!;
    MutationDatabaseProofSigner signer=null!;
    ServiceEventLog log=null!;
    Task server=null!;
    string spool="",reservation="";
    Guid location;
    readonly StringWriter errors=new();
    readonly HashSet<Guid> requests=[];
    CancellationToken Stop=>budget.Token;

    static int Main(string[] args)
    {
        try
        {
            Stage02.Read(commands,GetFullPath(Combine(AppContext.BaseDirectory,"..","..","stage02.input")),"D");
            Need(args.Length==0 && Machine.Length>0 && Environment.MachineName==Machine &&
                Qualification.Length==64 && Profile.Length==64 && Guid.TryParseExact(Release,"N",out _));
            string dir=AppContext.BaseDirectory;
            var evidence=Paths.ReadBounded(Combine(dir,"qualified.txt"),8192);
            Need(Digest(evidence)==Qualification);
            if(Typed) Need(OwnerReceipt.Length==64 && Hash(Combine(dir,"owner-pass.txt"))==OwnerReceipt);
            New(Combine(dir,Release+".spent"),[]);
            var run=new North(evidence);
            try { run.Setup(); run.Serve(); run.AfterDrain(); }
            finally { foreach(var stream in run.pins)stream.Dispose(); run.budget.Dispose(); }
            Console.WriteLine("DRAINED_REQUIRE_EXTERNAL_CLEANUP");
            return 0;
        }
        catch { Console.Error.WriteLine("HOLD_NORTH");return 1; }
    }
    North(byte[] proof)
    {
        qualification=proof;
        Pin(MutationDisposableHost.ProfilePath);
        Need(hashes[MutationDisposableHost.ProfilePath]==Profile);
        profile=MutationDisposableHost.Read() ?? throw new InvalidDataException();
        profile.RequireService();
        root=Combine(profile.Root,"registry",Release);
        registry=Combine(root,"registry.json");
        db=Combine(profile.Root,"database",Release,"North","ABC");
        service=Combine(profile.Root,"service",Release,"instance");
        checkpoints=Combine(profile.Root,"checkpoints",Release,"instance");
        endpoint=Combine(db,"ABC.DLDB.uddl-endpoint.json");
        foreach(var path in new[]{root,GetDirectoryName(db)!,GetDirectoryName(service)!,GetDirectoryName(checkpoints)!})
        { Paths.Safe(path); pins.Add(MutationDisposableHost.PinDirectory(path)); }
        Empty(root); Empty(GetDirectoryName(db)!); Empty(GetDirectoryName(service)!); Empty(GetDirectoryName(checkpoints)!);
    }
    void Pin(string path)
    {
        Paths.Safe(path);
        pins.Add(new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read));
        hashes.Add(path,Hash(path));
    }
    void AbsentClientState()
    {
        string parent=GetDirectoryName(spool)!, app=GetDirectoryName(parent)!;
        if(!Paths.ExistsOrRefuse(app))return;
        MutationServiceStorage.ValidatePrivateRoot(app,true);
        MutationServiceStorage.ValidatePrivateRoot(parent,true);
        Need(File.Exists(Combine(app,"client-request-parent.v1")));
        Missing(spool); Missing(reservation);
    }
    void Setup()
    {
        var init=Call(false,"--instance-root",db,"instance","init");
        Need(init.GetProperty("durable").GetBoolean() && init.GetProperty("instance_root").GetString()==db);
        var g=Call(false,"--instance-root",db,"ledger","init");
        Need(g.GetProperty("durable").GetBoolean() && g.GetProperty("binding_durable").GetBoolean());
        target=MutationOriginalIdentity.Target(db+".DLDB");
        Need(target.InstanceRoot==db && target.DatabasePath==db+".DLDB" && target.InstanceId==init.GetProperty("instance_guid").GetGuid()
             && target.Signer==init.GetProperty("public_key_hex").GetString() && target.LedgerId==target.Signer &&
             target.LedgerId==g.GetProperty("ledger_id_hex").GetString() && target.GenesisHash==g.GetProperty("genesis_sha512").GetString());
        profile.RequireClient(target);
        var digest=MutationCallBinding.TargetDigest(target);
        spool=MutationInstalledClient.SpoolRoot(target);
        string parent=GetDirectoryName(spool)!, app=GetDirectoryName(parent)!;
        Need(GetFileName(parent)=="ClientRequests" && GetFileName(spool)==digest);
        reservation=Combine(app,"client-setup-"+digest+".v1");
        AbsentClientState();
        clientParentsBefore=Paths.ExistsOrRefuse(app) ? "existing" : "absent";
        if(clientParentsBefore=="existing")
        {
            pins.Add(MutationDisposableHost.PinDirectory(app));
            pins.Add(MutationDisposableHost.PinDirectory(parent));
        }
        Missing(endpoint); Missing(target.DatabasePath+MutationPipeEndpoint.SettingsSuffix);
        New(endpoint,StrictJson.Write(new {version=1,pipe_name=profile.PipeName}));
        pins.Add(MutationDisposableHost.PinDirectory(db));
        Pin(endpoint); Pin(Combine(db,"instance.identity.json"));
        var route=new MutationRegistry(profile.Id,profile.Principal,[new(target,service,checkpoints)],Disposable:profile);
        var input=Combine(root,"input.json");
        New(input,route.Encode());
        var p=Call(true,"service","provision","--registry",input);
        Need(p.GetProperty("outcome").GetString()=="provisioned" && p.GetProperty("registry_id").GetGuid()==profile.Id &&
             p.GetProperty("target_digest").GetString()==digest && p.GetProperty("activation").GetString()=="not_started");
        var r=Call(true,"service","registry-publish","--input",input,"--output",registry);
        Need(r.GetProperty("registry_id").GetGuid()==profile.Id && r.GetProperty("contexts").GetInt32()==1 &&
             r.GetProperty("outcome").GetString()=="published_and_read_back" &&
             r.GetProperty("sha256").GetString()==Hash(registry).ToLowerInvariant());
        Pin(registry);
        catalog=MutationRegistry.Load(registry);
        Need(catalog.Encode().SequenceEqual(route.Encode()));
        foreach(var leaf in new[]{"projection-engine.v1.json","sqlite3.projector.dll"})
            Need(SHA256.HashData(File.ReadAllBytes(Combine(service,leaf))).SequenceEqual(
                SHA256.HashData(File.ReadAllBytes(Combine(AppContext.BaseDirectory,"projector",leaf)))));
        Pin(Combine(root,"eventlog-host.v1.json"));
        var marker=JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(Combine(root,"eventlog-host.v1.json")));
        var item=marker.GetProperty("locations").EnumerateArray().Single();
        location=item.GetProperty("location_id").GetGuid();
        Need(marker.GetProperty("registry_id").GetGuid()==profile.Id && S(marker,"service_principal")==profile.Principal && location!=Guid.Empty && item.GetProperty("target_digest").GetString()==digest);
        CheckRoute(false);
        Need(History().Count==1);
        Stop.ThrowIfCancellationRequested();
    }
    void CheckRoute(bool established, Guid? request=null)
    {
        Stop.ThrowIfCancellationRequested();
        Need(hashes.All(x=>Hash(x.Key)==x.Value) && MutationDisposableHost.Read()==profile &&
            MutationPipeEndpoint.ReadSelection(target.DatabasePath)==profile.PipeName &&
            catalog.PipeName==profile.PipeName && catalog.Disposable==profile);
        var route=MutationInstalledClient.ResolveIfInstalled(target);
        Need(route?.Disposable==profile && MutationCallBinding.SameTarget(MutationOriginalIdentity.Target(target.DatabasePath),target));
        if(!established){ AbsentClientState(); return; }
        Need(DurableFiles.ConfirmationSource(reservation)==reservation && File.Exists(reservation));
        MutationClientSetup.RequireOriginalRoute(target,route,request,requireSpool:true);
        if(!hashes.ContainsKey(reservation))
        {
            pins.Add(MutationDisposableHost.PinDirectory(spool));
            Pin(reservation);
        }
    }
    JsonElement provision;
    static bool ExactProvision(JsonElement p,string digest) =>
        p.EnumerateObject().Select(x=>x.Name).Order(StringComparer.Ordinal).SequenceEqual(
            new[]{"ok","operation","outcome","submission","target_digest"}) &&
        p.GetProperty("ok").GetBoolean() && S(p,"operation")=="service.client-provision" &&
        S(p,"target_digest")==digest && S(p,"outcome")=="provisioned_and_read_back" &&
        S(p,"submission")=="not_started";
    static bool Canonical(IEnumerable<string> entries,IEnumerable<Guid> ids)
    {
        var names=ids.Select(id=>id.ToString("N")).Append("index.lock").ToHashSet(StringComparer.Ordinal);
        foreach(var name in entries) if(!names.Remove(name)) return false;
        return names.Count==0;
    }
    void References()
    {
        string owners=Combine(spool,"owners");
        MutationServiceStorage.ValidatePrivateRoot(owners);
        void Exact()=>Need(Canonical(Directory.EnumerateFileSystemEntries(owners).Select(path=>{
            MutationServiceStorage.ValidatePrivateFile(path);
            return GetFileName(path);
        }),requests));
        Exact();
        var store=new MutationClientSpool(spool,target,new(),new(profile));
        Need(store.Discover().ToHashSet().SetEquals(requests));
        Exact();
    }
    readonly Dictionary<Guid,string> frozenHashes=[];
    FrozenIntent Observe(Guid request)
    {
        References();
        CheckRoute(true,request);
        string intents=Combine(spool,"intents"), slot=Combine(intents,request.ToString("N"));
        MutationServiceStorage.ValidatePrivateRoot(slot);
        var manifest=Paths.ReadBounded(Combine(slot,"manifest"),FrozenIntent.MaxManifestBytes);
        var payload=Paths.ReadBounded(Combine(slot,"payload"),FrozenIntent.MaxTotal);
        var intent=FrozenIntent.Restore(manifest,payload,
            new(target.InstanceId,target.Signer,new(target.LedgerId,target.GenesisHash)));
        Need(intent.Request==request &&
            new FrozenIntentStore(intents,new()).Observe(intent)==FrozenReadiness.ObservedExact);
        string pair=Digest(manifest)+Digest(payload);
        Need(frozenHashes.TryAdd(request,pair)||frozenHashes[request]==pair);
        References();
        return intent;
    }
    void PrepareClient()
    {
        CheckRoute(false);
        provision=Call(true,"service","client-provision","--database",target.DatabasePath);
        Need(ExactProvision(provision,MutationCallBinding.TargetDigest(target)));
        CheckRoute(true);
        Need(requests.Count==0);
        References();
        foreach(string name in new[]{"intents","transmissions"})
            Need(!Directory.EnumerateFileSystemEntries(Combine(spool,name)).Any());
        Need(Directory.EnumerateFileSystemEntries(spool).Select(path=>GetFileName(path))
            .Order(StringComparer.Ordinal).SequenceEqual(new[]{"binding","intents","owners","provision","transmissions"}));
        Need(new FileInfo(Combine(spool,"owners","index.lock")).Length==0);
        CheckRoute(true);
    }

    Dictionary<Guid,SignedBlock> History()
    {
        var rows=Directory.EnumerateFiles(Combine(db,"BLK"),"*.BLK",SearchOption.AllDirectories)
            .Take(34).Select(path=>BlockCodec.Parse(Paths.ReadBounded(path,2*1024*1024))).ToDictionary(b=>b.Id);
        Need(rows.Count<34 && rows.Values.Single(x=>x.IsGenesis).Hash==target.GenesisHash &&
            rows.Values.All(x=>x.LedgerId==target.LedgerId && Binary.Hex(x.Signer)==target.Signer));
        return rows;
    }
    static bool Prefix(Dictionary<Guid,SignedBlock> before,Dictionary<Guid,SignedBlock> after)=>
        before.All(p=>after[p.Key].Hash==p.Value.Hash);
    static void Rows(Dictionary<Guid,SignedBlock> schema,Dictionary<Guid,SignedBlock> full)
    {
        Need(Prefix(schema,full) && full.Count==schema.Count+3);
        var create=schema.Values.Select(b=>b.Event).Single(e=>e?.Kind==0x10)!;
        Need(create.Name=="samples" && schema.Values.All(b=>b.IsGenesis || (b.Event!.Kind is 0x10 or 0x13 && b.Event.TableId==create.TableId)));
        var cols=schema.Values.SelectMany(b=>b.Event?.Columns??[]).ToDictionary(c=>c.Name);
        Need(cols.Count==3 && cols["i"].DeclaredType=="INTEGER" && cols["t"].DeclaredType=="TEXT" && cols["v"].DeclaredType=="BLOB");
        var expected=new Dictionary<long,(string,string)>{{1,("red","0001FF")},{2,("green","020003")},{3,("blue","040500")}};
        var seen=new HashSet<Guid>();
        foreach(var id in full.Keys.Except(schema.Keys))
        {
            var e=full[id].Event!;
            Need(e.Kind==1 && e.TableId==create.TableId && seen.Add(e.EntityId));
            var f=e.Fields!.ToDictionary(field=>field.ColumnId,field=>field.Value);
            Need(f.Count==3);
            object Field(string col,byte tag){var v=f[cols[col].Id];Need(v.Tag==tag);return v.Value!;}
            Need(expected.Remove((long)Field("i",1),out var pair) &&
                 pair.Item1==(string)Field("t",3) && pair.Item2==Convert.ToHexString((byte[])Field("v",4)));
        }
        Need(expected.Count==0);
    }
    MutationDatabaseProof Proof(Op op,Guid id,MutationConfigurationInput? change=null)
    {
        var binding=MutationCallBinding.Create(target,op,id,configuration:change);
        return signer.Sign(session.Challenge(target,op,id,configuration:change),binding,configuration:change);
    }
    void Healthy()
    {
        Stop.ThrowIfCancellationRequested();
        Need(!server.IsCompleted && errors.ToString().Length==0);
        log.ForTarget(target).RequireHealthy();
    }
    ProjectionStatusCheckpoint Ready(Dictionary<Guid,SignedBlock> cut)
    {
        var plan=ProjectionReplayPlan.Create(target,cut.Values.Select(b=>b.Raw),long.MaxValue,new(),Stop);
        while(true)
        {
            Healthy();
            var id=Guid.NewGuid();
            var s=session.Status(target,Proof(Op.Status,id),id).WaitAsync(Stop).GetAwaiter().GetResult();
            Need(s.Authorized && s.Correlation==id && MutationCallBinding.SameTarget(s.Target,target) &&
                 s.Projection.State!="failed" && s.QuarantinedCount==0 && s.ReplayRecoveryCode==null);
            var p=s.Projection;
            if(p.State=="ready" && p.Checkpoint is {} cp && cp.AppliedEventCount==cut.Count-1)
            {
                Need(p.ReadGateReason==null && p.Availability=="available" && p.ReconstructionRequired==false &&
                     cp.Generation!=Guid.Empty && cp.Id!=Guid.Empty && cp.HistoryRevision==plan.HistoryDigest &&
                     p.PendingByAge==0 && p.PendingAuthorization==0 && p.RecoveryCode==null && s.PendingCount==0);
                Healthy();
                return cp;
            }
            Task.Delay(250,Stop).GetAwaiter().GetResult();
        }
    }
    static readonly Stream commands=Console.OpenStandardInput();
    string Command()
    {
        var bytes=new byte[48];
        for(int i=0;i<bytes.Length;i++)
        {
            commands.ReadExactlyAsync(bytes.AsMemory(i,1),Stop).AsTask().WaitAsync(Stop).GetAwaiter().GetResult();
            if(bytes[i]==10)return System.Text.Encoding.ASCII.GetString(bytes,0,i);
            Need(bytes[i]==95 || bytes[i] is >=97 and <=122);
        }
        throw new InvalidDataException();
    }
    void Handshake(string send,string expected)
    {
        Healthy(); Console.WriteLine(send);
        Need(Command()==expected);
        Healthy();
    }
    void Exercise()
    {
        using var identity=MutationOriginalIdentity.ReadOriginal(target);
        signer=new(identity,target);
        using var client=host.Connect(target);
        session=client;
        CheckRoute(false);
        var genesis=History();
        Need(genesis.Count==1);
        PrepareClient();
        Console.WriteLine("ALLOW_WRITER");
        var opened=Command();
        if(opened=="reconstruct")
        {
            CheckRoute(true);
            Ready(genesis);
            Handshake("ALLOW_READY","opened");
        }
        else Need(opened=="opened");
        CheckRoute(true);
        Ready(genesis);
        var id=Guid.NewGuid();
        var cfg=new MutationConfigurationInput("projection_delay_seconds",0);
        var configured=session.Configuration(target,Proof(Op.Configure,id,cfg),id,cfg).WaitAsync(Stop).GetAwaiter().GetResult();
        Need(configured.Durable==true && configured.ProjectionDelaySeconds==0 && configured.Correlation==id &&
            MutationCallBinding.SameTarget(configured.Target,target));
        CheckRoute(true);
        Handshake("ALLOW_SEED","schema");
        var schema=History();
        Need(Prefix(genesis,schema) && schema.Count>1);
        var first=Ready(schema);
        var schemaId=Publication(schema,genesis);
        CheckRoute(true,schemaId);
        Handshake("ALLOW_INSERT","inserted");
        var full=History();
        Rows(schema,full);
        var second=baseline=Ready(full);
        Need(first.Id!=second.Id && first.Generation==second.Generation);
        var insertId=Publication(full,schema);
        Need(insertId!=schemaId);
        void Recheck()
        {
            Healthy();
            CheckRoute(true,schemaId); CheckRoute(true,insertId);
            foreach(var request in requests) Observe(request);
            var after=History();
            Need(after.Count==full.Count && Prefix(full,after) && Ready(after)==second);
        }
        Recheck();
        before=Stopwatch.GetTimestamp();
        Console.WriteLine("SIGNED_ACK_READY");
        if(Typed)
        {
            Handshake("TYPED_WAIT","typed_once");
            Recheck();
            preCall=Stopwatch.GetTimestamp();
            observed=TypedRead.Check(host,target,qualification,Stop).GetAwaiter().GetResult();
            Recheck();
            postCall=Stopwatch.GetTimestamp();
            Console.WriteLine("TYPED_CHECKED");
        }
        Recheck();
        Handshake("ALLOW_FINISH","writer_exited_clean");
        CheckRoute(true,insertId);
        var final=History();
        Need(final.Count==full.Count && Prefix(full,final));
        originalCut=full;
    }
    Dictionary<Guid,SignedBlock> originalCut=null!;
    object? observed;
    long before,preCall,postCall;
    void AfterDrain()
    {
        Need(errors.ToString().Length==0 && server.IsCompletedSuccessfully && requests.Count==2);
        foreach(var request in requests) CheckRoute(true,request);
        var final=History();
        Need(final.Count==originalCut.Count && Prefix(originalCut,final));
        Need(frozenHashes.Count==2 && closedWriter!=Guid.Empty);
        foreach(var request in requests) Observe(request);
        var stopped=Records(Combine(root,"eventlog")).Single(r=>Event(r)=="COMPONENT_STOPPED");
        Need(G(stopped,"writer_id")==closedWriter && S(D(stopped),"reason")=="CLEAN_SHUTDOWN");
        // Only the external supervisor can corroborate process exit and authorize removal.
        // Preserve digests only. Never delete a shared client root or release on uncertainty.
        Need(Typed && observed!=null && before>0 && before<preCall && preCall<postCall);
        var receipt=new {
            typed=new { before,preCall,postCall,hz=Stopwatch.Frequency,observed },
            release=Release, target=MutationCallBinding.TargetDigest(target),
            profile=hashes[MutationDisposableHost.ProfilePath], registry=hashes[registry],
            endpoint=hashes[endpoint], identity=hashes[Combine(db,"instance.identity.json")],
            setup=hashes[reservation], clientBinding=Hash(Combine(spool,"binding")),
            provision, frozenHashes, closedWriter, cleanShutdown=true, clientParentsBefore, location, baseline, acknowledgements,
            requests=requests.Order().ToArray(), history=final.Values.Select(x=>x.Hash).Order().ToArray()
        };
        New(Combine(AppContext.BaseDirectory,Release+".drained.json"),JsonSerializer.SerializeToUtf8Bytes(receipt));
    }
    Guid closedWriter;
    void Serve()
    {
        EventLogWriter actual;
        Guid id;
        using(var writer=ServiceEventLog.TryOpen(catalog,registry,errors))
        {
            log=writer;
            RunOwner();
            actual=writer.ForTarget(target).Writer;
            id=actual.WriterId;
            Need(id!=Guid.Empty && server.IsCompletedSuccessfully);
            writer.Emit("COMPONENT_STOPPED",new{reason="CLEAN_SHUTDOWN"});
        }
        actual.ShutdownCompletion.WaitAsync(Stop).GetAwaiter().GetResult();
        Need(actual.ShutdownCompletion.IsCompletedSuccessfully && actual.CleanShutdown &&
            errors.ToString().Length==0);
        closedWriter=id;
    }
    void RunOwner()
    {
        using var owner=catalog.AcquireHost();
        catalog.RequireServiceIdentity();
        using var instance=catalog.CreateHost();
        host=instance;
        host.EventLog=log;
        var pipe=new MutationPipeServer(host,catalog.PipeName);
        using var listener=pipe.Bind();
        Need(log.StartupAvailable && host.RegisteredContextCount==1);
        host.Activate().WaitAsync(Stop).GetAwaiter().GetResult();
        log.Emit("COMPONENT_READY",new{ready_scope="HOST"});
        using var ending=CancellationTokenSource.CreateLinkedTokenSource(Stop);
        bool listening=false;
        server=pipe.Run(listener,ending.Token,()=>listening=true);
        try { Need(listening); Exercise(); Healthy(); }
        finally { ending.Cancel(); server.WaitAsync(TimeSpan.FromSeconds(20)).GetAwaiter().GetResult(); }
        log.ForTarget(target).RequireHealthy();
        Need(errors.ToString().Length==0);
    }

    static IEnumerable<JsonElement> Records(string directory)
    {
        int files=0;
        foreach(var path in Directory.EnumerateFiles(directory,"*.jsonl"))
        {
            Need(++files<=64);
            Paths.Safe(path);
            using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            Need(stream.Length<=16*1024*1024);
            byte[] data=new byte[checked((int)stream.Length)];
            stream.ReadExactly(data);
            int from=0;
            for(int i=0;i<data.Length;i++)
                if(data[i]==10)
                {
                    using var doc=JsonDocument.Parse(data.AsMemory(from,i-from));
                    yield return doc.RootElement.Clone();from=i+1;
                }
            Need(from==data.Length);
        }
    }
    static string? S(JsonElement x,string name)=>x.GetProperty(name).GetString();
    static string? Event(JsonElement x)=>S(x,"event");
    static JsonElement D(JsonElement x)=>x.GetProperty("details");
    static Guid G(JsonElement x,string name)=>x.GetProperty(name).GetGuid();
    Guid Publication(Dictionary<Guid,SignedBlock> cut,Dictionary<Guid,SignedBlock> prior)
    {
        Healthy();
        var ids=cut.Keys.Except(prior.Keys).ToHashSet();
        var serviceRows=Records(Combine(root,"eventlog")).Where(r=>Event(r) is "PUBLICATION_DURABLE" or "PUBLICATION_ACK_SENT").ToArray();
        Guid request=serviceRows.Where(r=>Event(r)=="PUBLICATION_DURABLE" && ids.Contains(G(D(r),"event_guid")))
            .Select(r=>G(r,"request_id")).Distinct().Single();
        Need(request!=Guid.Empty && requests.Add(request));
        var intent=Observe(request);
        Need(intent.Request==request && intent.Count==ids.Count);
        var routed=session.Lookup(target,Proof(Op.Lookup,request),request).WaitAsync(Stop).GetAwaiter().GetResult();
        var info=routed.Request;
        Need(MutationCallBinding.SameTarget(routed.Target,target) && info.Request==request && info.AcceptanceConfirmed &&
            info.PublicationComplete && info.Events.Count==ids.Count && info.FrozenContentHash==MutationCallBinding.ContentDigest(intent));
        var manifest=info.Events.ToDictionary(e=>e.Position+1,e=>e.Block);
        Need(ids.SetEquals(manifest.Values));
        foreach(var e in info.Events)
        {
            var frozen=intent.EventAt(e.Position);
            Need(e.RecordedDurable && e.RetainedStatus=="retained" && e.Block==frozen.BlockId &&
                e.Hash==cut[e.Block].Hash && frozen.Body.SequenceEqual(cut[e.Block].EventBytes));
        }
        string total=ids.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var remote=serviceRows.Where(r=>G(r,"request_id")==request).ToArray();
        var serviceId=log.ForTarget(target).Writer.WriterId;
        Need(remote.All(r=>S(r,"sink")=="SERVICE" && S(r,"component")=="LEDGER_SERVICE" &&
            G(r,"writer_id")==serviceId && G(r,"database_id")==target.InstanceId && G(r,"location_id")==location));
        var durable=remote.Where(r=>Event(r)=="PUBLICATION_DURABLE").Select(D).ToArray();
        Need(durable.All(d=>S(d,"required_count")==total && S(d,"ack_id")==null &&
            d.GetProperty("coverage_first").ValueKind==JsonValueKind.Null && d.GetProperty("coverage_last").ValueKind==JsonValueKind.Null &&
            manifest[d.GetProperty("ordinal").GetInt32()]==G(d,"event_guid")) &&
            ids.SetEquals(durable.Select(d=>G(d,"event_guid"))));
        var rows=Records(Combine(db,"eventlog")).Where(r=>Event(r) is "COMMIT_STARTED" or "MUTATION_FROZEN" or
            "PUBLICATION_ACK_RECEIVED" or "COMMIT_FINISHED" or "COMMIT_RETURN_OVERRIDDEN").ToArray();
        var freeze=rows.Single(r=>Event(r)=="MUTATION_FROZEN" && G(r,"request_id")==request);
        Guid attempt=G(freeze,"attempt_id"),fork=G(freeze,"writer_id"),conn=G(freeze,"connection_id");
        Need(attempt!=Guid.Empty && fork!=Guid.Empty && conn!=Guid.Empty && fork!=serviceId && S(D(freeze),"required_count")==total);
        var local=rows.Where(r=>S(r,"attempt_id")==attempt.ToString("D")).OrderBy(r=>long.Parse(r.GetProperty("sequence").ToString())).ToArray();
        Need(local.Length>=4 && local.All(r=>G(r,"writer_id")==fork && G(r,"location_id")==location &&
            G(r,"connection_id")==conn && G(r,"database_id")==target.InstanceId &&
            S(r,"component")=="SQLITE_FORK" && S(r,"sink")=="DATABASE") &&
            local.Skip(1).All(r=>G(r,"request_id")==request) && Event(local[0])=="COMMIT_STARTED" &&
            S(D(local[0]),"boundary")=="EXPLICIT_COMMIT" && Event(local[1])=="MUTATION_FROZEN" &&
            Event(local[^1])=="COMMIT_FINISHED" && local[2..^1].All(r=>Event(r)=="PUBLICATION_ACK_RECEIVED"));
        var end=D(local[^1]);
        Need(S(end,"boundary")=="EXPLICIT_COMMIT" && S(end,"result")=="SUCCESS" && S(end,"terminal_reason")=="COMPLETED" &&
            S(end,"publication_state")=="COMPLETE" && S(end,"durable_count")==total && S(end,"required_count")==total &&
            S(end,"acknowledged_count")==total && end.GetProperty("native_primary").GetInt32() is 0 or 101 &&
            end.GetProperty("native_primary").GetInt32()==end.GetProperty("native_extended").GetInt32());
        Dictionary<Guid,HashSet<(int,int)>> Envelopes(IEnumerable<JsonElement> entries)
        {
            var result=new Dictionary<Guid,HashSet<(int,int)>>();
            foreach(var d in entries.Select(D))
            {
                int lo=d.GetProperty("coverage_first").GetInt32(),hi=d.GetProperty("coverage_last").GetInt32();
                var ack=G(d,"ack_id");
                Need(ack!=Guid.Empty && S(d,"required_count")==total && 1<=lo && lo<=hi && hi<=ids.Count);
                Need(lo==hi ? d.GetProperty("ordinal").GetInt32()==lo && G(d,"event_guid")==manifest[lo]
                    : d.GetProperty("ordinal").ValueKind==JsonValueKind.Null && S(d,"event_guid")==null);
                if(!result.TryGetValue(ack,out var set))result.Add(ack,set=[]);
                Need(set.All(pair=>pair==(lo,hi) || pair.Item2+1<lo || hi+1<pair.Item1));
                set.Add((lo,hi));
            }
            return result;
        }
        var sent=Envelopes(remote.Where(r=>Event(r)=="PUBLICATION_ACK_SENT" && S(r,"attempt_id")==attempt.ToString("D")));
        var recv=Envelopes(local[2..^1]);
        Need(recv.All(pair=>sent[pair.Key].SetEquals(pair.Value)) &&
            recv.Values.SelectMany(set=>set).SelectMany(a=>Enumerable.Range(a.Item1,a.Item2-a.Item1+1)).ToHashSet().SetEquals(manifest.Keys));
        var last=G(D(local[^2]),"ack_id");
        Need(G(end,"last_ack_id")==last);
        var ranges=recv[last];
        var a=end.GetProperty("last_ack_coverage_first");var b=end.GetProperty("last_ack_coverage_last");
        Need(ranges.Count==1 ? ranges.Single()==(a.GetInt32(),b.GetInt32()) :
             a.ValueKind==JsonValueKind.Null && b.ValueKind==JsonValueKind.Null);
        acknowledgements.Add(new {request, attempt, fork, serviceId, conn, manifest,
            validated=recv.Select(x=>new {id=x.Key,ranges=x.Value.Select(y=>new[]{y.Item1,y.Item2}).ToArray()}).ToArray()});
        Healthy();
        return request;
    }
}

