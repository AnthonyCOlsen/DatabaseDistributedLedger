using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static void CheckLinuxCheckpointRecovery(string module,string digest)
    {
        Check("witnessed SQLite checkpoint recovery preserves installed image and never claims activation",()=>
        {
            var bytes=File.ReadAllBytes(module);
            Assert(Binary.Hex(System.Security.Cryptography.SHA256.HashData(bytes))==digest);
            RunLinuxHostCheck(Path.GetDirectoryName(LogRoot())!,diagnostics:true,projector:bytes).GetAwaiter().GetResult();
        });
    }

    [SupportedOSPlatform("linux")]
    private static async Task RunLinuxHostCheck(string root, bool futureGenesis = false, bool diagnostics = false, byte[]? projector = null)
    {
        var files = new DurableFiles();
        var database = Path.Combine(root, "db.DLDB");
        var support = Path.Combine(root, "db");
        var service = Path.Combine(root, "private");
        var witness = Path.Combine(root, "checkpoints");
        var ownerFile = Path.Combine(root, "owner.lock");
        var hostState=Path.Combine(root,"host-state");
        files.Directory(hostState);
        var registryPath = Path.Combine(hostState, "registry.json");
        var address = diagnostics?Path.Combine(root,"s"):FreshSocketPath();
        LedgerInstance.Initialize(support);
        InstanceManifest original;
        using (var ledger = LedgerInstance.Open(support))
        {
            // Control only the disposable original. The service still samples real UTC
            // at signing and must establish authority at that exact canonical position.
            using var key = SigningIdentity.Decode(Paths.ReadBounded(Path.Combine(support, "signing-key.v1.json"), 4096));
            long genesisTime = futureGenesis ? DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeMilliseconds() : 1;
            var genesis = BlockCodec.Parse(key.CreateBlock(ledger.PublicKey, Guid.NewGuid(), genesisTime, null));
            ledger.Join(genesis.LedgerId, genesis.Hash, genesis.Raw);
            original = ledger.Manifest;
        }
        var target = MutationOriginalIdentity.Target(database);
        var registry = new MutationRegistry(Guid.NewGuid(), MutationServiceStorage.ServicePrincipal(),
            [new(target, service, witness)]);
        files.Publish(registryPath, registry.Encode());
        files.Publish(ownerFile, []);
        var endpoint = new LinuxMutationEndpoint(address, LinuxServicePaths.EffectiveUid(), ownerFile);
        using var adminOut = new StringWriter();
        using var adminError = new StringWriter();
        var provision = new[] { "service", "provision", "--registry", registryPath };
        var provisioned = MutationServiceAdministration.Run(provision, adminOut, adminError, CancellationToken.None,
            linuxEndpoint: endpoint);
        if (provisioned != 0) throw new IOException("Offline Linux service provisioning failed: " + adminError);
#if UDDL_WAL_PILOT
        if (root == PilotRoot && projector is not null)
        {
            files.Publish(Path.Combine(service,"libsqlite3.projector.so"),projector);
            files.Publish(Path.Combine(service,"projection-engine.v1.json"),StrictJson.Write(new {
                format="UDDL-PROJECTION-ENGINE",version=1,
                sqlite_sha256=Binary.Hex(System.Security.Cryptography.SHA256.HashData(projector))
            }));
        }
#endif
        var publishedRegistry = Path.Combine(hostState, "published.json");
        var publish = new[] { "service", "registry-publish", "--input", registryPath, "--output", publishedRegistry };
        Assert(MutationServiceAdministration.Run(publish, adminOut, adminError, CancellationToken.None,
            linuxEndpoint: endpoint) == 0);
        Assert(File.ReadAllBytes(publishedRegistry).SequenceEqual(File.ReadAllBytes(registryPath)));
        using var identity = MutationOriginalIdentity.ReadOriginal(target);
        var signer = new MutationDatabaseProofSigner(identity, target);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var stop = deadline.Token;
        FrozenIntent? intent = null;
        byte[]? originalBytes = null;
        bool terminateBySignal = true;
        var clientDirectory = Path.Combine(root, "client-data");
        files.Directory(clientDirectory);
        var previousData = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        try
        {
            Environment.SetEnvironmentVariable("XDG_DATA_HOME", clientDirectory);
            Assert(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) == clientDirectory);
#if UDDL_WAL_PILOT
            if (root == PilotRoot)
            {
                terminateBySignal = false;
                await WithHost(() => ExerciseWal(target, endpoint, signer, stop));
                if (InterruptAt is not null)
                {
                    Assert(stoppedReplay is not null);
                    await WithHost(() => VerifyRestart(target, endpoint, stop));
                    CheckRecoveredEvent(target,stoppedReplay!.Expected);
                }
                Console.WriteLine("PASS authenticated WAL and clean worker shutdown");
                return;
            }
#endif
            await CheckHostLifetimes();
        }
        finally { Environment.SetEnvironmentVariable("XDG_DATA_HOME", previousData); }

        JsonElement[] ReadServiceEvents()=>Directory.GetFiles(Path.Combine(hostState,"eventlog"),"*.jsonl")
            .SelectMany(File.ReadAllLines).Select(line=>JsonDocument.Parse(line).RootElement.Clone())
            .Where(v=>v.GetProperty("component").GetString()=="LEDGER_SERVICE" &&
                v.GetProperty("database_id").ValueKind==JsonValueKind.String &&
                v.GetProperty("database_id").GetGuid()==target.InstanceId)
            .OrderBy(v=>long.Parse(v.GetProperty("sequence").GetString()!)).ToArray();

        async Task CheckHostLifetimes()
        {
            var route = new MutationClientRoute(Unix: endpoint);
            var clientRequest = Guid.NewGuid();
            var manualReplay = Guid.NewGuid();
            string? clientEventHash = null;
            await WithHost(async () =>
            {
                var blockedOutput = Path.Combine(root, "while-running.json");
                using var blocked = new StringWriter();
                Assert(MutationServiceAdministration.Run(["service", "registry-publish", "--input", registryPath,
                    "--output", blockedOutput], blocked, adminError, stop, linuxEndpoint: endpoint) != 0);
                Assert(blocked.ToString().Contains("not_started", StringComparison.Ordinal) && !File.Exists(blockedOutput));
                MutationClientSetup.Ensure(target, route, requireNew: true);
                if(diagnostics)
                {
                    using var configClient=new MutationPipeClient(target,signer,endpoint);
                    var changed=await configClient.Configuration(new("projection_delay_seconds",2),stop);
                    Assert(changed.Retrieved);
                    var current=await configClient.Configuration(null,stop);
                    Assert(current.Retrieved);
                    var configRows=ReadServiceEvents().Where(v=>v.GetProperty("event").GetString() is
                        "CONFIG_CHANGE_REQUESTED" or "CONFIG_CHANGED" or "CONFIG_CHANGE_REJECTED").ToArray();
                    Assert(configRows.Length==2 && configRows[0].GetProperty("event").GetString()=="CONFIG_CHANGE_REQUESTED" &&
                        configRows[1].GetProperty("event").GetString()=="CONFIG_CHANGED" &&
                        configRows[0].GetProperty("attempt_id").GetGuid()!=Guid.Empty &&
                        configRows[1].GetProperty("attempt_id").GetGuid()==configRows[0].GetProperty("attempt_id").GetGuid());
                    var changedDetails=configRows[1].GetProperty("details");
                    Assert(changedDetails.GetProperty("setting").GetString()=="projection_delay_seconds" &&
                        changedDetails.GetProperty("old_value").GetString()=="60" &&
                        changedDetails.GetProperty("new_value").GetString()=="2");
                    Assert(long.Parse(configRows[0].GetProperty("sequence").GetString()!)<
                        long.Parse(configRows[1].GetProperty("sequence").GetString()!));
                }
                using (var client = MutationInstalledClient.Open(target, route))
                {
                    Assert((await client.Identity(Guid.NewGuid(), stop)).Retrieved);
                    using var captured = client.CaptureRequest(clientRequest, Guid.NewGuid(),
                        [new(Guid.NewGuid(), EventCodec.Encode(new(0x11, Guid.NewGuid())))], 101);
                    var published = await captured.Submit(stop);
                    if (futureGenesis)
                    {
                        Assert(!published.PublicationComplete && published.Code == "AUTHORITY_UNRESOLVED");
                        return;
                    }
                    if (!published.PublicationComplete || !published.AcceptanceConfirmed)
                        throw new IOException("Linux client publication failed: " + published.Code);
                    clientEventHash = published.Observation!.Events.Single().Hash;
                    if(diagnostics)
                    {
                        var requestRows=ReadServiceEvents().Where(v=>
                            v.GetProperty("request_id").ValueKind==JsonValueKind.String &&
                            v.GetProperty("request_id").GetGuid()==clientRequest).ToArray();
                        long PhaseSequence(string phase)=>long.Parse(requestRows.First(v=>
                            v.GetProperty("event").GetString()=="SERVICE_REQUEST_STATE" &&
                            v.GetProperty("details").GetProperty("phase").GetString()==phase).GetProperty("sequence").GetString()!);
                        long preparationSequence=PhaseSequence("PREPARATION_CONFIRMED"),accepted=PhaseSequence("ACCEPTANCE_CONFIRMED");
                        long durable=long.Parse(requestRows.First(v=>v.GetProperty("event").GetString()=="PUBLICATION_DURABLE")
                            .GetProperty("sequence").GetString()!);
                        Assert(preparationSequence<accepted && accepted<durable);
                        // ACK_SENT is observed after transport handoff; receipt at
                        // the client can precede the server continuation. Qualify
                        // that record at the explicit service-drain boundary below.
                    }
                }
                var permission = await endpoint.Identity(target, signer, Guid.NewGuid(), stop);
                Assert(permission.Retrieved && permission.Registration is not null);
                var body = EventCodec.Encode(new(0x11, Guid.NewGuid()));
                intent = FrozenIntent.Capture(new(Guid.NewGuid(), Guid.NewGuid(), original, permission.Registration!.Registration.Epoch),
                    [new(Guid.NewGuid(), body)]);
                var prepared = await Exchange(MutationCallOperation.Prepare, intent);
                Assert(MutationPipeResults.Observe(prepared, intent).PreparationConfirmed);
                // Drop the reply after writing the authenticated invocation. Poll only
                // the original request; do not infer submission from the disconnect.
                using (var lost = await endpoint.Connect(stop))
                {
                    var resume = MutationCallBinding.Create(target, MutationCallOperation.Resume, intent.Request, intent);
                    await SendInvocation(lost, resume, intent);
                }
                MutationRequestObservation outcome;
                do
                {
                    outcome = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Lookup, intent), intent);
                    if (!outcome.PublicationComplete) await Task.Delay(25, stop);
                } while (!outcome.PublicationComplete);
                Assert(outcome.AcceptanceConfirmed && outcome.Events.Count == 1);
                if (diagnostics)
                {
                    var prepare = ServiceLogRecovery.For("P", target, intent);
                    var accept = ServiceLogRecovery.For("A", target, intent);
                    var publication = ServiceLogRecovery.For("PUBLICATION", target, intent, 0);
                    var member = outcome.Events.Single();
                    Assert(!publication.ConfirmsUnsigned(outcome));
                    var unsigned = outcome with { PublicationComplete=false,
                        Events=[member with { RecordedDurable=false, Hash=null, RetainedStatus="obsolete_not_published" }] };
                    Assert(publication.ConfirmsUnsigned(unsigned));
                    Assert(!publication.ConfirmsUnsigned(unsigned with { AcceptanceConfirmed=false }));
                    Assert(!publication.ConfirmsUnsigned(unsigned with { FrozenContentHash=new string('0',64) }));
                    Assert(!publication.ConfirmsUnsigned(unsigned with {
                        Events=[unsigned.Events[0] with { RetainedStatus="unproven" }] }));
                    Assert(!publication.ConfirmsUnsigned(unsigned with {
                        Events=[unsigned.Events[0] with { Block=Guid.NewGuid() }] }));
                    Assert(prepare.VerifiedDetail(outcome with { PreparationConfirmed=false }) is null);
                    Assert(accept.VerifiedDetail(outcome with { AcceptanceConfirmed=false }) is null);
                    Assert(publication.VerifiedDetail(outcome with { AcceptanceConfirmed=false }) is null);
                    Assert(publication.VerifiedDetail(outcome with { FrozenContentHash=new string('0',64) }) is null);
                    Assert(publication.VerifiedDetail(outcome with { Events=[member with { RecordedDurable=false }] }) is null);
                    Assert(publication.VerifiedDetail(outcome with { Events=[member with { Block=Guid.NewGuid() }] }) is null);
                    Assert(publication.VerifiedDetail(outcome with { Events=[member with { RetainedStatus="archived" }] }) is null);
                }
                originalBytes = await ReadEvent(intent);
                if (diagnostics)
                {
                    using var client = new MutationPipeClient(target,signer,endpoint);
                    var replay = await client.Replay(manualReplay,stop);
                    Assert(replay.Retrieved, replay.Code);
                    var admitted = ReadServiceEvents().Single(v => v.GetProperty("event").GetString()=="REPLAY_REQUESTED" &&
                        v.GetProperty("replay_id").GetGuid()==manualReplay);
                    Assert(admitted.GetProperty("details").GetProperty("reason").GetString()=="MANUAL");
                }
            });
            Assert(!Paths.ExistsOrRefuse(address));
            if (futureGenesis)
            {
                var retained = Directory.GetFiles(Path.Combine(support, "BLK"), "*.BLK", SearchOption.AllDirectories);
                Assert(retained.Length == 1 && BlockCodec.Parse(File.ReadAllBytes(retained[0])).Hash == target.GenesisHash);
                return;
            }
            // Model three interrupted diagnostic reservations using the original
            // identity/manifest. Product journal and signed history are real.
            // The rebooted service must supply the proof; the fixture supplies
            // no outcome payload and never resubmits this request for recovery.
            var debts=new List<EventLogCustody.Ticket>();
            var replayDebts=new List<EventLogCustody.Ticket>();
            EventLogCustody.Ticket? checkpointDebt=null;
            ProjectionStagingWriter.VerifiedProgress? imageProgress=null;
            if(diagnostics)
            {
                var row=ReadServiceEvents().First(v=>v.GetProperty("request_id").ValueKind==JsonValueKind.String &&
                    v.GetProperty("request_id").GetGuid()==intent!.Request);
                var correlation=new EventLogSchema.Correlation(DatabaseId:target.InstanceId,
                    LocationId:row.GetProperty("location_id").GetGuid(),RequestId:intent!.Request);
                using var custody=new EventLogCustody(Path.Combine(hostState,"eventlog"),Guid.NewGuid());
                foreach(string stage in new[]{"P","A","PUBLICATION"})
                    debts.Add(custody.Reserve(stage=="PUBLICATION"?"PUBLICATION_DURABLE":"SERVICE_REQUEST_STATE",
                        correlation,ServiceLogRecovery.For(stage,target,intent,stage=="PUBLICATION"?0:-1)));
                var replayCorrelation = correlation with {RequestId=null,ReplayId=manualReplay};
                using var replayCustody=new EventLogCustody(Path.Combine(hostState,"eventlog"),Guid.NewGuid());
                if (projector is not null)
                {
#if UDDL_WIN_REGISTERED_WAL
                    throw new PlatformNotSupportedException("A Linux projector is required for this host fixture.");
#else
                    // Offline fixture. Install the hash-matched test module only in
                    // this fresh service root; no system package or host profile.
                    files.Publish(Path.Combine(service,"libsqlite3.projector.so"),projector);
                    files.Publish(Path.Combine(service,"projection-engine.v1.json"),StrictJson.Write(new {
                        format="UDDL-PROJECTION-ENGINE",version=1,
                        sqlite_sha256=Binary.Hex(System.Security.Cryptography.SHA256.HashData(projector))
                    }));
                    using var engine=ProjectionNativeImage.OpenInstalled(service);
                    using var credential=MutationCredential.Open(service,original);
                    using var points=new MutationCheckpoints(witness,original,credential.Key,files);
                    var installs=new ProjectionInstallReceipt(service,target,points,files,engine);
                    var inventory=Directory.GetFiles(Path.Combine(support,"BLK"),"*.BLK",SearchOption.AllDirectories)
                        .Select(File.ReadAllBytes).ToArray();
                    var plan=ProjectionReplayPlan.Create(target,inventory,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),new());
#if UDDL_WAL_TARGET_READER
                    var stage=ProjectionStagingWriter.BuildWalStage(root,plan,Guid.NewGuid(),default,engine);
#else
                    var stage=ProjectionStagingWriter.Write(root,plan,Guid.NewGuid(),native:engine);
#endif
                    var proof=CheckpointLogRecovery.For(target,manualReplay,stage);
                    var metadata=new ProjectionInstallEvidence(manualReplay,stage.Generation,stage.Checkpoint,
                        stage.ImageHash,stage.MapHash,stage.ProgressHash,Path.GetFileName(stage.Path),true);
#if UDDL_WAL_TARGET_READER
                    metadata = metadata with { WalReplacement = true };
#endif
                    using var fence=ProjectionReadFence.AcquireWriter(target,files);
                    checkpointDebt=replayCustody.Reserve("PROJECTION_CHECKPOINT_COMMITTED",
                        replayCorrelation with {GenerationId=stage.Generation},proof);
                    installs.Reserve(metadata);
                    ProjectionImageInstaller.Publish(target,stage,null,files,predecessorAbsent:true);
                    imageProgress=installs.ConfirmReserved(manualReplay);
                    Assert(proof.VerifiedDetail(null,imageProgress) is null);
                    Assert(proof.VerifiedDetail(metadata with {MapHash=new string('0',128)},imageProgress) is null);
                    Assert(proof.VerifiedDetail(metadata,imageProgress with {Checkpoint=Guid.NewGuid()}) is null);
#endif
                }
                var manual=new ReplayLogRecovery(2,MutationCallBinding.TargetDigest(target),false,null,"REQUESTED");
                replayDebts.Add(replayCustody.Reserve("REPLAY_REQUESTED",replayCorrelation,manual));
                replayDebts.Add(replayCustody.Reserve("REPLAY_PHASE_CHANGED",replayCorrelation,
                    manual with {Phase="AWAITING_CONTEXT"}));
                Assert(manual.VerifiedDetail(manualReplay,null) is null);
                Assert(manual.VerifiedDetail(manualReplay,new(Guid.NewGuid(),false,"pending",null)) is null);
                Assert(manual.VerifiedDetail(manualReplay,new(manualReplay,true,"pending",null,"recovery")) is null);
            }
            terminateBySignal = false;
            await WithHost(async () =>
            {
                if(diagnostics)
                {
                    var replayRecords=ReadServiceEvents().Where(v=>v.GetProperty("writer_id").GetGuid()==replayDebts[0].Writer).ToArray();
                    Assert(replayRecords.Length==(checkpointDebt is null ? 2 : 3));
                    if (checkpointDebt is not null)
                    {
                        var row=replayRecords.Single(v=>v.GetProperty("record_id").GetGuid()==checkpointDebt.Record);
                        var details=row.GetProperty("details");
                        Assert(row.GetProperty("event").GetString()=="PROJECTION_CHECKPOINT_COMMITTED" &&
                            row.GetProperty("evidence_origin").GetString()=="RECOVERED" &&
                            row.GetProperty("generation_id").GetGuid()==imageProgress!.Generation &&
                            row.GetProperty("timestamp_utc_ms").ValueKind==JsonValueKind.Null &&
                            details.GetProperty("checkpoint_id").GetGuid()==imageProgress.Checkpoint &&
                            details.GetProperty("history_revision").GetString()==imageProgress.HistoryDigest &&
                            details.GetProperty("applied_event_count").GetString()==EventLogSchema.Number(imageProgress.MaterializedCount));
                        Assert(Binary.Sha512(File.ReadAllBytes(database))==imageProgress!.ImageHash);
                    }
                    foreach(var debt in replayDebts)
                    {
                        var row=replayRecords.Single(v=>v.GetProperty("record_id").GetGuid()==debt.Record);
                        Assert(row.GetProperty("evidence_origin").GetString()=="RECOVERED" &&
                            row.GetProperty("replay_id").GetGuid()==manualReplay &&
                            row.GetProperty("timestamp_utc_ms").ValueKind==JsonValueKind.Null);
                        var detail=row.GetProperty("details");
                        if(debt.Event=="REPLAY_REQUESTED") Assert(detail.GetProperty("reason").GetString()=="MANUAL");
                        else Assert(detail.GetProperty("phase").GetString()=="AWAITING_CONTEXT");
                    }
                    var rows=ReadServiceEvents().Where(v=>v.GetProperty("writer_id").GetGuid()==debts[0].Writer).ToArray();
                    Assert(rows.Length==3,"Expected recovered P, A and confirmed publication on service startup");
                    var sequence=rows.Select(v=>long.Parse(v.GetProperty("sequence").GetString()!)).Order().ToArray();
                    Assert(sequence.SequenceEqual(new long[]{1,2,3}));
                    foreach(var debt in debts)
                    {
                        var record=rows.Single(v=>v.GetProperty("record_id").GetGuid()==debt.Record);
                        Assert(record.GetProperty("evidence_origin").GetString()=="RECOVERED" &&
                            record.GetProperty("timestamp_utc_ms").ValueKind==JsonValueKind.Null &&
                            record.GetProperty("elapsed_ms").ValueKind==JsonValueKind.Null &&
                            record.GetProperty("request_id").GetGuid()==intent!.Request);
                        var detail=record.GetProperty("details");
                        if(debt.Event=="PUBLICATION_DURABLE")
                            Assert(detail.GetProperty("origin").GetString()=="RETAINED_RECONCILIATION" &&
                                detail.GetProperty("event_guid").GetGuid()==intent!.EventAt(0).BlockId &&
                                detail.GetProperty("ordinal").GetInt32()==1 && detail.GetProperty("required_count").GetString()=="1" &&
                                detail.GetProperty("coverage_first").ValueKind==JsonValueKind.Null &&
                                detail.GetProperty("coverage_last").ValueKind==JsonValueKind.Null);
                        else Assert(detail.GetProperty("phase").GetString()=="RECONCILED" &&
                            detail.GetProperty("outcome").GetString()=="COMPLETE" &&
                            detail.GetProperty("durable_count").GetString()=="1" &&
                            detail.GetProperty("required_count").GetString()=="1",
                            "Reconciliation must report the independently confirmed original request outcome");
                    }
                }
                var different = new LinuxMutationEndpoint(address + "x", LinuxServicePaths.EffectiveUid(), ownerFile);
                try
                {
                    MutationClientSetup.RequireOriginalRoute(target, route with { Unix = different });
                    throw new IOException("Client storage accepted a different service socket");
                }
                catch (LedgerException e) when (e.Code == "CLIENT_CORRELATION_INVALID") { }
                using (var client = MutationInstalledClient.Open(target, route))
                {
                    Assert(client.DiscoverLocal().SequenceEqual([clientRequest]));
                    using var recovered = client.RecoverRequest(clientRequest);
                    var result = await recovered.Lookup(stop);
                    Assert(result.PublicationComplete && result.Observation!.Events.Single().Hash == clientEventHash);
                }
                var observed = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Lookup, intent!), intent!);
                Assert(observed.PublicationComplete && observed.Events.Count == 1);
                Assert((await ReadEvent(intent!)).SequenceEqual(originalBytes!));
                var again = MutationPipeResults.Observe(await Exchange(MutationCallOperation.Resume, intent!), intent!);
                Assert(again.PublicationComplete && again.Events.Single().Hash == observed.Events.Single().Hash);
            });
            Assert(!Paths.ExistsOrRefuse(address));
            if (imageProgress is null) Assert(!Paths.ExistsOrRefuse(database));
            else Assert(Binary.Sha512(File.ReadAllBytes(database))==imageProgress.ImageHash);
            if(diagnostics)
            {
                // Read only after both controlled hosts drained and exited.
                // This is authenticated service/IPC coverage, not native SQL.
                var records=Directory.GetFiles(Path.Combine(hostState,"eventlog"),"*.jsonl")
                    .SelectMany(path=>File.ReadAllLines(path)).Select(line=>JsonDocument.Parse(line).RootElement.Clone()).ToArray();
                Assert(records.Count(v=>v.GetProperty("event").GetString()=="COMPONENT_STARTED")==2);
                Assert(records.Count(v=>v.GetProperty("event").GetString()=="COMPONENT_READY")==2);
                Assert(records.Count(v=>v.GetProperty("event").GetString()=="COMPONENT_STOPPED")==2);
                Assert(records.Any(v=>v.GetProperty("event").GetString()=="PUBLICATION_ACK_SENT" &&
                    v.GetProperty("request_id").ValueKind==JsonValueKind.String &&
                    v.GetProperty("request_id").GetGuid()==clientRequest));
                Assert(records.All(v=>v.GetProperty("component").GetString()=="LEDGER_SERVICE" &&
                    v.GetProperty("sink").GetString()=="SERVICE" && v.GetProperty("connection_id").ValueKind==JsonValueKind.Null));
                foreach(var name in new[]{"PUBLICATION_DURABLE","PUBLICATION_ACK_SENT","OPERATION_STARTED","OPERATION_FINISHED","CONFIG_CHANGE_REQUESTED","CONFIG_CHANGED"})
                    Assert(records.Any(v=>v.GetProperty("event").GetString()==name));
                var bound=records.Where(v=>v.GetProperty("database_id").ValueKind!=JsonValueKind.Null).ToArray();
                Assert(bound.Length>0 && bound.All(v=>v.GetProperty("location_id").ValueKind==JsonValueKind.String));
                Assert(bound.Select(v=>v.GetProperty("location_id").GetString()).Distinct().Count()==1);
                foreach(var group in records.GroupBy(v=>v.GetProperty("writer_id").GetString()))
                {
                    var seq=group.Select(v=>long.Parse(v.GetProperty("sequence").GetString()!)).Order().ToArray();
                    Assert(seq.Length==seq.Distinct().Count());
                }
                string joined=string.Join("\n",records.Select(v=>v.GetRawText()));
                Assert(!joined.Contains(root,StringComparison.Ordinal) && !joined.Contains(Binary.Hex(identity.PublicKey),StringComparison.Ordinal));
                await CheckStartupLoggingOutage();
            }
        }

        async Task CheckStartupLoggingOutage()
        {
            // The independently provisioned endpoint remains valid; only this
            // disposable logger's host marker is unavailable. Preserve its bytes.
            string marker=Path.Combine(hostState,"eventlog-host.v1.json");
            string saved=marker+".preserved";
            byte[] markerBytes=File.ReadAllBytes(marker);
            File.Move(marker,saved);
            Dictionary<string,string> Inventory()=>new[]{support,service,witness}
                .SelectMany(path=>Directory.GetFiles(path,"*",SearchOption.AllDirectories))
                .ToDictionary(path=>path,path=>Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))));
            var before=Inventory();
            int readyBefore=Directory.GetFiles(Path.Combine(hostState,"eventlog"),"*.jsonl")
                .SelectMany(File.ReadAllLines).Count(line=>JsonDocument.Parse(line).RootElement.GetProperty("event").GetString()=="COMPONENT_READY");
            var start=new ProcessStartInfo("dotnet") {UseShellExecute=false,RedirectStandardOutput=true,
                RedirectStandardError=true,RedirectStandardInput=true};
            foreach(var arg in new[]{typeof(Tests).Assembly.Location,"--linux-service-worker",registryPath,address,ownerFile})
                start.ArgumentList.Add(arg);
            using var worker=Process.Start(start)??throw new IOException("Unable to start diagnostic-only worker");
            var errors=worker.StandardError.ReadToEndAsync(stop);
            try
            {
                string line=await worker.StandardOutput.ReadLineAsync(stop)??throw new IOException("No diagnostic-only host response");
                using var created=JsonDocument.Parse(line);
                Assert(!created.RootElement.GetProperty("ok").GetBoolean() &&
                    created.RootElement.GetProperty("code").GetString()=="EVENT_LOG_PERSISTENCE_FAILED");
                using var client=new MutationPipeClient(target,signer,endpoint);
                var status=await client.Status(Guid.NewGuid(),stop);
                Assert(!status.Retrieved && status.LoggingFailure && status.Code=="EVENT_LOG_PERSISTENCE_FAILED" && !status.PossibleSubmission);
                var config=await client.Configuration(new("projection_delay_seconds",7),stop);
                Assert(!config.Retrieved && config.LoggingFailure && config.Code=="EVENT_LOG_PERSISTENCE_FAILED");
                // An installed profile is not provisioned by this component
                // fixture. The transport assertion is real authenticated IPC;
                // the public CLI's routed outage remains installed QA coverage.
                await worker.StandardInput.WriteLineAsync("stop");
                await worker.WaitForExitAsync(stop);
                Assert(worker.ExitCode!=0 && (await errors).Contains("EVENT_LOG_PERSISTENCE_FAILED",StringComparison.Ordinal));
                string tail=await worker.StandardOutput.ReadToEndAsync(stop);
                Assert(!tail.Contains("service.stopped",StringComparison.Ordinal));
                var after=Inventory();
                Assert(before.Count==after.Count && before.All(pair=>after.TryGetValue(pair.Key,out var value) && pair.Value==value));
                Assert(!File.Exists(marker) && File.ReadAllBytes(saved).SequenceEqual(markerBytes));
                int readyAfter=Directory.GetFiles(Path.Combine(hostState,"eventlog"),"*.jsonl")
                    .SelectMany(File.ReadAllLines).Count(line=>JsonDocument.Parse(line).RootElement.GetProperty("event").GetString()=="COMPONENT_READY");
                Assert(readyAfter==readyBefore && !Paths.ExistsOrRefuse(address));
            }
            finally
            {
                if(!worker.HasExited){worker.Kill();await worker.WaitForExitAsync();}
                // Restore only the exact marker moved by this control.
                if(!File.Exists(marker) && File.ReadAllBytes(saved).SequenceEqual(markerBytes))File.Move(saved,marker);
            }
        }

        async Task<byte[]> ReadEvent(FrozenIntent frozen)
        {
            var call = MutationCallBinding.Create(target, MutationCallOperation.ReadEvent, frozen.Request, position: 0);
            var data = await Exchange(MutationCallOperation.ReadEvent, frozen, 0);
            return MutationPipeResults.Event(data, call, frozen).Bytes;
        }
        async Task<JsonElement> Exchange(MutationCallOperation op, FrozenIntent frozen, int position = -1)
        {
            var payload = op == MutationCallOperation.ReadEvent ? null : frozen;
            var call = MutationCallBinding.Create(target, op, frozen.Request, payload, position);
            using var stream = await endpoint.Connect(stop);
            await SendInvocation(stream, call, payload);
            var reply = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, stop), call, false);
            if (!reply.Retrieved) throw new IOException("Service refused " + op + ": " + reply.Code);
            return reply.Data!.Value;
        }
        async Task SendInvocation(Stream stream, MutationCallBinding call, FrozenIntent? payload)
        {
            await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, payload, null), stop);
            var challenge = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(stream, stop), call, true);
            if (!challenge.Retrieved) throw new IOException("Challenge refused for " + call.Operation + ": " + challenge.Code);
            var proof = signer.Sign(MutationPipeProtocol.ReadChallenge(challenge.Data!.Value, call), call);
            await MutationPipeProtocol.Write(stream, MutationPipeProtocol.EncodeCall(call, payload, proof), stop);
        }
        async Task WithHost(Func<Task> action)
        {
            var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true };
            foreach (var arg in new[] { typeof(Tests).Assembly.Location, "--linux-service-worker", registryPath, address, ownerFile })
                start.ArgumentList.Add(arg);
#if UDDL_WAL_PILOT
            bool interrupt = root == PilotRoot && InterruptAt is not null && stoppedReplay is null;
            if (root == PilotRoot && InterruptAt is not null)
            {
                start.ArgumentList.Clear();
                foreach (var value in new[] { "/package/cli/ledgerctl.dll", "service", "run", "--registry", registryPath })
                    start.ArgumentList.Add(value);
                start.Environment["UDDL_TEST_CUT"] = interrupt ? InterruptAt : "recover";
                terminateBySignal = true;
                Console.WriteLine("FOREGROUND ledgerctl service run " + start.Environment["UDDL_TEST_CUT"]);
            }
#endif
            using var worker = Process.Start(start) ?? throw new IOException("Unable to start disposable service worker");
            try
            {
                var line = await worker.StandardOutput.ReadLineAsync(stop) ?? throw new IOException("Service exited before readiness");
                using var receipt = JsonDocument.Parse(line);
                Assert(receipt.RootElement.GetProperty("operation").GetString() == "service.host_created" &&
                    !receipt.RootElement.GetProperty("degraded").GetBoolean());
#if UDDL_WAL_PILOT
                if (interrupt)
                {
                    var socket = LinuxServicePaths.Inspect(address);
                    Assert(socket.Owner == LinuxServicePaths.EffectiveUid() && (socket.Mode & 0xf000) == 0xc000);
                    interruptWorker = async (id, generation) =>
                    {
                        var held = await worker.StandardOutput.ReadLineAsync(stop);
                        var next = ReadInstall(target, pending:true);
                        Assert(next.ReplayId == id && next.Generation == generation &&
                            held == $"HELD {worker.Id} {InterruptAt} {id:D} {generation:D} {next.Checkpoint:D}" &&
                            !worker.HasExited);
                        worker.Kill();
                        await worker.WaitForExitAsync(stop);
                        Assert(worker.ExitCode == 137);
                        Console.WriteLine($"STOPPED phase={InterruptAt} replay={id:D} generation={generation:D} checkpoint={next.Checkpoint:D} exit=137");
                        // The original child has exited. Preserve only its exact
                        // orphaned socket under the same private ownership lock.
                        using var ownership = endpoint.AcquireOwnership();
                        var dead = LinuxServicePaths.Inspect(address);
                        Assert(dead.MountId == socket.MountId && dead.Inode == socket.Inode &&
                            dead.Owner == socket.Owner && dead.Mode == socket.Mode);
                        File.Move(address,address+".stopped",overwrite:false);
                        return next;
                    };
                    try { await action(); }
                    finally { interruptWorker = null; }
                    Assert(worker.HasExited && stoppedReplay is not null);
                    return;
                }
#endif
                await action();
                if (terminateBySignal) Assert(SignalHost(worker.Id, 15) == 0);
                else await worker.StandardInput.WriteLineAsync("stop");
                var final = await worker.StandardOutput.ReadLineAsync(stop);
                await worker.WaitForExitAsync(stop);
                Assert(worker.ExitCode == 0 && final?.Contains("service.stopped", StringComparison.Ordinal) == true);
            }
            finally
            {
                if (!worker.HasExited) { worker.Kill(); await worker.WaitForExitAsync(); }
            }
        }
    }
    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "kill", SetLastError = true)]
    private static extern int SignalHost(int pid, int signal);

}
