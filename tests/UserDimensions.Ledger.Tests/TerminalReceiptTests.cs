using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("windows")]
    internal static void TerminalBatchComparison()
    {
        Directory.CreateDirectory(Scratch);
        Check("terminal original verification and retirement gates", () =>
        {
            foreach (var scenario in new[] { "completed-1", "completed-3", "abandoned-0", "abandoned-1",
                "abandoned-3", "missing-middle", "interrupt", "general", "scan-control" })
                TerminalBatchCase(scenario);
        });
    }

    [SupportedOSPlatform("windows")]
    private static void TerminalBatchCase(string scenario)
    {
        bool abandoned = scenario.StartsWith("abandoned", StringComparison.Ordinal);
        int n = scenario.EndsWith("-0", StringComparison.Ordinal) ? 0 : scenario.EndsWith("-1", StringComparison.Ordinal) ? 1 : 3;
        var area = Path.Combine(Scratch,scenario);
        var root = Path.Combine(area,"ledger");
        var files = new DurableFiles();
        files.Directory(area);
        LedgerInstance.Initialize(root);
        using var ledger = LedgerInstance.OpenOwned(root);
        var genesis = ledger.InitializeLedger();
        var target = new MutationDatabaseTarget(root+".DLDB",root,ledger.Manifest.InstanceId,ledger.PublicKey,genesis.LedgerId,genesis.Hash);
        var events = Enumerable.Range(0,n+(abandoned ? 1 : 0)).Select(_ =>
            new IntentEvent(Guid.NewGuid(), EventCodec.Encode(new(0x11,Guid.NewGuid())))).ToArray();
        SignedBlock Publish(IntentEvent e,int i) => ledger.PublishForTesting(e.Body,e.BlockId,genesis.Timestamp+i+1).Block;
        var signed = events.Take(n).Select(Publish).ToArray();
        // Materialize every publication. Last() can skip earlier selector calls.
        var filler = Enumerable.Range(n,4-n).Select(i => Publish(new(Guid.NewGuid(),EventCodec.Encode(new(0x11,Guid.NewGuid()))),i)).ToArray()[^1];
        var intent = ObservationIntent(ledger,events);
        var reg = new MutationRegistration(target.InstanceId,"UDDL-DATABASE-KEY-v1",MutationCallBinding.TargetDigest(target),17);
        int[] order = n==3 ? [2,0,1] : Enumerable.Range(0,n).ToArray();
        int scans=0, shared=0;
        if (scenario is "scan-control" or "missing-middle")
        {
            string path=ledger.BlockPath(filler,false);
            File.Move(path, Path.Combine(Path.GetDirectoryName(path)!, ".confirm-"+Path.GetFileName(path)));
            ledger.BindMutationConfirmationEvidence(b => { scans++; return b.Hash==filler.Hash; });
        }
        if (scenario=="general") ledger.BindMutationSharedHistory(blocks=>{shared++;return blocks;});
        var beforeLedger = Qa014Inventory(root);
        foreach (bool optimized in new[]{false,true})
        {
            string arm = optimized ? "candidate" : "reference";
            var service = Path.Combine(area,arm);
            MutationServiceStorage.CreatePrivateRoot(service,files);
            var witness = Path.Combine(service,"witness");
            var requests = Path.Combine(service,"requests");
            files.Directory(witness);
            files.Directory(requests);
            bool cut = false;
            var interruption=new IOException("observed payload retirement boundary");
            var io=new DurableFiles(stage => { if(cut && stage == "before-request-payload-retirement") throw interruption; });
            var key = RandomNumberGenerator.GetBytes(32);
            MutationCheckpoints.Provision(witness,ledger.Manifest,key,io);
            using var checkpoints=new MutationCheckpoints(witness,ledger.Manifest,key,io);
            using var journal=new MutationJournal(requests,ledger.Manifest,key,io,checkpoints);
            journal.Prepare(intent,reg);
            var acceptance=journal.ConfirmAcceptance(intent.Request);
            foreach (var i in order)
            {
                journal.RecordPublication(acceptance,i,signed[i].Hash);
                if (i!=order[^1]) acceptance=journal.ConfirmAcceptance(intent.Request);
            }
            if (abandoned)
            {
                using var mapping=new MutationResetMapping(service,ledger.Manifest,target,key,checkpoints,io);
                mapping.Stage(Guid.NewGuid());
                journal.FenceForReset(intent.Request,mapping);
                journal.AbandonForReset(intent.Request,mapping);
            }
            CryptographicOperations.ZeroMemory(key);
            const string mismatch="Terminal evidence differs from its retained signed original.";
            int callbacks=0;
            long loopTicks=0;
            void Verify(IReadOnlyList<MutationRecordedPublication> receipts)
            {
                callbacks++;
                var start=Stopwatch.GetTimestamp();
                try
                {
                    Assert(receipts.Select(r=>r.Position).SequenceEqual(order));
                    if (optimized) ledger.VerifyTerminalOriginals(intent,receipts);
                    else foreach (var r in receipts)
                    {
                        var e=intent.EventAt(r.Position);
                        var original=ledger.ObserveMutationOriginal(e.BlockId,e.Body);
                        Errors.Require(r.Block==e.BlockId && original?.Block.Hash==r.Hash,"REQUEST_HISTORY_INCOMPLETE",4,mismatch);
                    }
                }
                finally { loopTicks+=Stopwatch.GetTimestamp()-start; }
            }
            bool Compact() => abandoned ? journal.CompactAbandoned(intent.Request,Verify) : journal.CompactCompleted(intent.Request,Verify);
            if (scenario=="missing-middle")
            {
                var path=ledger.BlockPath(signed[order[1]],false);
                var held=Path.Combine(area,"held");
                File.Move(path,held);
                var before=Qa014Inventory(area);
                scans=0;
                try { Compact(); throw new Exception("missing original admitted"); }
                catch (LedgerException e) { Assert(e.Code=="REQUEST_HISTORY_INCOMPLETE" && e.ExitCode==4 && e.Message==mismatch); }
                Assert(scans==(optimized ? 1 : 2) && before.SequenceEqual(Qa014Inventory(area)));
                File.Move(held,path);
                continue;
            }
            if (scenario=="interrupt")
            {
                cut=true;
                try { Compact(); throw new Exception("missing interruption"); }
                catch (IOException e) when(ReferenceEquals(e,interruption)) { }
                Assert(journal.Read(intent.Request).CompletionRetired && !journal.Read(intent.Request).PayloadRetired);
                cut=false;
                callbacks=0;
                loopTicks=0;
            }
            var sink=LogRoot();
            int firstScans=scans, firstShared=shared;
            double totalMs;
            using (var writer=new EventLogWriter("LEDGER_SERVICE","terminal-control",_=>{}))
            {
                using var scope=EventDiagnostics.Enter(new(writer,sink,"SERVICE",new()));
                var start=Stopwatch.GetTimestamp();
                Assert(Compact());
                totalMs=Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                EventDiagnostics.RequireHealthy();
            }
            int validates=TriggerRows(sink,"OPERATION_FINISHED").Count(row=>row.GetProperty("details").GetProperty("operation").GetString()=="VALIDATE");
            int expectedScans=optimized && scenario!="general" ? Math.Min(n,1) : n;
            Assert(callbacks==(n==0?0:1) && validates==5*expectedScans, $"{scenario} {arm}: callbacks={callbacks}, validations={validates}");
            if (scenario=="scan-control") Assert(scans-firstScans==expectedScans);
            if (scenario=="general") Assert(shared-firstShared==n);
            Console.WriteLine(FormattableString.Invariant($"TERMINAL {scenario} {arm} receipts={n} validates={validates} inventories={validates/5} shared={shared-firstShared} loop_ms={loopTicks*1000.0/Stopwatch.Frequency:F3} compact_ms={totalMs:F3}"));
            var read=journal.Read(intent.Request);
            Assert(read.CompletionRetired==!abandoned && read.PayloadRetired && read.Ahead is null);
            Assert(read.ConfirmedPublicationCount==n && read.Intent.Count==events.Length);
            Assert(read.RecordedPublications.SequenceEqual(order.Select(i=>new MutationRecordedPublication(i,events[i].BlockId,signed[i].Hash))));
            for(int i=0;i<events.Length;i++) Assert(read.Intent.EventAt(i).BlockId==events[i].BlockId && read.Intent.EventAt(i).Body.SequenceEqual(events[i].Body));
            if (abandoned) Assert(journal.ReadResetFence(intent.Request)?.Confirmed == true && journal.ReadResetAbandonment(intent.Request)?.Confirmed == true);
            var terminal=Qa014Inventory(service);
            callbacks=0;
            Assert(!Compact() && callbacks==(abandoned && n>0 ? 1 : 0));
            Assert(terminal.SequenceEqual(Qa014Inventory(service)));
        }
        Assert(beforeLedger.SequenceEqual(Qa014Inventory(root)));
    }
}
