#if UDDL_WAL_TARGET_READER
using System.Text.Json;
using UserDimensions.Ledger;
using Node = UserDimensions.Ledger.WalReaderLog.Node;

internal static class WalReaderLogTests
{
    internal static void Run()
    {
        var t = new MutationDatabaseTarget("/case/data/db.DLDB", "/case/data/db",
            Guid.Parse("aa2678a4-a712-4139-87bb-145d97cdd403"), new('a',64),new('a',64),new('b',128));
        var e = new WalReaderLog.Evidence(new Node(0,1,7,1,0x8124),new(31,2,8,3,0x41e8),
            new(32,2,9,3,0x41c0),new(32,2,10,1,0x8180),new(32,2,11,1,0x8180),new(32,2,12,2,0x41c0));
        byte[] Receipt(uint service, uint reader) => JsonSerializer.SerializeToUtf8Bytes(new { version=1,service_uid=service,reader_uid=reader,
            database=t.DatabasePath,support=t.InstanceRoot,instance=t.InstanceId,signer=t.Signer,
            ledger=t.LedgerId,genesis=t.GenesisHash,support_inode="8",leaf_inode="9",lock_inode="10",health_inode="12" });
        var receipt = Receipt(31, 32);
        foreach (uint uid in new uint[] { 31, 0 })
        {
            var shared = e with { Support=e.Support with { Owner=uid }, Leaf=e.Leaf with { Owner=uid },
                Health=e.Health with { Owner=uid }, Lock=e.Lock with { Owner=uid }, Rotation=e.Rotation with { Owner=uid } };
            WalReaderLog.Validate(uid,uid,t,shared,Receipt(uid,uid));
        }
        void Refuse(string name, Action check)
        {
            try { check(); }
            catch (Exception ex) when (ex is LedgerException or EventLogFailure or JsonException or InvalidDataException)
            { Console.WriteLine("PASS refuse "+name); return; }
            throw new InvalidOperationException("Accepted "+name);
        }
        void Verify(WalReaderLog.Evidence item) => WalReaderLog.Validate(31,32,t,item,receipt);
        Verify(e);
        Verify(e with {Rotation=e.Rotation with {Inode=13}});
        Console.WriteLine("PASS provisioned reader and reopen after atomic rotation");
        Refuse("wrong reader",()=>WalReaderLog.Validate(31,33,t,e,receipt));
        Refuse("reader receipt mismatch",()=>WalReaderLog.Validate(31,31,t,e,receipt));
        Refuse("wrong target",()=>WalReaderLog.Validate(31,32,t with {InstanceId=Guid.NewGuid()},e,receipt));
        Refuse("changed history",()=>WalReaderLog.Validate(31,32,t with {GenesisHash=new('c',128)},e,receipt));
        Refuse("redirected support",()=>Verify(e with {Support=e.Support with {Mode=0xa1ff}}));
        Refuse("writable support",()=>Verify(e with {Support=e.Support with {Mode=0x41f8}}));
        Refuse("swapped directory",()=>Verify(e with {Leaf=e.Leaf with {Inode=90}}));
        Refuse("reader group access",()=>Verify(e with {Leaf=e.Leaf with {Mode=0x41e8}}));
        Refuse("foreign mount",()=>Verify(e with {Leaf=e.Leaf with {Mount=3}}));
        Refuse("absent provisioning",()=>Verify(e with {Receipt=default}));
        Refuse("missing initialization bytes",()=>WalReaderLog.Validate(31,32,t,e,Array.Empty<byte>()));
        Refuse("lock alias",()=>Verify(e with {Lock=e.Lock with {Links=2}}));
        Refuse("replaced lock",()=>Verify(e with {Lock=e.Lock with {Inode=50}}));
        Refuse("missing allocation",()=>Verify(e with {Rotation=default}));
        Refuse("redirected health",()=>Verify(e with {Health=e.Health with {Mode=0xa1ff}}));
        var correlation = new EventLogSchema.Correlation(DatabaseId:t.InstanceId,LocationId:Guid.NewGuid(),
            ConnectionId:Guid.NewGuid(),GenerationId:Guid.NewGuid());
        var details = new {operation="OPEN",disposition="ADMIT",gate_state="OPEN",generation_available=true,
            native_primary=(int?)null,native_extended=(int?)null,diagnostic=(string?)null};
        var now=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var writer=Guid.NewGuid();
        var line=EventLogSchema.Encode(new("SQL_ADMISSION_DECIDED","INFO",now,0,1,correlation,
            EventLogSchema.Capture("SQL_ADMISSION_DECIDED",details,correlation),Guid.NewGuid()),
            "SQLITE_FORK","reader-control",writer,"DATABASE",EventLogSchema.CurrentVersion);
        using var doc=JsonDocument.Parse(line);
        if (doc.RootElement.GetProperty("database_id").GetGuid()!=t.InstanceId ||
            doc.RootElement.GetProperty("event").GetString()!="SQL_ADMISSION_DECIDED" ||
            doc.RootElement.GetProperty("sink").GetString()!="DATABASE") throw new InvalidDataException();
        Console.WriteLine("PASS required admission encoding and target");
        if (OperatingSystem.IsLinux())
        {
            // Existing generic sink on disposable private build storage, not an installed-role test.
            string root=Path.Combine(Environment.CurrentDirectory,"reader-log-"+Guid.NewGuid().ToString("N"));
            using(var sink=new EventLogDirectory(root,writer)) sink.Append(line,now,EventLogSchema.CurrentVersion);
            using(var reopened=new EventLogDirectory(root,Guid.NewGuid())) reopened.EnsureRoot();
            if (!File.ReadAllBytes(Directory.GetFiles(root,"*.jsonl").Single()).SequenceEqual(line))
                throw new InvalidDataException();
            Console.WriteLine("PASS ordinary private allocation append and disk reopen");
            Restart();
        }
    }

    // This exercises the real unbound startup in a fresh process. The public
    // directory here is deliberately unavailable during startup. Authenticated
    // split-owner installation and public delivery are separate Linux checks.
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static void Restart()
    {
        var nonce = Guid.NewGuid().ToString("N");
        var home = Path.Combine(Environment.CurrentDirectory, "fork-restart-" + nonce);
        var root = Path.Combine(home, "UDDL", "eventlog");
        var sink = Path.Combine(home, "synthetic-sink");
        var files = new DurableFiles();
        files.Directory(root);
        files.Directory(sink);
        var settled = Guid.NewGuid();
        var debt = Guid.NewGuid();
        using (var prior = new EventLogCustody(root, settled, eventVersion: 4))
            prior.PublishHealth(sink, "HEALTHY");
        using (var prior = new EventLogCustody(root, debt, eventVersion: 4))
        {
            prior.Reserve("CONNECTION_CLEANUP", new(ConnectionId: Guid.NewGuid()),
                destination: new string('a', 64), recordVersion: 4, durableReservation: true);
            prior.PublishHealth(sink, "RECOVERING");
        }
        string Index(Guid id) => Path.Combine(root, "custody.v3", id.ToString("D"), "state.v3.json");
        var snapshots = new[] { settled, debt }.ToDictionary(id => id, id => File.ReadAllBytes(Index(id)));
        Directory.Move(sink, sink + ".offline");
        var start = new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
        if (Path.GetFileName(start.FileName) == "dotnet") start.ArgumentList.Add(typeof(WalReaderLogTests).Assembly.Location);
        start.ArgumentList.Add("--wal-reader-restart-child");
        start.ArgumentList.Add(nonce);
        start.Environment["XDG_DATA_HOME"] = home;
        using var child = System.Diagnostics.Process.Start(start) ?? throw new InvalidOperationException();
        if (!child.WaitForExit(15000)) { child.Kill(); throw new TimeoutException(); }
        if (child.ExitCode != 0 || Directory.Exists(sink) ||
            snapshots.Any(x => !x.Value.SequenceEqual(File.ReadAllBytes(Index(x.Key)))))
            throw new InvalidDataException();
        var current = Directory.GetDirectories(Path.Combine(root,"custody.v3"))
            .Select(p => Guid.ParseExact(Path.GetFileName(p), "D")).Single(id => !snapshots.ContainsKey(id));
        using (var staged = new EventLogCustody(root, current, recover: true))
        {
            var item = staged.Pending().Single();
            if (item.Event != "COMPONENT_STARTED" || !staged.IsCaptured(item) || staged.IsReadable(item) ||
                staged.Destination(item) != null) throw new InvalidDataException();
        }
        Console.WriteLine("PASS new process captures startup privately and preserves both prior indexes");
        try
        {
            using var unavailable = new EventLogCustody(root, settled, recover: true);
            throw new InvalidOperationException("Missing sink accepted by recovery");
        }
        catch (LedgerException e) when (e.Code == "SERVICE_CONFIGURATION_UNAVAILABLE") { }
        Console.WriteLine("PASS unavailable destination still refused on full load");
        Directory.Move(sink + ".offline", sink);
        using var outstanding = new EventLogCustody(root, debt, recover: true);
        if (outstanding.Pending().Single().Event != "CONNECTION_CLEANUP") throw new InvalidDataException();
        try { outstanding.RequireCleanStop(null); throw new InvalidOperationException("Lost prior obligation"); }
        catch (EventLogFailure e) when (e.Token == "EVENT_LOG_UNAVAILABLE") { }
        Console.WriteLine("PASS unresolved prior reservation prevents clean stop");
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal static void RestartChild(Guid nonce)
    {
        var home = Path.Combine(Environment.CurrentDirectory, "fork-restart-" + nonce.ToString("N"));
        if (home != Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) ||
            Directory.GetDirectories(Path.Combine(home, "UDDL", "eventlog", "custody.v3")).Length != 2 ||
            !Directory.Exists(Path.Combine(home, "synthetic-sink.offline"))) throw new InvalidDataException();
        bool failed = false;
        using var writer = new EventLogWriter("SQLITE_FORK", null, _ => failed = true);
        writer.Emit("COMPONENT_STARTED", new {reason="MODULE_INITIALIZED"}, new(), NativeEventLog.UserSink, "DATABASE");
        if (failed) throw new InvalidDataException();
    }
}
#endif
