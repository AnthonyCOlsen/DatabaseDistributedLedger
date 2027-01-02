using System.Security.Cryptography;
using UserDimensions.Ledger;

#if UDDL_POST_UTC_PROBE
if (args is ["--post-utc-replay"] && OperatingSystem.IsWindows()) { Tests.RunPostUtcComparison(); return Tests.Finish(); }
#endif
if (args is ["--optional-deadline"]) return await Tests.OptionalDeadline();
if (args is ["--optional-host", var optionalPackage]) return await Tests.OptionalHost(optionalPackage);
if (args is ["--telemetry-store", var telemetryPackage]) return TelemetryStorageChecks.Run(telemetryPackage).GetAwaiter().GetResult();
if (args is ["--telemetry-pending"]) return TelemetryChecks.Pending().GetAwaiter().GetResult();
if (args is ["--telemetry-library"]) return TelemetryChecks.Run().GetAwaiter().GetResult();
if (args is ["--windows-setup-evidence"]) return OperatingSystem.IsWindows() ? Tests.WindowsSetupEvidence() : 2;
#if UDDL_WIN_REGISTERED_WAL
if (OperatingSystem.IsWindows())
{
    if (args is ["--mcp-image-child"]) return Console.OpenStandardInput().ReadByte() == -1 ? 0 : 2;
    if (args is ["--mcp-image"]) return McpImage.Run();
    if (args is ["--mcp-initial-open", var openScenario]) return McpInitialOpen.Run(openScenario);
}
if (args is ["--retired-fork-sink"] && OperatingSystem.IsWindows()) return Tests.RetiredForkSink();
if (args is ["--unrelated-fork-health"] && OperatingSystem.IsWindows()) return Tests.UnrelatedForkHealth();
if (args is ["--fork-retirement"] && OperatingSystem.IsWindows()) return Tests.ForkRetirement();
if (args is ["--windows-first-open-parent"] && OperatingSystem.IsWindows())
{
    var profile = Directory.CreateTempSubdirectory("uddl-first-open-").FullName;
    var app = Path.Combine(profile, "UDDL");
    var requests = Path.Combine(app, "ClientRequests");
    var marker = Path.Combine(app, "client-request-parent.v1");
    Tests.Assert(EventLogWriter.ForkStagingRoot(profile) == Path.Combine(app, "eventlog"));
    MutationServiceStorage.ValidatePrivateRoot(app, requireProtected: true);
    MutationServiceStorage.ValidatePrivateRoot(requests, requireProtected: true);
    MutationServiceStorage.ValidatePrivateFile(marker);
    using var evidence = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(marker));
    var row = evidence.RootElement;
    Tests.Assert(row.GetProperty("principal").GetString() == MutationServiceStorage.ServicePrincipal() &&
        row.GetProperty("application_root").GetString() == app && row.GetProperty("spool_parent").GetString() == requests &&
        !Directory.EnumerateFileSystemEntries(requests).Any());

    var incomplete = Directory.CreateTempSubdirectory("uddl-existing-").FullName;
    var prior = Directory.CreateDirectory(Path.Combine(incomplete, "UDDL"));
    MutationClientSetup.EnsureFreshLogParent(incomplete, new DurableFiles());
    Tests.Assert(!prior.EnumerateFileSystemInfos().Any());
    Console.WriteLine("PASS fresh Windows fork parent and unchanged incomplete parent");
    return 0;
}
#endif
if (args is ["--dashboard-demo", ..])
{
    if (!OperatingSystem.IsWindows() || args.Length != 2) return 2;
    return DashboardDemo.Run(args[1]).GetAwaiter().GetResult();
}
if (args is ["--dashboard-connections"]) return Tests.DashboardConnectionChecks();
if (args is ["--dashboard-stream"]) return Tests.DashboardStream();
if (args is ["--dashboard-codec"]) return Tests.DashboardCodec();
if (args is ["--dashboard-owner"]) return Tests.DashboardOwner();
if (args is ["--dashboard-lifecycle"]) return Tests.DashboardLifecycle();
if (args is ["--dashboard-blocks"]) return Tests.DashboardBlockChecks();
if (args is ["--dashboard-display"]) return Tests.DashboardDisplayChecks();
if (args is ["--projection-observations"]) return Tests.ProjectionObservations();
if (args is ["--registration-observations"]) return Tests.RegistrationObservations();
if (args is ["--dashboard-startup"]) return Tests.DashboardStartupChecks();
if (args is ["--dashboard-launcher"]) return Tests.DashboardLauncherChecks();
if (args is ["--dashboard-management"]) return Tests.DashboardManagementChecks();
if (args is ["--dashboard-transport"]) return Tests.DashboardTransportChecks();
if (args is ["--dashboard-endpoint"]) return Tests.DashboardEndpointChecks();
if (args is ["--installed-logs", ..])
{
#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
    if (args.Length == 4 && OperatingSystem.IsLinux())
        return Tests.InstalledLogs(args[1], args[2], args[3]);
#endif
    return 2;
}
if (args is ["--dashboard-settings"]) return Tests.DashboardSettingsChecks();
if (args is ["--windows-file-profile-checks", ..])
{
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
    if (args.Length == 1 && OperatingSystem.IsWindows()) return ReplayReservation.FileChecks();
#endif
    return 2;
}
if (args is ["--windows-replay-reservation", ..])
{
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
    if (OperatingSystem.IsWindows()) return ReplayReservation.Run(args);
#endif
    return 2;
}
if (args is ["--windows-replay-owner", ..])
{
#if UDDL_REPLAY_TEST && UDDL_WIN_REGISTERED_WAL
    if (OperatingSystem.IsWindows()) return ReplayOwnerChecks.Run(args);
#endif
    return 2;
}
#if UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
if (OperatingSystem.IsLinux() && args is ["--installed-subscribers"])
{
    await Tests.InstalledSubscribers();
    return 0;
}
#endif
#if UDDL_WAL_PILOT
if (args is ["--wal-pilot-restart", ..])
{
    if (!PackagedWal.IsRestart(args)) return 2;
    Tests.InterruptAt = args[1];
    Console.WriteLine($"BOOTSTRAP wal-restart phase={Tests.InterruptAt}");
    if (!OperatingSystem.IsLinux())
    {
        Console.Error.WriteLine("Packaged WAL requires Linux.");
        return 2;
    }
    await Tests.WalPilot(args[2], args[3], args[4], args[5], true);
    return 0;
}
if (OperatingSystem.IsLinux() && args is ["--wal-pilot" or "--wal-pilot-replay", var pilotModule, var pilotDigest, var pilotReader, var readerDigest])
{
    await Tests.WalPilot(pilotModule,pilotDigest,pilotReader,readerDigest,args[0] == "--wal-pilot-replay");
    return 0;
}
#endif
if (args is ["--linux-multi-custody", ..])
{
    if (args.Length != 1 || !OperatingSystem.IsLinux()) return 2;
    Tests.Check("three-event original custody across discarded replies", Tests.MultiEventCustody);
    return Tests.Finish();
}
if (args is ["--linux-configuration-recovery", ..])
{
    if (args.Length != 1 || !OperatingSystem.IsLinux()) return 2;
    Tests.ConfigurationRecovery();
    return Tests.Finish();
}
if (args is ["--linux-host-lifetime", ..])
{
    if (args.Length != 1) return 2;
    LinuxHostLifetimeTests.Run();
    return 0;
}
if (args is ["--wal-legacy-compare", ..])
{
#if UDDL_WAL_TARGET_READER
    if (args.Length != 1 || (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())) return 2;
    try { WalMaintenanceTests.LegacyChecks(); return 0; }
    catch (Exception error) { Console.Error.WriteLine("FAIL legacy comparison " + error.GetType().Name); return 1; }
#else
    return 2;
#endif
}
if (args is ["--wal-borrowed-guards", ..])
{
#if UDDL_WAL_TARGET_READER
    if (args.Length != 1 || (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())) return 2;
    try { WalMaintenanceTests.BorrowChecks(); return 0; }
    catch (Exception error) { Console.Error.WriteLine("FAIL borrowed guards " + error.GetType().Name); return 1; }
#else
    return 2;
#endif
}
if (args is ["--linux-stat-rotation-recovery", ..])
{
    if (args.Length != 1 || !OperatingSystem.IsLinux()) return 2;
    Tests.StatRotationRecovery();
    return Tests.Finish();
}
if (args is ["--wal-offline-preflight", ..])
{
#if UDDL_WAL_TARGET_READER
    if (args.Length != 1 || (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())) return 2;
    try { WalMaintenanceTests.OfflineChecks(); return 0; }
    catch (Exception error) { Console.Error.WriteLine(error); return 1; }
#else
    return 2;
#endif
}
if (args is ["--wal-maintenance", ..])
{
#if UDDL_WAL_TARGET_READER
    if (args.Length != 1 || (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())) return 2;
    WalMaintenanceTests.Run();
    return 0;
#else
    return 2;
#endif
}
if (args is ["--wal-capture", ..])
{
#if UDDL_WAL_TARGET_READER
    if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return 2;
    if (args.Length != 2) return 2;
    WalCaptureTests.Run(args[1]);
    return 0;
#else
    return 2;
#endif
}
#if !UDDL_WAL_TARGET_READER
if (args is ["--wal-installed-push" or "--wal-compatibility"])
{
    Console.Error.WriteLine("This check requires the registered Linux WAL build.");
    return 2;
}
#else
if (args is ["--wal-compatibility"])
{
    if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return 2;
    WalCompatibilityTests.Run();
    return 0;
}
if (args is ["--wal-checkpoint-subscription"])
{
    WalSubscriptionTests.CheckpointReplies();
#if UDDL_WIN_REGISTERED_WAL
    if (!OperatingSystem.IsWindows()) return 2;
    await Tests.RetainedWalReader();
#endif
    return 0;
}
if (args is ["--wal-installed-push"]) { await WalSubscriptionTests.Run(); return 0; }
if (args is ["--wal-reader-log"]) { WalReaderLogTests.Run(); return 0; }
if (args is ["--wal-reader-restart-child", var nonce])
{
    if (!OperatingSystem.IsLinux() || !Guid.TryParseExact(nonce, "N", out var id)) return 2;
    WalReaderLogTests.RestartChild(id);
    return 0;
}
#if !UDDL_WIN_REGISTERED_WAL
if (args is ["--wal-append-interruption" or "--wal-append-child", "before" or "after", _, _, _, _])
{
    if (!OperatingSystem.IsLinux()) return 2;
    if (args[0] == "--wal-append-child")
    {
        if (!Console.IsInputRedirected || !Console.IsOutputRedirected) return 2;
        WalWriterComponent.Run(args[2], args[3], args[4], args[5], args[1]);
        return 2; // Only the selected storage callback can complete this child.
    }
    WalWriterComponent.Interruption(args);
    return 0;
}
#endif
if (args is ["--wal-writer-component" or "--wal-initial-stat", ..])
{
#if UDDL_WIN_REGISTERED_WAL
    Console.Error.WriteLine("This writer fixture requires the Linux projector.");
    return 2;
#else
    if (!OperatingSystem.IsLinux() || args.Length != 5) return 2;
    WalWriterComponent.Run(args[1], args[2], args[3], args[4], initialStat: args[0] == "--wal-initial-stat");
    return 0;
#endif
}
#endif
if (args is ["--windows-private-wal-stage"])
{
    if (!OperatingSystem.IsWindows()) return 2;
    Tests.WindowsRegisteredStageControls();
    return Tests.Finish();
}
if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--projection-age"])
{ ProjectionAgeTests.Run(); return 0; }
if (args is ["--wal-admission"]) { WalAdmissionTests.Run(); return 0; }
if (OperatingSystem.IsWindows() && args is ["--projection-push-cost"])
{ Tests.PushCost().GetAwaiter().GetResult(); return 0; }
if (OperatingSystem.IsWindows() && args is ["--projection-push-native"])
{ Tests.PushNative(); return Tests.Finish(); }
if (OperatingSystem.IsWindows() && args is ["--projection-push-native-reader",var nativeFixture,var mode])
{ return Tests.ProjectionPushReader(Guid.ParseExact(nativeFixture,"N"),int.Parse(mode)); }
if (OperatingSystem.IsWindows() && args is ["--projection-push"])
{ Tests.RunProjectionPush(); return Tests.Finish(); }
if (OperatingSystem.IsWindows() && args is ["--projection-push-reader",var fixture])
{ return Tests.ProjectionPushReader(Guid.ParseExact(fixture,"N")); }
if (args is ["--event-log-publication"] && (OperatingSystem.IsLinux() || OperatingSystem.IsWindows()))
{ PublicationLogTests.Run(); return 0; }
if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--event-log-lifecycle"]) { EventLogTimerTests.Lifecycle(); return 0; }
if (OperatingSystem.IsWindows() && args is ["--event-log-callback", "sync" or "close" or "clean"])
{ EventLogTimerTests.NativeGenerations(args[1]); return 0; }
if (args is ["--event-log-timer"]) { EventLogTimerTests.Run(); return 0; }
if (args is ["--event-log-timer-real"]) { EventLogTimerTests.RealMinute(); return 0; }
if (args is ["--event-log-reader"]) { EventLogReaderTests.Run(); return 0; }
if (args is ["--replay-hold-production-exclusion"]) return ReplayHoldControl.Production();
#if UDDL_REPLAY_TEST
if (args is ["--replay-hold-control"]) return ReplayHoldControl.Run();
#endif

return await RemainingCommands.RunAsync(args);

internal static class RemainingCommands
{
    internal static async Task<int> RunAsync(string[] args)
    {
if (OperatingSystem.IsLinux() && args is ["--event-log-capacity-child", var capacityRoot])
    return Tests.HoldCapacity(capacityRoot);
if (OperatingSystem.IsLinux() && args is ["--event-log-capacity"])
{
    Tests.RunCapacityWait();
    return Tests.Finish();
}

if(args is ["--event-log-writer-child",var logRoot])
{
    using var sink=new EventLogDirectory(logRoot,Guid.NewGuid());
    var observation=new EventLogSchema.Observation("COMPONENT_STARTED","INFO",DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        0,1,new(),EventLogSchema.Capture("COMPONENT_STARTED",new{reason="PROCESS_START"},new()),Guid.NewGuid());
    sink.Append(EventLogSchema.Encode(observation,"LEDGER_SERVICE","component-control",Guid.NewGuid(),"SERVICE"),observation.Timestamp!.Value);
    Console.WriteLine("READY");
    if(Console.ReadLine()!="release")return 2;
    return 0;
}

if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--projection-obsolete"])
{ ProjectionObsoleteTests.Run(false); return 0; }
if (OperatingSystem.IsLinux() && args is ["--projection-obsolete-store"])
{ ProjectionObsoleteTests.Run(true); return 0; }

if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) &&
    args is ["--native-batch-deadline", var deadlineMode])
    return NativeBatchDeadlineTests.Run(deadlineMode);

if (OperatingSystem.IsLinux() && args is ["--linux-service-worker", var serviceRegistry, var address, var ownerFile])
{
    using var stopped = new CancellationTokenSource(TimeSpan.FromSeconds(45));
    _ = Task.Run(async () => { await Console.In.ReadLineAsync(); stopped.Cancel(); });
    LedgerServiceManagement.RunLinux(serviceRegistry,
        new LinuxMutationEndpoint(address, LinuxServicePaths.EffectiveUid(), ownerFile), Console.Out, Console.Error, stopped.Token);
    return 0;
}

if (args is ["--linux-endpoint-pair", ..])
{
    if (!OperatingSystem.IsLinux() || args.Length != 2 || args[1] is not ("host" or "client"))
    {
        Console.Error.WriteLine("Usage: --linux-endpoint-pair host|client (Linux only)");
        return 2;
    }
    await Tests.LinuxEndpointPair(args[1]);
    return 0;
}

if (OperatingSystem.IsLinux() && args is ["--linux-proof-worker", var proofRoot, var socketPath, var request])
{
    Tests.RunProofWorker(proofRoot, socketPath, Guid.Parse(request)).GetAwaiter().GetResult();
    return 0;
}

if (args is ["--linux-local-persistence", var persistenceRoot])
{
    if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(persistenceRoot) ||
        File.Exists(persistenceRoot) || Directory.Exists(persistenceRoot) ||
        !Directory.Exists(Path.GetDirectoryName(persistenceRoot)))
    {
        Console.Error.WriteLine("Supply an unused absolute test root under an existing Linux ext4 directory.");
        return 2;
    }
    Tests.RunLinuxLocalPersistence(persistenceRoot);
    Tests.RunLinuxServiceChecks(persistenceRoot);
    return Tests.Finish();
}

if (args.Length > 0 && args[0] is "--start-restart-fixture" or "--recover-stored-fixture"
        or "--cut-before-progress" or "--observe-before-progress")
{
    if (!OperatingSystem.IsWindows()) return 2;
    byte[] key = new byte[32];
    try
    {
        using var input = Console.OpenStandardInput();
        input.ReadExactly(key);
        if (args is ["--cut-before-progress", var cutProjection, var cutStorage])
            return FixtureStoredPublication.RunToCut(cutProjection, cutStorage, key, input);
        if (input.ReadByte() != -1) return 2;
        if (args is ["--observe-before-progress", var ledgerRoot, var privateRoot, var rowId,
                var blockId, var eventBytes, var blockHash])
            return FixtureStoredPublication.ObserveCut(ledgerRoot, privateRoot, rowId, blockId, eventBytes, blockHash, key);
        if (args is ["--start-restart-fixture", var projection, var storage])
        {
            Console.WriteLine($"SERVICE_START pid={Environment.ProcessId}");
            return Step2aCommand.Run(["serve-projection-write", projection, "--stored-commit"], storage, key);
        }
        if (args is not ["--recover-stored-fixture", var root, var scratch, var rowText, var blockText, var eventHex] ||
            !Guid.TryParse(rowText, out var row) || !Guid.TryParse(blockText, out var block)) return 2;
        int publicationCalls = 0;
        var files = new DurableFiles(point =>
        {
            if (point == "publication-entered") publicationCalls++;
            throw new IOException("Unexpected mutation during recognition");
        });
        using var ledger = LedgerInstance.Open(root, files);
        bool recognized = StoredPublicationRecovery.Recognize(scratch, ledger, row, block,
            Convert.FromHexString(eventHex), key, files);
        Console.WriteLine($"RECOVERY pid={Environment.ProcessId} block={block} recognized={recognized} publicationCalls={publicationCalls}");
        return publicationCalls != 0 ? 6 : recognized ? 0 : 4;
    }
    finally { CryptographicOperations.ZeroMemory(key); }
}
if (args.Length > 0 && args[0] == "--stored-commit-fixture")
{
    if (!OperatingSystem.IsWindows() || args.Length != 4 ||
        args[2] is not ("--stored-commit" or "--stored-refused" or "--stored-lost")) return 2;
    return Step2aCommand.Run(["serve-projection-write", args[1], args[2]], args[3]);
}
if(args.Length>0 && args[0]=="--worker") return Tests.Worker(args[1..]);
if (args is ["--installation-sinks"])
{
    if (!OperatingSystem.IsLinux()) return 2;
    Tests.InstallationSinks();
    return Tests.Finish();
}
#if UDDL_WAL_TARGET_READER
if (args is ["--registered-replay-startup", ..])
{
#if UDDL_WIN_REGISTERED_WAL
    if (args.Length != 1 || !OperatingSystem.IsWindows()) return 2;
    Tests.CheckRegisteredStartup(null);
#else
    if (args.Length != 2 || !OperatingSystem.IsLinux()) return 2;
    Tests.CheckRegisteredStartup(args[1]);
#endif
    return Tests.Finish();
}
#endif
if (args is ["--checkpoint-stop-order"])
{
    if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return 2;
    Tests.CheckCheckpointStopOrder();
    return Tests.Finish();
}
if (args is ["--cold-open-indication"]) { Tests.CheckColdOpenIndication(); return Tests.Finish(); }
if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--mandatory-event-triggers"]) { Tests.CheckMandatoryTriggers(); return Tests.Finish(); }
if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--event-log-config-attempt"]) { Tests.CheckConfigurationAttempt(); return Tests.Finish(); }
if (OperatingSystem.IsLinux() && args is ["--commit-origin-terminal-capture",
    "exchange" or "enclosing" or "ambient-cancel" or "outer-deadline" or "context-deadline" or
    "exhausted" or "write-failure"])
{
    Tests.CheckTerminalCapture(args[1]);
    return 0;
}
if ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && args is ["--commit-origin"]) { Tests.CheckCommitOrigin(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--event-log-native-v2") { Tests.RunNativeEventLogV2(); return Tests.Finish(); }
if (OperatingSystem.IsLinux() && args is ["--event-log-checkpoint-recovery",var module,var digest])
{
    Tests.CheckLinuxCheckpointRecovery(module,digest);
    return Tests.Finish();
}
if(args.Length==1 && args[0]=="--event-log-v2") {
    if(OperatingSystem.IsLinux() || OperatingSystem.IsWindows())
    { Tests.RunEventLogV2(); return Tests.Finish(); }
    throw new PlatformNotSupportedException("Event-log custody controls require Linux or Windows.");
}
if(args.Length==1 && args[0]=="--event-log") { Tests.RunEventLog(); return Tests.Finish(); }
if (args is ["--writable-parse-comparison"] && OperatingSystem.IsWindows()) { Tests.WritableParseComparison(); return Tests.Finish(); }
if (args is ["--candidate-parse-comparison"] && OperatingSystem.IsWindows()) { Tests.CandidateParseComparison(); return Tests.Finish(); }
if (args is ["--projection-cohort-comparison"] && OperatingSystem.IsWindows()) { Tests.RunProjectionCohortComparison(); return Tests.Finish(); }
if (args is ["--terminal-compaction-comparison"] && OperatingSystem.IsWindows()) { Tests.TerminalBatchComparison(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--mutation-observation-view") { Tests.RunMutationObservationView(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--intent-progress-journal") { Tests.RunProgressJournal(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--frozen-intent-store") { Tests.RunFrozenIntentStore(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--qa015-d01") { Tests.RunMissingGenesis(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--pre-signing") { Tests.RunPreSigningRecovery(); return Tests.Finish(); }
if(args.Length==1 && args[0]=="--qa014") { Tests.RunQa014Resolution(); return Tests.Finish(); }
if (args is ["--ledger-endpoint" or "--ledger-endpoint-live", ..])
{
    if (args.Length != 2)
    {
        Console.Error.WriteLine("Usage: --ledger-endpoint|--ledger-endpoint-live FIXTURE_DIRECTORY");
        Console.Error.WriteLine("Native SQLite DLL selection requires the matching-build and fixture preflight, which is not implemented.");
        return 2;
    }
    if (!OperatingSystem.IsWindows()) return 2;
    Console.WriteLine("Managed regression checks only. Native disposable-host exercise and fixture preflight were NOT RUN.");
    Tests.RunLedgerEndpoint(args[1], args[0] == "--ledger-endpoint-live");
    return Tests.Finish();
}
Tests.RunProtocol();
Tests.RunIdentity();
Tests.RunJournalCredential();
Tests.RunIntegration();
Tests.RunProcesses();
Tests.RunAdversarial();
Tests.RunCompressionInterop();
Tests.RunArch014();
Tests.RunQa010Resolution();
Tests.RunQa014Resolution();
Tests.RunMutationObservationView();
Tests.RunPreSigningRecovery();
Tests.RunMissingGenesis();
return Tests.Finish();
    }
}

internal static partial class Tests
{
    private static int passed, failed;
    public static void Check(string name, Action action)
    {
        try { action(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception e) { failed++; Console.WriteLine("FAIL " + name + ": " + e); }
    }
    public static void Assert(bool condition, string message = "Assertion failed") { if (!condition) throw new Exception(message); }
    public static void Throws(string code, Action action)
    {
        try { action(); throw new Exception("Expected " + code); }
        catch (LedgerException e) { Assert(e.Code == code, "Expected " + code + ", got " + e.Code); }
    }
    public static int Finish() { Console.WriteLine($"Developer regressions: {passed} passed, {failed} failed"); return failed == 0 ? 0 : 1; }
    public static void RunProtocol()
    {
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        Check("RFC8032 empty-message Ed25519 vector", () =>
        {
            Assert(Binary.Hex(Signing.PublicKey(seed)) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            var sig = Signing.Sign(seed, []);
            Assert(Binary.Hex(sig) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            Assert(Signing.Verify(Signing.PublicKey(seed), [], sig));
        });
        var ledger = Binary.Hex(Signing.PublicKey(seed)); var id = Guid.NewGuid();
        Check("227-byte genesis offsets and timestamp extremes", () =>
        {
            foreach (var timestamp in new[] { long.MinValue, -1L, 0L, long.MaxValue })
            {
                var raw = BlockCodec.Create(ledger, id, timestamp, seed, null); var b = BlockCodec.Parse(raw);
                Assert(raw.Length == 227 && raw[0] == 1 && raw[1] == 3 && raw[162] == 0);
                Assert(b.IsGenesis && b.Timestamp == timestamp && b.LedgerId == ledger && b.Id == id);
                var bad = raw.ToArray(); bad[0] = 0; Throws("UNSUPPORTED_VERSION", () => BlockCodec.Parse(bad));
                bad = raw.ToArray(); bad[^1] ^= 1; Throws("BAD_SIGNATURE", () => BlockCodec.Parse(bad));
            }
        });
        var table = Guid.NewGuid(); var column = Guid.NewGuid(); var row = Guid.NewGuid();
        var col = new ColumnDefinition(column, "a", "DECIMAL(10,2)", true, LedgerValue.Null);
        var events = new List<LedgerEvent> {
            new(1, table, row, Fields: [new(column, LedgerValue.Text("\u00e9\0text"))]),
            new(2, table, row, Fields: [new(column, LedgerValue.Null)]), new(3, table, row),
            new(0x10, table, Name: "table", Columns: [col]), new(0x11, table), new(0x12, table, Name:"rename"),
            new(0x13, table, Columns:[col]), new(0x14, table, column), new(0x15,table,column,"b"), new(0x16,table,Columns:[col]),
            new(0x20, PublicKey:Signing.PublicKey(seed)) };
        foreach (var e in events) Check($"event 0x{e.Kind:x2} byte round-trip compressed/uncompressed", () =>
        {
            var bytes = EventCodec.Encode(e); Assert(EventCodec.Encode(EventCodec.Decode(bytes)).SequenceEqual(bytes));
            foreach (var compressed in new[] { false, true })
            { var b = BlockCodec.Parse(BlockCodec.Create(ledger, Guid.NewGuid(), 10, seed, bytes, compressed)); Assert(b.EventBytes.SequenceEqual(bytes)); }
            Throws("BAD_EVENT", () => EventCodec.Decode(bytes.Concat(new byte[] { 0 }).ToArray()));
        });
        foreach (var value in new[] { LedgerValue.Integer(long.MinValue), LedgerValue.Integer(long.MaxValue), LedgerValue.Integer(-1),
            LedgerValue.Real(-0.0), LedgerValue.Real(double.PositiveInfinity), LedgerValue.Real(double.NegativeInfinity), LedgerValue.Real(double.Epsilon),
            LedgerValue.Blob([0, 255]), LedgerValue.Text("") })
            Check("native value " + value.Tag + ":" + value.Value, () => {
                var raw = EventCodec.Encode(new(2, table, row, Fields: [new(column,value)]));
                Assert(EventCodec.Encode(EventCodec.Decode(raw)).SequenceEqual(raw)); });
        Check("NaN and nonminimal integers rejected", () =>
        {
            Throws("BAD_EVENT", () => EventCodec.Encode(new(2, table, row, Fields: [new(column, LedgerValue.Real(double.NaN))])));
            var bytes = EventCodec.Encode(new(2, table, row, Fields:[new(column,LedgerValue.Integer(0))]));
            bytes[^1] = 128; Throws("BAD_EVENT", () => EventCodec.Decode(bytes.Concat(new byte[]{0}).ToArray()));
        });
        Check("raw LZMA2 EOS, property and decoded limits", () =>
        {
            var data = Enumerable.Repeat((byte)42, 150000).ToArray(); var packed = Lzma2.Encode(data);
            Assert(Lzma2.Decode(packed, new()).SequenceEqual(data));
            Throws("BAD_EVENT", () => Lzma2.Decode(packed[..^1],new()));
            Throws("BAD_EVENT", () => Lzma2.Decode(packed.Concat(new byte[]{0}).ToArray(),new()));
            Throws("RESOURCE_LIMIT", () => Lzma2.Decode(packed,new(MaxDecompressedEventBytes:100)));
        });
        Check("165-byte countersigning binds all intent fields", () =>
        {
            var other = Enumerable.Repeat((byte)7,32).ToArray(); var outer = Signing.PublicKey(seed); var counter = Signing.PublicKey(other);
            var intent = Signing.RevocationIntent(ledger,id,33,outer,counter,counter); Assert(intent.Length == 165);
            var e = new LedgerEvent(0x21,PublicKey:counter,Countersigner:counter,Countersignature:Signing.Sign(other,intent),ConsentTimestamp:33);
            var raw = BlockCodec.Create(ledger,id,33,seed,EventCodec.Encode(e)); Assert(BlockCodec.Parse(raw).Event!.Kind == 0x21);
            Throws("BAD_SIGNATURE", () => BlockCodec.Parse(BlockCodec.Create(ledger,Guid.NewGuid(),34,seed,EventCodec.Encode(e))));
        });
    }
}
