using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace UserDimensions.Ledger;

// Transport delivery and service outcome are deliberately separate. Data is a
// correlated service response, never an implicit SQL COMMIT-success indicator.
internal sealed record MutationPipeReply(bool Retrieved, Guid Request, MutationCallOperation Operation,
    bool PossibleSubmission, string Code, JsonElement? Data,
    MutationRequestObservation? Observation = null, MutationPublishedEvent? PublishedEvent = null,
    MutationRequestObservation? RetainedObservation = null,
    IReadOnlyList<MutationDiscoveredRequest>? Discovered = null,
    MutationRoutedRegistration? Registration = null,
    MutationReadBarrierObservation? ReadBarrier = null, MutationRoutedLocation? Location = null, RevocationConsent? Consent = null, SignedBlock? HistoricalOriginal = null,
    MutationRoutedStatus? Status = null, MutationRoutedImport? Imported = null,
    MutationRoutedClassifications? Classifications = null, MutationRoutedConfiguration? Configuration = null, IReadOnlyList<SignedBlock>? History = null, SignedBlock? RecoveredGenesis = null, MutationRoutedReplay? Replay = null, MutationRoutedProjectionClaim? ProjectionClaim = null, MutationRoutedProjectionHint? ProjectionHint = null, MutationRoutedProjectionWork? ProjectionWork = null, MutationRoutedProjectionRead? ProjectionRead = null, MutationRoutedProjectionExecution? ProjectionExecution = null)
{
    internal JsonElement? Diagnostic {get;init;}
    internal bool ProjectionRefreshAnswered { get; init; }
    internal bool LoggingFailure {get;init;}
    internal NativeCommitEventLog.ReplyReceipt? Receipt {get;init;}
    internal int? ReplayNativeExtendedCode { get; init; }
    internal Guid? ActiveReplayId { get; init; }
}

// The installed host supplies its trusted service SID and the original narrow
// database proof signer. Neither is learned from the untrusted pipe's response.
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal sealed class MutationPipeClient : IDisposable
{
    private readonly MutationDatabaseTarget target;
    private readonly MutationDatabaseProofSigner signer;
    private readonly SecurityIdentifier? service;
    private readonly LinuxMutationEndpoint? unix;
#if UDDL_WAL_TARGET_READER
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal uint WalServiceUid => unix?.ServiceUid ??
        throw new LedgerException("PROJECTION_UNAVAILABLE", 4, "A verified Linux service route is required.");
#endif
    private Stream? transport;
    internal ProjectionReadiness.State ProjectionState => Volatile.Read(ref disposed) == 0
        ? ProjectionReadiness.Observe(Volatile.Read(ref transport)) : ProjectionReadiness.State.Unknown;
    private readonly SemaphoreSlim calls = new(1);
    private int disposed, connected;
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
    private PilotReceiver? feed;
    internal PilotReceiver? Feed => Volatile.Read(ref disposed) == 0 ? Volatile.Read(ref feed) : null;
#if UDDL_WAL_PILOT
    internal static int PilotFrames, PilotCalls, PilotWatches, PilotDiscoveries;
#endif

    internal async Task StartFeed(CancellationToken stop)
    {
        if (Feed is not null) return;
        try
        {
            var epoch = Guid.NewGuid();
            var ack = await WaitProjectionHint(epoch, stop).ConfigureAwait(false);
            if (ack.LoggingFailure) throw new EventLogFailure("EVENT_LOG_PERSISTENCE_FAILED");
            if (!ack.Retrieved) throw new LedgerException(ack.Code, 4, "Projection subscription refused.");
            if (ack.ProjectionHint is not { Changed:true } ||
                transport is not { } stream)
                throw new IOException("Projection subscription was not acknowledged.");
            var receiver = new PilotReceiver(target.InstanceId, epoch);
            Volatile.Write(ref feed, receiver);
            if (Volatile.Read(ref disposed) != 0)
            {
                receiver.Invalidate();
                throw new IOException("Projection connection already ended.");
            }
            _ = receiver.Read(stream);
            using var initial = CancellationTokenSource.CreateLinkedTokenSource(stop);
            initial.CancelAfter(TimeSpan.FromSeconds(30));
            _ = await receiver.After(0, initial.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or OperationCanceledException)
        {
            Dispose();
            throw new LedgerException("SERVICE_RESPONSE_UNAVAILABLE", 4, "Projection subscription unavailable.");
        }
        catch { Dispose(); throw; }
    }
#endif

    [SupportedOSPlatform("windows")]
    internal MutationPipeClient(MutationDatabaseTarget target, MutationDatabaseProofSigner signer, string trustedServiceSid,
        string pipeName = MutationPipeEndpoint.Default)
    {
        this.target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        this.signer = signer ?? throw new ArgumentNullException(nameof(signer));
        service = new SecurityIdentifier(trustedServiceSid);
        // Generic write also requests CreateNewInstance on Windows pipes.
        // Request exactly the existing client grant so ordinary local callers
        // can connect without acquiring the service-only endpoint capability.
        transport = new NamedPipeClientStream(".", MutationPipeEndpoint.Validate(pipeName), MutationPipeServer.ClientAccess,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
    }

    [SupportedOSPlatform("linux")]
    internal MutationPipeClient(MutationDatabaseTarget target, MutationDatabaseProofSigner signer, LinuxMutationEndpoint unix)
    {
        this.target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        this.signer = signer;
        this.unix = unix;
    }

    [SupportedOSPlatform("windows")]
    private void ValidatePeer(NamedPipeClientStream pipe)
    {
        var security = pipe.GetAccessControl();
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        Errors.Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint process) && process != 0 &&
            Equals(descriptor.Owner, service) &&
            security.AreAccessRulesProtected && descriptor.DiscretionaryAcl is not null &&
            (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0,
            "SERVICE_PEER_UNTRUSTED", 4, "The live local endpoint does not match its provisioned service identity.");
        const int privileged = (int)(PipeAccessRights.CreateNewInstance |
            PipeAccessRights.ChangePermissions | PipeAccessRights.TakeOwnership) | 0x50000000; // GENERIC_WRITE | GENERIC_ALL
        foreach (GenericAce ace in descriptor.DiscretionaryAcl!)
            Errors.Require(ace is QualifiedAce rule && (rule.AceQualifier == AceQualifier.AccessDenied ||
                (rule.AceQualifier == AceQualifier.AccessAllowed &&
                 ((rule.AccessMask & privileged) == 0 || rule.SecurityIdentifier == service))),
                "SERVICE_PEER_UNTRUSTED", 4, "The local endpoint permits another identity to replace its service.");
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint process);

    internal Task<MutationPipeReply> Locate(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Route, correlation), null, null, stop);
    internal Task<MutationPipeReply> RecoverGenesis(CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.RecoverGenesis, Guid.NewGuid()), null, null, stop);
    internal Task<MutationPipeReply> Replay(Guid replayId, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.RequestReplay,
            Guid.NewGuid(), replayId: replayId), null, null, stop, replayId: replayId);
    internal Task<MutationPipeReply> Configuration(MutationConfigurationInput? change, CancellationToken stop)
    {
        var operation = change is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure;
        return Exchange(MutationCallBinding.Create(target, operation, Guid.NewGuid(), configuration: change),
            null, null, stop, configuration: change);
    }
    internal Task<MutationPipeReply> ReadHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ReadHistory, Guid.NewGuid(),
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> ProjectionHistory(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ProjectionHistory, correlation), null, null, stop);
    internal Task<MutationPipeReply> ClaimProjection(Guid replayId, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ClaimProjection, Guid.NewGuid(), replayId: replayId),
            null, null, stop, replayId: replayId);
    internal Task<MutationPipeReply> ExecuteProjection(Guid replayId, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ExecuteProjection, Guid.NewGuid(), replayId: replayId),
            null, null, stop, replayId: replayId);
    internal Task<MutationPipeReply> WaitProjectionHint(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.WaitProjectionHint, correlation), null, null, stop);
    internal Task<MutationPipeReply> DiscoverProjectionWork(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.DiscoverProjectionWork, correlation), null, null, stop);
    internal Task<MutationPipeReply> ProjectionRead(Guid leaseId, Guid? generation, bool release, int position, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, release ? MutationCallOperation.ReleaseProjectionRead :
            MutationCallOperation.AcquireProjectionRead, leaseId, position: position, projectionGeneration: generation),
            null, null, stop, projectionGeneration: generation);
    internal Task<MutationPipeReply> ImportHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ImportHistory, input.BlockId,
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> ClassifyHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ClassifyHistory, Guid.NewGuid(),
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> Status(Guid correlation, CancellationToken stop, Guid? replayId = null)
        => Exchange(MutationCallBinding.Create(target, replayId is null ? MutationCallOperation.Status : MutationCallOperation.ReadReplay,
            correlation, replayId: replayId), null, null, stop, replayId: replayId);
    internal Task<MutationPipeReply> Identity(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Identity, correlation), null, null, stop);
    internal Task<MutationPipeReply> ReadBarrier(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ReadBarrier, correlation), null, null, stop);
    internal Task<MutationPipeReply> Discover(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Discover, correlation), null, null, stop);
    internal Task<MutationPipeReply> Reopen(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Reopen, frozen.Intent.Request), null, frozen, stop);
    internal Task<MutationPipeReply> Cancel(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Cancel, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> Prepare(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Prepare, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> HistoricalPublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.HistoricalPublication, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> PreparePublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.PreparePublication, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> Lookup(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Lookup, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> Resume(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Resume, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop);
    internal Task<MutationPipeReply> ResumePublication(MutationClientSpool.Lease frozen, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Resume, frozen.Intent.Request, frozen.Intent),
            frozen.Intent, frozen, stop, requireNativeCompletion: false);
    // These return retained service observations only. Without the client's
    // required event set they are not native COMMIT-completion evidence.
    internal Task<MutationPipeReply> LookupRetained(Guid originalRequest, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Lookup, originalRequest), null, null, stop);
    internal Task<MutationPipeReply> ResumeRetained(Guid originalRequest, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Resume, originalRequest), null, null, stop);
    internal Task<MutationPipeReply> ReadEvent(MutationClientSpool.Lease frozen, int position, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ReadEvent, frozen.Intent.Request, position: position),
            null, frozen, stop);

    internal Task<MutationPipeReply> CountersignConsent(MutationClientSpool.ConsentLease request, CancellationToken stop)
    {
        var operation = request.CanInitialize ? MutationCallOperation.CreateConsent : MutationCallOperation.RecoverConsent;
        return Exchange(MutationCallBinding.Create(target, operation, request.Request, consent: request.Input),
            null, null, stop, consentRequest: request);
    }

    // Management-only reconciliation. Exact candidate F is compared with the
    // service's original custody before Resume; this never calls Prepare or
    // recreates client F. The connection owns a durable original reference.
    internal async Task<MutationPipeReply> ReconcilePublication(FrozenIntent exact, CancellationToken stop)
    {
        Errors.Require(exact.Count == 1 && exact.EventAt(0).BlockId == exact.Request,
            "REQUEST_CONFLICT", 4, "Management recovery requires the original singleton publication.");
        var historical = await Exchange(MutationCallBinding.Create(target, MutationCallOperation.HistoricalPublication, exact.Request, exact),
            exact, null, stop, retainedPublication: exact).ConfigureAwait(false);
        if (!historical.Retrieved || historical.HistoricalOriginal is not null) return historical;
        var observed = await Exchange(MutationCallBinding.Create(target, MutationCallOperation.Lookup, exact.Request, exact),
            exact, null, stop, retainedPublication: exact).ConfigureAwait(false);
        if (!observed.Retrieved || observed.Observation?.CancellationObserved == true ||
            (observed.Observation?.ExecutionFenced == true && observed.Observation.PublicationComplete != true)) return observed;
        if (observed.Observation?.PublicationComplete != true)
        {
            observed = await Exchange(MutationCallBinding.Create(target, MutationCallOperation.Resume, exact.Request, exact),
                exact, null, stop, retainedPublication: exact).ConfigureAwait(false);
            if (!observed.Retrieved || observed.Observation?.PublicationComplete != true) return observed;
        }
        var result = await Exchange(MutationCallBinding.Create(target, MutationCallOperation.ReadEvent, exact.Request, position: 0),
            null, null, stop, retainedPublication: exact).ConfigureAwait(false);
        return result with { Observation = observed.Observation };
    }

    private async Task<MutationPipeReply> Exchange(MutationCallBinding call, FrozenIntent? intent,
        MutationClientSpool.Lease? frozen, CancellationToken stop, bool requireNativeCompletion = true, MutationClientSpool.ConsentLease? consentRequest = null, FrozenIntent? retainedPublication = null, MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null, Guid? replayId = null, Guid? projectionGeneration = null)
    {
        call=call with { Diagnostic=EventCallCorrelation.Current };
        // One exchange owns both challenge and invocation. A response can never
        // be consumed by a concurrent caller on this byte stream.
        bool held = false, invoked = false;
        EventOperation? diagnosticOperation=null;
        OperationDeadline? deadline=null;
        IDisposable? requestOwner = null;
        bool acceptanceCapable = call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume;
        bool leaseEffect = call.Operation is MutationCallOperation.AcquireProjectionRead or MutationCallOperation.ReleaseProjectionRead &&
            call.Position != MutationCallBinding.UnpinnedOpenDiagnostic;
        bool effectCapable = acceptanceCapable || consentRequest is not null || call.Operation is MutationCallOperation.HistoricalPublication or MutationCallOperation.ImportHistory or MutationCallOperation.Configure or MutationCallOperation.RecoverGenesis or MutationCallOperation.RequestReplay or MutationCallOperation.DiscoverProjectionWork or MutationCallOperation.ExecuteProjection;
        try
        {
            await calls.WaitAsync(stop).ConfigureAwait(false);
            held = true;
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            requestOwner = frozen?.BeginCall();
            frozen?.RequireSameRequest(call);
            deadline = new OperationDeadline(stop, call.Operation == MutationCallOperation.ExecuteProjection ? 180000 : 30000);
            if(acceptanceCapable || call.Operation is MutationCallOperation.Lookup or MutationCallOperation.ReadEvent)
                diagnosticOperation=EventOperation.Client(target,call,30000,deadline);
            if (Volatile.Read(ref connected) == 0)
            {
                if (OperatingSystem.IsLinux())
                {
                    var stream = await unix!.Connect(deadline.Token).ConfigureAwait(false);
                    Interlocked.Exchange(ref transport, stream);
                    if (Volatile.Read(ref disposed) != 0)
                    {
                        Interlocked.Exchange(ref transport, null)?.Dispose();
                        throw new ObjectDisposedException(nameof(MutationPipeClient));
                    }
                }
                else if (OperatingSystem.IsWindows())
                {
                    var windows = (NamedPipeClientStream?)transport ?? throw new ObjectDisposedException(nameof(MutationPipeClient));
                    await windows.ConnectAsync(deadline.Token).ConfigureAwait(false);
                    ValidatePeer(windows);
                }
                else throw new PlatformNotSupportedException();
                Volatile.Write(ref connected, 1);
            }
            var pipe = transport ?? throw new ObjectDisposedException(nameof(MutationPipeClient));
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            var receiver = Feed;
            Task<byte[]> ReadFrame() => receiver is not null
                ? receiver.Reply(deadline.Token) : MutationPipeProtocol.Read(pipe, deadline.Token);
#endif
            var challengeBytes = MutationPipeProtocol.EncodeCall(call, intent, null, consentRequest?.Input, historyInput, configuration, replayId, projectionGeneration);
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            receiver?.Expect();
#if UDDL_WAL_PILOT
            Interlocked.Increment(ref PilotFrames);
#endif
#endif
            await MutationPipeProtocol.Write(pipe, challengeBytes, deadline.Token).ConfigureAwait(false);
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            var challengeReply = MutationPipeProtocol.DecodeReply(await ReadFrame().ConfigureAwait(false),
#else
            var challengeReply = MutationPipeProtocol.DecodeReply(await MutationPipeProtocol.Read(pipe, deadline.Token).ConfigureAwait(false),
#endif
                call, challenge: true);
            EventLogBoundary.Observe(call,challengeReply);
            if (!challengeReply.Retrieved)
            {
                NativeCommitEventLog.Returned(call.Diagnostic,target,call.Request,challengeReply.Code);
                diagnosticOperation?.Finish(false,challengeReply.Code);
                return challengeReply with { PossibleSubmission = frozen?.MayHaveSubmitted == true };
            }
            var challenge = MutationPipeProtocol.ReadChallenge(challengeReply.Data!.Value, call);
            var proof = signer.Sign(challenge, call, configuration, replayId, projectionGeneration, historyInput);
            var invocation = MutationPipeProtocol.EncodeCall(call, intent, proof, consentRequest?.Input, historyInput, configuration, replayId, projectionGeneration);
            // All allocation/signing/encoding that can be done before irreversible
            // local send intent is done first. No acceptance-capable bytes precede it.
            if (call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication) frozen!.BeforeFirstSubmission(call);
            else if (call.Operation == MutationCallOperation.Resume) frozen?.BeforeResume(call, requireNativeCompletion);
            else frozen?.RequireSameRequest(call);
            if(acceptanceCapable && frozen?.MayHaveSubmitted==true)
                NativeCommitEventLog.Submission(target,call.Request,frozen.Intent.Count);
            consentRequest?.BeforeTransmission(call);
            deadline.Token.ThrowIfCancellationRequested();
            invoked = true; // Set before the first possible write, not after its reply.
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            receiver?.Expect();
#if UDDL_WAL_PILOT
            Interlocked.Increment(ref PilotFrames);
#endif
#endif
            await MutationPipeProtocol.Write(pipe, invocation, deadline.Token).ConfigureAwait(false);
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
#if UDDL_WAL_PILOT
            Interlocked.Increment(ref PilotCalls);
            if (call.Operation == MutationCallOperation.WaitProjectionHint) Interlocked.Increment(ref PilotWatches);
            if (call.Operation == MutationCallOperation.DiscoverProjectionWork) Interlocked.Increment(ref PilotDiscoveries);
#endif
            var result = DecodeReply(await ReadFrame().ConfigureAwait(false),
#else
            var result = DecodeReply(await MutationPipeProtocol.Read(pipe, deadline.Token).ConfigureAwait(false),
#endif
                call, challenge: false, projectionGeneration: projectionGeneration);
            if (call.Operation == MutationCallOperation.AcquireProjectionRead &&
                call.Position == MutationCallBinding.SubscribePinned && projectionGeneration.HasValue)
                result = result with { ProjectionRefreshAnswered = true };
            EventLogBoundary.Observe(call,result);
            var expected = frozen?.Intent ?? retainedPublication;
            if (result.Retrieved && expected is not null)
            {
                if (call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Lookup or MutationCallOperation.Resume or MutationCallOperation.Cancel)
                    result = result with { Observation = MutationPipeResults.Observe(result.Data!.Value, expected) };
                else if (call.Operation == MutationCallOperation.ReadEvent)
                    result = result with { PublishedEvent = MutationPipeResults.Event(result.Data!.Value, call, expected) };
            }
            if (result.Retrieved && call.Operation == MutationCallOperation.HistoricalPublication)
                result = result with { HistoricalOriginal = MutationPipeResults.HistoricalPublication(result.Data!.Value, call,
                    expected ?? throw new InvalidOperationException("Historical result lacks exact expected content.")) };
            if (result.Retrieved && consentRequest is not null)
            {
                var data = result.Data!.Value;
                StrictJson.Fields(data, "Target", "Request", "Consent");
                var encoded = StrictJson.Text(data, "Consent");
                Errors.Require(StrictJson.Uuid(StrictJson.Text(data, "Request")) == call.Request && encoded.Length == 308,
                    "SERVICE_RESPONSE_INVALID", 4, "Consent response is not bounded to the original request.");
                var consent = RevocationConsent.Parse(Convert.FromBase64String(encoded));
                consentRequest.Input.RequireResult(call.Target, consent);
                result = result with { Consent = consent };
            }
            if (result.Retrieved && call.Operation == MutationCallOperation.Route)
                result = result with { Location = MutationPipeResults.Location(result.Data!.Value, call.Target, call.Request) };
            if (result.Retrieved && call.Operation is MutationCallOperation.ReadConfiguration or MutationCallOperation.Configure)
                result = result with { Configuration = MutationPipeResults.Configuration(result.Data!.Value,
                    call.Target, call.Request, configuration) };
            if (result.Retrieved && call.Operation == MutationCallOperation.RecoverGenesis)
                result = result with { RecoveredGenesis = MutationPipeResults.Genesis(result.Data!.Value, call.Target, call.Request) };
            if (result.Retrieved && call.Operation == MutationCallOperation.RequestReplay && replayId is { } id)
                result = result with { Replay = MutationPipeResults.Replay(result.Data!.Value, call.Target, call.Request,
                    id, call.Operation == MutationCallOperation.RequestReplay) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ReadHistory)
                result = result with { History = MutationPipeResults.History(result.Data!.Value,
                    call.Target, call.Request, historyInput!.Selection!) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ProjectionHistory)
                result = result with { History = MutationPipeResults.History(result.Data!.Value,
                    call.Target, call.Request, new MutationHistorySelection()) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ClaimProjection)
                result = result with { ProjectionClaim = MutationPipeResults.ProjectionClaim(result.Data!.Value,
                    call.Target, call.Request, replayId!.Value) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ExecuteProjection)
                result = result with { ProjectionExecution = MutationPipeResults.ProjectionExecution(result.Data!.Value,
                    call.Target, call.Request, replayId!.Value) };
            if (result.Retrieved && call.Operation == MutationCallOperation.WaitProjectionHint)
                result = result with { ProjectionHint = MutationPipeResults.ProjectionHint(result.Data!.Value, call.Target, call.Request) };
            if (result.Retrieved && call.Operation == MutationCallOperation.DiscoverProjectionWork)
                result = result with { ProjectionWork = MutationPipeResults.ProjectionWork(result.Data!.Value, call.Target, call.Request) };
            if (result.Retrieved && call.Operation is MutationCallOperation.AcquireProjectionRead or MutationCallOperation.ReleaseProjectionRead)
                result = result with { ProjectionRead = MutationPipeResults.ProjectionRead(result.Data!.Value, call.Target,
                    call.Request, projectionGeneration, call.Operation == MutationCallOperation.ReleaseProjectionRead,
                    call.Position == MutationCallBinding.SubscribePinned) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ImportHistory)
                result = result with { Imported = MutationPipeResults.Import(result.Data!.Value, call.Target, historyInput!) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ClassifyHistory)
                result = result with { Classifications = MutationPipeResults.Classify(result.Data!.Value, call.Target,
                    call.Request, historyInput!) };
            if (result.Retrieved && call.Operation is MutationCallOperation.Status or MutationCallOperation.ReadReplay)
                result = result with { Status = MutationPipeResults.Status(result.Data!.Value, call.Target, call.Request, replayId) };
            if (result.Retrieved && call.Operation == MutationCallOperation.Identity)
                result = result with { Registration = MutationPipeResults.Registration(result.Data!.Value, call.Target) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ReadBarrier)
                result = result with { ReadBarrier = MutationPipeResults.ReadBarrier(result.Data!.Value, call.Request) };
            if (result.Retrieved && call.Operation == MutationCallOperation.Discover)
                result = result with { Discovered = MutationPipeResults.Discover(result.Data!.Value, call.Request) };
            if (result.Retrieved && expected is null && call.Operation is MutationCallOperation.Lookup or MutationCallOperation.Resume)
                result = result with { RetainedObservation = MutationPipeResults.ObserveRetained(result.Data!.Value, call.Request) };
            if(result.Retrieved)result=result with {Receipt=NativeEventLog.ObserveReply(target,call,result,expected?.Count)};
            if(!result.Retrieved)NativeCommitEventLog.Returned(call.Diagnostic,target,call.Request,result.Code);
            diagnosticOperation?.Finish(result.Retrieved,result.Retrieved?null:result.Code);
            return result with { PossibleSubmission = result.PossibleSubmission || effectCapable || frozen?.MayHaveSubmitted == true };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or LedgerException or
            OperationCanceledException or ArgumentException or JsonException or FormatException or InvalidOperationException or KeyNotFoundException)
        {
            var cause = e is OperationCanceledException interrupted
                ? OperationDeadline.Interrupted(interrupted, stop, deadline) : (e as LedgerException)?.DiagnosticLimit;
            if(cause is {Scope:"RESOURCE",OperationId:null} && deadline is not null)
                cause=cause with {OperationId=deadline.Id};
            string code = e is EventLogFailure ? "EVENT_LOG_PERSISTENCE_FAILED" : e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "CALL_INTERRUPTED" : "SERVICE_RESPONSE_UNAVAILABLE";
            if(cause is not null)
                NativeCommitEventLog.Terminated(call.Diagnostic,target,call.Request,code,cause);
            else
                NativeCommitEventLog.Returned(call.Diagnostic,target,call.Request,code);
            // An interrupted frame makes the connection unusable. No automatic
            // reconnect/resend; the original frozen record remains the recovery route.
            if (held) Dispose();
            if(e is EventLogFailure)EventDiagnostics.Current?.Failed(e);
            diagnosticOperation?.Finish(false,code,e is OperationCanceledException,cause:cause);
            return new(false, call.Request, call.Operation,
                (invoked && (effectCapable || leaseEffect)) || frozen?.MayHaveSubmitted == true, code, null);
        }
        finally
        {
            diagnosticOperation?.Dispose();
            deadline?.Dispose();
            requestOwner?.Dispose();
            if (held) calls.Release();
        }
    }

    internal static MutationPipeReply DecodeReply(byte[] bytes, MutationCallBinding expected, bool challenge,
        Guid? projectionGeneration = null) =>
        MutationPipeProtocol.DecodeReply(bytes, expected, challenge, projectionGeneration);

    public void Dispose()
    {
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        Feed?.Invalidate();
#endif
        if (Interlocked.Exchange(ref disposed, 1) == 0) Interlocked.Exchange(ref transport, null)?.Dispose();
        // Do not dispose the semaphore while a canceled exchange owns it. Closing
        // the pipe never rolls back a service request or removes client evidence.
    }
}
