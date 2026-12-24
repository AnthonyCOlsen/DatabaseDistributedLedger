using System.Text.Json;

namespace UserDimensions.Ledger;

// The OS controls access to the local endpoint. Connection alone grants no database rights.
// Session proof, submission uncertainty and bounded replies are common on both OSes.
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class MutationStreamServer
{
    internal static async Task<byte[]?> ReadRequest(Stream pipe, bool subscribed, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        byte? firstByte = null;
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        // Only the established duplex feed may idle between requests. The
        // first byte starts one deadline for the rest of the entire frame.
        if (subscribed && pipe is System.Net.Sockets.NetworkStream network)
        {
            if (await network.Socket.ReceiveAsync(new byte[1].AsMemory(),
                System.Net.Sockets.SocketFlags.Peek, stop).ConfigureAwait(false) == 0) return null;
        }
        else if (subscribed && pipe is System.IO.Pipes.NamedPipeServerStream)
        {
            // Named pipes consume the byte, so keep it as the length prefix.
            var prefix = new byte[1];
            if (await pipe.ReadAsync(prefix, stop).ConfigureAwait(false) == 0) return null;
            firstByte = prefix[0];
        }
#endif
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        return await MutationPipeProtocol.Read(pipe, deadline.Token, firstByte).ConfigureAwait(false);
    }

    internal static async Task Serve(MutationHost host, Stream pipe, CancellationToken stop,
        ProjectionPeerLifetime? peer = null, Func<bool>? transportAlive = null)
    {
        MutationHost.Session? session = null;
        ProjectionReadiness.Subscription? subscription = null;
        Task? sending = null;
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        using var writes = new SemaphoreSlim(1, 1);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        PilotSender? sender = null;
        bool identified = false;
#else
        const SemaphoreSlim? writes = null;
#endif
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var bytes = await ReadRequest(pipe, sending is not null, stop).ConfigureAwait(false);
                if (bytes is null) return;
                MutationPipeProtocol.Call? call = null;
                bool mayHaveBeenSubmitted = false;
                byte[] reply;
                bool loggingResponse=false, subscribed=false;
                PublicationEventLog? publicationAck=null;
                MutationRequestObservation? responseObservation=null;
                session?.ClearDiagnostic();
                try
                {
                    call = MutationPipeProtocol.Decode(bytes);
                    using var diagnosticCall=EventCallCorrelation.Enter(call.Diagnostic);
                    session ??= host.Connect(call.Target, peer, transportAlive);
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                    if (OperatingSystem.IsLinux() && host.ReplayTest is not null)
                        session.TestTransport = pipe as System.Net.Sockets.NetworkStream;
#endif
                    object data;
                    if (call.Challenge)
                        data = session.Challenge(call.Target, call.Operation, call.Request, call.Intent, call.Position, call.Consent, call.HistoryInput, call.Configuration, call.ReplayId, call.ProjectionGeneration);
                    else
                    {
                        // Cancellation of I/O does not cancel the owned call.
                        // Conservative transport knowledge is distinct from
                        // the eventual service publication outcome.
                        mayHaveBeenSubmitted = call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume or MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent or MutationCallOperation.HistoricalPublication or MutationCallOperation.ImportHistory or MutationCallOperation.Configure or MutationCallOperation.RecoverGenesis or MutationCallOperation.RequestReplay or MutationCallOperation.DiscoverProjectionWork;
#if UDDL_WAL_TARGET_READER
                        if (call.Operation == MutationCallOperation.DiscoverProjectionWork)
                            sender?.BeforeDiscovery();
                        // Never mix the terminal, byte-level fence with the duplex feed.
                        Errors.Require(sender is null || call.Operation != MutationCallOperation.AcquireProjectionRead ||
                            call.Position != MutationCallBinding.SubscribePinned, "SERVICE_BINDING_MISMATCH", 4,
                            "A pinned read requires its dedicated connection.");
#endif
                        data = call.Operation switch {
                            MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent =>
                                await session.CountersignConsent(call.Target, call.Proof!, call.Request, call.Consent!,
                                    call.Operation == MutationCallOperation.RecoverConsent).ConfigureAwait(false),
                            MutationCallOperation.RecoverGenesis => await session.RecoverGenesis(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.RequestReplay =>
                                await session.Replay(call.Target, call.Proof!, call.Operation, call.Request, call.ReplayId!.Value).ConfigureAwait(false),
                            MutationCallOperation.ReadReplay =>
                                await session.Status(call.Target, call.Proof!, call.Request, call.ReplayId).ConfigureAwait(false),
                            MutationCallOperation.Route => await session.Locate(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.ReadConfiguration or MutationCallOperation.Configure =>
                                await session.Configuration(call.Target, call.Proof!, call.Request, call.Configuration).ConfigureAwait(false),
                            MutationCallOperation.ReadHistory => await session.ReadHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.ProjectionHistory =>
                                await session.ProjectionHistory(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.ClaimProjection =>
                                await session.ClaimProjection(call.Target, call.Proof!, call.Request, call.ReplayId!.Value).ConfigureAwait(false),
                            MutationCallOperation.ExecuteProjection => await ExecuteProjection().ConfigureAwait(false),
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
                            MutationCallOperation.WaitProjectionHint when identified && sender is null =>
                                await session.StartPilotFeed(call.Target, call.Proof!, call.Request,
                                    sender = new(call.Target.InstanceId, call.Request)).ConfigureAwait(false),
#else
                            MutationCallOperation.WaitProjectionHint =>
                                await session.WaitProjectionHint(call.Target, call.Proof!, call.Request, stop).ConfigureAwait(false),
#endif
                            MutationCallOperation.DiscoverProjectionWork =>
                                await session.DiscoverProjectionWork(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.AcquireProjectionRead or MutationCallOperation.ReleaseProjectionRead =>
                                await session.ProjectionRead(call.Target, call.Proof!, call.Operation, call.Request, call.ProjectionGeneration, call.Position,
                                    call.Operation == MutationCallOperation.AcquireProjectionRead &&
                                    call.Position == MutationCallBinding.SubscribePinned
                                        ? subscription = new(pipe) : null).ConfigureAwait(false),
                            MutationCallOperation.ImportHistory => await session.ImportHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.ClassifyHistory => await session.ClassifyHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.Status => await session.Status(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.Identity => await session.Identity(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.Prepare => await session.Prepare(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.HistoricalPublication =>
                                await session.HistoricalPublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.PreparePublication => await session.PreparePublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                    MutationCallOperation.Cancel => await session.Cancel(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.Lookup => await session.Lookup(call.Target, call.Proof!, call.Request, call.Intent).ConfigureAwait(false),
                            MutationCallOperation.Resume => call.Intent is null
                                ? await session.ResumeRetained(call.Target, call.Proof!, call.Request).ConfigureAwait(false)
                                : await session.Resume(call.Target, call.Proof!, call.Intent).ConfigureAwait(false),
                            MutationCallOperation.ReadEvent => await session.ReadPublishedEvent(call.Target, call.Proof!, call.Request, call.Position).ConfigureAwait(false),
                            MutationCallOperation.Reopen => await Reopen().ConfigureAwait(false),
                            MutationCallOperation.Discover => await session.Discover(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.ReadBarrier => await session.ReadBarrier(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            _ => throw new LedgerException("INVALID_ARGUMENT", 2, "Unsupported operation.")
                        };
#if UDDL_REPLAY_TEST && UDDL_WAL_TARGET_READER && !UDDL_WIN_REGISTERED_WAL
                        if (session.LostTestReply) return;
#endif
                        if (call.Operation is MutationCallOperation.AcquireProjectionRead or MutationCallOperation.ReleaseProjectionRead)
                            mayHaveBeenSubmitted = true;
                    }
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
                    if (!call.Challenge && data is MutationRoutedRegistration) identified = true;
#endif
                    subscribed = subscription is not null && data is MutationRoutedProjectionRead;
                    if(!call.Challenge && data is MutationRoutedObservation observation)
                    {
                        responseObservation=observation.Request;
                        publicationAck=PublicationEventLog.Observe(observation.Request);
                    }
                    else if(!call.Challenge && data is MutationRoutedEvent published)
                        publicationAck=PublicationEventLog.ObserveEvent(published.Event,published.Event.DiagnosticRequired);
                    session.LastDiagnostic?.RequireHealthy();
                    reply = JsonSerializer.SerializeToUtf8Bytes(new {
                        diagnostic = call.Challenge ? null : new {
                            location_id=session.LastDiagnostic?.Correlation.LocationId,
                            ack_id=publicationAck?.AckId
                        },
                        version = 1, request_id = call.Request, operation = (int)call.Operation,
                        binding = MutationPipeProtocol.ReplyBinding(call), ok = true, data, error = (object?)null
                    });
                    async Task<object> Reopen()
                    {
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
                        Errors.Require(sender is null, "SERVICE_BINDING_MISMATCH", 4,
                            "Reconnect before changing a subscribed session.");
                        identified = false;
#endif
                        var replacement = await session.Reopen(call.Target, call.Proof!, call.Request).ConfigureAwait(false);
                        session.Dispose();
                        session = replacement;
                        return new { Reopened = true, Target = replacement.Target };
                    }
                    async Task<object> ExecuteProjection()
                    {
                        mayHaveBeenSubmitted = true;
                        return await session.ExecuteProjection(call.Target, call.Proof!, call.Request, call.ReplayId!.Value, stop).ConfigureAwait(false);
                    }
                }
                catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
                    ArgumentException or JsonException or FormatException or InvalidOperationException)
                {
                    // No exception text/paths/payloads or private key material
                    // are echoed across this boundary.
                    var code = e is EventLogFailure ? "EVENT_LOG_PERSISTENCE_FAILED" : e is LedgerException le ? le.Code : "REQUEST_FAILED";
                    var rejection=new {
                        reason=EventDiagnostics.RejectionReason(e),error=EventDiagnostics.Error(e),
                        limit=(e as LedgerException)?.DiagnosticLimit??new EventLogSchema.Limit(e is LedgerException {Code:"RESOURCE_LIMIT"}?"RESOURCE":"NONE")
                    };
                    try
                    {
                        if(session?.LastDiagnostic is {} authenticated)authenticated.Emit("REQUEST_REJECTED",rejection);
                        else host.EventLog?.Emit("REQUEST_REJECTED",rejection);
                    }
                    catch(EventLogFailure){loggingResponse=true;}
                    if(e is not (LedgerException or IOException or UnauthorizedAccessException or ArgumentException or JsonException or FormatException))
                    {
                        var unexpected=new{error=new EventLogSchema.Error("UNEXPECTED_EXCEPTION"),possible_effect=(bool?)mayHaveBeenSubmitted};
                        if(session?.LastDiagnostic is {} owner)owner.Emit("UNEXPECTED_EXCEPTION",unexpected);
                        else host.EventLog?.Emit("UNEXPECTED_EXCEPTION",unexpected);
                    }
                    var next = MutationPipeProtocol.DiagnosticNext(call?.Operation);
                    object diagnostic = new { code, possible_submission = mayHaveBeenSubmitted, next };
                    if (call is { Operation: MutationCallOperation.AcquireProjectionRead, ProjectionGeneration: null, Proof: not null } &&
                        e is LedgerException { Code: "REPLAY_FAILED", Details: ProjectionSqliteFailure native } &&
                        !mayHaveBeenSubmitted && ProjectionReplayEntry.ValidFailure("PROJECTION_SQLITE_FAILED", native.ExtendedCode))
                        diagnostic = new { code, possible_submission = false, next, native_extended_code = native.ExtendedCode };
                    if (call is { Challenge: false, Operation: MutationCallOperation.RequestReplay, Proof: not null } &&
                        e is LedgerException { Code: "REPLAY_BUSY", Details: ProjectionReplayBusy busy })
                        diagnostic = new { code, possible_submission = false, next, active_replay_id = busy.ActiveReplayId };
                    loggingResponse |= EventDiagnostics.HasLoggingFailure(e, session?.LastDiagnostic);
                    publicationAck=null;
                    reply = JsonSerializer.SerializeToUtf8Bytes(new {
                        diagnostic=loggingResponse?new{logging_failure=true}:null,
                        version = 1, request_id = call?.Request, operation = (int?)call?.Operation,
                        binding = MutationPipeProtocol.ReplyBinding(call), ok = false, data = (object?)null,
                        error = diagnostic
                    });
                }
                using var writeDeadline = new OperationDeadline(stop, 30000, independentInput: true);
                using var responseScope=EventDiagnostics.Enter(session?.LastDiagnostic);
                Guid? responseId=null;
                if(responseObservation is not null)
                    responseId=session?.LastDiagnostic?.EmitRecord("SERVICE_REQUEST_STATE",
                        EventDiagnostics.ObservationDetails("RESPONSE_ATTEMPTED",responseObservation),responseObservation.Request);
                else if(session?.LastDiagnostic is {Correlation.RequestId:not null} responseContext)
                    responseId=responseContext.EmitRecord("SERVICE_REQUEST_STATE",new{
                        phase="RESPONSE_ATTEMPTED",outcome="PENDING",required_count=(string?)null,
                        durable_count=(string?)null,error=new EventLogSchema.Error(null),next_action="NONE"
                    });
                EventDiagnosticObligation? terminal=null;
                var exchange=session?.LastDiagnostic?.Exchange;
                EventOperation? responseOperation=null;
                IReadOnlyList<EventDiagnosticObligation>? sentObservations=null;
                try
                {
                    if(exchange is not null && responseId is not null && session?.LastDiagnostic?.Failure is null)
                        terminal=session!.LastDiagnostic!.Prepare("PUBLICATION_REPLY_FINISHED");
                    if(!loggingResponse)
                    {
                        EventDiagnostics.RequireHealthy();
                        responseOperation=publicationAck is null?null:EventOperation.Service("ACK_TRANSPORT",30000,writeDeadline);
                        sentObservations=call is not null?publicationAck?.PrepareSend(session?.LastDiagnostic,call.Request):null;
                    }
                }
                catch(EventLogFailure failure)
                {
                    // The replacement reply contains no publication ACK. Finish
                    // its operation at the refusal, before sending that reply.
                    responseOperation?.Fail(failure,"EVENT_LOG_PERSISTENCE_FAILED");
                    // Explicit logging failure is the exception to ordinary
                    // readability completion. Preserve original refusal details.
                    using var previous=JsonDocument.Parse(reply);
                    var envelope=previous.RootElement;
                    object error=envelope.GetProperty("ok").GetBoolean()?
                        new{code="EVENT_LOG_PERSISTENCE_FAILED",possible_submission=mayHaveBeenSubmitted,
                            next=MutationPipeProtocol.DiagnosticNext(call?.Operation)}:
                        envelope.GetProperty("error").Clone();
                    reply=JsonSerializer.SerializeToUtf8Bytes(new {
                        diagnostic=new{logging_failure=true},version=1,request_id=call?.Request,
                        operation=(int?)call?.Operation,binding=MutationPipeProtocol.ReplyBinding(call),
                        ok=false,data=(object?)null,error
                    });
                    publicationAck=null;loggingResponse=true;
                }
                using var responseLifetime=responseOperation;
                bool handedOff=false;
                // Include queueing behind a notice in the original response
                // deadline and in the existing terminal observation.
                try {
                    if(terminal is not null)
                        await exchange!.Write(pipe,reply,writeDeadline.Token,terminal,responseId!.Value,
                            publicationAck is null ? null : responseOperation?.Id,publicationAck?.AckId,writeDeadline,writes).ConfigureAwait(false);
                    else await MutationPipeProtocol.WriteSerialized(pipe, reply, writeDeadline.Token, writes).ConfigureAwait(false);
                    handedOff=true;
                    responseOperation?.Finish(true,observedEnd:exchange?.WriteEnded);
                    publicationAck?.CompleteSend(sentObservations,session?.LastDiagnostic);
                    if(terminal is not null)session?.LastDiagnostic?.RequireHealthy();
                } catch(Exception error) {
                    var cause=error is OperationCanceledException interrupted
                        ? exchange?.WriteCause??OperationDeadline.Interrupted(interrupted,stop,writeDeadline) : null;
                    responseOperation?.Finish(false,error is LedgerException le?le.Code:"SERVICE_RESPONSE_UNAVAILABLE",
                        canceled:error is OperationCanceledException,cause:cause,observedEnd:exchange?.WriteEnded);
                    // A failed Write has no confirmed successful handoff. The
                    // live failure observation precedes retiring conditional
                    // ACK_SENT reservations; a crash before here stays unknown.
                    if(!handedOff && session?.LastDiagnostic?.Failure is null && sentObservations is not null)
                        foreach(var observation in sentObservations)
                            try{observation.ResolveNotOccurred();}catch(EventLogFailure){break;}
                    throw;
                }
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
                if (sender is not null && sending is null)
                {
                    if (loggingResponse || !sender.Attached) return;
                    sending = sender.Send(pipe, writes, lifetime.Token);
                }
#endif
                if (subscription is not null)
                {
                    // An ordinary refusal never dedicated the stream. Let the
                    // client read that reply without discarding buffered bytes.
                    if (!subscribed && !subscription.Bound) { subscription = null; continue; }
                    if (!subscribed || loggingResponse) return;
                    subscription.Published();
                    // No further requests or idle request timer on a dedicated channel.
                    // A peer byte, EOF or shutdown retires it. No second stream reader.
                    try { await pipe.ReadAsync(new byte[1], stop).ConfigureAwait(false); }
                    catch (InvalidOperationException) when (subscription.Closed) { }
                    return;
                }
            }
        }
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
        catch (Exception e) when (sender is not null && e is ObjectDisposedException or System.Net.Sockets.SocketException) { }
#endif
        catch (Exception e) when (e is IOException or OperationCanceledException or LedgerException ||
            subscription?.Closed == true && e is InvalidOperationException) { }
        finally
        {
#if UDDL_WAL_PILOT || UDDL_WAL_TARGET_READER
            lifetime.Cancel();
            sender?.Dispose();
            if (sending is not null) await sending.ConfigureAwait(false);
#endif
            try { subscription?.Dispose(); }
            finally { session?.Dispose(); }
        }
    }
}
