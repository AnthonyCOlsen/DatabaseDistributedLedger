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
    MutationRoutedClassifications? Classifications = null, MutationRoutedConfiguration? Configuration = null, IReadOnlyList<SignedBlock>? History = null, SignedBlock? RecoveredGenesis = null);

// The installed host supplies its trusted service SID and the original narrow
// database proof signer. Neither is learned from the untrusted pipe's response.
[SupportedOSPlatform("windows")]
internal sealed class MutationPipeClient : IDisposable
{
    private readonly MutationDatabaseTarget target;
    private readonly MutationDatabaseProofSigner signer;
    private readonly SecurityIdentifier service;
    private readonly NamedPipeClientStream pipe;
    private readonly SemaphoreSlim calls = new(1);
    private int disposed, connected;

    internal MutationPipeClient(MutationDatabaseTarget target, MutationDatabaseProofSigner signer, string trustedServiceSid,
        string pipeName = MutationPipeEndpoint.Default)
    {
        this.target = MutationCallBinding.Create(target, MutationCallOperation.Identity, Guid.NewGuid()).Target;
        this.signer = signer ?? throw new ArgumentNullException(nameof(signer));
        service = new SecurityIdentifier(trustedServiceSid);
        // Generic write also requests CreateNewInstance on Windows pipes.
        // Request exactly the existing client grant so ordinary local callers
        // can connect without acquiring the service-only endpoint capability.
        pipe = new NamedPipeClientStream(".", MutationPipeEndpoint.Validate(pipeName), MutationPipeServer.ClientAccess,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
    }

    private void ValidatePeer()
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
    internal Task<MutationPipeReply> Configuration(MutationConfigurationInput? change, CancellationToken stop)
    {
        var operation = change is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure;
        return Exchange(MutationCallBinding.Create(target, operation, Guid.NewGuid(), configuration: change),
            null, null, stop, configuration: change);
    }
    internal Task<MutationPipeReply> ReadHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ReadHistory, Guid.NewGuid(),
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> ImportHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ImportHistory, input.BlockId,
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> ClassifyHistory(MutationHistoryInput input, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.ClassifyHistory, Guid.NewGuid(),
            historyInput: input), null, null, stop, historyInput: input);
    internal Task<MutationPipeReply> Status(Guid correlation, CancellationToken stop)
        => Exchange(MutationCallBinding.Create(target, MutationCallOperation.Status, correlation), null, null, stop);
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
        MutationClientSpool.Lease? frozen, CancellationToken stop, bool requireNativeCompletion = true, MutationClientSpool.ConsentLease? consentRequest = null, FrozenIntent? retainedPublication = null, MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null)
    {
        // One exchange owns both challenge and invocation. A response can never
        // be consumed by a concurrent caller on this byte stream.
        bool held = false, invoked = false;
        IDisposable? requestOwner = null;
        bool acceptanceCapable = call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume;
        bool effectCapable = acceptanceCapable || consentRequest is not null || call.Operation is MutationCallOperation.HistoricalPublication or MutationCallOperation.ImportHistory or MutationCallOperation.Configure or MutationCallOperation.RecoverGenesis;
        try
        {
            await calls.WaitAsync(stop).ConfigureAwait(false);
            held = true;
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            requestOwner = frozen?.BeginCall();
            frozen?.RequireSameRequest(call);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            if (Volatile.Read(ref connected) == 0)
            {
                await pipe.ConnectAsync(deadline.Token).ConfigureAwait(false);
                ValidatePeer();
                Volatile.Write(ref connected, 1);
            }
            var challengeBytes = MutationPipeProtocol.EncodeCall(call, intent, null, consentRequest?.Input, historyInput, configuration);
            await MutationPipeProtocol.Write(pipe, challengeBytes, deadline.Token).ConfigureAwait(false);
            var challengeReply = DecodeReply(await MutationPipeProtocol.Read(pipe, deadline.Token).ConfigureAwait(false),
                call, challenge: true);
            if (!challengeReply.Retrieved) return challengeReply with { PossibleSubmission = frozen?.MayHaveSubmitted == true };
            var challenge = ReadChallenge(challengeReply.Data!.Value, call);
            var proof = signer.Sign(challenge, call);
            var invocation = MutationPipeProtocol.EncodeCall(call, intent, proof, consentRequest?.Input, historyInput, configuration);
            // All allocation/signing/encoding that can be done before irreversible
            // local send intent is done first. No acceptance-capable bytes precede it.
            if (call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication) frozen!.BeforeFirstSubmission(call);
            else if (call.Operation == MutationCallOperation.Resume) frozen?.BeforeResume(call, requireNativeCompletion);
            else frozen?.RequireSameRequest(call);
            consentRequest?.BeforeTransmission(call);
            deadline.Token.ThrowIfCancellationRequested();
            invoked = true; // Set before the first possible write, not after its reply.
            await MutationPipeProtocol.Write(pipe, invocation, deadline.Token).ConfigureAwait(false);
            var result = DecodeReply(await MutationPipeProtocol.Read(pipe, deadline.Token).ConfigureAwait(false),
                call, challenge: false);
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
            if (result.Retrieved && call.Operation == MutationCallOperation.ReadHistory)
                result = result with { History = MutationPipeResults.History(result.Data!.Value,
                    call.Target, call.Request, historyInput!.Selection!) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ImportHistory)
                result = result with { Imported = MutationPipeResults.Import(result.Data!.Value, call.Target, historyInput!) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ClassifyHistory)
                result = result with { Classifications = MutationPipeResults.Classify(result.Data!.Value, call.Target,
                    call.Request, historyInput!) };
            if (result.Retrieved && call.Operation == MutationCallOperation.Status)
                result = result with { Status = MutationPipeResults.Status(result.Data!.Value, call.Target, call.Request) };
            if (result.Retrieved && call.Operation == MutationCallOperation.Identity)
                result = result with { Registration = MutationPipeResults.Registration(result.Data!.Value, call.Target) };
            if (result.Retrieved && call.Operation == MutationCallOperation.ReadBarrier)
                result = result with { ReadBarrier = MutationPipeResults.ReadBarrier(result.Data!.Value, call.Request) };
            if (result.Retrieved && call.Operation == MutationCallOperation.Discover)
                result = result with { Discovered = MutationPipeResults.Discover(result.Data!.Value, call.Request) };
            if (result.Retrieved && expected is null && call.Operation is MutationCallOperation.Lookup or MutationCallOperation.Resume)
                result = result with { RetainedObservation = MutationPipeResults.ObserveRetained(result.Data!.Value, call.Request) };
            return result with { PossibleSubmission = result.PossibleSubmission || effectCapable || frozen?.MayHaveSubmitted == true };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or LedgerException or
            OperationCanceledException or ArgumentException or JsonException or FormatException or InvalidOperationException or KeyNotFoundException)
        {
            // An interrupted frame makes the connection unusable. No automatic
            // reconnect/resend; the original frozen record remains the recovery route.
            if (held) Dispose();
            string code = e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "CALL_INTERRUPTED" : "SERVICE_RESPONSE_UNAVAILABLE";
            return new(false, call.Request, call.Operation,
                (invoked && effectCapable) || frozen?.MayHaveSubmitted == true, code, null);
        }
        finally
        {
            requestOwner?.Dispose();
            if (held) calls.Release();
        }
    }

    private static MutationDatabaseChallenge ReadChallenge(JsonElement data, MutationCallBinding intended)
    {
        StrictJson.Fields(data, "Connection", "Id", "Nonce", "Call");
        var binding = data.GetProperty("Call");
        StrictJson.Fields(binding, "Target", "Operation", "Request", "Position", "ContentHash");
        var target = ReadTarget(binding.GetProperty("Target"));
        Errors.Require(StrictJson.Integer(binding, "Operation") == (int)intended.Operation &&
            StrictJson.Uuid(StrictJson.Text(binding, "Request")) == intended.Request &&
            MutationPipeProtocol.ReadPosition(binding, "Position") == intended.Position &&
            StrictJson.Text(binding, "ContentHash") == intended.ContentHash &&
            MutationCallBinding.SameTarget(target, intended.Target),
            "SERVICE_RESPONSE_INVALID", 4, "Challenge does not bind the intended call.");
        var nonce = StrictJson.Text(data, "Nonce");
        _ = StrictJson.Hex(nonce, 32);
        return new(StrictJson.Uuid(StrictJson.Text(data, "Connection")),
            StrictJson.Uuid(StrictJson.Text(data, "Id")), nonce, intended);
    }

    private static MutationDatabaseTarget ReadTarget(JsonElement target)
    {
        StrictJson.Fields(target, "DatabasePath", "InstanceRoot", "InstanceId", "Signer", "LedgerId", "GenesisHash");
        return new(StrictJson.Text(target, "DatabasePath"), StrictJson.Text(target, "InstanceRoot"),
            StrictJson.Uuid(StrictJson.Text(target, "InstanceId")), StrictJson.Text(target, "Signer"),
            StrictJson.Text(target, "LedgerId"), StrictJson.Text(target, "GenesisHash"));
    }

    private static MutationPipeReply DecodeReply(byte[] bytes, MutationCallBinding expected, bool challenge)
    {
        using var doc = StrictJson.Parse(bytes, MutationPipeProtocol.MaxFrameBytes);
        var r = doc.RootElement;
        StrictJson.Fields(r, "version", "request_id", "operation", "binding", "ok", "data", "error");
        var binding = r.GetProperty("binding");
        StrictJson.Fields(binding, "target_digest", "content_hash", "position", "kind");
        Errors.Require(StrictJson.Integer(r, "version") == 1 &&
            StrictJson.Uuid(StrictJson.Text(r, "request_id")) == expected.Request &&
            StrictJson.Integer(r, "operation") == (int)expected.Operation &&
            StrictJson.Text(binding, "target_digest") == MutationCallBinding.TargetDigest(expected.Target) &&
            StrictJson.Text(binding, "content_hash") == expected.ContentHash &&
            MutationPipeProtocol.ReadPosition(binding, "position") == expected.Position &&
            StrictJson.Text(binding, "kind") == (challenge ? "challenge" : "invoke"),
            "SERVICE_RESPONSE_INVALID", 4, "Response does not bind the exact target and original call.");
        if (!r.GetProperty("ok").GetBoolean())
        {
            Errors.Require(r.GetProperty("data").ValueKind == JsonValueKind.Null,
                "SERVICE_RESPONSE_INVALID", 4, "Failure response contains unexpected result data.");
            var error = r.GetProperty("error");
            StrictJson.Fields(error, "code", "possible_submission", "next");
            var code = StrictJson.Text(error, "code");
            Errors.Require(code.Length is > 0 and <= 80 && code.All(c => c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_') &&
                StrictJson.Text(error, "next") == MutationPipeProtocol.DiagnosticNext(expected.Operation),
                "SERVICE_RESPONSE_INVALID", 4, "Invalid bounded service diagnostic.");
            bool possible = error.GetProperty("possible_submission").GetBoolean();
            Errors.Require(expected.Operation is not (MutationCallOperation.ReadBarrier or MutationCallOperation.Route or MutationCallOperation.Status or MutationCallOperation.ClassifyHistory or MutationCallOperation.ReadConfiguration or MutationCallOperation.ReadHistory) || !possible,
                "SERVICE_RESPONSE_INVALID", 4, "A read barrier cannot submit a mutation request.");
            return new(false, expected.Request, expected.Operation, possible, code, null);
        }
        Errors.Require(r.GetProperty("error").ValueKind == JsonValueKind.Null &&
            r.GetProperty("data").ValueKind == JsonValueKind.Object,
            "SERVICE_RESPONSE_INVALID", 4, "Invalid result envelope.");
        var data = r.GetProperty("data");
        if (!challenge)
        {
            var actual = ReadTarget(data.GetProperty("Target"));
            Errors.Require(MutationCallBinding.SameTarget(actual, expected.Target),
                "SERVICE_RESPONSE_INVALID", 4, "Result is for another acquired database context.");
        }
        // Clone outlives the document, remains bounded, and cannot be confused
        // with a native completion return or a current publication receipt.
        return new(true, expected.Request, expected.Operation, false, "RETRIEVED", data.Clone());
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0) pipe.Dispose();
        // Do not dispose the semaphore while a canceled exchange owns it. Closing
        // the pipe never rolls back a service request or removes client evidence.
    }
}
