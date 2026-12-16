using System.Runtime.Versioning;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Explicit per-user setup and authenticated request-reference discovery.
// Neither grants producer/master permission or replaces native completion.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationClientAdministration
{
    // Metadata only through the existing installed client and authenticated
    // Discover operation. Local and service observations are intentionally
    // separate: a missing entry in either source cannot establish no submission.
    internal static int Discover(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop)
    {
        IReadOnlyList<Guid>? local = null;
        IReadOnlyList<MutationDiscoveredRequest>? retained = null;
        Guid? correlation = null;
        bool serviceRetrieved = false;
        string? localCode = null;
        string code = "CLIENT_DISCOVERY_UNAVAILABLE";
        int exit = 6;
        try
        {
            Errors.Require(args.Length == 4 && args[0] == "service" && args[1] == "request-discover" &&
                args[2] == "--database", "INVALID_ARGUMENT", 2,
                "Use service request-discover --database ABS.");
            stop.ThrowIfCancellationRequested();
            var target = MutationInstalledClient.Target(args[3]);
            var route = MutationInstalledClient.Resolve(target);
            try
            {
                using var localClient = MutationClientConnection.Open(target, MutationInstalledClient.SpoolRoot(target), route);
                local = localClient.DiscoverLocal();
            }
            catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
                InvalidOperationException or ArgumentException or JsonException)
            {
                local = null; // Unavailable is not an empty inventory or no-submit evidence.
                localCode = e is LedgerException le ? le.Code : "CLIENT_LOCAL_EVIDENCE_UNAVAILABLE";
            }
            stop.ThrowIfCancellationRequested();
            var request = Guid.NewGuid(); // Read-only discovery correlation, never a mutation request.
            correlation = request;
            var reply = MutationInstalledClient.Inquire(target, route, MutationCallOperation.Discover, request, stop).GetAwaiter().GetResult();
            Errors.Require(reply.Request == request && reply.Operation == MutationCallOperation.Discover &&
                !reply.PossibleSubmission, "SERVICE_RESPONSE_INVALID", 4,
                "Discovery does not match its read-only original call.");
            if (reply.Retrieved)
            {
                Errors.Require(reply.Discovered is not null, "SERVICE_RESPONSE_INVALID", 4,
                    "Discovery lacks its validated service metadata.");
                retained = reply.Discovered;
                serviceRetrieved = true;
                // Preserve the command's complete-inventory success contract.
                // Service data is still returned when the local inventory is unknown.
                exit = local is not null ? 0 : 6;
            }
            code = serviceRetrieved && local is null ? localCode! : reply.Code;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
            OperationCanceledException or ArgumentException or InvalidOperationException or JsonException)
        {
            code = e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "INTERRUPTED" : "CLIENT_DISCOVERY_UNAVAILABLE";
            exit = e is LedgerException failure ? failure.ExitCode : 6;
        }
        // Dispose before producing the one command receipt. A close failure must
        // not create a success JSON followed by a contradictory second result.
        stdout.WriteLine(JsonSerializer.Serialize(new {
            ok = exit == 0, operation = "service.request-discover", code, correlation,
            local_references_observed = local is not null, local_request_ids = local, local_code = localCode,
            service_retrieved = serviceRetrieved, service_requests = retained,
            publication = "not_implied", next = "lookup_original_request"
        }));
        if (exit != 0)
            stderr.WriteLine(code + ": Discovery is incomplete; preserve original requests and local evidence.");
        return exit;
    }

    // An explicit service-evidence query, independent of local native diagnostics.
    // Select a read-only service inquiry from the outset, never fallback after a
    // failed native repair. No local F is repaired, no native result is invented,
    // and retrieval cannot submit/resume, cancel or settle native scratch.
    internal static int Lookup(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop)
    {
        Guid? original = null;
        MutationClientCompletion? completion = null;
        MutationClientNativeDiagnostics? diagnostics = null;
        string code = "CLIENT_LOOKUP_UNAVAILABLE";
        int exit = 6;
        try
        {
            Errors.Require(args.Length == 6 && args[0] == "service" && args[1] == "request-lookup" &&
                args[2] == "--database" && args[4] == "--request", "INVALID_ARGUMENT", 2,
                "Use service request-lookup --database ABS --request ORIGINAL_GUID.");
            bool valid = Guid.TryParseExact(args[5], "D", out var request);
            Errors.Require(valid && request != Guid.Empty, "INVALID_ARGUMENT", 2,
                "Lookup requires the original nonempty request GUID.");
            original = request;
            stop.ThrowIfCancellationRequested();
            var target = MutationInstalledClient.Target(args[3]);
            var route = MutationInstalledClient.Resolve(target);
            var reply = MutationInstalledClient.Inquire(target, route, MutationCallOperation.Lookup, request, stop).GetAwaiter().GetResult();
            Errors.Require(reply.Request == request && reply.Operation == MutationCallOperation.Lookup,
                "REQUEST_CONFLICT", 4, "Lookup cannot change the original request or operation.");
            code = reply.Code;
            if (reply.Retrieved)
            {
                var observed = reply.RetainedObservation;
                Errors.Require(observed is not null, "SERVICE_RESPONSE_INVALID", 4,
                    "Lookup lacks a correlated retained service observation.");
                completion = new(request, 0, true, observed!.PublicationComplete, true,
                    observed.PublicationComplete ? "RETAINED_PUBLICATION_NATIVE_UNKNOWN" : observed.Code,
                    observed.PublicationComplete || observed.CancellationConfirmed || observed.AbandonmentConfirmed ||
                        MutationClientEvidence.IsObsoleteTerminal(observed)
                        ? MutationClientNext.None : MutationClientNext.Lookup,
                    observed) {
                    NativeResultKnown = false, ExactFrozenContent = false,
                    PreparationConfirmed = observed.PreparationConfirmed, AcceptanceConfirmed = observed.AcceptanceConfirmed,
                    CancellationObserved = observed.CancellationObserved, CancellationConfirmed = observed.CancellationConfirmed,
                    ExecutionAbandoned = observed.ExecutionAbandoned, AbandonmentConfirmed = observed.AbandonmentConfirmed
                };
                code = completion.Code;
                exit = 0; // Successful retrieval only, never SQL completion.
            }
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
            OperationCanceledException or ArgumentException or InvalidOperationException or JsonException)
        {
            code = e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "INTERRUPTED" : "CLIENT_LOOKUP_UNAVAILABLE";
            exit = e is LedgerException failure ? failure.ExitCode : 6;
        }
        stdout.WriteLine(JsonSerializer.Serialize(new {
            ok = exit == 0, operation = "service.request-lookup", code, request = original,
            service_retrieved = completion?.Retrieved == true,
            possible_submission = completion?.PossibleSubmission,
            known_preparation_confirmed = completion?.PreparationConfirmed,
            known_acceptance_confirmed = completion?.AcceptanceConfirmed,
            known_cancellation_confirmed = completion?.CancellationConfirmed,
            known_execution_abandoned = completion?.ExecutionAbandoned,
            known_abandonment_confirmed = completion?.AbandonmentConfirmed,
            known_publication_complete = completion?.PublicationComplete,
            exact_frozen_content = completion?.ExactFrozenContent,
            native_result_known = completion?.NativeResultKnown,
            native_result = completion?.NativeResultKnown == true ? (int?)completion.NativeResult : null,
            native_diagnostics = diagnostics, observation = completion?.Observation,
            next = completion?.Next.ToString() ?? "Lookup",
            native_local_effect = "none", native_completion = "not_established_by_command"
        }));
        if (exit != 0)
            stderr.WriteLine(code + ": Original request evidence remains preserved; do not rerun mutation SQL.");
        return exit;
    }

    internal static int Provision(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop)
    {
        bool possibleEffect = false;
        object receipt;
        string? failureCode = null;
        int exit;
        try
        {
            Errors.Require(args.Length == 4 && args[0] == "service" && args[1] == "client-provision" &&
                args[2] == "--database", "INVALID_ARGUMENT", 2,
                "Use service client-provision --database ABS.");
            stop.ThrowIfCancellationRequested();
            var target = MutationInstalledClient.Target(args[3]);
            var route = MutationInstalledClient.Resolve(target);
            var root = MutationInstalledClient.SpoolRoot(target);
            MutationClientSetup.Ensure(target, route, requireNew: true, beforeWrite: () => {
                stop.ThrowIfCancellationRequested();
                possibleEffect = true;
            });
            using var verified = MutationClientConnection.Open(target, root, route);
            receipt = new {
                ok = true, operation = "service.client-provision",
                target_digest = MutationCallBinding.TargetDigest(target),
                outcome = "provisioned_and_read_back", submission = "not_started"
            };
            exit = 0;
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
            OperationCanceledException or ArgumentException or InvalidOperationException or JsonException)
        {
            string code = e is LedgerException le ? le.Code :
                e is OperationCanceledException ? "INTERRUPTED" : "CLIENT_PROVISION_FAILED";
            receipt = new {
                ok = false, operation = "service.client-provision", code,
                outcome = possibleEffect ? "possible_effect" : "not_started",
                next = "inspect_original_state_no_overwrite"
            };
            failureCode = code;
            exit = e is LedgerException failure ? failure.ExitCode : 6;
        }
        // All acquired owners and the verification connection have closed before
        // the single receipt. An output failure itself must not trigger a second
        // receipt or cause the already attempted provisioning to be retried.
        stdout.WriteLine(JsonSerializer.Serialize(receipt));
        if (failureCode is not null)
            stderr.WriteLine(failureCode + ": Client recovery state was preserved; no service call or SQL was executed.");
        return exit;
    }
}
