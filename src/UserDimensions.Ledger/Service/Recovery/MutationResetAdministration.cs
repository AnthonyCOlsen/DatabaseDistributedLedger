using System.Runtime.Versioning;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Explicit offline phases only. Normal service startup and authenticated client
// calls cannot enter here. Activation confirms only its exact replacement
// generation; no phase grants master authority, SQL readiness, publication,
// disposal of old evidence, or a permanent identity ban.
[SupportedOSPlatform("windows")]
internal static class MutationResetAdministration
{
    internal static int Run(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken stop)
    {
        Guid? resetId = null;
        string? targetDigest = null;
        bool phaseAttempted = false, ownerReleased = false;
        MutationRecoveryOwnership.ResetPreparation? phase = null;
        MutationResetActivation.Observation? activation = null;
        string? code = null;
        int exit = 0;
        string operation = args.Length > 1 && args[1] == "reset-activate" ? "service.reset-activate" :
            args.Length > 1 && args[1] == "reset-abandon" ? "service.reset-abandon" : "service.reset-prepare";
        try
        {
            bool abandon = operation == "service.reset-abandon";
            bool activate = operation == "service.reset-activate";
            Errors.Require(args.Length == (abandon || activate ? 12 : 10) &&
                args[0] == "service" && args[1] == (activate ? "reset-activate" : abandon ? "reset-abandon" : "reset-prepare") &&
                args[2] == "--registry" && args[4] == "--database" &&
                args[6] == "--target" && args[8] == "--reset",
                "INVALID_ARGUMENT", 2,
                "Use service reset-prepare|reset-abandon|reset-activate --registry ABS --database ABS --target ORIGINAL_DIGEST --reset ORIGINAL_RESET_GUID; abandonment/activation also requires --confirm-abandon/--confirm-activate ORIGINAL_RESET_GUID.");
            Errors.Require(Guid.TryParseExact(args[9], "D", out var reset) && reset != Guid.Empty,
                "INVALID_ARGUMENT", 2, "An explicit nonempty reset-operation GUID is required.");
            resetId = reset;
            targetDigest = Binary.Hex(StrictJson.Hex(args[7], 32));
            if (abandon || activate)
                Errors.Require(args[10] == (activate ? "--confirm-activate" : "--confirm-abandon") &&
                    Guid.TryParseExact(args[11], "D", out var confirmation) && confirmation == reset,
                    "INVALID_ARGUMENT", 2, "Explicit phase confirmation must name this same reset operation.");
            stop.ThrowIfCancellationRequested();
            using (var owner = MutationRecoveryOwnership.Open(args[3], args[5], stop, targetDigest))
            {
                Errors.Require(MutationCallBinding.TargetDigest(owner.Target) == targetDigest,
                    "RESET_TARGET_MISMATCH", 4,
                    "The selected registration differs from the operator's exact original target.");
                if (abandon)
                {
                    // Never combine an absent workflow's first key staging with
                    // abandonment. Inspect/reconcile the original preparation
                    // first, including a lost preparation reply.
                    var mapped = owner.OpenResetMapping().Read();
                    Errors.Require(mapped.State == "REPLACEMENT_STAGED" && mapped.Reset == reset,
                        "RESET_PREPARATION_REQUIRED", 4,
                        "Abandonment requires the same independently confirmed staged replacement.");
                }
                stop.ThrowIfCancellationRequested();
                phaseAttempted = true; // Conservative even if the phase fails before its first write.
                if (activate) activation = owner.ActivateReset(reset, stop);
                else phase = abandon ? owner.AbandonResetRequests(reset, stop) : owner.PrepareReset(reset, stop);
            }
            ownerReleased = true;
        }
        catch (Exception e)
        {
            code = e is LedgerException failure ? failure.Code :
                e is OperationCanceledException ? "INTERRUPTED" :
                e is IOException or UnauthorizedAccessException ? "IO_ERROR" : "RESET_PHASE_UNRESOLVED";
            exit = e is LedgerException ledger ? ledger.ExitCode : 6;
        }

        // Disposal is part of the result. Even a completed phase followed by a
        // failed release reports failure and preserves its original correlation.
        // Output failure is handled by the shared finite-command receipt guard.
        stdout.WriteLine(JsonSerializer.Serialize(new {
            ok = code is null && ownerReleased, operation, code,
            reset_id = resetId, target_digest = targetDigest,
            phase_observation = phase, activation_observation = activation,
            phase_effects = phaseAttempted ? (code is null && ownerReleased ? "confirmed_phase_only" : "possible_reconcile_original")
                : "not_attempted_by_this_call",
            ownership_released = ownerReleased,
            next_action = code is null ? "inspect_original_workflow" :
                phaseAttempted ? "inspect_original_workflow_before_same_reset_retry" : "resolve_precondition",
            replacement_activation = activation?.State ?? (operation == "service.reset-activate" && phaseAttempted
                ? "unresolved_reconcile_original" : "not_performed"),
            reset_completion = "phase_only_projection_and_peer_recovery_not_performed",
            publication_success = "not_implied",
            signed_history_and_request_evidence = "preserved",
            consent_external_use = "not_revoked_or_established",
            ordinary_mutation_authorization = "not_granted"
        }));
        if (code is not null)
            stderr.WriteLine(code + ": Preserve the same target/reset identity and inspect retained evidence; do not substitute a new reset operation.");
        return exit;
    }
}
