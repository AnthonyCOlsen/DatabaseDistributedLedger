using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

// Compatibility adapter for the existing public library/CLI publication calls.
// Never holds LedgerInstance's root/signing lease while waiting for the service.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationLegacyRouting
{
    internal static MutationDatabaseTarget? Resolve(string root)
        => ResolveRoute(root)?.Target;

    private static (MutationDatabaseTarget Target, MutationClientRoute Route)? ResolveRoute(string root)
    {
        root = Paths.Absolute(root);
        var manifest = InstanceManifest.Decode(Paths.ReadBounded(
            Path.Combine(root, "instance.identity.json"), 4096, "IDENTITY_MISMATCH"));
        if (manifest.Binding is null) return null; // Unbound Step 1 bootstrap.
        var target = MutationInstalledClient.Target(root + ".DLDB");
        var route = MutationInstalledClient.ResolveIfInstalled(target);
        if (route is null)
        {
            // Intact standalone compatibility only. Residual enrollment evidence
            // may not become permission to sign after service uninstall/loss.
            int count = 0;
            foreach (var entry in Directory.EnumerateFileSystemEntries(root))
            {
                Errors.Require(++count <= 4096, "RESOURCE_LIMIT", 5, "Standalone routing inventory exceeds its bound.");
                Paths.Safe(entry);
                Errors.Require(!Path.GetFileName(entry).StartsWith("mutation-service", StringComparison.OrdinalIgnoreCase),
                    "SERVICE_CONFIGURATION_UNAVAILABLE", 4,
                    "Retained service binding requires service recovery, not standalone publication.");
            }
            return null;
        }
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = route.Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.Locate(Guid.NewGuid(), CancellationToken.None).GetAwaiter().GetResult();
        Errors.Require(reply.Retrieved && reply.Location is not null, reply.Code, 4,
            "Authoritative service routing is unavailable; no direct signing is permitted.");
        Errors.Require(route.Disposable is null || reply.Location!.Registered,
            "SERVICE_ROUTING_REQUIRED", 4, "Disposable service has no matching registered destination.");
        return reply.Location!.Registered ? (target, route) : null;
    }

    internal static SignedBlock RecoverGenesis(MutationDatabaseTarget target)
    {
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.RecoverGenesis(CancellationToken.None).GetAwaiter().GetResult();
        if (!reply.Retrieved)
            throw new LedgerException(reply.Code, reply.PossibleSubmission ? 6 : 4,
                "Reconcile the same original genesis and destination; no replacement or automatic resend was made.",
                new { correlation = reply.Request, database_path = target.DatabasePath,
                    ledger_id = target.LedgerId, genesis_hash = target.GenesisHash,
                    possible_effect = reply.PossibleSubmission, next = "RECONCILE_ORIGINAL_GENESIS" });
        return reply.RecoveredGenesis ?? throw new LedgerException("SERVICE_RESPONSE_INVALID", 4,
            "Service omitted its exact recovered original genesis.");
    }

    internal static List<SignedBlock> ReadHistory(MutationDatabaseTarget target, MutationHistorySelection selection)
    {
        var input = MutationHistoryInput.Export(selection);
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.ReadHistory(input, CancellationToken.None).GetAwaiter().GetResult();
        if (!reply.Retrieved)
        {
            if (reply.Code == "HISTORY_ARCHIVED")
                throw new LedgerException("BLOCK_NOT_FOUND", 4, "Archived blocks are not exportable.",
                    new { reason = "ARCHIVED_NOT_EXPORTABLE" });
            throw new LedgerException(reply.Code, reply.Code == "RESOURCE_LIMIT" ? 5 : 4,
                "The service could not return the complete original historical selection.",
                new { correlation = reply.Request, database_path = target.DatabasePath, next = "RECHECK_HISTORICAL_SELECTION" });
        }
        return reply.History?.ToList() ??
            throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Historical selection is unavailable.");
    }

    internal static MutationRoutedConfiguration Configuration(MutationDatabaseTarget target, MutationConfigurationInput? change)
    {
        if (change is not null) _ = change.Encode();
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.Configuration(change, CancellationToken.None).GetAwaiter().GetResult();
        if (!reply.Retrieved)
            throw new LedgerException(reply.Code, reply.Code is "RESOURCE_LIMIT" or "PROCESSING_TIMEOUT" ? 5 :
                reply.Code is "IO_ERROR" or "DURABILITY_UNCERTAIN" || reply.PossibleSubmission ? 6 : 4,
                "Read the current configuration before deciding whether to issue another explicit update; no automatic retry was made.",
                new { schema_version = 2, correlation_id = reply.Request, target = ManagementTarget(target),
                    possible_effect = change is not null && reply.PossibleSubmission ? (bool?)null : false,
                    next_action = change is null ? "REPAIR_PREREQUISITE" : "RECONCILE_CONFIG" });
        return reply.Configuration ??
            throw new LedgerException("SERVICE_RESPONSE_INVALID", change is null ? 4 : 6, "Configuration receipt is unavailable.");
    }

    internal static MutationRoutedReplay Replay(MutationDatabaseTarget target, Guid replayId)
    {
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.Replay(replayId, CancellationToken.None).GetAwaiter().GetResult();
        if (!reply.Retrieved)
            throw new LedgerException(reply.Code, reply.Code is "RESOURCE_LIMIT" or "PROCESSING_TIMEOUT" ? 5 :
                reply.Code is "REPLAY_BUSY" or "REPLAY_ID_CONFLICT" ? 4 :
                reply.Code is "IO_ERROR" or "DURABILITY_UNCERTAIN" || reply.PossibleSubmission ? 6 : 4,
                "Replay evidence is unavailable. Reconcile on the same registered target and replay ID.",
                new { schema_version = 2, replay_id = replayId, correlation_id = reply.Request,
                    target = ManagementTarget(target), active_replay_id = reply.ActiveReplayId,
                    possible_effect = reply.Code is "REPLAY_BUSY" or "REPLAY_ID_CONFLICT" || !reply.PossibleSubmission ? false : (bool?)null,
                    next_action = "QUERY_SAME_REPLAY" });
        return reply.Replay ?? throw new LedgerException("SERVICE_RESPONSE_INVALID", 6,
            "Exact replay receipt is unavailable.");
    }

    private static object ManagementTarget(MutationDatabaseTarget target) => new {
        database_path = target.DatabasePath, instance_root = target.InstanceRoot,
        instance_guid = target.InstanceId, public_key_hex = target.Signer,
        ledger_id_hex = target.LedgerId, genesis_sha512 = target.GenesisHash
    };

    internal static BlockDisposition Import(MutationDatabaseTarget target, byte[] raw, out bool duplicate)
    {
        var incoming = MutationHistoryInput.Import(raw);
        try
        {
            using var key = MutationClientConnection.ReadOriginal(target);
            using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
            var reply = client.ImportHistory(incoming, CancellationToken.None).GetAwaiter().GetResult();
            Require(reply);
            var imported = reply.Imported ?? throw new LedgerException("SERVICE_RESPONSE_INVALID", 6, "Import receipt is unavailable.");
            duplicate = imported.Duplicate;
            var state = imported.Block;
            return new(BlockCodec.Parse(incoming.Copy()), state.Status, state.Authorization, state.Reason);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            var le = e as LedgerException;
            throw new LedgerException(le?.Code ?? "IMPORT_OUTCOME_UNCERTAIN", le?.ExitCode ?? 6,
                "Reconcile the exact signed block at the original destination; no replacement signature was requested.",
                new { block_guid = incoming.BlockId, sha512 = incoming.Hash, database_path = target.DatabasePath,
                    next = "RECONCILE_SAME_SIGNED_BLOCK" });
        }
    }

    internal static IReadOnlyList<MutationBlockStatus> Classify(MutationDatabaseTarget target, MutationHistoryInput selection)
    {
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.ClassifyHistory(selection, CancellationToken.None).GetAwaiter().GetResult();
        Require(reply);
        return reply.Classifications?.Blocks ??
            throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Classification result is unavailable.");
    }

    internal static MutationRoutedStatus Status(MutationDatabaseTarget target, Guid? replayId = null)
    {
        // Existing registration only: status must not enroll a new location.
        using var key = MutationClientConnection.ReadOriginal(target);
        using var client = MutationInstalledClient.Resolve(target).Connect(target, new MutationDatabaseProofSigner(key, target));
        var reply = client.Status(Guid.NewGuid(), CancellationToken.None, replayId).GetAwaiter().GetResult();
        Require(reply);
        return reply.Status ?? throw new LedgerException("SERVICE_RESPONSE_INVALID", 4, "Advisory status is unavailable.");
    }

    internal static BlockDisposition Publish(MutationDatabaseTarget target, byte[] bytes, Guid? suppliedBlock, bool compress)
    {
        // The private frozen manifest binds this representation choice before P.
        // Retry/recovery cannot change it or rewrite an existing signed original.
        var block = suppliedBlock ?? Guid.NewGuid();
        Errors.Require(block != Guid.Empty, "INVALID_ARGUMENT", 2, "A nonempty block GUID is required.");
        var body = bytes.ToArray();
        _ = MutationPublicationValidation.Validate(new(target.InstanceId, target.Signer,
            new(target.LedgerId, target.GenesisHash)), block, body, allowAuthority: true);
        // Stable one-event request correlation derives from the caller's block
        // GUID. Return it on every failure so an absent reply cannot mint another.
        try
        {
            var current = ResolveRoute(target.InstanceRoot);
            Errors.Require(current is { } resolved && MutationCallBinding.SameTarget(resolved.Target, target),
                "SERVICE_ROUTING_REQUIRED", 4, "The original registered destination is unavailable.");
            using var client = MutationInstalledClient.Open(target, current!.Value.Route);
            Require(client.Identity(Guid.NewGuid(), CancellationToken.None).GetAwaiter().GetResult());
            MutationClientSpool.Lease original;
            if (client.DiscoverLocal().Contains(block))
            {
                try { original = client.Recover(block); }
                catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
                {
                    // Missing local F does not permit restaging or new Prepare.
                    // Compare exact caller bytes against retained service custody
                    // before any same-request continuation or success response.
                    var retained = client.ReconcilePublication(block, body, compress, CancellationToken.None).GetAwaiter().GetResult();
                    Require(retained);
                    if (retained.HistoricalOriginal is { } historical)
                        return new(historical, "retained", "authorized", "service_confirmed_historical_publication");
                    Errors.Require(retained.Observation?.PublicationComplete == true && retained.PublishedEvent is not null,
                        retained.Observation?.Code ?? "PUBLICATION_UNPROVEN", 6,
                        "The original service request has no complete exact publication evidence.");
                    var recovered = BlockCodec.Parse(retained.PublishedEvent!.Bytes, new ResourceLimits());
                    return new(recovered, "retained", "authorized", "service_confirmed_publication");
                }
            }
            else original = client.Capture(block, block, [new IntentEvent(block, body, compress)]);
            using var frozen = original;
            Errors.Require(frozen.Intent.Count == 1 && frozen.Intent.EventAt(0).BlockId == block && frozen.Intent.EventAt(0).Compress == compress &&
                frozen.Intent.EventAt(0).Body.AsSpan().SequenceEqual(body), "REQUEST_CONFLICT", 4,
                "The original publication request owns different exact event bytes.");
            var historicalReply = client.HistoricalPublication(frozen, CancellationToken.None).GetAwaiter().GetResult();
            Require(historicalReply);
            if (historicalReply.HistoricalOriginal is { } historicalOriginal)
                return new(historicalOriginal, "retained", "authorized", "service_confirmed_historical_publication");
            var observed = frozen.CanMakeFirstSubmission
                ? client.PreparePublication(frozen, CancellationToken.None).GetAwaiter().GetResult()
                : client.Lookup(frozen, CancellationToken.None).GetAwaiter().GetResult();
            Require(observed);
            if (observed.Observation is { PublicationComplete: false,
                ExecutionFenced: false, CancellationObserved: false })
            {
                // One eligible same-request advance, never a replay or a new key.
                // Known retirement/cancellation remains observable without Resume.
                observed = client.ResumePublication(frozen, CancellationToken.None).GetAwaiter().GetResult();
                Require(observed);
            }
            Errors.Require(observed.Observation?.PublicationComplete == true,
                observed.Observation?.Code ?? "PUBLICATION_UNPROVEN", 6,
                "The original request remains retained; publication is not confirmed.");
            var read = client.ReadEvent(frozen, 0, CancellationToken.None).GetAwaiter().GetResult();
            Require(read);
            Errors.Require(read.PublishedEvent is not null, "PUBLICATION_UNPROVEN", 6,
                "Exact durable original bytes are unavailable.");
            var signed = BlockCodec.Parse(read.PublishedEvent!.Bytes, new ResourceLimits());
            return new(signed, "retained", "authorized", "service_confirmed_publication");
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            throw new LedgerException(e is LedgerException le ? le.Code : "PUBLICATION_UNCERTAIN",
                e is LedgerException failure ? failure.ExitCode : 6,
                "Reconcile this original publication through the Ledger Service; do not create a replacement GUID.",
                new { request_id = block, block_guid = block, database_path = target.DatabasePath,
                    next = "RECONCILE_ORIGINAL_PUBLICATION" });
        }
    }

    internal static (Guid Request, RevocationConsent Consent) Countersign(MutationDatabaseTarget target,
        byte[] outer, byte[] revoked, Guid? recoveryRequest)
    {
        var request = recoveryRequest ?? Guid.NewGuid();
        Errors.Require(request != Guid.Empty, "INVALID_ARGUMENT", 2, "Original consent request is required.");
        var input = new MutationConsentInput(Binary.Hex(outer), Binary.Hex(revoked));
        _ = input.Encode(target);
        try
        {
            var current = ResolveRoute(target.InstanceRoot);
            Errors.Require(current is { } resolved && MutationCallBinding.SameTarget(resolved.Target, target),
                "SERVICE_ROUTING_REQUIRED", 4, "The original registered destination is unavailable.");
            using var client = MutationInstalledClient.Open(target, current!.Value.Route);
            Require(client.Identity(Guid.NewGuid(), CancellationToken.None).GetAwaiter().GetResult());
            var reply = client.CountersignConsent(request, input, recoveryRequest.HasValue,
                CancellationToken.None).GetAwaiter().GetResult();
            Require(reply);
            Errors.Require(reply.Consent is not null, "CONSENT_RECOVERY_REQUIRED", 6,
                "The original signed consent has no confirmed correlated result.");
            return (request, reply.Consent!);
        }
        catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException)
        {
            throw new LedgerException(e is LedgerException le ? le.Code : "CONSENT_UNCERTAIN",
                e is LedgerException failure ? failure.ExitCode : 6,
                "Recover this original consent request through the Ledger Service; do not replace it.",
                new { request_id = request, database_path = target.DatabasePath, next = "RECOVER_SAME_CONSENT" });
        }
    }

    private static void Require(MutationPipeReply reply)
        => Errors.Require(reply.Retrieved, reply.Code, reply.PossibleSubmission ? 6 : 4,
            "The Ledger Service did not return a correlated result.");
}
