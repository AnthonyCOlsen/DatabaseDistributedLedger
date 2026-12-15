using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private bounded configuration input, separate from event/transaction custody.
internal sealed record MutationConfigurationInput(string Name, long Value)
{
    internal const string ProjectionDelayName = "projection_delay_seconds";
    private static readonly string[] Names = ["max_raw_block_bytes", "max_decompressed_event_bytes",
        "max_inflight_import_bytes", "per_block_timeout_seconds", ProjectionDelayName];
    internal bool ChangesProjectionDelay => Name == ProjectionDelayName;
    internal byte[] Encode()
    {
        int index = Array.IndexOf(Names, Name);
        Errors.Require(index >= 0 && Value >= 0, "INVALID_ARGUMENT", 2, "Invalid configuration name/value.");
        if (ChangesProjectionDelay) LedgerInstance.ValidateProjectionDelay(Value);
        var bytes = new byte[17];
        "UDDLCF01"u8.CopyTo(bytes);
        bytes[8] = (byte)index;
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(9), Value);
        return bytes;
    }
    internal string Digest => Binary.Hex(SHA256.HashData(Encode()));
    internal static MutationConfigurationInput Decode(byte[] bytes)
    {
        Errors.Require(bytes.Length == 17 && bytes.AsSpan(0, 8).SequenceEqual("UDDLCF01"u8) &&
            bytes[8] < Names.Length, "INVALID_ARGUMENT", 2, "Invalid configuration payload.");
        var result = new MutationConfigurationInput(Names[bytes[8]],
            BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(9)));
        _ = result.Encode();
        return result;
    }
    internal ResourceLimits Apply(ResourceLimits prior)
    {
        _ = Encode();
        var next = Name switch {
            "max_raw_block_bytes" => prior with { MaxRawBlockBytes = Value },
            "max_decompressed_event_bytes" => prior with { MaxDecompressedEventBytes = Value },
            "max_inflight_import_bytes" => prior with { MaxInflightImportBytes = Value },
            "per_block_timeout_seconds" => prior with { PerBlockTimeoutSeconds = Value },
            _ => throw new LedgerException("INVALID_ARGUMENT", 2, "Unknown configuration limit.")
        };
        LedgerInstance.ValidateLimits(next);
        return next;
    }
}

internal sealed record MutationRoutedConfiguration(MutationDatabaseTarget Target, Guid Correlation,
    ResourceLimits Limits, long? ConfigFileVersion, long ProjectionDelaySeconds, string? ChangedName, bool? Durable);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedConfiguration Configuration(MutationAuthenticatedCall call, Guid correlation,
        MutationConfigurationInput? change)
    {
        Enter();
        bool changeAttempted=false;
        try
        {
            RequireCall(call, change is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure,
                correlation, configuration: change);
            _ = DatabaseBinding();
            if(change is not null)
            {
                EventDiagnostics.Emit("CONFIG_CHANGE_REQUESTED",new{setting=change.Name});
                EventDiagnostics.RequireHealthy();
            }
            var observedConfig = ledger.RefreshOwnedInstanceConfiguration();
            var prior = observedConfig.Limits;
            if (change is null)
                return new(databaseTarget, correlation, prior, observedConfig.Version, observedConfig.ProjectionDelaySeconds, null, null);
            if (change.ChangesProjectionDelay)
            {
                var changed=EventDiagnostics.Prepare("CONFIG_CHANGED");
                changeAttempted=true;
                reconstruction.RevalidateReaders();
                var updated = ledger.ConfigureOwnedProjectionDelay(change.Value);
                projectionAdvisory.Signal();
                changed?.Complete(new{setting=change.Name,
                    old_value=EventLogSchema.Number(observedConfig.ProjectionDelaySeconds),
                    new_value=EventLogSchema.Number(updated.ProjectionDelaySeconds)});
                EventDiagnostics.RequireHealthy();
                return new(databaseTarget, correlation, updated.Limits, updated.Version, updated.ProjectionDelaySeconds, change.Name, true);
            }
            var next = change.Apply(prior);
            bool lower = next.MaxRawBlockBytes < prior.MaxRawBlockBytes ||
                next.MaxDecompressedEventBytes < prior.MaxDecompressedEventBytes ||
                next.MaxInflightImportBytes < prior.MaxInflightImportBytes ||
                next.PerBlockTimeoutSeconds < prior.PerBlockTimeoutSeconds;
            if (lower)
            {
                // A resource reduction cannot consume an unfinished obligation.
                // This is conservative admission refusal, never cancellation.
                RequireHistoryFacts();
                var canceled = new Dictionary<Guid, MutationCancellationRead>();
                var requests = InventoryRequests(canceled);
                Errors.Require(canceled.Values.All(c => c.Confirmed), "CONFIGURATION_BUSY", 4,
                    "Unconfirmed cancellation evidence requires its existing recovery budget.");
                foreach (var id in requests.Keys)
                {
                    var observed = ObserveCore(journal.Read(id));
                    Errors.Require(HasTerminalConfigurationCustody(observed),
                        "CONFIGURATION_BUSY", 4, "Unfinished custody requires its existing recovery budget.");
                    // Confirmed abandonment is a terminal execution disposition,
                    // never an all-events-published result. ObserveCore verifies
                    // its original mapping and every preserved publication.
                }
                ledger.WithConfigurationLimits(next, () => {
                    ledger.RequireSettledMutationArtifacts();
                    var retained = ledger.EvaluateRetained();
                    history.Verify(retained);
                    history.VerifySharedCandidates(retained, next);
                    _ = InventoryRequests();
                    using var consents = new MutationConsentStore(serviceRoot, databaseTarget,
                        credential.Key, checkpoints, serviceFiles);
                    var inspection = consents.Inspect(next, CancellationToken.None);
                    Errors.Require(inspection.Read && inspection.Requests.All(c => c.Read &&
                        c.IntentCheckpointConfirmed && (c.ResultCheckpointConfirmed || c.ResetFenceConfirmed) &&
                        !c.UnfinishedNamespace), "CONFIGURATION_BUSY", 4,
                        "Unfinished consent custody requires its existing recovery budget.");
                });
            }
            // Existing qualified config replacement, never a ledger block, journal
            // acceptance, key rotation or .DLDB write. No automatic resend.
            var changedLimits=EventDiagnostics.Prepare("CONFIG_CHANGED");
            changeAttempted=true;
            ledger.ConfigureOwnedLimits(next, observedConfig.ProjectionDelaySeconds);
            projectionAdvisory.Signal();
            long PreviousValue()=>change.Name switch {
                "max_raw_block_bytes"=>prior.MaxRawBlockBytes,
                "max_decompressed_event_bytes"=>prior.MaxDecompressedEventBytes,
                "max_inflight_import_bytes"=>prior.MaxInflightImportBytes,
                "per_block_timeout_seconds"=>prior.PerBlockTimeoutSeconds,_=>0
            };
            changedLimits?.Complete(new{setting=change.Name,
                old_value=EventLogSchema.Number(PreviousValue()),new_value=EventLogSchema.Number(change.Value)});
            EventDiagnostics.RequireHealthy();
            return new(databaseTarget, correlation, ledger.Limits, 2, observedConfig.ProjectionDelaySeconds, change.Name, true);
        }
        catch(Exception error)
        {
            // A failed post-write observation must not invent a rejection of a
            // possibly durable change. Its original prepared outcome stays pending.
            if(change is not null && !changeAttempted)
                EventDiagnostics.Emit("CONFIG_CHANGE_REJECTED",new{setting=change.Name,error=EventDiagnostics.Error(error)});
            throw;
        }
        finally { entered = false; }
    }

    internal static bool HasTerminalConfigurationCustody(MutationRequestObservation observed)
        => observed.PublicationComplete ||
            (observed.AbandonmentConfirmed && observed.ExecutionFenceConfirmed) ||
            (observed.AcceptanceConfirmed && observed.Code == "OBSOLETE_NOT_PUBLISHED" &&
                observed.Events.Any(item => item.RetainedStatus == "obsolete_not_published") &&
                observed.Events.All(item => item.RecordedDurable || item.RetainedStatus == "obsolete_not_published"));
}

public sealed partial class LedgerInstance
{
    internal ResourceLimits RefreshOwnedConfiguration()
        => RefreshOwnedInstanceConfiguration().Limits;

    internal InstanceConfiguration RefreshOwnedInstanceConfiguration()
    {
        RequireLocalOwnership();
        try{EnsureConfig();}
        catch(Exception error){EventDiagnostics.Emit("CONFIG_LOAD_FAILED",new{error=EventDiagnostics.Error(error)});throw;}
        try
        {
            var configuration = DecodeInstanceConfiguration(ReadRecoveryConfiguration(Root, Manifest.InstanceId), Manifest.InstanceId);
            Limits = configuration.Limits;
            return configuration;
        }
        catch (LedgerException e) {
            ConfigError = e.Code;
            EventDiagnostics.Emit("CONFIG_LOAD_FAILED",new{error=EventDiagnostics.Error(e)});throw;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ConfigError = "CONFIG_UNAVAILABLE";
            EventDiagnostics.Emit("CONFIG_LOAD_FAILED",new{error=new EventLogSchema.Error("CONFIG_UNAVAILABLE")});throw;
        }
    }

    internal void WithConfigurationLimits(ResourceLimits proposed, Action observe)
    {
        RequireLocalOwnership();
        var prior = Limits;
        try { Limits = proposed; observe(); }
        finally { Limits = prior; }
    }

    internal object CapturedLimitFields() => new {
        max_raw_block_bytes = Limits.MaxRawBlockBytes,
        max_decompressed_event_bytes = Limits.MaxDecompressedEventBytes,
        max_inflight_import_bytes = Limits.MaxInflightImportBytes,
        per_block_timeout_seconds = Limits.PerBlockTimeoutSeconds
    };
}
