using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Private bounded configuration input, separate from event/transaction custody.
internal sealed record MutationConfigurationInput(string Name, long Value)
{
    private static readonly string[] Names = ["max_raw_block_bytes", "max_decompressed_event_bytes",
        "max_inflight_import_bytes", "per_block_timeout_seconds"];
    internal byte[] Encode()
    {
        int index = Array.IndexOf(Names, Name);
        Errors.Require(index >= 0 && Value >= 0, "INVALID_ARGUMENT", 2, "Invalid configuration name/value.");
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

internal sealed record MutationRoutedConfiguration(MutationDatabaseTarget Target, Guid Correlation, ResourceLimits Limits);

[SupportedOSPlatform("windows")]
internal sealed partial class MutationService
{
    internal MutationRoutedConfiguration Configuration(MutationAuthenticatedCall call, Guid correlation,
        MutationConfigurationInput? change)
    {
        Enter();
        try
        {
            RequireCall(call, change is null ? MutationCallOperation.ReadConfiguration : MutationCallOperation.Configure,
                correlation, configuration: change);
            _ = DatabaseBinding();
            var prior = ledger.RefreshOwnedConfiguration();
            if (change is null) return new(databaseTarget, correlation, prior);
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
                    Errors.Require(observed.PublicationComplete ||
                        (observed.AbandonmentConfirmed && observed.ExecutionFenceConfirmed),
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
            ledger.Configure(change.Name, change.Value);
            return new(databaseTarget, correlation, ledger.Limits);
        }
        finally { entered = false; }
    }
}

public sealed partial class LedgerInstance
{
    internal ResourceLimits RefreshOwnedConfiguration()
    {
        RequireLocalOwnership();
        EnsureConfig();
        try { Limits = LoadConfig(); return Limits; }
        catch (LedgerException e) { ConfigError = e.Code; throw; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { ConfigError = "CONFIG_UNAVAILABLE"; throw; }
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
