using System.Buffers.Binary;
using System.Text.Json;

namespace UserDimensions.Ledger;

// Private local transport v1; independent of signed Protocol 1.03. The maximum
// includes base64 frozen bodies and two bounded UTF-8 target paths. Every frame
// is length-delimited before JSON allocation, and duplicate/unknown fields fail.
internal static class MutationPipeProtocol
{
    internal const int MaxFrameBytes = 2 * 1024 * 1024;
    internal sealed record Call(bool Challenge, MutationDatabaseTarget Target, MutationCallOperation Operation,
        Guid Request, int Position, FrozenIntent? Intent, MutationDatabaseProof? Proof, MutationConsentInput? Consent = null, MutationHistoryInput? HistoryInput = null, MutationConfigurationInput? Configuration = null);

    internal static Call Decode(byte[] bytes)
    {
        using var doc = StrictJson.Parse(bytes, MaxFrameBytes);
        var r = doc.RootElement;
        StrictJson.Fields(r, "version", "kind", "target", "operation", "request_id", "position",
            "manifest", "payload", "challenge_id", "signature");
        Errors.Require(StrictJson.Integer(r, "version") == 1, "UNSUPPORTED_VERSION", 2, "Unsupported local transport version.");
        var kind = StrictJson.Text(r, "kind");
        Errors.Require(kind is "challenge" or "invoke", "INVALID_ARGUMENT", 2, "Unsupported local call kind.");
        var t = r.GetProperty("target");
        StrictJson.Fields(t, "database_path", "instance_root", "instance_id", "signer", "ledger_id", "genesis_hash");
        var target = new MutationDatabaseTarget(StrictJson.Text(t, "database_path"), StrictJson.Text(t, "instance_root"),
            StrictJson.Uuid(StrictJson.Text(t, "instance_id")), StrictJson.Text(t, "signer"),
            StrictJson.Text(t, "ledger_id"), StrictJson.Text(t, "genesis_hash"));
        long op = StrictJson.Integer(r, "operation");
        int pos = ReadPosition(r, "position");
        Errors.Require(op is >= 1 and <= 21 && pos is >= -1 and < FrozenIntent.MaxEvents,
            "INVALID_ARGUMENT", 2, "Invalid operation or event position.");
        var operation = (MutationCallOperation)op;
        var request = StrictJson.Uuid(StrictJson.Text(r, "request_id"));
        var manifestText = StrictJson.Text(r, "manifest");
        var payloadText = StrictJson.Text(r, "payload");
        FrozenIntent? intent = null;
        MutationConsentInput? consent = null;
        MutationHistoryInput? historyInput = null;
        MutationConfigurationInput? configuration = null;
        if (operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.HistoricalPublication or MutationCallOperation.Cancel ||
            ((operation is MutationCallOperation.Resume or MutationCallOperation.Lookup) && (manifestText.Length != 0 || payloadText.Length != 0)))
        {
            Errors.Require(manifestText.Length <= 10000 && payloadText.Length <= 4 * ((FrozenIntent.MaxTotal + 2) / 3),
                "RESOURCE_LIMIT", 5, "Frozen transport payload exceeds its bound.");
            intent = FrozenIntent.Restore(Convert.FromBase64String(manifestText), Convert.FromBase64String(payloadText),
                new(target.InstanceId, target.Signer, new(target.LedgerId, target.GenesisHash)));
        }
        else if (operation == MutationCallOperation.Configure)
        {
            Errors.Require(manifestText.Length == 0 && payloadText.Length == 24,
                "INVALID_ARGUMENT", 2, "Configuration payload must be bounded and exact.");
            var raw = Convert.FromBase64String(payloadText);
            Errors.Require(Convert.ToBase64String(raw) == payloadText, "INVALID_ARGUMENT", 2, "Noncanonical configuration encoding.");
            configuration = MutationConfigurationInput.Decode(raw);
        }
        else if (operation is MutationCallOperation.ImportHistory or MutationCallOperation.ClassifyHistory or MutationCallOperation.ReadHistory)
        {
            Errors.Require(manifestText.Length == 0 && payloadText.Length <= 4 * ((MutationHistoryInput.MaxBytes + 2) / 3),
                "RESOURCE_LIMIT", 5, "History payload exceeds the bounded local frame.");
            var raw = Convert.FromBase64String(payloadText);
            Errors.Require(Convert.ToBase64String(raw) == payloadText, "INVALID_ARGUMENT", 2, "Noncanonical history encoding.");
            historyInput = MutationHistoryInput.Decode(operation, raw);
        }
        else if (operation is MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent)
        {
            Errors.Require(manifestText.Length == 0 && payloadText.Length == 88,
                "INVALID_ARGUMENT", 2, "Consent input must contain only the two exact public-key roles.");
            consent = MutationConsentInput.Decode(target, Convert.FromBase64String(payloadText));
        }
        else Errors.Require(manifestText.Length == 0 && payloadText.Length == 0, "INVALID_ARGUMENT", 2, "Unexpected payload.");
        _ = MutationCallBinding.Create(target, operation, request, intent, (int)pos, consent, historyInput, configuration);
        MutationDatabaseProof? proof = null;
        string challenge = StrictJson.Text(r, "challenge_id"), signature = StrictJson.Text(r, "signature");
        if (kind == "challenge")
            Errors.Require(challenge.Length == 0 && signature.Length == 0, "INVALID_ARGUMENT", 2, "Unexpected challenge proof.");
        else
        {
            _ = StrictJson.Hex(signature, 64);
            proof = new(StrictJson.Uuid(challenge), signature);
        }
        return new(kind == "challenge", target, operation, request, (int)pos, intent, proof, consent, historyInput, configuration);
    }

    // The private transport uses -1 for a call that does not select an event.
    // Keep Step 1's unsigned JSON integer parser unchanged; accept only this
    // sentinel or an ordinary bounded event position, never arbitrary negatives.
    internal static int ReadPosition(JsonElement value, string property)
    {
        var position = value.GetProperty(property);
        if (position.ValueKind == JsonValueKind.Number && position.GetRawText() == "-1") return -1;
        long index = StrictJson.Integer(value, property);
        Errors.Require(index < FrozenIntent.MaxEvents, "INVALID_ARGUMENT", 2, "Event position exceeds its bound.");
        return (int)index;
    }

    internal static byte[] EncodeCall(MutationCallBinding call, FrozenIntent? intent, MutationDatabaseProof? proof, MutationConsentInput? consent = null, MutationHistoryInput? historyInput = null, MutationConfigurationInput? configuration = null)
        => JsonSerializer.SerializeToUtf8Bytes(new {
            version = 1, kind = proof is null ? "challenge" : "invoke",
            target = new {
                database_path = call.Target.DatabasePath, instance_root = call.Target.InstanceRoot,
                instance_id = call.Target.InstanceId, signer = call.Target.Signer,
                ledger_id = call.Target.LedgerId, genesis_hash = call.Target.GenesisHash
            },
            operation = (int)call.Operation, request_id = call.Request, position = call.Position,
            manifest = intent is null ? "" : Convert.ToBase64String(intent.ManifestCopy()),
            payload = configuration is not null ? Convert.ToBase64String(configuration.Encode()) :
                historyInput is not null ? Convert.ToBase64String(historyInput.Copy()) :
                consent is not null ? Convert.ToBase64String(consent.Encode(call.Target)) : intent is null ? "" : Convert.ToBase64String(intent.PayloadCopy()),
            challenge_id = proof?.ChallengeId.ToString("D") ?? "", signature = proof?.Signature ?? ""
        });

    internal static string DiagnosticNext(MutationCallOperation? operation) => operation switch {
        MutationCallOperation.RecoverGenesis => "RECONCILE_ORIGINAL_GENESIS",
        MutationCallOperation.ReadHistory => "RECHECK_HISTORICAL_SELECTION",
        MutationCallOperation.ReadConfiguration => "RECHECK_CONFIGURATION",
        MutationCallOperation.Configure => "RECONCILE_CONFIGURATION",
        MutationCallOperation.ImportHistory => "RECONCILE_SAME_SIGNED_BLOCK",
        MutationCallOperation.ClassifyHistory => "RECHECK_HISTORY_CLASSIFICATION",
        MutationCallOperation.Status => "RECHECK_ADVISORY_STATUS",
        MutationCallOperation.ReadBarrier => "RECHECK_READ_BARRIER",
        MutationCallOperation.HistoricalPublication => "RECONCILE_ORIGINAL_PUBLICATION",
        MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent => "RECOVER_SAME_CONSENT",
        _ => "LOOKUP_SAME_REQUEST"
    };

    internal static object? ReplyBinding(Call? call)
    {
        if (call is null) return null;
        var binding = MutationCallBinding.Create(call.Target, call.Operation, call.Request, call.Intent, call.Position, call.Consent, call.HistoryInput, call.Configuration);
        return new {
            target_digest = MutationCallBinding.TargetDigest(binding.Target), content_hash = binding.ContentHash,
            position = binding.Position, kind = call.Challenge ? "challenge" : "invoke"
        };
    }

    internal static async Task<byte[]> Read(Stream stream, CancellationToken cancellation)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellation).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        Errors.Require(length is > 0 and <= MaxFrameBytes, "RESOURCE_LIMIT", 5, "Local frame exceeds its bound.");
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, cancellation).ConfigureAwait(false);
        return body;
    }

    internal static async Task Write(Stream stream, byte[] body, CancellationToken cancellation)
    {
        Errors.Require(body.Length is > 0 and <= MaxFrameBytes, "RESOURCE_LIMIT", 5, "Local reply exceeds its bound.");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header, cancellation).ConfigureAwait(false);
        await stream.WriteAsync(body, cancellation).ConfigureAwait(false);
        await stream.FlushAsync(cancellation).ConfigureAwait(false);
        // Pipe delivery is never file durability or a publication receipt.
    }
    internal static MutationDatabaseChallenge ReadChallenge(JsonElement data, MutationCallBinding intended)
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

    internal static MutationPipeReply DecodeReply(byte[] bytes, MutationCallBinding expected, bool challenge)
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

}
