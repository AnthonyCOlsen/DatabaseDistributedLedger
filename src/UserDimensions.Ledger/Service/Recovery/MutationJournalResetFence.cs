using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

internal sealed record MutationResetFenceRead(Guid Reset, Guid Replacement, string MappingDigest, bool Confirmed);

// Request-specific execution retirement; NOT a final abandonment/publication
// disposition. This preserves F and all old journal/history evidence. It cannot
// disable the original identity, grant a replacement authority or clear a GUID.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class MutationJournal
{
    private const int ResetFenceSize = 216;
    private string ResetFenceSlot(Guid request)
    {
        _ = Slot(request); // owner/thread/disposal and nonzero identity checks
        return Path.Combine(Path.GetDirectoryName(root)!, "reset-requests", request.ToString("N"));
    }

    private sealed record ResetFencePacket(string Source, byte[] Bytes, MutationResetFenceRead Value);

    private ResetFencePacket? ReadResetFencePacket(Guid request)
    {
        var slot = ResetFenceSlot(request);
        var witness = checkpoints.ReadResetRequest(request);
        Paths.Safe(slot);
        var directory = Path.GetDirectoryName(slot)!;
        // This domain is optional, but its service-store parent is mandatory.
        // A missing parent must not erase a known or possible retirement.
        if (!Paths.ExistsOrRefuse(directory) ||
            !Paths.ExistsOrRefuse(slot))
        {
            Errors.Require(witness.Committed is null && witness.Pending is null,
                "REQUEST_RESET_FENCE_UNRESOLVED", 4,
                "Known execution retirement is missing locally; the original request cannot resume.");
            return null;
        }
        MutationPrivateStorage.ValidatePrivateRoot(slot);
        string? source = null;
        foreach (var path in Directory.EnumerateFileSystemEntries(slot))
        {
            Errors.Require(source is null, "REQUEST_RESET_FENCE_UNRESOLVED", 4,
                "Multiple execution retirement artifacts require reconciliation.");
            MutationPrivateStorage.ValidatePrivateFile(path);
            var name = Path.GetFileName(path);
            Errors.Require(name is "fence" or ".confirm-fence" || IsPublishTemporary(name),
                "REQUEST_RESET_FENCE_UNRESOLVED", 4, "Unexplained execution retirement artifact.");
            source = path;
        }
        Errors.Require(source is not null, "REQUEST_RESET_FENCE_UNRESOLVED", 4,
            "Empty execution retirement storage does not permit request resumption.");
        var bytes = Paths.ReadBounded(source!, ResetFenceSize);
        Errors.Require(bytes.Length == ResetFenceSize && bytes.AsSpan(0, 8).SequenceEqual("UDDLMRF1"u8) &&
            bytes.AsSpan(8, 32).SequenceEqual(SHA256.HashData(original.Encode())) &&
            new Guid(bytes.AsSpan(72, 16), true) == request &&
            CryptographicOperations.FixedTimeEquals(bytes.AsSpan(^32),
                HMACSHA256.HashData(key, bytes.AsSpan(..^32))),
            "REQUEST_RESET_FENCE_INVALID", 4, "Execution retirement has invalid original binding/authentication.");
        var packet = ReadPacket(Slot(request), request);
        RequireInitialCheckpoint(request, packet);
        var (intent, registration) = Decode(packet);
        Errors.Require(intent.Request == request && registration.Application == original.InstanceId &&
            registration.Principal == "UDDL-DATABASE-KEY-v1" &&
            bytes.AsSpan(40, 32).SequenceEqual(StrictJson.Hex(registration.ImageHash, 32)) &&
            bytes.AsSpan(152, 32).SequenceEqual(SHA256.HashData(packet)),
            "REQUEST_RESET_FENCE_INVALID", 4, "Execution retirement differs from its original frozen request.");
        var reset = new Guid(bytes.AsSpan(88, 16), true);
        var replacement = new Guid(bytes.AsSpan(104, 16), true);
        Errors.Require(reset != Guid.Empty && replacement != Guid.Empty && replacement != original.InstanceId,
            "REQUEST_RESET_FENCE_INVALID", 4, "Execution retirement has invalid reset/replacement identity.");
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        Errors.Require((witness.Committed is null && witness.Pending == expected) ||
            (witness.Committed == expected && witness.Pending is null),
            "REQUEST_RESET_FENCE_UNRESOLVED", 4, "Execution retirement lacks its exact independent checkpoint.");
        Errors.Require(checkpoints.ReadInitial(MutationCheckpointKind.ResetRequest, request) == expected,
            "REQUEST_RESET_FENCE_INVALID", 4, "Execution retirement no longer matches its initial witness.");
        bool confirmed = Path.GetFileName(source) == "fence" && witness.Pending is null;
        return new(source!, bytes, new(reset, replacement, Binary.Hex(bytes.AsSpan(120, 32)), confirmed));
    }

    internal IReadOnlySet<Guid> InspectResetFenceRequests(ResourceLimits limits, CancellationToken stop)
    {
        // Slot supplies the normal journal lifetime/owner check without I/O.
        _ = Slot(original.InstanceId);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var ids = new HashSet<Guid>();
        var directory = Path.Combine(Path.GetDirectoryName(root)!, "reset-requests");
        Paths.Safe(directory);
        if (Paths.ExistsOrRefuse(directory))
        {
            MutationPrivateStorage.ValidatePrivateRoot(directory);
            foreach (var path in Directory.EnumerateFileSystemEntries(directory))
            {
                CheckBudget();
                var name = Path.GetFileName(path);
                Errors.Require(ids.Count < MaxRequestSlots &&
                    (File.GetAttributes(path) & FileAttributes.Directory) != 0 &&
                    Guid.TryParseExact(name, "N", out var id) && id != Guid.Empty && name == id.ToString("N"),
                    "REQUEST_RESET_FENCE_UNRESOLVED", 4, "Unknown or excessive execution retirement allocation.");
                MutationPrivateStorage.ValidatePrivateRoot(path);
                ids.Add(Guid.ParseExact(name, "N"));
            }
        }
        foreach (var id in checkpoints.ResetRequestIdentities())
        {
            CheckBudget();
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequestSlots, "RESOURCE_LIMIT", 5,
                "Combined execution retirement/witness inventory exceeds its bound.");
            ids.Add(id);
        }
        foreach (var id in InspectResetAbandonmentRequests(limits, stop))
        {
            CheckBudget();
            Errors.Require(ids.Contains(id) || ids.Count < MaxRequestSlots, "RESOURCE_LIMIT", 5,
                "Combined execution-fence/abandonment inventory exceeds its bound.");
            ids.Add(id);
        }
        CheckBudget();
        return ids;

        void CheckBudget()
        {
            stop.ThrowIfCancellationRequested();
            Errors.Require(watch.Elapsed.TotalSeconds <= limits.PerBlockTimeoutSeconds,
                "RESOURCE_LIMIT", 5, "Execution retirement inventory exceeded its time bound.");
        }
    }

    internal MutationResetFenceRead? ReadResetFence(Guid request)
    {
        // A restored local fence cannot hide a missing or conflicting terminal
        // disposition. Its separate witness remains authoritative for this request.
        _ = ReadResetAbandonment(request);
        return ReadResetFencePacket(request)?.Value;
    }

    internal void RequireExecutionAllowed(Guid request)
    {
        var fence = ReadResetFence(request);
        if (fence is not null)
            throw new LedgerException(fence.Confirmed ? "REQUEST_RESET_FENCED" : "REQUEST_RESET_FENCE_UNCONFIRMED",
                4, "This original request is execution-retired by its reset workflow; lookup preserves its prior outcomes.");
    }

    // Called only by the quiesced explicit reset owner. This operation stops new
    // work; it does not claim the signed-artifact accounting required for terminal
    // abandonment, disposal or activation. No public command invokes it yet.
    [SupportedOSPlatform("windows")]
    internal MutationResetFenceRead FenceForReset(Guid request, MutationResetMapping mapping)
    {
        _ = Slot(request);
        var staged = mapping.RequireStagedBinding();
        Errors.Require(staged.OriginalDigest == Binary.Hex(SHA256.HashData(original.Encode())),
            "RESET_MAPPING_CONFLICT", 4, "Reset workflow belongs to another original identity.");
        var existing = ReadResetFencePacket(request);
        byte[] bytes;
        string? source;
        if (existing is not null)
        {
            Errors.Require(existing.Value.Reset == staged.Reset && existing.Value.Replacement == staged.Replacement &&
                existing.Value.MappingDigest == staged.PacketDigest,
                "RESET_MAPPING_CONFLICT", 4, "Request already belongs to another reset workflow.");
            bytes = existing.Bytes;
            source = existing.Source;
        }
        else
        {
            var observed = Read(request);
            Errors.Require(observed.PreparationConfirmed && observed.Ahead is null &&
                observed.ConfirmedPublicationCount < observed.Intent.Count,
                "REQUEST_RESET_ACCOUNTING_REQUIRED", 4,
                "Execution retirement requires original preparation and no unresolved publication tail; completed work keeps its outcome.");
            Errors.Require(observed.Registration.Application == original.InstanceId &&
                observed.Registration.Principal == "UDDL-DATABASE-KEY-v1" &&
                observed.Registration.ImageHash == staged.DestinationDigest,
                "RESET_MAPPING_CONFLICT", 4, "Reset destination differs from original request custody.");
            var packet = ReadPacket(Slot(request), request);
            var body = new byte[ResetFenceSize - 32];
            "UDDLMRF1"u8.CopyTo(body);
            SHA256.HashData(original.Encode()).CopyTo(body, 8);
            StrictJson.Hex(staged.DestinationDigest, 32).CopyTo(body, 40);
            request.TryWriteBytes(body.AsSpan(72, 16), true, out _);
            staged.Reset.TryWriteBytes(body.AsSpan(88, 16), true, out _);
            staged.Replacement.TryWriteBytes(body.AsSpan(104, 16), true, out _);
            StrictJson.Hex(staged.PacketDigest, 32).CopyTo(body, 120);
            SHA256.HashData(packet).CopyTo(body, 152);
            bytes = Authenticate(body);
            source = null;
        }
        confirmations.Remove(request); // no cached permit survives any attempted retirement
        var expected = new MutationCheckpointValue(0, Binary.Hex(SHA256.HashData(bytes)));
        checkpoints.StageResetRequest(request, expected);
        var slot = ResetFenceSlot(request);
        var final = Path.Combine(slot, "fence");
        if (source is null)
        {
            files.Directory(slot);
            files.Publish(final, bytes);
        }
        else if (Path.GetFileName(source) is "fence" or ".confirm-fence")
            files.ConfirmNamespace(final, bytes);
        else
        {
            files.Confirm(source, bytes);
            files.Move(source, final);
        }
        var observedFence = ReadResetFencePacket(request);
        Errors.Require(observedFence is not null && Path.GetFileName(observedFence.Source) == "fence" &&
            observedFence.Bytes.AsSpan().SequenceEqual(bytes), "REQUEST_RESET_FENCE_UNRESOLVED", 4,
            "Execution retirement readback differs; retain the original witness.");
        checkpoints.Commit(MutationCheckpointKind.ResetRequest, request, expected);
        var result = ReadResetFence(request);
        Errors.Require(result?.Confirmed == true, "REQUEST_RESET_FENCE_UNRESOLVED", 4,
            "Execution retirement is not independently confirmed.");
        return result!;
    }
}
