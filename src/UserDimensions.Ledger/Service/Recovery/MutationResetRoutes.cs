using System.Runtime.Versioning;

namespace UserDimensions.Ledger;

internal static class MutationGenerationLimits { internal const int MaxGenerations = 8; }

// Resolves retained private reset generations; never replaces catalog rows.
// Selection follows the currently validated identity files, not "newest wins".
// A returned old generation keeps its own request/credential/history bindings.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class MutationResetRoutes
{
    internal const int MaxGenerations = MutationGenerationLimits.MaxGenerations;

    internal static IReadOnlyList<MutationDatabaseRegistration> Capture(MutationDatabaseRegistration anchor,
        bool offlinePendingTail = false)
    {
        var result = new List<MutationDatabaseRegistration>();
        var seen = new HashSet<Guid>();
        var current = anchor with { RecoveryAnchor = null, RecoveryGenerations = null };
        while (true)
        {
            Errors.Require(result.Count < MaxGenerations && seen.Add(current.Target.InstanceId),
                "RESET_ROUTE_UNRESOLVED", 4, "Reset generation chain is cyclic or exceeds its bound.");
            result.Add(current);
            if (!MutationServiceStorage.ExistsOrRefuse(current.ServiceRoot) ||
                !MutationServiceStorage.ExistsOrRefuse(current.CheckpointRoot))
            {
                Errors.Require(result.Count == 1 && current.AllowFirstSetup,
                    "RESET_ROUTE_UNRESOLVED", 4, "A retained generation is missing its original recovery storage.");
                break;
            }
            var intentRoot = Path.Combine(current.ServiceRoot, "reset-activation-v1");
            var witnessRoot = Path.Combine(current.CheckpointRoot, "reset-activations");
            bool hasIntent = MutationServiceStorage.ExistsOrRefuse(intentRoot);
            bool hasWitness = MutationServiceStorage.ExistsOrRefuse(witnessRoot);
            if (!hasIntent && !hasWitness)
            {
                Errors.Require(!MutationServiceStorage.ExistsOrRefuse(MutationResetActivation.ReplacementServiceRoot(current)) &&
                    !MutationServiceStorage.ExistsOrRefuse(MutationResetActivation.ReplacementCheckpointRoot(current)),
                    "RESET_ROUTE_UNRESOLVED", 4, "Replacement runtime storage lost its activation provenance.");
                break;
            }
            var original = new InstanceManifest(current.Target.InstanceId, current.Target.Signer,
                new(current.Target.LedgerId, current.Target.GenesisHash));
            MutationServiceStorage.ValidateRecoveryBinding(original, current);
            using var credential = MutationCredential.Open(current.ServiceRoot, original);
            var files = new DurableFiles();
            using var checkpoints = new MutationCheckpoints(current.CheckpointRoot, original, credential.Key, files);
            using var mapping = new MutationResetMapping(current.ServiceRoot, original, current.Target, credential.Key, checkpoints, files);
            using var snapshot = new MutationResetOriginal(current, original, mapping.RequireStagedBinding(), credential.Key, checkpoints, files);
            using var activation = new MutationResetActivation(current, original, mapping, snapshot, credential.Key, checkpoints, files);
            var captured = activation.Read();
            Errors.Require(captured is not null, "RESET_ROUTE_UNRESOLVED", 4, "Activation intent is missing.");
            if (offlinePendingTail && captured!.Witness.Committed?.Version != 1) break;
            Errors.Require(Path.GetFileName(captured!.Source) == "intent",
                "RESET_ROUTE_UNRESOLVED", 4, "Activation intent has an unfinished namespace.");
            Errors.Require(captured!.Witness.Pending is null,
                "RESET_ACTIVATION_IN_PROGRESS", 4, "Resolve the original activation before ordinary context admission.");
            if (captured.Witness.Committed?.Version == 0)
            {
                Errors.Require(!MutationServiceStorage.ExistsOrRefuse(captured.Registration.ServiceRoot) &&
                    !MutationServiceStorage.ExistsOrRefuse(captured.Registration.CheckpointRoot),
                    "RESET_ROUTE_UNRESOLVED", 4, "Replacement effects lack their independent installation reservation.");
                break;
            }
            Errors.Require(captured.Witness.Committed?.Version == 1,
                "RESET_ROUTE_UNRESOLVED", 4, "Activation has no confirmed routing disposition.");
            current = captured.Registration;
        }
        return result.AsReadOnly();
    }

    internal static MutationDatabaseRegistration Select(MutationDatabaseRegistration source)
    {
        var anchor = source.RecoveryAnchor ?? source;
        var generations = Capture(anchor);
        if (generations.Count == 1 && generations[0].AllowFirstSetup &&
            !MutationServiceStorage.ExistsOrRefuse(generations[0].ServiceRoot))
            return generations[0];
        var manifestPath = Path.Combine(anchor.Target.InstanceRoot, "instance.identity.json");
        Paths.Safe(manifestPath);
        var observed = InstanceManifest.Decode(Paths.ReadBounded(manifestPath, 4096, "IDENTITY_MISMATCH"));
        var selected = generations.SingleOrDefault(g => g.Target.InstanceId == observed.InstanceId &&
            g.Target.Signer == observed.PublicKey && g.Target.LedgerId == observed.Binding?.LedgerId &&
            g.Target.GenesisHash == observed.Binding?.GenesisHash);
        Errors.Require(selected is not null, "RESET_ROUTE_UNRESOLVED", 4,
            "Observed identity is not a verified generation of this original registered location.");
        return selected! with {
            RecoveryAnchor = anchor,
            RecoveryGenerations = generations.Where(g => !MutationCallBinding.SameTarget(g.Target, selected!.Target)).ToArray()
        };
    }
}

