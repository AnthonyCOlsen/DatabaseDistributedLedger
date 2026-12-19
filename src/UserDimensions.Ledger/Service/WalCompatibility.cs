#if UDDL_WAL_TARGET_READER
using System.Security.Cryptography;
using System.Text.Json;

namespace UserDimensions.Ledger;

internal static partial class ProjectionStagingWriter
{
    // Offline comparison only. Inputs belong to the trusted, quiescent capture owner.
    // Never reopen the main inode, run SQLite, acquire a logger or reconcile a ticket here.
    // No result establishes authority, permits adoption or requests reconstruction.
    internal static class WalCompatibility
    {
        internal enum Projection
        {
            Indeterminate, Inaccessible, Unrelated, Missing, Corrupt, SidecarsPresent,
            Unsettled, InvalidWitness, LegacyBytesMatch, WalBytesMatch
        }
        internal enum Layout { Unknown, MissingBinding, UnsupportedIdentity, InvalidBinding, BindingMatches }
        internal enum Continuity { Unknown, Incomplete, Changed, Outstanding, InventoryMatches }
        internal sealed record Report(Projection Image, Layout Reader, Continuity Retained);

        // LeafAbsent means ENOENT on the final component under the same verified,
        // accessible parent. Unknown includes missing parents and unsafe traversal.
        internal enum Lookup { Unknown, Inaccessible, LeafAbsent, Regular }
        // NativeError is from Linux no-follow lookup of the final component,
        // relative to a pinned directory. Null is unobserved. Never translate
        // an open/read error, missing ancestor or File.Exists(false) to ENOENT.
        internal sealed record Name(string Path, string ParentIdentity, int? NativeError,
            WalReaderFiles.File? Node, string? FileIdentity, long? Length, Lookup Wal, Lookup Shm, Lookup Journal)
        {
            internal bool Inaccessible => NativeError is 1 or 5 or 13 ||
                Wal == Lookup.Inaccessible || Shm == Lookup.Inaccessible || Journal == Lookup.Inaccessible;
        }
        // ReadError records a failed open/read after lookup. Even ENOENT at
        // that point is a race, never proof that the projection was absent.
        internal sealed record Capture(Name Before, Name After, ReadOnlyMemory<byte> Image, int? ReadError = null);
        internal sealed record Journal(MutationCheckpointView Witness, ReadOnlyMemory<byte> Bytes, Lookup Proposal);
        internal sealed record ReaderProfile(uint Service, uint Reader, WalReaderLog.Evidence Nodes,
            ReadOnlyMemory<byte> Bytes);

        // The anchor comes from prior independent evidence, never from the observed
        // image. An older installation might have no pinned identity for its file.
        internal sealed record Anchor(MutationDatabaseTarget Target, uint Service, ulong Mount, string ParentIdentity,
            string? FileIdentity, Inventory Retained);
        internal sealed record Observation(MutationDatabaseTarget Registered, ReadOnlyMemory<byte> Manifest,
            Journal Install, Journal Replay, Capture File, ReaderProfile? Profile, Inventory Retained);

        // In-memory, independently verified inventory fingerprints. Include exact
        // identities and bytes of rotation, locks, segments, health and private
        // outboxes. Compare the same stopped interval, never across active writes.
        internal enum Scope { InstallationReceipt, LaunchAssociation, Registry, SignedHistory,
            ServiceLog, ServiceCustody, ForkLog, ForkCustody }
        internal sealed record Fingerprint(Scope Kind, string Identity, string Sha256);
        internal sealed record Health(Scope Role, Guid Writer, ReadOnlyMemory<byte> Receipt);
        internal sealed record Inventory(IReadOnlyList<Fingerprint> Files, IReadOnlyList<Health> Writers,
            int? UnsettledObligations);

        internal static Report Inspect(Anchor original, Observation current) =>
            new(Classify(original, current), Reader(original, current.Profile),
                Compare(original.Retained, current.Retained));

        private static Layout Reader(Anchor original, ReaderProfile? profile)
        {
            if (profile is null) return Layout.MissingBinding;
            if (profile.Service == profile.Reader || profile.Service is 0 or uint.MaxValue ||
                profile.Reader is 0 or uint.MaxValue) return Layout.UnsupportedIdentity;
            if (profile.Service != original.Service || profile.Nodes.Support.Mount != original.Mount)
                return Layout.InvalidBinding;
            try
            {
                WalReaderLog.Validate(profile.Service, profile.Reader, original.Target, profile.Nodes, profile.Bytes);
                return Layout.BindingMatches;
            }
            catch (Exception e) when (Invalid(e) || e is EventLogFailure) { return Layout.InvalidBinding; }
        }

        private static bool Invalid(Exception e) =>
            e is LedgerException or InvalidDataException or JsonException or InvalidOperationException
                or KeyNotFoundException or FormatException or OverflowException or ArgumentException;

        private static bool Confirmed(Journal journal, int limit) =>
            journal.Witness.Committed is { } prior && journal.Bytes.Length > 0 &&
            journal.Bytes.Length <= limit && Binary.Hex(SHA256.HashData(journal.Bytes.Span)) == prior.Digest;

        private static Projection Classify(Anchor prior, Observation item)
        {
            var target = prior.Target;
            var name = item.File.Before;
            if (!MutationCallBinding.SameTarget(target, item.Registered) || name.Path != target.DatabasePath)
                return Projection.Unrelated;
            if (name.Inaccessible || item.File.After.Inaccessible || item.File.ReadError is 1 or 5 or 13 ||
                item.Install.Proposal == Lookup.Inaccessible || item.Replay.Proposal == Lookup.Inaccessible)
                return Projection.Inaccessible;
            if (item.File.ReadError is not null || prior.Service is 0 or uint.MaxValue || prior.Mount == 0 ||
                string.IsNullOrEmpty(prior.ParentIdentity) || name.ParentIdentity != prior.ParentIdentity ||
                name != item.File.After) return Projection.Indeterminate;
            if (item.Install.Witness.Pending is not null || item.Replay.Witness.Pending is not null ||
                item.Install.Proposal != Lookup.LeafAbsent || item.Replay.Proposal != Lookup.LeafAbsent)
                return Projection.Unsettled;

            ProjectionInstallEvidence evidence;
            try
            {
                if (item.Manifest.Length is 0 or > 4096 || !Confirmed(item.Install, 4096) ||
                    !Confirmed(item.Replay, 64 * 1024)) return Projection.InvalidWitness;
                var identity = InstanceManifest.Decode(item.Manifest.ToArray());
                if (identity.InstanceId != target.InstanceId || identity.PublicKey != target.Signer ||
                    identity.Binding != new LedgerBinding(target.LedgerId, target.GenesisHash))
                    return Projection.Unrelated;
                evidence = ProjectionInstallEvidence.Decode(item.Install.Bytes.ToArray(), target);
                var last = ProjectionReplayJournal.Decode(item.Replay.Bytes.ToArray(),
                    MutationCallBinding.TargetDigest(target)).LastOrDefault();
                if (last?.State != "complete" || last.ReplayId != evidence.ReplayId ||
                    last.Generation != evidence.Generation) return Projection.Unsettled;
            }
            catch (Exception e) when (Invalid(e)) { return Projection.InvalidWitness; }

            if (name.Wal == Lookup.Regular || name.Shm == Lookup.Regular || name.Journal == Lookup.Regular)
                return Projection.SidecarsPresent;
            if (name.Wal != Lookup.LeafAbsent || name.Shm != Lookup.LeafAbsent || name.Journal != Lookup.LeafAbsent)
                return Projection.Indeterminate;
            var bytes = item.File.Image.Span;
            if (name.NativeError == 2 && name.Node is null && name.FileIdentity is null && name.Length is null && bytes.IsEmpty)
                return Projection.Missing;
            if (name.NativeError != 0 || name.Node is not { Links: 1, Inode: > 0 } file ||
                file.Owner != prior.Service || file.MountId != prior.Mount || (file.Mode & 0xf012) != 0x8000 ||
                string.IsNullOrEmpty(name.FileIdentity) ||
                name.Length != bytes.Length || bytes.Length > MaxImageBytes) return Projection.Indeterminate;
            if (prior.FileIdentity is not null && prior.FileIdentity != name.FileIdentity)
                return Projection.Unrelated;

            // A digest discrepancy alone can mean a different cut. Only a pinned
            // original closed object with an impossible header demonstrates damage.
            bool matches = Binary.Sha512(bytes) == evidence.ImageHash;
            if (bytes.Length < 100 || !bytes.StartsWith("UDDL database 1\0"u8))
            {
                if (matches) return Projection.InvalidWitness;
                return prior.FileIdentity is null ? Projection.Indeterminate : Projection.Corrupt;
            }
            if (!matches || bytes[18] != bytes[19] || bytes[18] is not (1 or 2))
                return Projection.Indeterminate;
            if (bytes[18] == 2) return Projection.WalBytesMatch;
            return evidence.WalCommit || evidence.WalReplacement
                ? Projection.InvalidWitness : Projection.LegacyBytesMatch;
        }

        internal static Continuity Compare(Inventory prior, Inventory now)
        {
            if (prior.UnsettledObligations is null or < 0 || now.UnsettledObligations is null or < 0)
                return Continuity.Unknown;
            if (prior.UnsettledObligations != 0 || now.UnsettledObligations != 0)
                return Continuity.Outstanding;
            if (!Complete(prior) || !Complete(now)) return Continuity.Incomplete;
            if (!prior.Files.ToHashSet().SetEquals(now.Files) || prior.Writers.Count != now.Writers.Count)
                return Continuity.Changed;
            var old = prior.Writers.ToDictionary(h => (h.Role, h.Writer));
            foreach (var h in now.Writers)
            {
                if (!old.TryGetValue((h.Role, h.Writer), out var previous) ||
                    !h.Receipt.Span.SequenceEqual(previous.Receipt.Span)) return Continuity.Changed;
                if (h.Receipt.Length is 0 or > 8192 ||
                    EventLogSchema.ReadDetachedHealth(h.Receipt.Span).Status != EventLogSchema.ReadStatus.ShapeOnly)
                    return Continuity.Incomplete;
                using var doc = JsonDocument.Parse(h.Receipt);
                var root = doc.RootElement;
                if (root.GetProperty("writer_id").GetGuid() != h.Writer) return Continuity.Incomplete;
                if (root.GetProperty("pending_count").GetString() != "0" ||
                    root.GetProperty("state").GetString() is not ("CLOSED" or "HEALTHY") ||
                    root.GetProperty("captured_through").GetString() != root.GetProperty("readable_through").GetString())
                    return Continuity.Outstanding;
            }
            return Continuity.InventoryMatches;
        }

        private static bool Complete(Inventory value) =>
            value.Files.Select(f => f.Kind).ToHashSet().SetEquals(Enum.GetValues<Scope>()) &&
            value.Files.All(f => !string.IsNullOrEmpty(f.Identity) && f.Sha256 is { Length: 64 } &&
                f.Sha256.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f')) &&
            value.Files.DistinctBy(f => (f.Kind, f.Identity)).Count() == value.Files.Count &&
            value.Writers.Select(h => h.Role).ToHashSet().SetEquals([Scope.ServiceLog, Scope.ForkLog]) &&
            value.Writers.All(h => h.Writer != Guid.Empty) &&
            value.Writers.DistinctBy(h => (h.Role, h.Writer)).Count() == value.Writers.Count;
    }
}
#endif
