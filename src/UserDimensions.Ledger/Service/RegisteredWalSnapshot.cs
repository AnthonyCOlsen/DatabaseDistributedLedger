#if UDDL_WAL_TARGET_READER
using System.Buffers.Binary;

namespace UserDimensions.Ledger;

internal static partial class ProjectionStagingWriter
{
    // The writer owns the transaction and supplies its independent confirmed
    // witness. A digest of the main file alone cannot attest a WAL snapshot.
    internal sealed class RegisteredWalSnapshot
    {
        private readonly MutationDatabaseTarget target;
        private VerifiedProgress? admitted;
        private readonly ProjectionInstallEvidence evidence;

        private RegisteredWalSnapshot(MutationDatabaseTarget target, ProjectionInstallEvidence evidence)
            => (this.target, this.evidence) = (target, evidence);

        internal bool Confirms(MutationDatabaseTarget registered, VerifiedProgress position, ProjectionInstallEvidence expected)
            => evidence == expected && Matches(registered, position);

        internal bool Matches(MutationDatabaseTarget registered, VerifiedProgress position) =>
            MutationCallBinding.SameTarget(target, registered) &&
            position.Generation == evidence.Generation && position.Checkpoint == evidence.Checkpoint &&
            position.ImageHash == evidence.ImageHash && ReferenceEquals(position, admitted);

        // Deliberately no caller from the legacy installer. The paired live
        // writer must pass its checked transaction snapshot after durable
        // confirmation and before publication through the existing coordinator.
        internal static VerifiedProgress Verify(MutationDatabaseTarget target, ProjectionInstallEvidence confirmed,
            ReadOnlySpan<byte> snapshot, byte[] map, byte[] progress)
        {
            Errors.Require(confirmed.Generation != Guid.Empty && confirmed.Checkpoint != Guid.Empty &&
                confirmed.ReplayId != Guid.Empty && snapshot.Length is >= 100 and <= MaxImageBytes &&
                snapshot[..16].SequenceEqual("UDDL database 1\0"u8) && snapshot[18] == 2 && snapshot[19] == 2 &&
                Binary.Sha512(snapshot) == confirmed.ImageHash &&
                Binary.Sha512(map) == confirmed.MapHash && Binary.Sha512(progress) == confirmed.ProgressHash,
                "PROJECTION_RECOVERY_REQUIRED", 4, "The live WAL snapshot differs from its independent witness.");
            using var prefix = new MemoryStream();
            using var writer = new BinaryWriter(prefix);
            writer.Write("UDDLMAP1"u8);
            writer.Write(Binary.GuidBytes(target.InstanceId));
            writer.Write(StrictJson.Hex(target.Signer, 32));
            writer.Write(StrictJson.Hex(target.LedgerId, 32));
            writer.Write(StrictJson.Hex(target.GenesisHash, 64));
            writer.Write(Binary.GuidBytes(confirmed.Generation));
            writer.Write(BinaryPrimitives.ReadUInt32BigEndian(snapshot[40..]));
            Errors.Require(map.AsSpan().StartsWith(prefix.GetBuffer().AsSpan(0, checked((int)prefix.Length))),
                "PROJECTION_RECOVERY_REQUIRED", 4, "The WAL identity map does not describe the registered snapshot.");
            var verified = DecodeProgress(progress, confirmed.Generation, confirmed.Checkpoint, confirmed.ImageHash, target);
            var witness = new RegisteredWalSnapshot(target, confirmed);
            witness.admitted = verified with { WalSnapshot = witness };
            return witness.admitted;
        }
    }
}
#endif
