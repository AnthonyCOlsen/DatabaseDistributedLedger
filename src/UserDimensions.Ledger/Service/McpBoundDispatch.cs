using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Loaded identities must come from the trusted loader, never from the peer's
// frame. Digest comparison alone cannot identify which files the OS mapped.
internal sealed record McpModulePins(string Helper, string Reader, string Bridge)
{
    private static bool Digest(string value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigitLower);

    internal bool Valid => Digest(Helper) && Digest(Reader) && Digest(Bridge) &&
        Helper != Reader && Reader != Bridge && Helper != Bridge;
}

internal sealed partial class MutationHost
{
    internal sealed partial class McpReadExpectation
    {
        // Private one-query preflight. The ordinary pipe decoder is never a
        // fallback. A separate adapter must own the actual physical loader pins.
        internal sealed class BoundDispatch : IDisposable
        {
            private readonly object gate = new();
            private readonly BoundOpen exchange;
            private readonly MutationDatabaseTarget target;
            private readonly McpModulePins expected;
            private enum Step { Bootstrap, Identity, IdentityProof, Result, Projection, ProjectionProof, Matched, Closed }
            private Step step;

            internal BoundDispatch(BoundOpen open, McpModulePins pins)
            {
                exchange = open;
                if (!pins.Valid) throw new ArgumentException(nameof(pins));
                target = open.OriginalTarget;
                expected = pins;
            }

            internal static BoundDispatch? Create(MutationHost host, McpObservationLease lease,
                McpObservationKey key, McpModulePins pins, CancellationToken stop)
            {
                if (pins is not { Valid: true }) return null;
                var open = BoundOpen.Begin(host, lease, key, stop);
                return open == null ? null : new(open, pins);
            }

            // Header, run, feed, ordinal, activation, two request IDs, target
            // digest and three ordered SHA-256 pins. Fixed width. No client paths.
            internal const int FrameSize = 224;
            private byte[] Frame()
            {
                using var buffer = new MemoryStream(FrameSize);
                using var writer = new BinaryWriter(buffer, Binary.Utf8, true);
                var pair = exchange.Pair;
                var registration = pair.Key.Registration;
                writer.Write("UDDLMCP1"u8);
                writer.Write(Binary.GuidBytes(registration.HostRun));
                writer.Write(Binary.GuidBytes(registration.Feed));
                writer.Write(registration.Ordinal);
                writer.Write(Binary.GuidBytes(pair.Key.Activation));
                writer.Write(Binary.GuidBytes(pair.Identity));
                writer.Write(Binary.GuidBytes(pair.Projection));
                writer.Write(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32));
                writer.Write(StrictJson.Hex(expected.Helper, 32));
                writer.Write(StrictJson.Hex(expected.Reader, 32));
                writer.Write(StrictJson.Hex(expected.Bridge, 32));
                return buffer.ToArray();
            }

            // Helper side. Check the trusted local pin set and exact target
            // before signing. No lookup by pathname and no ordinary decoder.
            internal static McpBindingPair? Decode(ReadOnlySpan<byte> frame, McpModulePins loaded,
                MutationDatabaseTarget target)
            {
                if (loaded is not { Valid: true } || frame.Length != FrameSize ||
                    !frame[..8].SequenceEqual("UDDLMCP1"u8) ||
                    !frame[96..128].SequenceEqual(StrictJson.Hex(MutationCallBinding.TargetDigest(target), 32)) ||
                    !frame[128..160].SequenceEqual(StrictJson.Hex(loaded.Helper, 32)) ||
                    !frame[160..192].SequenceEqual(StrictJson.Hex(loaded.Reader, 32)) ||
                    !frame[192..].SequenceEqual(StrictJson.Hex(loaded.Bridge, 32))) return null;
                var selection = new RegistrationSelection(new Guid(frame[8..24], true),
                    new Guid(frame[24..40], true),
                    System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(frame[40..48]));
                var key = new McpObservationKey(new Guid(frame[48..64], true), selection);
                var pair = new McpBindingPair(key, new Guid(frame[64..80], true), new Guid(frame[80..96], true));
                try { _ = pair.Bind(target, MutationCallOperation.Identity); }
                catch (LedgerException) { return null; }
                return pair;
            }

            // Only for the owner's private bootstrap channel. No authority by itself.
            internal byte[]? Bootstrap(McpModulePins loaded)
            {
                lock (gate)
                {
                    if (step != Step.Bootstrap || loaded != expected || !exchange.CurrentOwner)
                    {
                        Close();
                        return null;
                    }
                    step = Step.Identity;
                    return Frame();
                }
            }

            internal MutationDatabaseChallenge? Challenge(ReadOnlySpan<byte> frame, McpModulePins loaded,
                MutationDatabaseTarget supplied, MutationCallOperation operation)
            {
                lock (gate)
                {
                    bool first = step == Step.Identity && operation == MutationCallOperation.Identity;
                    bool second = step == Step.Projection && operation == MutationCallOperation.AcquireProjectionRead;
                    if ((!first && !second) || loaded != expected || frame.Length != FrameSize ||
                        !CryptographicOperations.FixedTimeEquals(frame, Frame()) ||
                        !MutationCallBinding.SameTarget(target, supplied))
                    {
                        Close();
                        return null;
                    }
                    step = Step.Closed;
                    var challenge = exchange.Challenge(exchange.Pair, supplied, operation);
                    if (challenge != null) step = first ? Step.IdentityProof : Step.ProjectionProof;
                    return challenge;
                }
            }

            internal bool Verify(MutationCallOperation operation, MutationDatabaseProof proof)
            {
                lock (gate)
                {
                    bool first = step == Step.IdentityProof && operation == MutationCallOperation.Identity;
                    bool second = step == Step.ProjectionProof && operation == MutationCallOperation.AcquireProjectionRead;
                    step = Step.Closed;
                    if ((!first && !second) || proof == null || !exchange.Verify(operation, proof)) return false;
                    step = first ? Step.Result : Step.Matched;
                    return true;
                }
            }

            internal bool ConfirmIdentity(Guid request, MutationRoutedRegistration? result)
            {
                lock (gate)
                {
                    if (step != Step.Result || !exchange.ConfirmIdentity(request, result)) return Close();
                    step = Step.Projection;
                    return true;
                }
            }

            internal bool StillMatched(McpModulePins loaded)
            {
                lock (gate)
                {
                    if (step != Step.Matched || loaded != expected || !exchange.StillMatched()) return Close();
                    return true;
                }
            }

            private bool Close()
            {
                step = Step.Closed;
                exchange.Dispose();
                return false;
            }

            public void Dispose()
            {
                lock (gate) Close();
            }
        }
    }
}
