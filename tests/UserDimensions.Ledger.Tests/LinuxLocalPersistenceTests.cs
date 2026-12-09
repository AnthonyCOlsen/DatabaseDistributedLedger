using System.Runtime.Versioning;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [SupportedOSPlatform("linux")]
    internal static void RunLinuxLocalPersistence(string root)
    {
        var files = new DurableFiles();
        byte[] original = [1, 2, 3], replacement = [4, 5, 6];

        Check("Linux durable publication creates parents and confirms exact bytes", () =>
        {
            var path = Path.Combine(root, "nested", "original");
            files.Publish(path, original);
            Assert(File.ReadAllBytes(path).SequenceEqual(original));
            Assert(File.GetUnixFileMode(path) == (UnixFileMode.UserRead | UnixFileMode.UserWrite));
            new DurableFiles().Confirm(path, original);
            Throws("RECOVERY_REQUIRED", () => files.Confirm(path, replacement));
            Throws("RECOVERY_REQUIRED", () => files.Confirm(path, [1, 2]));
            Assert(File.ReadAllBytes(path).SequenceEqual(original));
        });

        Check("Linux immutable rename refuses a destination installed after preflight", () =>
        {
            var path = Path.Combine(root, "collision");
            var racing = new DurableFiles(point =>
            {
                if (point == "before-rename:collision") File.WriteAllBytes(path, original);
            });
            Throws("OUTPUT_EXISTS", () => racing.Publish(path, replacement));
            Assert(File.ReadAllBytes(path).SequenceEqual(original));
            Assert(Directory.EnumerateFiles(root, ".uddl-*.tmp").Any(p => File.ReadAllBytes(p).SequenceEqual(replacement)));
        });

        Check("Linux explicit replacement and cross-parent move confirm the final namespace", () =>
        {
            var source = Path.Combine(root, "from", "record");
            var destination = Path.Combine(root, "to", "record");
            files.Publish(source, original);
            files.Move(source, destination);
            Assert(!File.Exists(source));
            new DurableFiles().Confirm(destination, original);
            files.Publish(destination, replacement, replace: true);
            new DurableFiles().Confirm(destination, replacement);
        });

        Check("Linux interruption after file flush preserves the staged original", () =>
        {
            var directory = Path.Combine(root, "pre-rename");
            files.Directory(directory);
            var path = Path.Combine(directory, "record");
            var interrupted = new DurableFiles(point =>
            {
                if (point == "after-flush:record") throw new IOException("Injected stop before rename");
            });
            ExpectLinuxInterruption(() => interrupted.Publish(path, original));
            Assert(!File.Exists(path));
            var staged = Directory.EnumerateFiles(directory, ".uddl-*.tmp").Single();
            new DurableFiles().Confirm(staged, original);
        });

        Check("Linux namespace confirmation resumes the exact original after lost reply", () =>
        {
            var path = Path.Combine(root, "restart");
            files.Publish(path, original);
            var interrupted = new DurableFiles(point =>
            {
                if (point == "after-rename:.confirm-restart") throw new IOException("Injected lost rename reply");
            });
            ExpectLinuxInterruption(() => interrupted.ConfirmNamespace(path, original));
            Assert(!File.Exists(path));
            Assert(File.ReadAllBytes(DurableFiles.ConfirmationSource(path)).SequenceEqual(original));
            new DurableFiles().ConfirmNamespace(path, original);
            Assert(File.ReadAllBytes(path).SequenceEqual(original));
            Assert(!File.Exists(Path.Combine(root, ".confirm-restart")));
        });

        Check("Linux revalidates the confirmed name before reporting success", () =>
        {
            var path = Path.Combine(root, "confirm-name");
            files.Publish(path, original);
            var altered = new DurableFiles(point =>
            {
                if (point == "before-confirm-flush:confirm-name")
                {
                    File.Move(path, path + ".preserved");
                    File.WriteAllBytes(path, replacement);
                }
            });
            Throws("DURABILITY_UNCERTAIN", () => altered.Confirm(path, original));
            Assert(File.ReadAllBytes(path + ".preserved").SequenceEqual(original));
            Assert(File.ReadAllBytes(path).SequenceEqual(replacement));
        });

        Check("Linux replacement preserves the locked destination and succeeds after release", () =>
        {
            var path = Path.Combine(root, "locked-record");
            files.Publish(path, original);
            using (var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Throws("IO_ERROR", () => files.Publish(path, replacement, replace: true));
                var retained = new byte[original.Length];
                locked.ReadExactly(retained);
                Assert(retained.SequenceEqual(original) && locked.ReadByte() == -1);
            }
            files.Confirm(path, original);
            files.Publish(path, replacement, replace: true);
            files.Confirm(path, replacement);
        });

        Check("Linux Ledger publishes and authenticates the same block after reopen", () =>
        {
            var location = Path.Combine(root, "ledger");
            var originalIdentity = LedgerInstance.Initialize(location);
            var payload = EventCodec.Encode(new(0x11, Guid.NewGuid()));
            SignedBlock published;
            using (var ledger = LedgerInstance.Open(location))
            {
                ledger.InitializeLedger();
                published = ledger.Publish(payload).Block;
            }
            using var reopened = LedgerInstance.Open(location);
            var retained = reopened.Get(published.Id, published.LedgerId, published.Hash);
            Assert(reopened.PublicKey == originalIdentity.PublicKey);
            Assert(Binary.Hex(retained.Signer) == originalIdentity.PublicKey);
            Assert(retained.Raw.SequenceEqual(published.Raw));
            Assert(retained.EventBytes.SequenceEqual(payload));
            Assert(File.ReadAllBytes(reopened.BlockPath(retained, false)).SequenceEqual(published.Raw));
        });

        Check("Linux Ledger refuses unsupported storage before creating or opening an identity", () =>
        {
            var location = Path.Combine("/proc", "uddl-qualification-" + Guid.NewGuid().ToString("N"));
            Throws("DURABILITY_UNCERTAIN", () => LedgerInstance.Initialize(location));
            Throws("DURABILITY_UNCERTAIN", () => LedgerInstance.Open(location));
            Assert(!Directory.Exists(location));
        });

        Check("Linux refuses unsupported mounts and symlink paths", () =>
        {
            Throws("DURABILITY_UNCERTAIN", () => files.Confirm("/proc/version", original));
            var unsupportedMove = Path.Combine(root, "unsupported-move", "record");
            Throws("DURABILITY_UNCERTAIN", () => files.Move("/proc/version", unsupportedMove));
            Assert(!Directory.Exists(Path.GetDirectoryName(unsupportedMove)));
            var alias = Path.Combine(root, "alias");
            Directory.CreateSymbolicLink(alias, Path.Combine(root, "nested"));
            Throws("INVALID_ARGUMENT", () => files.Confirm(Path.Combine(alias, "original"), original));
        });
    }

    private static void ExpectLinuxInterruption(Action action)
    {
        try { action(); }
        catch (IOException e) when (e.Message.StartsWith("Injected ", StringComparison.Ordinal)) { return; }
        throw new Exception("Expected the injected interruption.");
    }
}
