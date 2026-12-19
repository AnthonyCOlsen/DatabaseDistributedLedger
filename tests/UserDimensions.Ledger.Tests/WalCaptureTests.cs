#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.ProjectionStagingWriter;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static class WalCaptureTests
{
    private static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidOperationException(name);
        Console.WriteLine("PASS " + name);
    }

    internal static void Run(string digest)
    {
        _ = StrictJson.Hex(digest, 64);
        var root = Environment.CurrentDirectory;
        if (!Path.GetFileName(root).StartsWith("wal-capture-", StringComparison.Ordinal))
            throw new InvalidOperationException("Use the isolated WAL capture fixture.");
        var path = Path.Combine(root, "closed.DLDB");
        if (OperatingSystem.IsLinux())
        {
            using var parent = Borrow("PARENT");
            using var image = Borrow("IMAGE");
            Linux(root, path, parent, image, digest);
            Shared(image, digest);
        }
        else
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Shared(handle, digest);
        }
    }

    private static void Shared(SafeFileHandle image, string digest)
    {
        var length = RandomAccess.GetLength(image);
        Check(length > 65536, "more than one read chunk");
        var bytes = ReadClosedBytes(image, length);
        Check(bytes is not null && Binary.Sha512(bytes) == digest &&
            bytes.AsSpan().StartsWith("SQLite format 3\0"u8) && bytes[18] == 2 && bytes[19] == 2,
            "exact SQLite WAL-mode bytes");
        Check(ReadClosedBytes(image, length - 1) is null && ReadClosedBytes(image, length + 1) is null,
            "length disagreement refused");
        Check(ReadClosedBytes(image, -1) is null && ReadClosedBytes(image, 64 * 1024 * 1024 + 1) is null,
            "negative and excessive bounds refused");
        Check(!image.IsClosed && Binary.Sha512(ReadClosedBytes(image, length)!) == digest,
            "borrowed descriptor retained and repeat exact");
    }

    [SupportedOSPlatform("linux")]
    private static SafeFileHandle Borrow(string name)
    {
        if (!int.TryParse(Environment.GetEnvironmentVariable("UDDL_CAPTURE_TEST_" + name), out int fd) || fd < 3)
            throw new InvalidOperationException("Missing inherited test descriptor.");
        return new((IntPtr)fd, ownsHandle: false);
    }

    [SupportedOSPlatform("linux")]
    private static void Linux(string root, string path, SafeFileHandle parent, SafeFileHandle image, string digest)
    {
        var target = new MutationDatabaseTarget(path, path[..^5], Guid.NewGuid(),
            new('a', 64), new('b', 64), new('c', 128));
        var mount = LinuxServicePaths.Inspect(root).MountId;
        LinuxDurableFiles.RequireWalMount(mount, path);
        var anchor = new Anchor(target, LinuxServicePaths.EffectiveUid(), mount,
            LinuxDurableFiles.ProjectionIdentity(parent, true), LinuxDurableFiles.ProjectionIdentity(image, false),
            new([], [], null));
        CaptureResult Read(Anchor expected, MutationDatabaseTarget actual, SafeFileHandle? main) =>
            LinuxDurableFiles.CollectClosedProjection(expected, actual, parent, main);

        var result = Read(anchor, target, image);
        Check(result is { State: CaptureState.Captured, Evidence: { } proof } &&
            proof.Before == proof.After && Binary.Sha512(proof.Image.Span) == digest,
            "Linux pinned closed capture");
        foreach (var (name, observed, expected) in new[]
        {
            ("unrelated registration", Read(anchor, target with { InstanceId = Guid.NewGuid() }, image), CaptureState.Unrelated),
            ("wrong mount", Read(anchor with { Mount = mount + 1 }, target, image), CaptureState.Unrelated),
            ("wrong parent", Read(anchor with { ParentIdentity = "other" }, target, image), CaptureState.Unrelated),
            ("wrong object", Read(anchor with { FileIdentity = "other" }, target, image), CaptureState.Unrelated),
            ("unattributed object", Read(anchor with { FileIdentity = null }, target, image), CaptureState.Incomplete),
            ("no descriptor", Read(anchor, target, null), CaptureState.Incomplete),
            ("different descriptor", Read(anchor, target, parent), CaptureState.Unrelated)
        }) Check(observed.State == expected && observed.Evidence is null, name);
        var missing = target with { DatabasePath = Path.Combine(root,"absent.DLDB"), InstanceRoot = Path.Combine(root,"absent") };
        var absent = anchor with { Target = missing };
        Check(Read(absent, missing, null) is { State: CaptureState.Missing, Evidence.Before.NativeError: 2,
            Evidence.After.NativeError: 2 }, "twice absent on pinned parent");
        Check(Read(absent, missing, image) is { State: CaptureState.Changed, Evidence: null },
            "missing name with retained descriptor");
        Check(!parent.IsClosed && !image.IsClosed, "Linux borrowed handles intact");
    }
}
#endif
