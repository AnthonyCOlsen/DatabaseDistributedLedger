using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// Keep the exact configured module pinned while the projector uses its API.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed partial class ProjectionNativeImage : IDisposable
{
    private const string ManifestLeaf = "projection-engine.v1.json";
    private const string ModuleLeaf = "sqlite3.projector.dll";
    private IntPtr library;
    private readonly FileStream pinnedModule;

    // Both files are provisioned in the protected service location by the
    // package owner. IPC has no path or DLL selection field.
    internal static bool HasInstalledDescriptor(string serviceRoot)
    {
        serviceRoot = Paths.Absolute(serviceRoot);
        MutationPrivateStorage.ValidatePrivateRoot(serviceRoot, requireProtected: true);
        return Paths.ExistsOrRefuse(Path.Combine(serviceRoot, ManifestLeaf));
    }

    internal static ProjectionNativeImage OpenInstalled(string serviceRoot)
    {
        serviceRoot = Paths.Absolute(serviceRoot);
        var manifest = Path.Combine(serviceRoot, ManifestLeaf);
        Errors.Require(HasInstalledDescriptor(serviceRoot), "PROJECTOR_NOT_INSTALLED", 4,
            "This registered location has no protected customized projector package.");
        MutationPrivateStorage.ValidatePrivateFile(manifest);
        var module = Path.Combine(serviceRoot, OperatingSystem.IsLinux() ? "libsqlite3.projector.so" : ModuleLeaf);
#if UDDL_WAL_TARGET_READER
        Errors.Require(OperatingSystem.IsLinux() && Paths.ExistsOrRefuse(module), "PROJECTOR_NOT_INSTALLED", 4,
            "The protected Linux WAL projector is required.");
#endif
        MutationPrivateStorage.ValidatePrivateFile(module);
        var hash = ReadInstalledPin(Paths.ReadBounded(manifest, 4096, "PROJECTION_ENGINE_MISMATCH"));
        return new(module, hash);
    }

#if UDDL_WAL_TARGET_READER
    [SupportedOSPlatform("linux")]
    internal static void InstallAutomatic(string root, string pin, DurableFiles files)
    {
        const string module = "libsqlite3.projector.so";
        var package = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory))!;
        byte[] FromPackage(string leaf, int limit)
        {
            string path = Path.Combine(package, "projector", leaf);
            LinuxServicePaths.RequireParents(path, 0);
            var node = LinuxServicePaths.Inspect(path);
            Errors.Require(node is { Owner: 0, Links: 1, Mode: 0x81a4 },
                "PROJECTION_ENGINE_MISMATCH", 4, "Unprotected installed projector.");
            var bytes = Paths.ReadBounded(path, limit);
            var after = LinuxServicePaths.Inspect(path);
            Errors.Require(node.MountId == after.MountId && node.Inode == after.Inode &&
                node.Owner == after.Owner && node.Mode == after.Mode && after.Links == 1,
                "PROJECTION_ENGINE_MISMATCH", 4, "Installed projector changed.");
            return bytes;
        }
        var bytes = FromPackage(module, 64 * 1024 * 1024);
        var descriptor = FromPackage(ManifestLeaf, 4096);
        Errors.Require(ReadInstalledPin(descriptor) == pin && Binary.Hex(SHA256.HashData(bytes)) == pin,
            "PROJECTION_ENGINE_MISMATCH", 4, "Automatic projector differs from package.");
        files.Publish(Path.Combine(root, module), bytes);
        files.Publish(Path.Combine(root, ManifestLeaf), descriptor);
    }
#endif

    internal static string ReadInstalledPin(byte[] bytes)
    {
        using var doc = StrictJson.Parse(bytes);
        var root = doc.RootElement;
        StrictJson.Fields(root, "format", "version", "sqlite_sha256");
        Errors.Require(StrictJson.Text(root, "format") == "UDDL-PROJECTION-ENGINE" &&
            StrictJson.Integer(root, "version") == 1, "PROJECTION_ENGINE_MISMATCH", 4,
            "Unsupported protected projector package descriptor.");
        var hash = StrictJson.Text(root, "sqlite_sha256");
        _ = StrictJson.Hex(hash, 32);
        return hash;
    }

    internal ProjectionNativeImage(string dllPath, string expectedSha256)
    {
        dllPath = Paths.Absolute(dllPath);
#if UDDL_WAL_TARGET_READER
        PrivateRoot = Path.GetDirectoryName(dllPath)!;
        ModuleHash = expectedSha256;
#endif
        _ = StrictJson.Hex(expectedSha256, 32);
        pinnedModule = new FileStream(dllPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            Errors.Require(Binary.Hex(SHA256.HashData(pinnedModule)) == expectedSha256,
                "PROJECTION_ENGINE_MISMATCH", 4, "The customized SQLite module differs from its pinned build.");
            // On Linux a pathname can be rebound while open. Load from the descriptor
            // whose bytes we hashed, retaining the descriptor through unload.
            library = NativeLibrary.Load(OperatingSystem.IsLinux()
                ? "/proc/self/fd/" + pinnedModule.SafeFileHandle.DangerousGetHandle().ToInt32()
                : dllPath);
            Api = new(library);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

#if UDDL_WAL_TARGET_READER
    internal string PrivateRoot { get; }
    internal string ModuleHash { get; }
    internal (IntPtr Open, IntPtr SourceId) WriterSymbols =>
        (NativeLibrary.GetExport(library, "uddlLedgerWalOpen"), NativeLibrary.GetExport(library, "sqlite3_sourceid"));
#endif
    internal ProjectionSqliteApi Api { get; }

    public void Dispose()
    {
#if UDDL_WIN_OWNER_COMPONENT
        lock (stageLock)
        {
            retireModule = true;
            if (stageCall is null) DisposeModule();
        }
    }

    private void DisposeModule()
    {
#endif
        if (library != IntPtr.Zero) { NativeLibrary.Free(library); library = IntPtr.Zero; }
        pinnedModule.Dispose();
    }
}
