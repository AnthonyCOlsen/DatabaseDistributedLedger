using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace UserDimensions.Ledger;

public static class Paths
{
    internal static StringComparison Comparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    internal static StringComparer Comparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    internal static string LeaseName(string path) => OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path;

    public static string Absolute(string path)
    {
        Errors.Require(Path.IsPathFullyQualified(path), "INVALID_ARGUMENT", 2, "Absolute path required.");
        try { var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); Safe(full); return full; }
        catch(Exception e) when(e is ArgumentException or NotSupportedException) { throw new LedgerException("INVALID_ARGUMENT",2,"Unsupported absolute path."); }
    }
    public static void Safe(string path)
    {
        Errors.Require(path.Length < 32000, "INVALID_ARGUMENT", 2, "Path too long.");
        for (var p = path; !string.IsNullOrEmpty(p); p = Path.GetDirectoryName(p))
        {
            var name = Path.GetFileName(p);
            Errors.Require(name.Length <= 255 && (!OperatingSystem.IsWindows() || (!name.EndsWith('.') && !name.EndsWith(' '))), "INVALID_ARGUMENT", 2, "Unsupported path component.");
            if (File.Exists(p) || Directory.Exists(p)) Errors.Require((File.GetAttributes(p) & FileAttributes.ReparsePoint) == 0, "INVALID_ARGUMENT", 2, "Symlink/junction paths are not supported.");
        }
    }
    internal static void RequireAbsentCompanions(string path)
    {
        foreach (string suffix in new[] { "-journal", "-wal", "-shm" })
            Errors.Require(!ExistsOrRefuse(path + suffix), "PROJECTION_STAGE_INVALID", 4,
                "A closed image still has a SQLite sidecar.");
    }

    // Only an absent leaf beneath an accessible parent is absence. File.Exists
    // suppresses access/I/O errors and is unsuitable for choosing recovery defaults.
    internal static bool ExistsOrRefuse(string path)
    {
        Safe(path);
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException)
        {
            var parent = Path.GetDirectoryName(path)!;
            Safe(parent);
            using var entries = Directory.EnumerateFileSystemEntries(parent).GetEnumerator();
            _ = entries.MoveNext();
            return false;
        }
    }
    public static byte[] ReadBounded(string path, long limit, string code = "RESOURCE_LIMIT")
    {
        try {
            Safe(path); using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Errors.Require(stream.Length <= limit && stream.Length <= int.MaxValue, code, code == "RESOURCE_LIMIT" ? 5 : 4, "Input exceeds bounded reader limit.");
            var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes); return bytes;
        } catch(Exception error) when(error is IOException or UnauthorizedAccessException) {
            if(error is FileNotFoundException)ProductStorageEventLog.Missing(path);
            ProductStorageEventLog.Failed(path,"READ",error,false);throw;
        }
    }
}

/// <summary>All mutation goes through this adapter. Fault callbacks are explicit injected test dependencies; no production environment-variable switch.</summary>
public sealed class DurableFiles(Action<string>? checkpoint = null)
{
    public void Checkpoint(string name) => checkpoint?.Invoke(name);
    // The sole support directory cannot itself be staged in an adjacent
    // temporary sibling. mkdir is exclusive and publishes only an empty
    // namespace. Keys and manifests still use durable, no-overwrite moves
    // inside it, and interrupted initialization is never rolled back here.
    internal void InitializeSupportDirectory(string path, bool existed)
    {
        // Check fixed media and platform before creating identity remnants.
        if (OperatingSystem.IsLinux()) LinuxDurableFiles.RequireInstanceStorage(path);
        else
        {
            Errors.Require(OperatingSystem.IsWindows(),"DURABILITY_UNCERTAIN",6,"Unsupported durability platform.");
            var drive=new DriveInfo(Path.GetPathRoot(path)!); Errors.Require(drive.DriveType==DriveType.Fixed && drive.DriveFormat=="NTFS","DURABILITY_UNCERTAIN",6,"Local NTFS is required.");
        }
        Paths.Safe(path);
        if (existed)
        {
            RequireSupportDirectory(path);
            return;
        }
        Directory(Path.GetDirectoryName(path)!);
        Checkpoint("before-support-create:" + Path.GetFileName(path));
        if (OperatingSystem.IsLinux()) LinuxDurableFiles.CreateSupportDirectory(path);
        else if (OperatingSystem.IsWindows())
        {
            if (!CreateDirectoryW(Extended(path), IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                var failure = new LedgerException(error is 80 or 183 ? "OUTPUT_EXISTS" : "IO_ERROR",
                    error is 80 or 183 ? 4 : 6, "Support directory creation failed.",
                    new { path, native_error = error });
                ProductStorageEventLog.Failed(path, "CREATE", failure);
                throw failure;
            }
            Paths.Safe(path);
        }
        else throw new PlatformNotSupportedException();
        Checkpoint("after-support-create:" + Path.GetFileName(path));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateDirectoryW(string path, IntPtr securityAttributes);

#if UDDL_WIN_REGISTERED_WAL
    [StructLayout(LayoutKind.Sequential)]
    private struct StageAttributes
    {
        internal int Length;
        internal IntPtr Descriptor;
        internal int Inherit;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern bool CreateDirectoryW(string path, ref StageAttributes attributes);

    // Apply the existing private-root descriptor at exclusive creation of
    // just this child. Never retag an existing directory or its parent.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static int CreateStageChild(string temporary)
    {
        var descriptor = MutationServiceStorage.PrivateRootSecurity().GetSecurityDescriptorBinaryForm();
        var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new StageAttributes { Length = Marshal.SizeOf<StageAttributes>(),
                Descriptor = pin.AddrOfPinnedObject(), Inherit = 0 };
            return CreateDirectoryW(Extended(temporary), ref attributes) ? 0 : Marshal.GetLastWin32Error();
        }
        finally { pin.Free(); }
    }
#endif

    // Only the staging child may be created. Both the temporary directory
    // and the no-replace rename require the original parent to exist.
    internal void EnsureStageDirectory(RegisteredImagePaths paths)
    {
        var path = paths.StageRoot;
        Paths.Safe(path);
        Errors.Require(System.IO.Directory.Exists(paths.SupportRoot), "PROJECTION_STAGE_INVALID", 4,
            "Staging requires the existing database support directory.");
        if (System.IO.Directory.Exists(path)) return;
        var temporary = Path.Combine(paths.SupportRoot, ".uddl-dir-" + Guid.NewGuid().ToString("N") + ".tmp");
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.PublishDirectory(path, temporary, Checkpoint);
            return;
        }
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        // CreateDirectoryW, unlike Directory.CreateDirectory, creates one leaf.
#if UDDL_WIN_REGISTERED_WAL
        int error = CreateStageChild(temporary);
        if (error != 0)
        {
#else
        if (!CreateDirectoryW(Extended(temporary), IntPtr.Zero))
        {
            int error = Marshal.GetLastWin32Error();
#endif
            var failure = new LedgerException(error is 80 or 183 ? "OUTPUT_EXISTS" : "IO_ERROR",
                error is 80 or 183 ? 4 : 6, "Stage directory creation failed.",
                new { path, native_error = error });
            ProductStorageEventLog.Failed(path, "CREATE", failure);
            throw failure;
        }
        MoveCore(temporary, path, replace: false, createParent: false);
    }

    public void Directory(string path)
    {
        Paths.Safe(path);
        if (System.IO.Directory.Exists(path)) return;
        var parent = Path.GetDirectoryName(path)!; Directory(parent);
        var temporary = Path.Combine(parent, ".uddl-dir-" + Guid.NewGuid().ToString("N") + ".tmp");
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.PublishDirectory(path, temporary, Checkpoint);
            return;
        }
        ProductStorageEventLog.ObserveIo(path, "CREATE", () => System.IO.Directory.CreateDirectory(temporary), null);
        Move(temporary, path);
    }
    // Step 2's exclusive owner has already bound this deterministic empty staging
    // name to an independently reserved request. Creation alone is not durable
    // publication; the existing no-overwrite write-through Move qualifies it.
    // Preserve the named directory on every failure, including a lost reply.
    internal void PublishEmptyDirectory(string path, string staging)
    {
        Paths.Safe(path); Paths.Safe(staging);
        var parent = Path.GetDirectoryName(path)!;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        Errors.Require(!path.Equals(staging, comparison) &&
            parent.Equals(Path.GetDirectoryName(staging), comparison) &&
            System.IO.Directory.Exists(parent), "INVALID_ARGUMENT", 2,
            "Reserved directory publication requires distinct siblings in an existing parent.");
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.PublishReservedDirectory(path, staging, Checkpoint);
            return;
        }
        Errors.Require(OperatingSystem.IsWindows(), "DURABILITY_UNCERTAIN", 6,
            "Reserved directory publication currently requires Windows NTFS.");
        var drive = new DriveInfo(Path.GetPathRoot(path)!);
        Errors.Require(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS",
            "DURABILITY_UNCERTAIN", 6, "Local NTFS is required for reserved directory publication.");
        Checkpoint("before-reserved-directory-create:" + Path.GetFileName(path));
        ProductStorageEventLog.ObserveIo(path, "CREATE", () => System.IO.Directory.CreateDirectory(staging), null);
        Checkpoint("after-reserved-directory-create:" + Path.GetFileName(path));
        Paths.Safe(staging);
        Errors.Require(!System.IO.Directory.EnumerateFileSystemEntries(staging).Any(),
            "RECOVERY_REQUIRED", 4, "Reserved staging directory is not empty; preserve it.");
        Move(staging, path);
        Checkpoint("after-reserved-directory-publish:" + Path.GetFileName(path));
    }
    public void Publish(string path, byte[] bytes, bool replace = false)
        => PublishCore(path, bytes, replace, projectionReaderAccess: false);

    // The identity owner establishes the support directory once. A lost
    // parent during publication is not permission to start a second tree.
    internal void PublishIdentityMember(string path, byte[] bytes, bool replace = false)
        => PublishCore(path, bytes, replace, projectionReaderAccess: false, identityMember: true);

    internal void RetainCorruptMember(string source, string destination)
        => MoveCore(source, destination, replace: false, createParent: false);

    private static void RequireSupportDirectory(string path)
    {
        Paths.Safe(path);
        Errors.Require(System.IO.Directory.Exists(path), "DURABILITY_UNCERTAIN", 6,
            "The identity support directory is unavailable during publication.");
    }

    internal void PublishProjectionFence(string path, byte[] bytes)
        => PublishCore(path, bytes, replace: false, projectionReaderAccess: true);

#if UDDL_WIN_REGISTERED_WAL
    // Use the established service-owner CREATE_NEW path. Never recreate
    // the provisioned root if it disappears before publication.
    internal void PublishPrivateModule(string path, byte[] bytes)
        => PublishCore(path, bytes, replace: false, projectionReaderAccess: false,
            privateCredential: true, identityMember: true);
#endif

    internal void PublishPrivateCredential(string path, byte[] bytes)
        => PublishCore(path, bytes, replace: false, projectionReaderAccess: false, privateCredential: true);

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static FileStream CreateCredentialTemporary(string temporary)
    {
        // The token's default owner may be a group. Specify the service user
        // at CREATE_NEW, leaving access rules to the private parent's inheritance.
        using var identity = WindowsIdentity.GetCurrent();
        var security = new FileSecurity();
        security.SetOwner(identity.User ?? throw new UnauthorizedAccessException("No service identity."));
        const FileSystemRights write = FileSystemRights.Write | FileSystemRights.ReadPermissions | FileSystemRights.Synchronize;
        return new FileInfo(temporary).Create(FileMode.CreateNew, write, FileShare.None, 4096,
            FileOptions.WriteThrough, security);
    }

    private void PublishCore(string path, byte[] bytes, bool replace, bool projectionReaderAccess,
        bool privateCredential = false, bool identityMember = false)
    {
        Paths.Safe(path); Errors.Require(!System.IO.Directory.Exists(path), "OUTPUT_EXISTS", 4, "Destination is a directory.");
        if (!replace) Errors.Require(!File.Exists(path), "OUTPUT_EXISTS", 4, "Destination already exists.");
        var parent = Path.GetDirectoryName(path)!;
        if (identityMember) RequireSupportDirectory(parent);
        else Directory(parent);
        var temporary = Path.Combine(parent, ".uddl-" + Guid.NewGuid().ToString("N") + ".tmp");
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.Publish(path, temporary, bytes, replace, Checkpoint, projectionReaderAccess);
            return;
        }
        Checkpoint("before-write:" + Path.GetFileName(path));
        // Temp remnants are preserved on failure for explicit diagnosis/recovery.
        using (var stream = ProductStorageEventLog.ObserveIo(path, "CREATE", () =>
            privateCredential && OperatingSystem.IsWindows()
                ? CreateCredentialTemporary(temporary)
                : new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough), null))
        {
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            ProductStorageEventLog.Run(path,"WRITE",()=>stream.Write(bytes),true);
            ProductStorageEventLog.Run(path,"FLUSH",()=>stream.Flush(flushToDisk:true),true);
        }
        Checkpoint("after-flush:" + Path.GetFileName(path));
        // If the recovery root disappeared, fail the rename. Never recreate
        // it via generic sibling staging after the temporary file was flushed.
        MoveCore(temporary, path, replace, createParent: !identityMember);
        Checkpoint("after-publish:" + Path.GetFileName(path));
    }
    /// <summary>Verify unchanged existing bytes and flush their file data. This is a
    /// current observation/flush, not proof of historical publication or restore freshness.
    /// Callers must separately complete the required namespace/head protocol.</summary>
    internal void Confirm(string path, byte[] expected)
    {
        ArgumentNullException.ThrowIfNull(expected);
        Paths.Safe(path);
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.Confirm(path, expected, Checkpoint);
            return;
        }
        Errors.Require(OperatingSystem.IsWindows(), "DURABILITY_UNCERTAIN", 6, "Existing-file confirmation requires the qualified Windows adapter.");
        var drive = new DriveInfo(Path.GetPathRoot(path)!);
        Errors.Require(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS",
            "DURABILITY_UNCERTAIN", 6, "Local NTFS is required for file confirmation.");
        using var stream = ProductStorageEventLog.ObserveIo(path, "READ", () =>
            new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read, 4096, FileOptions.WriteThrough), false);
        VerifyExistingBytes(stream, expected, path);
        Checkpoint("before-confirm-flush:" + Path.GetFileName(path));
        ProductStorageEventLog.Run(path,"FLUSH",()=>stream.Flush(flushToDisk:true),true);
        Checkpoint("after-confirm-flush:" + Path.GetFileName(path));
    }

    internal static void VerifyExistingBytes(FileStream stream, byte[] expected, string? path = null)
    {
        path ??= stream.Name;
        try { VerifyContent(stream, expected, path); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            ProductStorageEventLog.Failed(path, "READ", error, false);
            throw;
        }
    }

    private static void VerifyContent(FileStream stream, byte[] expected, string path)
    {
        if(stream.Length!=expected.Length)ProductStorageEventLog.Corrupt(path,"RECOVERY_REQUIRED");
        Errors.Require(stream.Length == expected.Length, "RECOVERY_REQUIRED", 4, "Existing file length differs from its authenticated identity.");
        var buffer = new byte[Math.Min(65536, Math.Max(1, expected.Length))];
        int offset = 0;
        while (offset < expected.Length)
        {
            int count = Math.Min(buffer.Length, expected.Length - offset);
            stream.ReadExactly(buffer.AsSpan(0, count));
            if(!buffer.AsSpan(0,count).SequenceEqual(expected.AsSpan(offset,count)))
                ProductStorageEventLog.Corrupt(path,"RECOVERY_REQUIRED");
            Errors.Require(buffer.AsSpan(0, count).SequenceEqual(expected.AsSpan(offset, count)),
                "RECOVERY_REQUIRED", 4, "Existing bytes differ from authenticated evidence.");
            offset += count;
        }
    }
    // Used only by the exclusively owned request journal. The immutable bytes are
    // moved, never overwritten. The deterministic intermediate name permits exact
    // restart reconciliation if either write-through rename loses its reply.
    internal static string ConfirmationSource(string path)
    {
        Paths.Safe(path);
        var pending = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
        Paths.Safe(pending);
        bool original = File.Exists(path), interrupted = File.Exists(pending);
        Errors.Require(!(original && interrupted), "RECOVERY_REQUIRED", 4, "Conflicting namespace-confirmation artifacts.");
        return interrupted ? pending : path;
    }
    internal void ConfirmNamespace(string path, byte[] expected)
    {
        var pending = Path.Combine(Path.GetDirectoryName(path)!, ".confirm-" + Path.GetFileName(path));
        var source = ConfirmationSource(path);
        Confirm(source, expected);
        if (source == path) Move(path, pending);
        // Always verify the preserved object before completing its original name.
        Confirm(pending, expected);
        Move(pending, path);
        Errors.Require(Paths.ReadBounded(path, expected.Length).AsSpan().SequenceEqual(expected),
            "RECOVERY_REQUIRED", 4, "Namespace confirmation readback differs.");
    }
    public void Move(string source, string destination, bool replace = false)
        => MoveCore(source, destination, replace, createParent: true);

    private void MoveCore(string source, string destination, bool replace, bool createParent)
    {
        Paths.Safe(source); Paths.Safe(destination);
        if (OperatingSystem.IsLinux())
        {
            LinuxDurableFiles.Move(source, destination, replace,
                createParent ? Directory : RequireSupportDirectory, Checkpoint);
            return;
        }
        if (createParent) Directory(Path.GetDirectoryName(destination)!);
        else RequireSupportDirectory(Path.GetDirectoryName(destination)!);
        Checkpoint("before-rename:" + Path.GetFileName(destination));
        if (OperatingSystem.IsWindows())
        {
            var drive = new DriveInfo(Path.GetPathRoot(destination)!);
            Errors.Require(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS", "DURABILITY_UNCERTAIN", 6, "Initial Windows durability procedure is limited to local NTFS.");
            // No COPY_ALLOWED: transitions stay on the same volume. REPLACE_EXISTING only for explicitly replaceable config/manifest.
            if (!MoveFileExW(Extended(source), Extended(destination), 8u | (replace ? 1u : 0u)))
            {
                var error = Marshal.GetLastWin32Error();
                var failure=new LedgerException(error is 80 or 183 ? "OUTPUT_EXISTS" : "IO_ERROR", error is 80 or 183 ? 4 : 6,
                    "Windows rename failed (" + error + "): " + new Win32Exception(error).Message, new { path = destination, native_error = error });
                ProductStorageEventLog.Failed(destination,"RENAME",failure);
                throw failure;
            }
        }
        else
        {
            // Portable format, but no claim of durable directory publication on an unqualified platform.
            throw new LedgerException("DURABILITY_UNCERTAIN", 6, "Filesystem publication is currently qualified only for Windows NTFS.");
        }
        Checkpoint("after-rename:" + Path.GetFileName(destination));
    }
    private static string Extended(string path) => path.Length < 260 || path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileExW(string existing, string destination, uint flags);
}

public static class StrictJson
{
    public static JsonDocument Parse(byte[] bytes, int max = 4096)
    {
        try
        {
            Errors.Require(bytes.Length <= max && !bytes.AsSpan().StartsWith(new byte[] { 239, 187, 191 }), "IDENTITY_MISMATCH", 4, "Invalid JSON length/BOM.");
            Binary.Utf8.GetString(bytes);
            var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
            try { ValidateDuplicates(doc.RootElement); return doc; } catch { doc.Dispose(); throw; }
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException) { throw new LedgerException("IDENTITY_MISMATCH", 4, "Invalid JSON/UTF-8."); }
    }
    private static void ValidateDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject()) { Errors.Require(names.Add(property.Name), "IDENTITY_MISMATCH", 4, "Duplicate JSON field."); ValidateDuplicates(property.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array) foreach (var child in element.EnumerateArray()) ValidateDuplicates(child);
    }
    public static void Fields(JsonElement root, params string[] expected)
    { Errors.Require(root.ValueKind == JsonValueKind.Object && root.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal).SetEquals(expected), "IDENTITY_MISMATCH", 4, "Missing/unknown JSON fields."); }
    public static string Text(JsonElement root, string name)
    { var e = root.GetProperty(name); Errors.Require(e.ValueKind == JsonValueKind.String, "IDENTITY_MISMATCH", 4, "Expected string."); return e.GetString()!; }
    public static long Integer(JsonElement root, string name)
    {
        var e = root.GetProperty(name); Errors.Require(e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out _) && e.GetRawText().All(c => c is >= '0' and <= '9'), "IDENTITY_MISMATCH", 4, "Expected nonnegative JSON integer."); return e.GetInt64();
    }
    public static Guid Uuid(string text, string code = "IDENTITY_MISMATCH")
    { Errors.Require(Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty && id.ToString("D") == text, code, code == "INVALID_ARGUMENT" ? 2 : 4, "Expected canonical nonzero UUID."); return id; }
    public static byte[] Hex(string text, int length, string code = "IDENTITY_MISMATCH")
    { Errors.Require(text.Length == length * 2 && text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'), code, code == "INVALID_ARGUMENT" ? 2 : 4, "Invalid lowercase hexadecimal."); return Convert.FromHexString(text); }
    public static byte[] Base64(string text, int length)
    {
        try { var bytes = Convert.FromBase64String(text); Errors.Require(bytes.Length == length && Convert.ToBase64String(bytes) == text, "IDENTITY_MISMATCH", 4, "Invalid Base64/length."); return bytes; }
        catch (FormatException) { throw new LedgerException("IDENTITY_MISMATCH", 4, "Invalid Base64."); }
    }
    public static byte[] Write(object value) => Binary.Utf8.GetBytes(JsonSerializer.Serialize(value) + "\n");
}

public sealed record LedgerBinding(string LedgerId, string GenesisHash);
public sealed record InstanceManifest(Guid InstanceId, string PublicKey, LedgerBinding? Binding)
{
    public byte[] Encode() => StrictJson.Write(new { format = "UDDL-INSTANCE-IDENTITY", version = 2, instance_guid = InstanceId.ToString("D"), public_key_hex = PublicKey,
        key_file = "signing-key.v1.json", ledger_binding = Binding == null ? null : new { ledger_id_hex = Binding.LedgerId, genesis_sha512 = Binding.GenesisHash } });
    public static InstanceManifest Decode(byte[] bytes)
    {
        using var doc = StrictJson.Parse(bytes); var r = doc.RootElement;
        StrictJson.Fields(r, "format", "version", "instance_guid", "public_key_hex", "key_file", "ledger_binding");
        Errors.Require(StrictJson.Text(r,"format") == "UDDL-INSTANCE-IDENTITY" && StrictJson.Integer(r,"version") == 2 && StrictJson.Text(r,"key_file") == "signing-key.v1.json", "IDENTITY_MISMATCH", 4, "Unsupported manifest format; legacy identities require explicit coordination, never automatic migration.");
        var id = StrictJson.Uuid(StrictJson.Text(r,"instance_guid")); var key = StrictJson.Text(r,"public_key_hex"); StrictJson.Hex(key,32);
        var b = r.GetProperty("ledger_binding"); LedgerBinding? binding = null;
        if (b.ValueKind != JsonValueKind.Null) { StrictJson.Fields(b,"ledger_id_hex","genesis_sha512"); var hash = StrictJson.Text(b,"genesis_sha512"); StrictJson.Hex(hash,64); var ledger=StrictJson.Text(b,"ledger_id_hex"); StrictJson.Hex(ledger,32); binding = new(ledger, hash); }
        return new(id,key,binding);
    }
}

public sealed class SigningIdentity(Guid instanceId, byte[] seed) : IDisposable
{
    // Public, application-wide SEC-002 obfuscation key, SHA-256 of this documented domain. It is intentionally not secret.
    private static readonly byte[] WrapKey = SHA256.HashData("UserDimensions/SEC-002/application-wide-v1/public-obfuscation-key"u8);
    public Guid InstanceId { get; } = instanceId;
    public byte[] PublicKey => Signing.PublicKey(seed);
    public byte[] Sign(byte[] message) => Signing.Sign(seed, message);
    internal byte[] CreateBlock(string ledger, Guid block, long timestamp, byte[]? body, bool compress = false) => BlockCodec.Create(ledger, block, timestamp, seed, body, compress);
    public void Dispose() => CryptographicOperations.ZeroMemory(seed);
    public static byte[] Aad(Guid id, byte[] key)
    {
        using var s = new MemoryStream(); s.Write("UDDL-ED25519-KEY-v1"u8); s.Write(Binary.GuidBytes(id)); s.Write(key); s.Write([0,19]); s.Write("application-wide-v1"u8); return s.ToArray();
    }
    public byte[] Encode()
    {
        var nonce = RandomNumberGenerator.GetBytes(12); var ciphertext = new byte[32]; var tag = new byte[16];
        using var aes = new AesGcm(WrapKey,16); aes.Encrypt(nonce,seed,ciphertext,tag,Aad(InstanceId,PublicKey));
        return StrictJson.Write(new { format="UDDL-ED25519-KEY", version=1, instance_guid=InstanceId.ToString("D"), public_key_hex=Binary.Hex(PublicKey), wrap_key_id="application-wide-v1", encryption="AES-256-GCM", nonce_b64=Convert.ToBase64String(nonce), ciphertext_b64=Convert.ToBase64String(ciphertext), tag_b64=Convert.ToBase64String(tag) });
    }
    public static SigningIdentity Decode(byte[] bytes)
    {
        using var doc = StrictJson.Parse(bytes); var r = doc.RootElement;
        StrictJson.Fields(r,"format","version","instance_guid","public_key_hex","wrap_key_id","encryption","nonce_b64","ciphertext_b64","tag_b64");
        Errors.Require(StrictJson.Text(r,"format") == "UDDL-ED25519-KEY" && StrictJson.Integer(r,"version") == 1 && StrictJson.Text(r,"wrap_key_id") == "application-wide-v1" && StrictJson.Text(r,"encryption") == "AES-256-GCM", "IDENTITY_MISMATCH", 4, "Unsupported signing-key format/key identifier.");
        var id = StrictJson.Uuid(StrictJson.Text(r,"instance_guid")); var pk = StrictJson.Hex(StrictJson.Text(r,"public_key_hex"),32);
        var nonce = StrictJson.Base64(StrictJson.Text(r,"nonce_b64"),12); var ciphertext=StrictJson.Base64(StrictJson.Text(r,"ciphertext_b64"),32); var tag=StrictJson.Base64(StrictJson.Text(r,"tag_b64"),16); var seed=new byte[32];
        try
        {
            using var aes=new AesGcm(WrapKey,16); aes.Decrypt(nonce,ciphertext,tag,seed,Aad(id,pk));
            Errors.Require(CryptographicOperations.FixedTimeEquals(Signing.PublicKey(seed),pk), "IDENTITY_MISMATCH",4,"Derived public key differs."); return new(id,seed);
        }
        catch { CryptographicOperations.ZeroMemory(seed); throw new LedgerException("IDENTITY_MISMATCH",4,"Signing key authentication or identity mismatch."); }
    }
    public static SigningIdentity Create() => new(Guid.NewGuid(), RandomNumberGenerator.GetBytes(32));
}

internal sealed class IdentityLease : IDisposable
{
    private static readonly HashSet<string> Active = new(StringComparer.Ordinal);
    private readonly string keyName;
    private readonly Mutex mutex;
    public IdentityLease(string key)
    {
        keyName = key;
        lock (Active) Errors.Require(Active.Add(key), "DUPLICATE_INSTANCE", 4, "Instance already active in this process.");
        Mutex? candidate = null;
        bool transferred = false;
        try
        {
            candidate = new Mutex(false, (OperatingSystem.IsWindows() ? "Global\\" : "") + "UDDL-" + Binary.Hex(SHA256.HashData(Encoding.UTF8.GetBytes(key))));
            bool acquired;
            try { acquired = candidate.WaitOne(0); }
            catch (AbandonedMutexException) { acquired = true; }
            Errors.Require(acquired, "DUPLICATE_INSTANCE", 4, "Instance already active on this host.");
            mutex = candidate;
            transferred = true;
        }
        finally
        {
            // Constructor failure, including WaitOne failure, owns no live
            // instance. Release both the handle and process registration.
            if (!transferred)
            {
                try { candidate?.Dispose(); }
                finally { lock (Active) Active.Remove(key); }
            }
        }
    }
    public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); lock (Active) Active.Remove(keyName); }
}
