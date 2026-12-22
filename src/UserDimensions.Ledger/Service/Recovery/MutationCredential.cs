using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace UserDimensions.Ledger;

// The public wrapping key is obfuscation. Service-owned storage protects the
// separate random per-instance journal key. Legacy DPAPI packets remain read-only.
internal sealed class MutationCredential : IDisposable
{
    private static readonly byte[] WrapKey = SHA256.HashData("UDDL-JOURNAL-WRAP-AES256-GCM-v2"u8);
    private readonly byte[] secret;
    private bool disposed;
    private MutationCredential(byte[] secret) => this.secret = secret;
    internal ReadOnlySpan<byte> Key
    {
        get { ObjectDisposedException.ThrowIf(disposed, this); return secret; }
    }
    private static byte[] Binding(InstanceManifest original) => SHA256.HashData(original.Encode());
    internal const string FileName = "journal-credential.v1";
    private static string FileAt(string root) => Path.Combine(Paths.Absolute(root), FileName);

    internal static void Provision(string root, InstanceManifest original, DurableFiles files)
    {
        if (original.Binding is null) throw new ArgumentException("A pinned ledger is required.");
        // Caller creates an explicit fresh service root; this method never overwrites
        // an existing credential and normal Open never calls it as a fallback.
        if (OperatingSystem.IsLinux()) LinuxServicePaths.RequirePrivateRoot(root);
        else if (OperatingSystem.IsWindows()) MutationServiceStorage.ValidatePrivateRoot(root, requireProtected: true);
        else throw new PlatformNotSupportedException();
        var packet = CreatePacket(original);
        files.PublishPrivateCredential(FileAt(root), packet);
        using var expected = OpenPacket(packet, original);
        using var reopened = Open(root, original);
        if (!CryptographicOperations.FixedTimeEquals(expected.Key, reopened.Key))
            throw new LedgerException("RECOVERY_REQUIRED", 4, "New journal credential did not reopen exactly.");
    }

    // Reset activation retains this exact credential packet before any installation.
    // This creates no file; an interrupted activation must reopen its retained
    // packet, never call this as recovery for missing original evidence.
    internal static byte[] CreatePacket(InstanceManifest original)
    {
        if (original.Binding is null) throw new ArgumentException("A pinned ledger is required.");
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var packet = new byte[100];
            "UDDLKEY2"u8.CopyTo(packet);
            Binding(original).CopyTo(packet, 8);
            var nonce = packet.AsSpan(40, 12);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(WrapKey, 16);
            aes.Encrypt(nonce, key, packet.AsSpan(52, 32), packet.AsSpan(84, 16), packet.AsSpan(0, 40));
            using var readback = OpenPacket(packet, original);
            Errors.Require(CryptographicOperations.FixedTimeEquals(key, readback.Key),
                "JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Wrapped journal credential did not reopen exactly.");
            return packet;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static MutationCredential OpenPacket(byte[] packet, InstanceManifest original)
    {
        var binding = Binding(original);
        Errors.Require(original.Binding is not null && packet.Length is > 40 and <= 4096 &&
            CryptographicOperations.FixedTimeEquals(packet.AsSpan(8, 32), binding),
            "JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Journal credential binding mismatch.");
        if (packet.AsSpan(0, 8).SequenceEqual("UDDLKEY1"u8) && OperatingSystem.IsWindows())
        {
            var legacy = Unprotect(packet.AsSpan(40).ToArray(), binding);
            if (legacy.Length == 32) return new(legacy);
            CryptographicOperations.ZeroMemory(legacy);
            throw new LedgerException("JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Legacy credential size mismatch.");
        }
        Errors.Require(packet.Length == 100 && packet.AsSpan(0, 8).SequenceEqual("UDDLKEY2"u8),
            "JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Unsupported journal credential format.");
        var secret = new byte[32];
        try
        {
            using var aes = new AesGcm(WrapKey, 16);
            aes.Decrypt(packet.AsSpan(40, 12), packet.AsSpan(52, 32), packet.AsSpan(84, 16), secret, packet.AsSpan(0, 40));
            return new(secret);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(secret);
            throw new LedgerException("JOURNAL_CREDENTIAL_UNAVAILABLE", 4, "Journal credential authentication failed.");
        }
    }

    internal static MutationCredential Open(string root, InstanceManifest original)
    {
        try
        {
            if (OperatingSystem.IsLinux()) LinuxServicePaths.RequirePrivateFile(FileAt(root));
            else if (OperatingSystem.IsWindows()) MutationServiceStorage.ValidatePrivateFile(FileAt(root));
            else throw new PlatformNotSupportedException();
            return OpenPacket(Paths.ReadBounded(FileAt(root), 4096), original);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception or CryptographicException)
        {
            throw new LedgerException("JOURNAL_CREDENTIAL_UNAVAILABLE", 4,
                "The original journal credential must be restored under the original service identity; it was not replaced.");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { internal int Length; internal IntPtr Data; }
    [SupportedOSPlatform("windows")]
    private static byte[] Unprotect(byte[] input, byte[] entropy)
    {
        var source = new Blob { Length = input.Length, Data = Marshal.AllocHGlobal(input.Length) };
        var binding = new Blob { Length = entropy.Length, Data = IntPtr.Zero };
        var output = new Blob();
        try
        {
            binding.Data = Marshal.AllocHGlobal(entropy.Length);
            Marshal.Copy(input, 0, source.Data, input.Length);
            Marshal.Copy(entropy, 0, binding.Data, entropy.Length);
            bool ok = CryptUnprotectData(ref source, IntPtr.Zero, ref binding, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (output.Length is < 1 or > 4096) throw new CryptographicException("Unexpected protected credential size.");
            var result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (source.Data != IntPtr.Zero) { try { for (int i = 0; i < input.Length; i++) Marshal.WriteByte(source.Data, i, 0); } finally { Marshal.FreeHGlobal(source.Data); } }
            if (binding.Data != IntPtr.Zero) Marshal.FreeHGlobal(binding.Data);
            if (output.Data != IntPtr.Zero)
            {
                try { if (output.Length is > 0 and <= 4096) for (int i = 0; i < output.Length; i++) Marshal.WriteByte(output.Data, i, 0); }
                finally { _ = LocalFree(output.Data); }
            }
        }
    }
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, ref Blob entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        CryptographicOperations.ZeroMemory(secret);
    }
}
