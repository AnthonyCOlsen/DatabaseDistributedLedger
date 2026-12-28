using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Security.Cryptography;
using UserDimensions.Ledger;

internal static partial class Tests
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr RoleProbe(byte[] id, int length);

    internal static int McpBridgeRole(string path, string pin)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return 2;
        var image = File.ReadAllBytes(path);
        if (Convert.ToHexStringLower(SHA256.HashData(image)) != pin) return 3;
        using var pe = new PEReader(new MemoryStream(image));
        var metadata = pe.GetMetadataReader();
        var expected = metadata.GetGuid(metadata.GetModuleDefinition().Mvid);
        var ordinary = typeof(MutationNativeBridge);
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        const string name = "EmbeddedReadRoleV1";
        if (expected == Guid.Empty || expected == ordinary.Module.ModuleVersionId ||
            ordinary.GetMethod(name, flags) != null) return 4;

        IntPtr Probe()
        {
            var context = new AssemblyLoadContext(null, isCollectible: true);
            var assembly = context.LoadFromStream(new MemoryStream(image));
            var type = assembly.GetType(ordinary.FullName!, throwOnError: true)!;
            if (assembly.FullName != ordinary.Assembly.FullName || type == ordinary ||
                AssemblyLoadContext.GetLoadContext(assembly) != context) throw new InvalidOperationException();
            var role = type.GetMethod(name, flags)!;
            var probe = Marshal.GetDelegateForFunctionPointer<RoleProbe>(role.MethodHandle.GetFunctionPointer());
            var entry = probe(expected.ToByteArray(), 16);
            if (entry == IntPtr.Zero || entry != type.GetMethod("Invoke")!.MethodHandle.GetFunctionPointer() ||
                entry == ordinary.GetMethod("Invoke")!.MethodHandle.GetFunctionPointer() ||
                probe(ordinary.Module.ModuleVersionId.ToByteArray(), 16) != IntPtr.Zero ||
                probe(expected.ToByteArray(), 15) != IntPtr.Zero) throw new InvalidOperationException();
            GC.KeepAlive(context);
            return entry;
        }

        if (Probe() == Probe()) throw new InvalidOperationException("Distinct loads shared Invoke.");
        Console.WriteLine("PASS pinned image, same-name ordinary excluded, two independent entry addresses, wrong ID/length refused");
        return 0;
    }
}
