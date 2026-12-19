#if UDDL_WAL_TARGET_READER
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using static UserDimensions.Ledger.WalMaintenanceProbe;
using Preflight = UserDimensions.Ledger.WalOfflinePreflight;

namespace UserDimensions.Ledger;

// Test assembly only. An independently held attempt-scoped claim is mandatory.
// A descriptor (even one matching the original inode) cannot prove flock ownership.
// Do not pass the provisioner's deployment descriptor into the service.
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal sealed class BorrowedWalGuards(Preflight.Original pin, Preflight.IOffline source,
    BorrowedWalGuards.IOwner owner) : Preflight.IOffline
{
    internal sealed record Loan(IClaim Claim, SafeFileHandle File);
    internal interface IOwner
    {
        // Return the original, still held description for this particular claim.
        Loan? Borrow(IClaim claim);
        string Inspect(Preflight.Original original, Part part, SafeFileHandle file);
    }

    private readonly Dictionary<Part, Guard> active = [];
    private sealed class Guard(BorrowedWalGuards scope, Loan loan, SafeFileHandle handle,
        Attempt attempt, Part part, string identity) : IClaim
    {
        private bool disposed;
        public Part Resource => part;
        internal SafeFileHandle Handle => handle;
        internal string Identity => identity;
        public Attempt? Current
        {
            get
            {
                if (disposed || loan.Claim.Resource != part || !ReferenceEquals(loan.Claim.Current, attempt) ||
                    handle.IsClosed || handle.IsInvalid || !ReferenceEquals(loan.File, handle) ||
                    scope.Inspect(part, loan.File) != identity) return null;
                return loan.Claim.Current;
            }
        }
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            scope.active.Remove(part);
            try { handle.DangerousRelease(); }
            finally { loan.Claim.Dispose(); }
        }
    }

    private string Inspect(Part part, SafeFileHandle file) => owner.Inspect(pin, part, file);

    public IClaim? TryHold(Attempt attempt, Part part)
    {
        if (attempt.Original != pin.Binding) throw new Refusal(Failure.Binding, part);
        if (part == Part.Deployment)
        {
            string[] ids = [pin.Binding.DeploymentIdentity, pin.Binding.HostLockIdentity, pin.Binding.FenceIdentity];
            if (ids.Any(string.IsNullOrWhiteSpace) || ids.Distinct(StringComparer.Ordinal).Count() != ids.Length)
                throw new Refusal(Failure.Binding, part);
        }
        var claim = source.TryHold(attempt, part);
        if (claim is null || part is not (Part.NormalHost or Part.Service or Part.PhysicalReaders)) return claim;
        bool added = false;
        SafeFileHandle? handle = null;
        try
        {
            if (claim.Resource != part || !ReferenceEquals(claim.Current, attempt)) throw new Refusal(Failure.Lost, part);
            var loan = owner.Borrow(claim);
            if (loan is null || !ReferenceEquals(loan.Claim, claim) || loan.File.IsClosed || loan.File.IsInvalid)
                throw new Refusal(Failure.Lost, part);
            handle = loan.File;
            handle.DangerousAddRef(ref added);
            var id = Inspect(part, loan.File);
            if (handle.IsClosed || handle.IsInvalid || string.IsNullOrWhiteSpace(id) ||
                id == pin.Binding.DeploymentIdentity ||
                part == Part.NormalHost && id != pin.Binding.HostLockIdentity ||
                part == Part.PhysicalReaders && id != pin.Binding.FenceIdentity ||
                active.Values.Any(g => g.Identity == id || g.Handle.DangerousGetHandle() == handle.DangerousGetHandle()))
                throw new Refusal(Failure.Binding, part);
            var guard = new Guard(this, loan, handle, attempt, part, id);
            active.Add(part, guard);
            return guard;
        }
        catch (Exception primary)
        {
            try
            {
                try { if (added) handle!.DangerousRelease(); }
                finally { claim.Dispose(); }
            }
            catch (Exception release) { throw new AggregateException(primary, release); }
            throw;
        }
    }

    private void Recheck(Attempt? original)
    {
        if (original is null || active.Count != 3) throw new Refusal(Failure.Lost);
        foreach (var guard in active.Values)
            if (!ReferenceEquals(guard.Current, original)) throw new Refusal(Failure.Lost, guard.Resource);
    }

    private byte[] Read(Part role, ReadOnlySpan<byte> expected, int limit)
    {
        var guard = active[role];
        var original = guard.Current;
        if (original is null || expected.Length == 0 || expected.Length > limit)
            throw new Refusal(Failure.Lost, role);
        var bytes = ProjectionStagingWriter.ReadClosedBytes(guard.Handle, expected.Length);
        if (bytes is null || !expected.SequenceEqual(bytes) || !ReferenceEquals(guard.Current, original))
            throw new Refusal(role == Part.PhysicalReaders ? Failure.Fence : Failure.Binding, role);
        return bytes;
    }

    public Preflight.Snapshot Sample()
    {
        var current = source.Sample();
        Recheck(current.Owner);
        if (current.Registry.Identity != active[Part.Service].Identity)
            throw new Refusal(Failure.Binding, Part.Service);
        _ = Read(Part.Service, current.Registry.Bytes.Span, 2097152);
        // Preserve sample object identity for duplicate-sample refusal.
        return current;
    }

    public Evidence ReadStopped()
    {
        var original = active[Part.NormalHost].Current;
        var evidence = source.ReadStopped();
        Recheck(original);
        var expected = ProjectionReadFence.Identity(pin.Binding.Registration.Target);
        if (!expected.AsSpan().SequenceEqual(evidence.PhysicalFence.Span))
            throw new Refusal(Failure.Fence, Part.PhysicalReaders);
        var bytes = Read(Part.PhysicalReaders, expected, expected.Length);
        return evidence with { PhysicalFence = bytes };
    }

    // No acquisition or lookup by PID, no changes to flags, no reopening.
    // This class deliberately has no concrete installed loan supplier.
    [SupportedOSPlatform("linux")]
    internal abstract class LinuxOwner : IOwner
    {
        public abstract Loan? Borrow(IClaim claim);

        [DllImport("libc", EntryPoint = "fcntl", SetLastError = true)]
        private static extern int Flags(SafeFileHandle fd, int command, int unused);
        [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
        private static extern int Stat(SafeFileHandle fd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            int flags, uint fields, out LinuxServicePaths.Node held);

        public string Inspect(Preflight.Original original, Part part, SafeFileHandle file)
        {
            var uid = original.Binding.ServiceUid;
            var fd = file;
            const uint fields = 0x110f;
            if (RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
                uid is 0 or uint.MaxValue || LinuxServicePaths.EffectiveUid() != uid ||
                Flags(fd, 1, 0) != 1 || Stat(fd, "", 0x1000, fields, out var held) != 0 ||
                (held.Mask & fields) != fields || held.MountId == 0 || held.Inode == 0)
                throw new Refusal(Failure.Lost, part);
            var name = part switch
            {
                Part.NormalHost => "/run/uddl/private/normal-host.lock",
                Part.Service => original.RegistryPath,
                Part.PhysicalReaders => Path.Combine(original.Binding.Registration.Target.InstanceRoot, ProjectionReadFence.Leaf),
                _ => throw new Refusal(Failure.Binding, part)
            };
            if (name.Length > 4096 || name.Any(char.IsControl) || !Path.IsPathFullyQualified(name) ||
                Path.GetFullPath(name) != name || Path.GetFileName(name).Length == 0 ||
                (part == Part.Service && Path.GetDirectoryName(name) != original.State))
                throw new Refusal(Failure.Binding, part);
            if (!ValidFlags(part, Flags(fd, 3, 0))) throw new Refusal(Failure.Binding, part);
            if (part == Part.PhysicalReaders) _ = WalReaderFiles.Fence(name, uid);
            else LinuxServicePaths.RequirePrivateFile(name);
            var named = LinuxServicePaths.Inspect(name);
            if (!LinuxServicePaths.MatchesHost(held, named, named))
                throw new Refusal(Failure.Lost, part);
            return LinuxDurableFiles.ProjectionIdentity(fd, directory: false);
        }
    }

    // F_GETFL. Registry and fence reads require O_RDONLY | O_NOATIME.
    // A normal host description is only inspected, never read or written.
    internal static bool ValidFlags(Part part, int flags) => flags >= 0 && (flags & 0x200000) == 0 &&
        (part == Part.NormalHost ? (flags & 3) == 2 :
            part is Part.Service or Part.PhysicalReaders && (flags & (3 | 0x40000)) == 0x40000);
}
#endif
