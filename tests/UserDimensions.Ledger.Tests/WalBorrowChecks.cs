#if UDDL_WAL_TARGET_READER
using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.WalMaintenanceProbe;
using Preflight = UserDimensions.Ledger.WalOfflinePreflight;
using Guards = UserDimensions.Ledger.BorrowedWalGuards;

internal static partial class WalMaintenanceTests
{
    // A real read-only stream stands in for each owner's already open file.
    // Identity and ownership are simulated. No service endpoint or OS changes.
    private sealed class Originals
    {
        private readonly Dictionary<string, (FileStream File, byte[] Bytes)> owned = [];

        public void Add(string key, byte[] bytes)
        {
            var path = Path.Combine(Environment.CurrentDirectory, key);
            using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                output.Write(bytes);
            var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
            file.Position = 1;
            owned.Add(key, (file, bytes));
        }
        public SafeFileHandle this[string key] => owned[key].File.SafeFileHandle;
        public void Unchanged()
        {
            foreach (var (_, (file, bytes)) in owned)
            {
                Require(file.Position == 1 && !file.SafeFileHandle.IsClosed && !file.CanWrite);
                var current = ProjectionStagingWriter.ReadClosedBytes(file.SafeFileHandle, bytes.Length);
                Require(current is not null && current.AsSpan().SequenceEqual(bytes) && file.Position == 1);
            }
        }
        public void Close()
        {
            foreach (var (_, (file, _)) in owned) file.Dispose();
        }
        public void CheckRelease()
        {
            foreach (var (name, (_, bytes)) in owned)
            {
                using var fresh = new FileStream(name, FileMode.Open, FileAccess.Read, FileShare.None);
                Require(SHA256.HashData(fresh).AsSpan().SequenceEqual(SHA256.HashData(bytes)));
            }
        }
    }

    private sealed class OtherClaim(IClaim actual) : IClaim
    {
        public Part Resource => actual.Resource;
        public Attempt? Current => actual.Current;
        public void Dispose() => throw new InvalidOperationException();
    }

    private sealed class Owner(Originals originals, Offline actors) : Guards.IOwner
    {
        internal Part? Missing, Substitute, WrongIdentity, Lose;
        internal string Registry = "registry", Fence = "fence";
        internal bool Alias;
        internal int Loans, Verified;
        public Guards.Loan? Borrow(IClaim claim)
        {
            Require(actors.Live.TryGetValue(claim.Resource, out var now) && ReferenceEquals(now, claim.Current));
            Loans++;
            if (claim.Resource == Missing) return null;
            var key = claim.Resource switch
            {
                Part.NormalHost => "host",
                Part.Service => Registry,
                Part.PhysicalReaders => Fence,
                _ => throw new InvalidOperationException()
            };
            return new(claim.Resource == Substitute ? new OtherClaim(claim) : claim, originals[key]);
        }
        public string Inspect(Preflight.Original pin, Part part, SafeFileHandle file)
        {
            Require(actors.Live.ContainsKey(part) && !file.IsClosed && !file.IsInvalid);
            Verified++;
            if (part == Lose && actors.Reads != 0) return "changed";
            if (Alias && part == Part.Service) return "original host";
            if (part == WrongIdentity) return "other";
            return part switch
            {
                Part.NormalHost => "original host",
                Part.Service => "registry",
                Part.PhysicalReaders => "original fence",
                _ => throw new InvalidOperationException()
            };
        }
    }

    internal static void BorrowChecks()
    {
        Require(Path.GetFileName(Environment.CurrentDirectory).StartsWith("guard-test-", StringComparison.Ordinal)
            && !Directory.EnumerateFileSystemEntries(Environment.CurrentDirectory).Any());
        var (pin, evidence) = OriginalFixture();
        var originals = new Originals();
        try
        {
            byte[] fence = evidence.PhysicalFence.ToArray();
            byte[] wrong = fence.ToArray();
            wrong[^1] ^= 1;
            var registry = evidence.Registry.Encode();
            originals.Add("host", [0]);
            originals.Add("registry", registry);
            originals.Add("fence", fence);
            originals.Add("truncated", fence[..^1]);
            originals.Add("wrong", wrong);
            originals.Add("redirected", [..registry, 32]);

            void Case(string label, Failure? expected, Action<Owner>? change = null,
                Offline? actors = null, Binding? original = null)
            {
                actors ??= new Offline(evidence);
                var owner = new Owner(originals, actors);
                change?.Invoke(owner);
                var anchor = pin with { Binding = original ?? pin.Binding };
                var provider = new Guards(anchor, actors, owner);
                var error = FailureOf(() => RehearseDeployment(anchor, evidence.Logs, provider, default));
                if (!(expected is null ? error is null && actors.Samples == 2 && actors.Reads == 1 &&
                        owner.Loans == 3 && owner.Verified > 3 : error is Refusal r && r.Reason == expected))
                    throw new InvalidOperationException(label, error);
                Require(actors.Live.Count == 0 && actors.Released.SequenceEqual(actors.Acquired.AsEnumerable().Reverse()));
                originals.Unchanged();
                Console.WriteLine("PASS " + label);
            }

            Case("held handles and independent claim set", null);
            foreach (var part in new[] { Part.NormalHost, Part.Service, Part.PhysicalReaders })
            {
                Case("missing loan " + part, Failure.Lost, o => o.Missing = part);
                Case("different claim same role " + part, Failure.Lost, o => o.Substitute = part);
                Case("wrong original " + part, Failure.Binding, o => o.WrongIdentity = part);
                Case("changed while held " + part, Failure.Lost, o => o.Lose = part);
            }
            Case("guard description reused as registry", Failure.Binding, o => o.Registry = "host");
            Case("registry description reused as reader fence", Failure.Binding, o => o.Fence = "registry");
            Case("different descriptors reporting the same physical identity", Failure.Binding, o => o.Alias = true);
            Case("stale capture before borrowed read", Failure.Lost, actors: new(evidence) { Previous = new Attempt(pin.Binding) });
            Case("owner lost during deployment sample", Failure.Lost, actors: new(evidence) { LoseDuringSample = true });
            Case("lost service authority during custody observation", Failure.Lost, actors: new(evidence) { Lose = Part.Service });
            Case("short physical fence", Failure.Fence, o => o.Fence = "truncated");
            Case("wrong physical fence of exact size", Failure.Fence, o => o.Fence = "wrong");
            Case("claimed registry differs from actual bytes", Failure.Binding, o => o.Registry = "redirected");
            Case("no independent deployment anchor", Failure.Binding, original: pin.Binding with { DeploymentIdentity = " " });
            Case("aliased deployment and fence", Failure.Binding,
                original: pin.Binding with { DeploymentIdentity = pin.Binding.FenceIdentity });
            Case("missing launch exclusion", Failure.Conflict, actors: new(evidence) { Conflict = Part.LaunchExclusion });
            Case("stale owner after registry claim", Failure.Lost, actors: new(evidence) { Stale = Part.Service });
            Case("missing fork custody", Failure.Conflict, actors: new(evidence) { Conflict = Part.ForkCustody });
            Case("unsettled inherited debt", Failure.Custody, actors: new(evidence with
                { Logs = evidence.Logs with { UnsettledObligations = 1 } }));
            Case("unknown custody", Failure.Custody, actors: new(evidence with
                { Logs = evidence.Logs with { UnsettledObligations = null } }));
            Case("stale deployment sample", Failure.Lost, actors: new(evidence) { Reuse = true });
            Case("healthy fresh attempt after refusals", null);
        }
        finally { originals.Close(); }
        originals.CheckRelease();
        Console.WriteLine("PASS borrowed files unchanged and released only by owner");
        foreach (var role in new[] { Part.Service, Part.PhysicalReaders })
        {
            Require(Guards.ValidFlags(role, 0x40000 | 0x800) &&
                new[] { -1, 0, 0x40001, 0x40002, 0x240000 }.All(flags => !Guards.ValidFlags(role, flags)));
            Console.WriteLine("PASS no-atime read-only flags " + role);
        }
        Require(Guards.ValidFlags(Part.NormalHost, 2) && !Guards.ValidFlags(Part.NormalHost, 0) &&
            !Guards.ValidFlags(Part.Deployment, 0x40000));
        Console.WriteLine("PASS no deployment descriptor loan");
    }
}
#endif
