#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.WalMaintenanceProbe;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("windows")]
internal static partial class WalMaintenanceTests
{
    // Independent, in-memory accounts of who currently excludes each actor.
    // No service, production locks, storage manager or publication endpoint.
    private static readonly Part[] Expected =
    [
        Part.Deployment, Part.LaunchExclusion, Part.NormalHost, Part.Root, Part.Identity,
        Part.Signer, Part.Service, Part.WriterDrain, Part.PhysicalReaders, Part.ServiceCustody, Part.ForkCustody
    ];
    private class Actors(Evidence evidence) : IParticipants
    {
        internal readonly List<Part> Acquired = [], Released = [];
        internal readonly Dictionary<Part, Attempt> Live = [];
        internal Part? Conflict, ThrowAt, Lose, Stale, ReleaseFault;
        internal CancellationTokenSource? Cancel;
        internal Exception? ReadError;
        internal bool Reenter;
        internal int Reads;

        public IClaim? TryHold(Attempt attempt, Part resource)
        {
            if (resource == Conflict) return null;
            if (resource == ThrowAt) throw new IOException("acquisition");
            if (!Live.TryAdd(resource, attempt)) return null;
            Acquired.Add(resource);
            return new Claim(this, resource, attempt);
        }

        public Evidence ReadStopped()
        {
            Require(Live.Count == Expected.Length && Live.Values.Distinct().Count() == 1);
            Reads++;
            if (Reenter)
            {
                var second = FailureOf(() => Rehearse(evidence.Current, evidence.Logs, this, default));
                Require(second is Refusal { Reason: Failure.Conflict, Resource: Part.Deployment });
            }
            if (ReadError is not null) throw ReadError;
            if (Lose is { } lost) Live.Remove(lost);
            Cancel?.Cancel();
            return evidence;
        }

        private sealed class Claim(Actors owner, Part resource, Attempt attempt) : IClaim
        {
            public Part Resource => resource;
            public Attempt? Current => owner.Stale == resource
                ? new Attempt(attempt.Original) : owner.Live.GetValueOrDefault(resource);
            public void Dispose()
            {
                owner.Released.Add(resource);
                owner.Live.Remove(resource);
                if (owner.ReleaseFault == resource) throw new IOException("release");
            }
        }
    }

    internal static void Run()
    {
        var target = new MutationDatabaseTarget("/fixture/db.DLDB", "/fixture/db", Id(1),
            new('a',64), new('b',64), new('c',128));
        var registration = new MutationDatabaseRegistration(target, "/host/service", "/host/checkpoints");
        var original = new Binding(Id(2), new('d',64), Id(3), 31, registration, Id(4), Id(5),
            "deployment", "original host", "original fence");
        var registry = new MutationRegistry(Id(3), "uid:31", [registration]);
        var files = Enum.GetValues<Scope>().Select(s => new Fingerprint(s, s.ToString(),
            Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(s.ToString()))))).ToArray();
        var retained = new Inventory(files, [HealthOf(Scope.ServiceLog, Id(6)), HealthOf(Scope.ForkLog, Id(7))], 0);
        var valid = new Evidence(original, registry, ProjectionReadFence.Identity(target), retained);

        void Check(string name, Actors source, Func<Exception?,bool> expected, int count = 11, int reads = 1,
            Inventory? baseline = null, Binding? binding = null, CancellationToken stop = default)
        {
            var inputs = new { original, retained, valid };
            var before = JsonSerializer.SerializeToUtf8Bytes(inputs);
            var error = FailureOf(() => Rehearse(binding ?? original, baseline ?? retained, source, stop));
            Require(expected(error) && source.Acquired.SequenceEqual(Expected.Take(count)) &&
                source.Released.SequenceEqual(Expected.Take(count).Reverse()) &&
                source.Reads == reads && source.Live.Count == 0 &&
                before.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(inputs)));
            Console.WriteLine("PASS " + name);
        }
        void Reject(string name, Evidence observed, Failure reason, Inventory? baseline = null)
            => Check(name, new(observed), e => e is Refusal r && r.Reason == reason, baseline: baseline);

        Check("complete rehearsal, no transferable authority", new(valid), e => e is null);
        Check("overlapping owner refused while evidence read", new(valid) { Reenter = true }, e => e is null);
        for (var i = 0; i < Expected.Length; ++i)
        {
            var part = Expected[i];
            Check($"conflict despite matching observations {part}", new(valid) { Conflict = part },
                e => e is Refusal { Reason: Failure.Conflict } r && r.Resource == part, i, 0);
            Check($"partial acquisition unwinds {part}", new(valid) { ThrowAt = part },
                e => e is IOException { Message: "acquisition" }, i, 0);
            Check($"prior lifetime cannot substitute {part}", new(valid) { Stale = part },
                e => e is Refusal { Reason: Failure.Lost } r && r.Resource == part, i + 1, 0);
            Check($"lost during observation {part}", new(valid) { Lose = part },
                e => e is Refusal { Reason: Failure.Lost } r && r.Resource == part);
        }

        Reject("stale installation", valid with { Current = original with { Installation = Id(8) } }, Failure.Binding);
        Reject("stale configuration", valid with { Current = original with { Configuration = new('e',64) } }, Failure.Binding);
        Reject("stale generation", valid with { Current = original with { Generation = Id(9) } }, Failure.Binding);
        Reject("stale checkpoint", valid with { Current = original with { Checkpoint = Id(9) } }, Failure.Binding);
        Reject("renamed host lock", valid with { Current = original with { HostLockIdentity = "changed" } }, Failure.Binding);
        Reject("unrelated registry", valid with { Registry = registry with { Id = Id(8) } }, Failure.Binding);
        Reject("wrong service", valid with { Registry = registry with { ServicePrincipal = "uid:32" } }, Failure.Binding);
        Reject("incomplete registry", valid with { Registry = registry with { Databases = [] } }, Failure.Binding);
        Reject("additional location", valid with { Registry = registry with { Databases = [registration,registration] } }, Failure.Binding);
        Reject("different original target", valid with { Registry = registry with
            { Databases = [registration with { Target = target with { GenesisHash = new('d',128) } }] } }, Failure.Binding);
        Reject("case-sensitive service location", valid with { Registry = registry with
            { Databases = [registration with { ServiceRoot = "/host/SERVICE" }] } }, Failure.Binding);
        Reject("wrong checkpoint location", valid with { Registry = registry with
            { Databases = [registration with { CheckpointRoot = "/host/other" }] } }, Failure.Binding);
        Reject("truncated physical reader fence", valid with { PhysicalFence = valid.PhysicalFence[..^1] }, Failure.Fence);
        Reject("wrong physical reader fence", valid with
            { PhysicalFence = ProjectionReadFence.Identity(target with { InstanceId = Id(8) }) }, Failure.Fence);
        Reject("unknown custody", valid with { Logs = retained with { UnsettledObligations = null } }, Failure.Custody);
        Reject("original ticket outstanding", valid with { Logs = retained with { UnsettledObligations = 1 } }, Failure.Custody);
        Reject("missing private inventory", valid with { Logs = retained with { Files = files[..^1] } }, Failure.Custody);
        foreach (int index in new[]{0,1})
        {
            var h = retained.Writers[index];
            var writers = retained.Writers.ToArray();
            writers[index] = HealthOf(h.Role, h.Writer, "HEALTHY");
            var running = retained with { Writers = writers };
            Reject($"settled but no closed receipt {h.Role}", valid with { Logs = running }, Failure.Custody, running);
        }
        Check("invalid precondition before acquisition", new(valid), e => e is Refusal { Reason: Failure.Binding },
            0, 0, binding: original with { Registration = registration with { AllowFirstSetup = true } });
        Check("read error releases all", new(valid) { ReadError = new IOException("read") },
            e => e is IOException { Message: "read" });
        using var cancel = new CancellationTokenSource();
        Check("canceled while held", new(valid) { Cancel = cancel }, e => e is OperationCanceledException, stop: cancel.Token);
        Check("canceled before start", new(valid), e => e is OperationCanceledException, 0, 0, stop: cancel.Token);
        Check("release error prevents success", new(valid) { ReleaseFault = Part.Signer },
            e => e is AggregateException { InnerExceptions: [IOException { Message: "release" }] });
        Check("preserve both primary and release errors", new(valid)
            { ReadError = new IOException("read"), ReleaseFault = Part.PhysicalReaders },
            e => e is AggregateException { InnerExceptions: [IOException { Message: "read" }, IOException { Message: "release" }] });
    }

    private static Exception? FailureOf(Action operation)
    {
        try { operation(); return null; }
        catch (Exception e) { return e; }
    }
    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidOperationException("Maintenance rehearsal invariant failed.");
    }
    private static Guid Id(int i) => new(i,1,1,new byte[8]);
    private static Health HealthOf(Scope role, Guid writer, string state = "CLOSED") =>
        new(role, writer, StrictJson.Write(new { schema_version=2,writer_id=writer,state,
            revision="3",captured_through="2",readable_through="2",pending_count="0",
            oldest_retained_sequence="1",retention_revision="0",error_code=(string?)null }));
}
#endif
