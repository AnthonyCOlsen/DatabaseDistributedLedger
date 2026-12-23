#if UDDL_WAL_TARGET_READER
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.ProjectionStagingWriter.WalCompatibility;

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
internal static class WalCompatibilityTests
{
    internal static void Run()
    {
        // Synthetic closed byte observations, not SQLite integrity or installed qualification.
        var target = new MutationDatabaseTarget("/fixture/db.DLDB", "/fixture/db", Id(1),
            new('a', 64), new('b', 64), new('c', 128));
        var manifest = new InstanceManifest(target.InstanceId, target.Signer,
            new(target.LedgerId, target.GenesisHash));
        var image = new byte[4096];
        "UDDL database 1\0"u8.CopyTo(image);
        image[16] = 16;
        image[18] = image[19] = 1;
        var receipt = new ProjectionInstallEvidence(Id(2), Id(3), Id(4),
            Binary.Sha512(image), new('d', 128), new('e', 128));
        var latest = new ProjectionReplayEntry(Id(2), false, "complete", Id(3));
        Journal Replay(ProjectionReplayEntry entry) => JournalOf(ProjectionReplayJournal.Encode(
            [entry], MutationCallBinding.TargetDigest(target)));
        var files = Enum.GetValues<Scope>().Select(s => new Fingerprint(s, s.ToString(),
            Binary.Hex(SHA256.HashData(Binary.Utf8.GetBytes(s.ToString()))))).ToArray();
        var inventory = new Inventory(files,
            [Writer(Scope.ForkLog, Id(5)), Writer(Scope.ServiceLog, Id(6))], 0);
        var original = new Anchor(target, 31, 2, "parent", "pinned", inventory);
        var regular = new WalReaderFiles.File(31, 2, 30, 1, 0x81a0);
        var node = new Name(target.DatabasePath, "parent", 0, regular, "pinned", image.Length,
            Lookup.LeafAbsent, Lookup.LeafAbsent, Lookup.LeafAbsent);
        var current = new Observation(target, manifest.Encode(), JournalOf(receipt.Encode(target)), Replay(latest),
            new(node, node, image), null, inventory);
        Observation FileAt(Name entry, ReadOnlyMemory<byte> data) =>
            current with { File = new(entry, entry, data) };
        void Check(string name, Observation item, Projection expected = Projection.LegacyBytesMatch,
            Layout layout = Layout.MissingBinding, Continuity logs = Continuity.InventoryMatches, Anchor? anchor = null)
        {
            var retained = anchor ?? original;
            var before = JsonSerializer.SerializeToUtf8Bytes(new { retained, item });
            var report = Inspect(retained, item);
            var repeat = Inspect(retained, item);
            if (report != new Report(expected, layout, logs) || repeat != report ||
                !before.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(new { retained, item })))
                throw new InvalidOperationException($"{name} unexpected result or changed evidence {report}");
            Console.WriteLine("PASS " + name);
        }

        Check("closed predecessor, no reader binding", current);
        var wal = image.ToArray();
        wal[18] = wal[19] = 2;
        var committed = receipt with { WalCommit = true, ImageHash = Binary.Sha512(wal) };
        Check("closed WAL byte match", FileAt(node, wal) with { Install = JournalOf(committed.Encode(target)) },
            Projection.WalBytesMatch);
        var absent = node with { NativeError = 2, Node = null, FileIdentity = null, Length = null };
        Check("verified leaf absence", FileAt(absent, default), Projection.Missing);
        foreach (int error in new[] { 1, 5, 13 })
            Check($"access or I/O errno {error}", FileAt(absent with { NativeError = error }, default),
                Projection.Inaccessible);
        Check("unknown parent", FileAt(absent with { ParentIdentity = "" }, default), Projection.Indeterminate);
        Check("indeterminate lookup", FileAt(absent with { NativeError = null }, default), Projection.Indeterminate);
        Check("not a directory", FileAt(absent with { NativeError = 20 }, default), Projection.Indeterminate);
        Check("foreign mount", FileAt(node with { Node = regular with { MountId = 3 } }, image), Projection.Indeterminate);
        Check("changed owner", FileAt(node with { Node = regular with { Owner = 32 } }, image), Projection.Indeterminate);
        Check("hard link", FileAt(node with { Node = regular with { Links = 2 } }, image), Projection.Indeterminate);
        Check("symlink", FileAt(node with { Node = regular with { Mode = 0xa1ff } }, image), Projection.Indeterminate);
        Check("group writable", FileAt(node with { Node = regular with { Mode = 0x81b0 } }, image), Projection.Indeterminate);
        Check("missing with conflicting metadata", FileAt(absent with { Node = regular }, default), Projection.Indeterminate);
        Check("contradictory absence", FileAt(absent, image), Projection.Indeterminate);
        Check("name changed during capture", current with { File = new(node, absent, image) }, Projection.Indeterminate);
        Check("different object despite identical bytes", FileAt(node with { FileIdentity = "other" }, image),
            Projection.Unrelated);
        Check("different registered path", FileAt(node with { Path = "/fixture/other.DLDB" }, image), Projection.Unrelated);
        Check("different registration", current with { Registered = target with { InstanceId = Id(9) } },
            Projection.Unrelated);
        Check("unrelated original manifest", current with { Manifest = (manifest with { InstanceId = Id(9) }).Encode() },
            Projection.Unrelated);
        Check("missing with WAL", FileAt(absent with { Wal = Lookup.Regular }, default), Projection.SidecarsPresent);
        Check("missing with SHM", FileAt(absent with { Shm = Lookup.Regular }, default), Projection.SidecarsPresent);
        Check("unknown sidecar", FileAt(node with { Wal = Lookup.Unknown }, image), Projection.Indeterminate);
        Check("journal", FileAt(node with { Journal = Lookup.Regular }, image), Projection.SidecarsPresent);
        Check("inaccessible sidecar", FileAt(node with { Shm = Lookup.Inaccessible }, image), Projection.Inaccessible);
        Check("lost access during capture", current with { File = new(node, node with { Wal = Lookup.Inaccessible }, image) },
            Projection.Inaccessible);
        Check("short read", FileAt(node, image.AsMemory(0, 12)), Projection.Indeterminate);
        Check("lookup succeeded but open denied", current with { File = new(node, node, default, 13) },
            Projection.Inaccessible);
        Check("disappeared during open", current with { File = new(node, node, default, 2) },
            Projection.Indeterminate);
        var truncated = FileAt(node with { Length = 12 }, image.AsMemory(0, 12));
        Check("bound file truncated", truncated, Projection.Corrupt);
        Check("truncation lacks predecessor identity", truncated, Projection.Indeterminate,
            anchor: original with { FileIdentity = null });
        var damaged = image.ToArray();
        damaged[0] = 0;
        Check("bound header damage", FileAt(node, damaged), Projection.Corrupt);
        Check("damage with contradictory witness", FileAt(node, damaged) with
        { Install = JournalOf((receipt with { ImageHash = Binary.Sha512(damaged) }).Encode(target)) },
            Projection.InvalidWitness);
        var divergent = image.ToArray();
        divergent[^1] = 4;
        Check("digest mismatch alone", FileAt(node, divergent), Projection.Indeterminate);
        var pending = current.Install.Witness with { Pending = new(2, new('c',64)) };
        Check("pending independent witness", current with { Install = current.Install with { Witness = pending } },
            Projection.Unsettled);
        Check("replay proposal exists", current with { Replay = current.Replay with { Proposal = Lookup.Regular } },
            Projection.Unsettled);
        Check("pending replay", current with { Replay = Replay(new(Id(2), false, "pending", null)) },
            Projection.Unsettled);
        Check("wrong terminal generation", current with { Replay = Replay(latest with { Generation = Id(9) }) },
            Projection.Unsettled);
        Check("foreign installation receipt", current with
        { Install = JournalOf(receipt.Encode(target with { InstanceId = Id(9) })) }, Projection.InvalidWitness);
        Check("changed receipt", current with { Install = current.Install with { Bytes = "{}"u8.ToArray() } },
            Projection.InvalidWitness);
        Check("malformed witnessed bytes", current with { Replay = JournalOf("[]"u8.ToArray()) },
            Projection.InvalidWitness);
        Check("absent image cannot rescue missing witness", FileAt(absent, default) with
        { Install = current.Install with { Witness = new(null, null) } }, Projection.InvalidWitness);

        var profile = new ReaderProfile(31, 32, new(new(0,1,7,1,0x8124),new(31,2,8,3,0x41e8),
            new(32,2,9,3,0x41c0),new(32,2,10,1,0x8180),new(32,2,11,1,0x8180),new(32,2,12,2,0x41c0)),
            StrictJson.Write(new { version=1,service_uid=31,reader_uid=32,database=target.DatabasePath,
                support=target.InstanceRoot,instance=target.InstanceId,signer=target.Signer,ledger=target.LedgerId,
                genesis=target.GenesisHash,support_inode="8",leaf_inode="9",lock_inode="10",health_inode="12" }));
        Check("existing matching binding", current with { Profile = profile }, layout: Layout.BindingMatches);
        Check("inconsistent reader evidence", current with { Profile = profile with { Reader = 31 } },
            layout: Layout.InvalidBinding);
        Check("invalid reader UID", current with { Profile = profile with { Reader = uint.MaxValue } },
            layout: Layout.UnsupportedIdentity);
        Check("redirected log leaf", current with { Profile = profile with
        { Nodes = profile.Nodes with { Leaf = profile.Nodes.Leaf with { Inode = 20 } } } }, layout: Layout.InvalidBinding);
        foreach (var f in files)
        {
            var changed = files.Select(i => i == f ? i with { Sha256 = new('0',64) } : i).ToArray();
            Check("changed " + f.Kind, current with { Retained = inventory with { Files = changed } },
                logs: Continuity.Changed);
        }
        Check("lost private outbox", current with { Retained = inventory with { Files = files[..^1] } },
            logs: Continuity.Incomplete);
        Check("duplicate scope identity", current with { Retained = inventory with { Files = [.. files, files[0]] } },
            logs: Continuity.Incomplete);
        Check("unknown obligations", current with { Retained = inventory with { UnsettledObligations = null } },
            logs: Continuity.Unknown);
        Check("pending ticket even if readable", current with { Retained = inventory with { UnsettledObligations = 1 } },
            logs: Continuity.Outstanding);
        var unsettled = inventory with { Writers = [Writer(Scope.ForkLog, Id(5), true), inventory.Writers[1]] };
        Check("changed writer health", current with { Retained = unsettled }, logs: Continuity.Changed);
        Check("unchanged unresolved health", current with { Retained = unsettled }, logs: Continuity.Outstanding,
            anchor: original with { Retained = unsettled });
        var wrong = inventory with { Writers = [inventory.Writers[0] with { Writer = Id(7) }, inventory.Writers[1]] };
        Check("wrong writer binding", current with { Retained = wrong }, logs: Continuity.Incomplete,
            anchor: original with { Retained = wrong });
        var invalid = inventory with { Writers = [inventory.Writers[0] with { Receipt = "{}"u8.ToArray() }, inventory.Writers[1]] };
        Check("invalid historical health", current with { Retained = invalid }, logs: Continuity.Incomplete,
            anchor: original with { Retained = invalid });
    }

    private static Guid Id(int n) => new(n, 1, 1, new byte[8]);
    private static Journal JournalOf(byte[] b) =>
        new(new(new(1, Binary.Hex(SHA256.HashData(b))), null), b, Lookup.LeafAbsent);
    private static Health Writer(Scope role, Guid writer, bool pending = false) =>
        new(role, writer, StrictJson.Write(new { schema_version=2,writer_id=writer,
            state=pending ? "RECOVERING" : "CLOSED",revision="3",captured_through="2",
            readable_through=pending ? "1" : "2",pending_count=pending ? "1" : "0",
            oldest_retained_sequence="1",retention_revision="0",error_code=(string?)null }));
}
#endif
