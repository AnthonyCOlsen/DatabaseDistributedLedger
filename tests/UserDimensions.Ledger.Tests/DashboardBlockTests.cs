using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using UDDL.DashboardHost;
using UserDimensions.Ledger;

internal static partial class Tests
{
    private sealed class ActivityClock : TimeProvider
    {
        internal long Milliseconds;
        internal Action? OnTimestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp()
        {
            OnTimestamp?.Invoke();
            return Milliseconds * TimeSpan.TicksPerMillisecond;
        }
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddMilliseconds(Milliseconds);
    }

    internal static int DashboardBlockChecks()
    {
        static void Check(bool ok, string detail)
        {
            if (!ok) throw new InvalidOperationException(detail);
        }
        static Guid Id(int n) => new(n, 0, 0, new byte[8]);
        static SignedBlock Event(int n) => new(new string('a', 64), Id(n), 10, new byte[32], 0,
            new LedgerEvent(1), [], Enumerable.Repeat((byte)n, 228).ToArray());
        static void Publish(BlockActivity owner, SignedBlock block, bool duplicate = false)
        {
            var digest = block.Hash;
            owner.Published(owner.Validated(block.Id, digest), block, digest, duplicate);
        }

        var clock = new ActivityClock();
        var key = new RegistrationSelection(Id(1), Id(2), 1);
        // Seven publications span a UTC minute boundary. Each expires only
        // after its complete second rolls out of the measured window.
        var rollingClock = new ActivityClock();
        var rolling = new BlockActivity(key, 1, rollingClock);
        for (int i = 0; i < 7; i++)
        {
            rollingClock.Milliseconds = 57500 + i * 1000;
            Publish(rolling, Event(i + 1));
            Check(rolling.Capture()!.Seconds.Sum() == i, "current partial second");
        }
        for (int second = 64; second <= 124; second++)
        {
            rollingClock.Milliseconds = second * 1000;
            var seconds = rolling.Capture()!.Seconds;
            Check(seconds.Length == 60 && seconds.Sum() == Math.Min(7, 124 - second), "rolling expiry");
        }
        var sink = new BlockActivity(key, 1, clock);
        var first = Event(1);
        Check(sink.Capture() is { Seconds.Length: 0, Recent.Length: 0 }, "partial initial second");
        clock.Milliseconds = 20;
        var signed = sink.Validated(first.Id, first.Hash);
        Check(sink.Capture()!.Recent.IsEmpty, "validation alone claimed durability");
        clock.Milliseconds = 30;
        sink.Published(signed, first, first.Hash, false);
        sink.Published(signed, first, first.Hash, false); // same completion delivered twice
        Publish(sink, first, duplicate: true);
        var mismatch = new BlockActivity(key, 99, clock);
        mismatch.Published(mismatch.Validated(first.Id, first.Hash), first, Event(2).Hash, false);
        Check(mismatch.Capture() is null, "unrelated signed bytes received credit");
        var one = sink.Capture()!.Recent.Single();
        Check(one.Id == first.Id && one.Digest == first.Hash && one.Bytes == 228 &&
            one.SignedUtcMs == 10 && one.ValidatedUtcMs == 20 && one.DurableUtcMs == 30, "pair");
        clock.Milliseconds = 999;
        Check(sink.Capture()!.Seconds.IsEmpty, "partial second counted");
        clock.Milliseconds = 1000;
        Check(sink.Capture()!.Seconds.Single() == 1, "duplicate counted");
        for (int n = 2; n <= 9; n++) Publish(sink, Event(n));
        var nine = sink.Capture()!;
        Check(nine.Recent.Select(x => x.Digest).SequenceEqual(
            Enumerable.Range(1, 9).Select(n => Event(n).Hash)), "originals");
        clock.Milliseconds = 60000;
        var measured = sink.Capture()!.Seconds;
        Check(measured.Length == 60 && measured.Sum() == 9 && measured[0] == 1 &&
            measured[1] == 8 && measured[^1] == 0, "wrong rate window");
        clock.Milliseconds = 62000;
        Check(sink.Capture()!.Seconds.All(v => v == 0), "idle after expiry");
        for (int n = 10; n <= 200; ++n) Publish(sink, Event(n));
        var ring = sink.Capture()!;
        Check(ring.Evicted == 184 && ring.Recent.Length == 16 && ring.Recent[0].Position == 185 &&
            ring.Recent[^1].Position == 200 && nine.Recent.Length == 9, "saturation or mutation");
        clock.Milliseconds += 1000;
        Check(sink.Capture()!.Seconds.Sum() == 191, "eviction lost bucket");
        clock.OnTimestamp = () => { clock.OnTimestamp = null; Publish(sink, Event(201)); };
        Check(sink.Capture() is null && sink.Capture()!.Recent[^1].Position == 201, "mixed capture");

        var late = sink.Validated(first.Id, first.Hash);
        sink.Retire();
        sink.Published(late, first, first.Hash, false);
        var replacement = new BlockActivity(key, 2, clock);
        replacement.Published(late, first, first.Hash, false);
        clock.Milliseconds += 1000;
        Check(sink.Capture() is null && replacement.Capture() is
            { Restarted: true, Seconds.Length: 0, Recent.Length: 0 }, "late completion migrated");
        Publish(replacement, first);
        clock.Milliseconds += 1000;
        Check(replacement.Capture()!.Seconds.Single() == 1, "complete interval after gap");

        static MutationDatabaseRegistration Registration(string name) =>
            new(new(Path.Combine(name, "ABC.DLDB"), name, Id(3), new string('b', 64), new string('a', 64),
                new string('c', 128)), name + "/service", name + "/cp");
        var north = Registration(OperatingSystem.IsWindows() ? @"C:\Private & One\North" : "/Private & One/North");
        var south = Registration(OperatingSystem.IsWindows() ? @"D:\Private Two\South" : "/Private Two/South");
        var publisher = new RegistrationView.Publisher(key.HostRun, key.Feed);
        ProjectionSamples? original = null;
        publisher.Publish([north, south], DateTimeOffset.UnixEpoch, (r, k, w) =>
        {
            var sample = new ProjectionSamples(k, w);
            if (ReferenceEquals(r, north)) original = sample;
            return sample;
        });
        var catalog = publisher.View.Current!;
        Publish(original!.Blocks, first);
        var reader = new DashboardReader(new DashboardObservations(publisher.View));
        var rows = reader.Capture()!.Rows;
        Check(rows[0].Activity!.Recent.Single().Reference == first.Hash[..8] + ".." + first.Hash[^8..] &&
            rows[1].Activity!.Recent.IsEmpty && rows[0].Key != rows[1].Key, "physical alias");
        // Decoded fields are available only through an exact selection, never in the shared feed.
        var schemaEvent = new LedgerEvent(0x10, Id(20), Name: "samples",
            Columns: [new(Id(21), "description", "TEXT", true, LedgerValue.Null)]);
        var rowEvent = new LedgerEvent(1, Id(20), Id(22), Fields: [
            new(Id(21), LedgerValue.Text("<sample>")), new(Id(23), LedgerValue.Integer(long.MaxValue)),
            new(Id(24), LedgerValue.Real(1.5)), new(Id(25), LedgerValue.Blob([0, 255]))]);
        var seed = Enumerable.Repeat((byte)24, 32).ToArray();
        var ledgerId = Binary.Hex(Signing.PublicKey(seed));
        SignedBlock Signed(int n, LedgerEvent e) =>
            BlockCodec.Parse(BlockCodec.Create(ledgerId, Id(n), n, seed, EventCodec.Encode(e)));
        var schemaBlock = Signed(2, schemaEvent);
        var rowBlock = Signed(3, rowEvent);
        Publish(original!.Blocks, schemaBlock);
        Publish(original!.Blocks, rowBlock);
        var observed = reader.Capture()!.Rows[0].Activity!;
        Check(observed.Recent[1].Reference == schemaBlock.Hash[..8] + ".." + schemaBlock.Hash[^8..] &&
            observed.Recent[2].Reference == rowBlock.Hash[..8] + ".." + rowBlock.Hash[^8..] &&
            observed.Recent[2].Kind == rowBlock.Event!.Kind, "signed event identity");
        Check(observed.Recent[1].Detail is { } definition && definition.Contains("samples") &&
            definition.Contains(schemaBlock.Event!.Columns![0].Name) && definition.Contains("TEXT") &&
            definition.Contains("nullable default NULL"), "stored schema");
        Check(observed.Recent[2].Detail is { } typed && typed.Contains(Id(20).ToString()) &&
            typed.Contains(rowBlock.Event!.Fields![0].ColumnId.ToString()) && typed.Contains(Id(22).ToString()) &&
            typed.Contains("INTEGER 9223372036854775807") && typed.Contains("REAL 1.5") &&
            typed.Contains("TEXT") && typed.Contains("sample") && typed.Contains("00FF") &&
            !typed.Contains("INSERT INTO"), "typed event, no inferred SQL");
        Check(DashboardEventDetail.Capture(rowEvent with {
            Fields = [new(Id(21), LedgerValue.Text(new string('a', 300)))] })!.Describe().Contains("Truncated"),
            "long text");
        var blob = new byte[] { 0xAB, 0xCD };
        var frozen = DashboardEventDetail.Capture(rowEvent with {
            Fields = [new(Id(21), LedgerValue.Blob(blob))] });
        blob[0] = 0;
        Check(frozen!.Describe().Contains("ABCD"), "detached binary value");
        var wideRow = DashboardEventDetail.Capture(rowEvent with {
            Fields = Enumerable.Range(1, 50).Select(i =>
                new RowField(Id(i), LedgerValue.Integer(long.MinValue))).ToArray() })!.Describe();
        string[] lines = wideRow.Split('\n');
        Check(wideRow.Length <= 2048 && lines.Length > 3 && lines[^1] == "Truncated" &&
            lines[2..^1].Select((line, i) =>
                line == $"Column {Id(i + 1)}: INTEGER -9223372036854775808").All(ok => ok),
            "no partial identifier or integer at display limit");
        var wideSchema = DashboardEventDetail.Capture(schemaEvent with {
            Columns = Enumerable.Range(1, 40).Select(i =>
                new ColumnDefinition(Id(i), "description", "INTEGER", false,
                    LedgerValue.Integer(long.MaxValue))).ToArray() })!.Describe();
        lines = wideSchema.Split('\n');
        Check(wideSchema.Length <= 2048 && lines.Length > 3 && lines[^1] == "Truncated" &&
            lines[2..^1].Select((line, i) => line ==
                $"Column {Id(i + 1)}: \"description\" type \"INTEGER\" not null default INTEGER 9223372036854775807")
                .All(ok => ok), "no partial column definition");
        var queue = new DashboardQueue(new(3, 64, 520192, 4194304, 5000));
        var routes = new DashboardRoutes(new object(), queue, 520192, () => true);
        routes.Admit(CancellationToken.None);
        string Read(string selection, bool events = false)
        {
            var view = routes.Requests.OpenSubscription("GET", (events ? "/events" : "/snapshot") + selection, false)
                ?? throw new InvalidOperationException("missing subscription");
            Check(queue.Produce(reader, CancellationToken.None), "capture");
            string? response = null;
            Check(view.WriteAsync(CancellationToken.None, (message, _) =>
            {
                string body = System.Text.Encoding.UTF8.GetString(message.Prefix.Span) +
                    System.Text.Encoding.UTF8.GetString(message.Snapshot.Span) +
                    System.Text.Encoding.UTF8.GetString(message.Suffix.Span);
                using var envelope = JsonDocument.Parse(events ? body["data: ".Length..] : body);
                response = envelope.RootElement.GetProperty("snapshot").GetRawText();
                return Task.CompletedTask;
            }).GetAwaiter().GetResult(), "delivery");
            view.Close();
            return response!;
        }
        string SelectRow(int index) => "?key=" + Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(rows[index].Key));
        string SelectBlock(int index) => SelectRow(index) + "&block=" + observed.Worker + ".3";
        Check(!Read("").Contains("Private"), "path in unselected catalog");
        foreach (var (index, target) in new[] { (0, north), (1, south) })
        {
            using var page = JsonDocument.Parse(Read(SelectRow(index), events: index == 1));
            Check(page.RootElement.GetProperty("registeredPath").GetString() == target.Target.DatabasePath &&
                !page.RootElement.GetProperty("rows").GetRawText().Contains("Private"), "selected path isolation");
        }
        Check(!Read("").Contains("description") && !Read("").Contains("INTEGER 9223372036854775807"), "unselected value leaked");
        using var selected = JsonDocument.Parse(Read(SelectBlock(0)));
        Check(selected.RootElement.GetProperty("detail").GetString() == observed.Recent[2].Detail &&
            !selected.RootElement.TryGetProperty("registeredPath", out _),
            "selected event");
        using var missing = JsonDocument.Parse(Read(SelectBlock(1)));
        Check(missing.RootElement.GetProperty("detail").ValueKind == JsonValueKind.Null, "alias detail");
        queue.Stop().GetAwaiter().GetResult();
        original!.Retire();
        publisher.Publish([north], DateTimeOffset.UnixEpoch, (_, k, w) => new(k, w));
        var reopened = reader.Capture()!.Rows.Single();
        Check(reopened.Key == rows[0].Key && reopened.Activity is { Gap: true, Recent.Length: 0 } &&
            publisher.View.Recent(catalog, key) is null, "worker lifetime");
        publisher.Publish([north with { }], DateTimeOffset.UnixEpoch, (_, k, w) => new(k, w));
        Check(reader.Capture()!.Rows.Single().Key != reopened.Key, "registration lifetime");
        publisher.Close();
        Check(reader.Capture() is null, "closed feed");

        const string wide = "9223372036854775807", time = "-9223372036854775808";
        static string Number(long n) => n.ToString(CultureInfo.InvariantCulture);
        var full = new DashboardBlockWindow(wide, true, time, Number(long.MaxValue - 16),
            Enumerable.Range(1, 16).Select(n => new DashboardBlock(Number(long.MaxValue - 16 + n),
                "01234567..89abcdef", 0x21, int.MaxValue, time, time, time)).ToImmutableArray(),
            Enumerable.Range(0, 60).Select(n =>
                Number(long.MaxValue / 60 + (n < long.MaxValue % 60 ? 1 : 0))).ToImmutableArray());
        var maximum = new DashboardDisplay(Id(1), Id(2), wide, DateTimeOffset.UnixEpoch,
            Enumerable.Range(1, 64).Select(n => new DashboardDisplayRow(
                $"{Id(1):N}/{Id(2):N}/{Number(long.MaxValue - n)}", "Registration " + wide,
                new(wide, wide, time, DashboardFreshness.Historical, wide)) { Activity = full }).ToImmutableArray());
        static ReadOnlyMemory<byte>? Encode(DashboardDisplay data, int size = 520192) =>
            DashboardJson.Snapshot(data, Id(3), ulong.MaxValue, false, 512, size, CancellationToken.None);
        var payload = Encode(maximum) ?? throw new InvalidOperationException("64 full rows overflowed");
        using var decoded = JsonDocument.Parse(payload);
        var json = decoded.RootElement.GetProperty("rows");
        Check(json.GetArrayLength() == 64 && json[63].GetProperty("activity").GetProperty("recent")[15]
            .GetProperty("position").GetString() == wide, "truncation or precision loss");
        Check(Encode(maximum, payload.Length - 1) is null, "partial response");
        // Pass the old, permissive limit to exercise the independent encoder ceiling.
        var extra = maximum.Rows[0] with { Key = "distinct-65" };
        Check(Encode(maximum with { Rows = maximum.Rows.Add(extra) }) is null, "65 rows");
        var partial = full with { Evicted = "0", Recent = [full.Recent[0] with { Position = "1" }],
            Seconds = ["0"] };
        Check(Encode(maximum with { Rows = [extra with { Activity = partial }] }) is not null,
            "publication in unfinished second");
        Check(Encode(maximum with { Rows = [extra with { Activity = full with { Seconds = [wide] } }] })
            is not null, "single wide bucket");
        foreach (var invalid in new[] { full with { Seconds = full.Seconds.Add("0") },
            full with { Recent = full.Recent.Add(full.Recent[0]) },
            full with { Evicted = "0" }, full with { Worker = "0" },
            full with { Seconds = [wide, "1"] }, full with { Seconds = [wide, wide] },
            full with { Evicted = wide }, partial with { Seconds = ["1", "1"] },
            partial with { Recent = [], Seconds = ["1"] } })
            Check(Encode(maximum with { Rows = [maximum.Rows[0] with { Activity = invalid }] }) is null,
                "malformed window");
        Console.WriteLine("PASS local publication, coverage, saturation, selection and payload");
        return 0;
    }
}
