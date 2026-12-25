"""Offline settlement evidence. Only inert temporary JSONL files, no host or native client."""
import asyncio
import copy
import json
import os
from tempfile import TemporaryDirectory
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import replay_case
import replay_evidence as ev
import replay_trial
from replay_lease import ReplayLease
from owner_preflight import Hold


def uid(n):
    return str(UUID(int=n))


class Settlement(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cut = ev.Cut("BEFORE", uid(1), uid(2), uid(3), uid(4), uid(5),
                          "stage", "old", "new", uid(6))
        self.writer = uid(7)
        self.target = {"instance_guid": uid(8)}
        self.progress = dict(generation=uid(2), id=uid(3), history_revision="history", applied_event_count=8)
        self.fixture = SimpleNamespace(root=Path("db"), registry=Path("host/registry.json"),
                                       service=Path("service"), checkpoint=Path("witness"))
        self.evidence = ev.Reservation((10, 20), b"receipt", (3, b"x" * 32), uid(9))

        def row(seq, name, **details):
            return dict(writer_id=self.writer, sequence=str(seq), record_id=uid(100 + seq),
                        event=name, details=details, evidence_origin="OBSERVED",
                        database_id=uid(8), location_id=uid(9), replay_id=uid(1),
                        generation_id=uid(2), component="LEDGER_SERVICE", sink="SERVICE")

        def report(seq, value):
            return dict(row(seq, "EVENT_LOG_RESUMED", recovered_count=value, completeness="UNKNOWN",
                            unresolved_count=None), database_id=None, location_id=None, replay_id=None,
                        generation_id=None)

        self.live = [report(1, "7"), row(2, "COMPONENT_STARTED"), row(3, "COMPONENT_READY"),
                     row(4, "REPLAY_PHASE_CHANGED", phase="RECONCILING"), report(5, "8"),
                     row(6, "REPLAY_PHASE_CHANGED", phase="COMPLETE"),
                     row(7, "REPLAY_COMPLETED", checkpoint_id=uid(3))]
        self.old = dict(row(40, "PROJECTION_CHECKPOINT_COMMITTED", checkpoint_id=uid(3),
                            history_revision="history", applied_event_count="8"),
                        writer_id=uid(5), record_id=uid(4), evidence_origin="RECOVERED")
        self.restart = ev.restart_baseline(self.cut, self.writer, copy.deepcopy(self.live[:2]))

    def verify(self, reverse=False):
        # The earlier allocated segment receives the later completion.
        live, historic = Path("2026-12-25 001.jsonl"), Path("2026-12-25 002.jsonl")
        segments = {live: self.live, historic: [self.old]}
        if reverse:
            segments = {historic: self.live, live: [self.old]}

        def read(path, *args):
            if path.name.endswith(".checkpoint"):
                return b"x" * 166
            return self.evidence.raw

        def segment(path, *args):
            return (10, 20), self.encode(segments[path])

        with patch.object(ev, "inspect", return_value=(10, 20)), patch.object(ev, "read", read), \
                patch.object(ev, "witness", return_value=(4, None)), \
                patch.object(Path, "iterdir", return_value=sorted(segments)), patch.object(ev, "segment", segment):
            ev.settled(self.fixture, self.target, self.cut, self.evidence, self.progress, self.restart)

    def refused(self, label, reason="REFUSED"):
        try:
            self.verify()
        except Hold as exc:
            self.assertEqual(replay_case.first_failure(exc), (label, reason))
        else:
            self.fail("accepted invalid settlement")

    def test_both_allocations_and_zero_and_nonzero_baselines(self):
        self.verify()
        self.verify(reverse=True)
        self.live[0]["details"]["recovered_count"] = "0"
        self.live[4]["details"]["recovered_count"] = "1"
        self.restart = ev.restart_baseline(self.cut, self.writer, copy.deepcopy(self.live[:2]))
        self.verify()

    def test_unique_prepared_debt(self):
        proof = dict(Version=3, TargetDigest="target", InstallReplay=uid(1), Generation=uid(2),
                     Checkpoint=uid(3), ImageHash="new", MapHash="map", ProgressHash="progress")
        ticket = dict(Record=uid(4), Event="PROJECTION_CHECKPOINT_COMMITTED", Recovery=proof,
                      Correlation=dict(LocationId=uid(9), DatabaseId=uid(8), ReplayId=uid(1), GenerationId=uid(2)))
        prepared = {uid(4): ticket}
        state = dict(Writer=uid(5), Prepared=prepared)
        receipt = dict(map_sha512="map", progress_sha512="progress")
        with patch.object(ev, "document", return_value=state), patch.object(ev, "target_digest", return_value="target"):
            def read_ticket():
                return ev.pending_ticket(Path("eventlog"), self.target, self.cut, receipt)

            self.assertEqual(read_ticket(), self.evidence.location)
            with patch.dict(prepared, {uid(10): dict(ticket, Record=uid(10))}), self.assertRaises(Hold):
                read_ticket()
            with patch.dict(proof, ProgressHash="changed"), self.assertRaises(Hold):
                read_ticket()
            with patch.dict(ticket["Correlation"], LocationId=uid(0)), self.assertRaises(Hold):
                read_ticket()

    def test_missing_or_ambiguous_start(self):
        for rows in ([], self.live[:1], self.live[1:3], self.live[:2]*2, self.live[1:]):
            starts = sum(r["event"] == "COMPONENT_STARTED" for r in rows)
            reason = "START_CARDINALITY" if starts != 1 else "BASELINE_CARDINALITY"
            with self.subTest(size=len(rows)):
                self.expect_hold("ORDER", reason, ev.restart_baseline, self.cut, self.writer, rows)
        for wrong, reason in ((uid(5), "RESTART_WRITER"), (uid(99), "ATTRIBUTION")):
            self.expect_hold("ORDER", reason, ev.restart_baseline, self.cut, wrong, self.live[:2])

    def test_counter(self):
        for value in ("0", "7", "9", "08", "8.0", "-1", None, True, 8):
            with self.subTest(value=value), patch.dict(self.live[4]["details"], recovered_count=value):
                self.refused("ORDER", "RECOVERY_COUNT" if value in ("0", "7", "9") else "COUNTER_FORMAT")
        with patch.dict(self.live[0]["details"], recovered_count="6"):
            self.refused("ORDER", "RECOVERY_COUNT")
        with patch.dict(self.live[4]["details"], completeness="COMPLETE", unresolved_count="0"):
            self.refused("ORDER", "RECOVERY_REPORT")
        extra = dict(self.live[4], sequence="8", record_id=uid(200))
        with patch.object(self, "live", self.live + [extra]):
            self.refused("ORDER", "RECOVERY_COUNT")

    def test_missing_and_wrong_writer(self):
        for i in (0, 1, 3, 4, 5, 6):
            label = "COMPLETION" if i == 6 else "ORDER"
            with self.subTest(i=i), patch.object(self, "live", self.live[:i] + self.live[i+1:]):
                self.refused(label, "MISSING" if i == 6 else "AMBIGUOUS_SEQUENCE")
            with self.subTest(i=i), patch.dict(self.live[i], writer_id=uid(77)):
                self.refused(label, "ATTRIBUTION" if i == 6 else "AMBIGUOUS_SEQUENCE")

    def test_order_and_attribution(self):
        for a, b in ((3, 4), (4, 5), (5, 6), (4, 6)):
            with self.subTest(a=a, b=b), patch.dict(self.live[a], sequence=str(b+1)), \
                    patch.dict(self.live[b], sequence=str(a+1)):
                self.refused("ORDER", "PHASE_ORDER")
        for changes in (dict(sequence="6"), dict(record_id=uid(107)), dict(sink="DATABASE")):
            with patch.dict(self.live[4], changes):
                self.refused("ORDER", "ATTRIBUTION" if "sink" in changes else "AMBIGUOUS_SEQUENCE")
        with patch.dict(self.live[1], record_id=uid(666)):
            self.refused("ORDER", "START_CHANGED")
        with patch.dict(self.live[2], sequence="0"):
            self.refused("ORDER", "SEQUENCE")
        for i in (3, 5):
            extra = dict(self.live[i], writer_id=uid(61), record_id=uid(62))
            with patch.object(self, "live", self.live + [extra]):
                self.refused("ORDER", "RECOVERY_PHASE")
        with patch.dict(self.live[3], generation_id=uid(90)):
            self.refused("ORDER", "RECOVERY_PHASE")
        with patch.object(self, "live", self.live + [self.live[-1]]):
            self.refused("COMPLETION", "MULTIPLE")
        for field in ("replay_id", "generation_id", "database_id", "location_id"):
            with self.subTest(field=field), patch.dict(self.live[-1], {field: uid(11)}):
                self.refused("COMPLETION", field.removesuffix("_id").upper())
        with patch.dict(self.live[-1]["details"], checkpoint_id=uid(99)):
            self.refused("COMPLETION", "CHECKPOINT_ID")

    def test_exact_original_evidence(self):
        for field in ("writer_id", "record_id", "database_id", "location_id", "generation_id", "replay_id",
                      "event", "component", "sink"):
            with self.subTest(field=field), patch.dict(self.old, {field: uid(99)}):
                self.refused("CHECKPOINT", field.removesuffix("_id").upper())
        for field, reason in (("history_revision", "HISTORY_REVISION"), ("checkpoint_id", "CHECKPOINT_ID"),
                              ("applied_event_count", "APPLIED_VALUE")):
            with self.subTest(field=field), patch.dict(self.old["details"], {field: "99"}):
                self.refused("CHECKPOINT", reason)
        with patch.dict(self.old["details"], applied_event_count="08"):
            self.refused("CHECKPOINT", "APPLIED_FORMAT")
        with patch.dict(self.old, evidence_origin="OBSERVED"):
            self.refused("CHECKPOINT", "ORIGIN")
        with patch.dict(self.old, record_id=uid(22), event="OTHER"):
            self.refused("CHECKPOINT", "MISSING")
        for other, reason in ((self.old, "MULTIPLE"), (dict(self.old, record_id=uid(20), event="OTHER"),
                                                      "COMPETING_RECOVERY")):
            with patch.object(self, "live", self.live + [other]):
                self.refused("CHECKPOINT", reason)
        with patch.object(self, "evidence", ev.Reservation((1, 2), b"receipt", self.evidence.chain, uid(9))):
            self.refused("CANDIDATE")
        with patch.object(self, "evidence", ev.Reservation((10, 20), b"receipt", (4, b"x"*32), uid(9))):
            self.refused("WITNESS")

    def expect_hold(self, site, reason, fn, *args):
        try:
            fn(*args)
        except Hold as exc:
            self.assertEqual(replay_case.first_failure(exc), (site, reason))
        else:
            self.fail("expected refusal")

    def test_capture_labels(self):
        log, entry = MagicMock(), MagicMock()
        log.iterdir.return_value = [entry]
        entry.name = "001.jsonl"
        stream = entry.open.return_value.__enter__.return_value
        with patch.object(ev, "inspect") as inspect, patch.object(ev.os, "fstat") as stat:
            for error, reason in (("local path", "PATH"), ("redirected path", "REDIRECTED"),
                                  ("directory required", "DIRECTORY"),
                                  ("ordinary distinct file required", "FILE_TYPE"),
                                  ("file binding\nprivate", "REFUSED"), ("secret", "REFUSED")):
                with self.subTest(reason=reason):
                    inspect.side_effect = Hold(error)
                    self.expect_hold("CHECKPOINT", reason, ev.service_rows, log)
            identity = (1, 2)
            for data, size, before, after, reason in (
                    (b"{}\n", 3, (1, 3), identity, "FILE_BINDING"),
                    (b"{}\n", 64 * 1024 * 1024 + 1, identity, identity, "FILE_SIZE"),
                    (b"{}\n", 4, identity, identity, "LENGTH_CHANGED"),
                    (b"{}\n", 3, identity, (1, 3), "IDENTITY_CHANGED"),
                    (b"{}", 2, identity, identity, "INCOMPLETE_LINE"),
                    (b'{"a":1,"a":2}\n', 14, identity, identity, "DUPLICATE_MEMBER"),
                    (b"{}\n", 3, identity, identity, None)):
                with self.subTest(reason=reason):
                    inspect.side_effect = [identity, before, after, identity]
                    stat.return_value = SimpleNamespace(st_dev=1, st_ino=2, st_size=size)
                    stream.read.return_value = data
                    if reason:
                        self.expect_hold("CHECKPOINT", reason, ev.service_rows, log)
                    else:
                        self.assertEqual(ev.service_rows(log)[0], [{}])

    async def test_failed_order_never_allows_reopen(self):
        self.live[4]["details"]["recovered_count"] = "7"
        await self.refused_before_reopen("ORDER", "RECOVERY_COUNT")

    async def test_failed_checkpoint_never_allows_reopen(self):
        self.old["details"]["history_revision"] = "untrusted value"
        await self.refused_before_reopen("CHECKPOINT", "HISTORY_REVISION")

    async def refused_before_reopen(self, site, reason):
        async def observe(fn, *args):
            self.assertIs(fn, ev.settled)
            self.assertIs(args[-3], self.restart)
            self.verify()

        lease = SimpleNamespace(read=observe, fixture=self.fixture, target=self.target,
                                restart=self.restart, recovery_log=None, require_client=AsyncMock())
        with patch.object(replay_trial, "message", AsyncMock(return_value="reconstruct")) as msg, \
                patch.object(replay_trial, "startup_remaining", return_value=5), \
                patch.object(replay_trial, "ready", AsyncMock(return_value=self.progress)):
            try:
                await replay_trial.open_actor(lease, None, 5, [1], self.cut.replay, self.cut, self.evidence)
            except Hold as exc:
                self.assertEqual(replay_case.first_failure(exc), (site, reason))
            else:
                self.fail("unexpected recovery success")
            msg.assert_awaited_once_with(None, timeout=5)
            lease.require_client.assert_not_awaited()

    @staticmethod
    def encode(rows):
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def log_fixture(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        parent = Path(scratch.name).resolve()
        self.fixture.registry = parent / "registry.json"
        self.log = parent / "eventlog"
        self.log.mkdir()
        self.current = self.log / "2026-12-25 001.jsonl"
        self.history = self.log / "2026-12-25 002.jsonl"
        self.rotated = self.log / "2026-12-25 003.jsonl"
        self.current.write_bytes(self.encode(self.live))
        self.history.write_bytes(self.encode([self.old]))
        self.next_row = dict(self.live[2], sequence="8", record_id=uid(108), event="OPERATION_STARTED")
        lease = SimpleNamespace(fixture=self.fixture, target=self.target, restart=self.restart,
                                recovery_log=None, pending_read=False, require_client=AsyncMock(),
                                deadline=asyncio.get_running_loop().time() + 30)
        lease.read = ReplayLease.read.__get__(lease)
        self.enterContext(patch.object(ev, "committed_candidate"))
        self.enterContext(patch.object(ev, "confirmation"))
        return lease

    async def open_recovered(self, lease, failure=None):
        with patch.object(replay_trial, "message", AsyncMock(side_effect=["reconstruct", "opened", "verified"])) as msg, \
                patch.object(replay_trial, "startup_remaining", return_value=5), \
                patch.object(replay_trial, "ready", AsyncMock(return_value=self.progress)):
            trial = replay_trial.open_actor(lease, None, 5, [1], self.cut.replay, self.cut, self.evidence)
            if failure is None:
                self.assertEqual(await trial, self.progress)
                self.assertEqual(msg.await_count, 3)
                self.assertEqual(msg.await_args_list[1].args[1], "ready")
            else:
                previous = lease.recovery_log
                with self.assertRaises(failure) as caught:
                    await trial
                msg.assert_awaited_once_with(None, timeout=5)
                lease.require_client.assert_not_awaited()
                self.assertIs(lease.recovery_log, previous)
                return caught.exception

    def during_read(self, action):
        # Inject an actual file change after measuring this open handle.
        original = os.fstat
        key = self.current.stat().st_ino
        self.injected = False

        def measure(fd):
            st = original(fd)
            if st.st_ino == key and not self.injected:
                self.injected = True
                action()
            return st

        return patch.object(ev.os, "fstat", measure)

    def append(self, data):
        with self.current.open("ab") as stream:
            stream.write(data)

    async def test_complete_append_rotation_and_final_collection(self):
        lease = self.log_fixture()
        suffix = self.encode([self.next_row])
        original = self.current.read_bytes()
        with self.during_read(lambda: self.append(suffix)):
            await self.open_recovered(lease)
            self.assertTrue(self.injected)
        self.assertEqual(lease.recovery_log.segments[self.current.name][1], original + suffix)
        rotated = self.encode([dict(self.next_row, sequence="9", record_id=uid(109))])
        self.rotated.write_bytes(rotated)
        await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)
        self.assertEqual(lease.recovery_log.segments[self.rotated.name][1], rotated)
        self.assertEqual(len(lease.recovery_log.segments), 3)

    async def test_live_rotation(self):
        lease = self.log_fixture()
        with self.during_read(lambda: self.rotated.write_bytes(self.encode([self.next_row]))):
            await self.open_recovered(lease)
        self.assertIn(self.rotated.name, lease.recovery_log.segments)

    async def test_late_mandatory_evidence_never_rescues_first_capture(self):
        for missing in ("checkpoint", "completion"):
            with self.subTest(missing=missing):
                lease = self.log_fixture()
                if missing == "completion":
                    self.current.write_bytes(self.encode(self.live[:-1]))
                    late = self.encode(self.live[-1:])
                else:
                    self.history.write_bytes(b"")
                    late = self.encode([self.old])
                with self.during_read(lambda: self.append(late)):
                    error = await self.open_recovered(lease, Hold)
                self.assertTrue(self.injected)
                self.assertEqual(str(error), "missing " + missing)

    async def test_suffix_refused_before_open(self):
        for data, failure in ((self.encode([self.old]), "multiple checkpoints"),
                              (self.encode([self.live[-1]]), "multiple completions"),
                              (self.encode([dict(self.old, event="OTHER", record_id=uid(251))]), "competing recovery"),
                              (b'{"a":1,"a":2}\n', "duplicate evidence member"),
                              (b'{"event":', "partial log"), (b"invalid\n", "invalid log record"),
                              (b'{"item":NaN}\n', "invalid log record"),
                              (b'[]\n', "invalid log record")):
            with self.subTest(failure=failure):
                lease = self.log_fixture()
                with self.during_read(lambda: self.append(data)):
                    error = await self.open_recovered(lease, Hold)
                self.assertTrue(self.injected)
                self.assertEqual(str(error), failure)

    async def test_initial_partial_even_if_finished_during_read(self):
        lease = self.log_fixture()
        self.append(b"{")
        with self.during_read(lambda: self.append(b"}\n")):
            error = await self.open_recovered(lease, Hold)
        self.assertEqual(str(error), "partial log")

    async def test_live_continuity_and_final_refusals(self):
        for change, reason in (("missing", "missing log segment"), ("replacement", "file changed"),
                               ("shrink", "shorter segment"), ("rewrite", "changed log prefix"),
                               ("duplicate", "multiple checkpoints")):
            with self.subTest(change=change):
                lease = self.log_fixture()
                await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress)
                if change == "missing":
                    self.history.rename(self.log / "held")
                elif change == "replacement":
                    self.rotated.write_bytes(self.history.read_bytes())
                    self.rotated.replace(self.history)
                elif change == "shrink":
                    self.current.write_bytes(self.encode(self.live[:-1]))
                elif change == "rewrite":
                    self.current.write_bytes(self.current.read_bytes().replace(b"STARTED", b"CHANGED"))
                else:
                    self.append(self.encode([self.old]))
                error = await self.open_recovered(lease, Hold)
                self.assertEqual(str(error), reason)
                with self.assertRaisesRegex(Hold, reason):
                    await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)

    def live_measurements(self, first=None, second=None, end=None):
        # For this segment the first pass measures once. The second pass
        # measures the beginning and end of its read, with no EOF polling.
        original = os.fstat
        key = self.current.stat().st_ino
        self.measurements = []

        def measure(fd):
            st = original(fd)
            if st.st_ino != key:
                return st
            self.measurements.append(fd)
            action = (first, second, end)[len(self.measurements) - 1]
            return action(st) if action else st

        return patch.object(ev.os, "fstat", measure)

    def grow(self, data):
        def action(st):
            self.append(data)
            return st

        return action

    async def test_growth_during_both_passes_and_after_second_measurement(self):
        lease = self.log_fixture()
        original = self.current.read_bytes()
        first, second, later = [self.encode([dict(self.next_row, sequence=str(n), record_id=uid(100+n))])
                                for n in (8, 9, 10)]
        with self.live_measurements(self.grow(first), self.grow(second), self.grow(later)):
            await self.open_recovered(lease)
        self.assertEqual(len(self.measurements), 3)
        self.assertEqual(self.measurements[1], self.measurements[2])
        self.assertEqual(lease.recovery_log.segments[self.current.name][1], original + first + second)
        await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)
        self.assertEqual(lease.recovery_log.segments[self.current.name][1], original + first + second + later)

    async def test_second_suffix_must_pass_full_settlement_before_open(self):
        for data, reason in ((self.encode([self.old]), "multiple checkpoints"),
                             (self.encode([self.live[-1]]), "multiple completions"),
                             (self.encode([dict(self.old, event="OTHER", record_id=uid(251))]), "competing recovery"),
                             (self.encode([dict(self.live[2], sequence="9", record_id=uid(109))]), "ambiguous restart sequence"),
                             (b'{"event":', "partial log"), (b'{"a":1,"a":2}\n', "duplicate evidence member"),
                             (b'broken\n', "invalid log record")):
            with self.subTest(reason=reason):
                lease = self.log_fixture()
                with self.live_measurements(second=self.grow(data)):
                    error = await self.open_recovered(lease, Hold)
                self.assertEqual(str(error), reason)

    async def test_second_partial_not_completed_by_suffix(self):
        lease = self.log_fixture()
        record = self.encode([self.next_row])
        with self.live_measurements(self.grow(record[:-1]), self.grow(record[-1:])):
            error = await self.open_recovered(lease, Hold)
        self.assertEqual(str(error), "partial log")

    async def test_second_extent_refusals(self):
        def truncate(st):
            with self.current.open("r+b") as stream:
                stream.truncate(st.st_size - 1)
            return self.current.stat()

        def report(st, size, ino=None):
            return SimpleNamespace(st_dev=st.st_dev, st_ino=ino or st.st_ino, st_size=size)

        for action, reason in ((truncate, "shorter segment"),
                               (lambda st: report(st, st.st_size + 1), "file length changed"),
                               (lambda st: report(st, 64 * 1024 * 1024 + 1), "file size"),
                               (lambda st: report(st, st.st_size, st.st_ino + 1), "file binding")):
            with self.subTest(reason=reason):
                lease = self.log_fixture()
                with self.live_measurements(end=action):
                    error = await self.open_recovered(lease, Hold)
                self.assertEqual(str(error), reason)

    async def test_growth_during_closed_collection_still_refused(self):
        lease = self.log_fixture()
        await self.open_recovered(lease)
        previous = lease.recovery_log
        with self.during_read(lambda: self.append(self.encode([self.next_row]))):
            with self.assertRaisesRegex(Hold, "unstable segment"):
                await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)
        self.assertIs(lease.recovery_log, previous)

    async def test_final_collection_requires_live_capture_and_rechecks_new_suffix(self):
        lease = self.log_fixture()
        with self.assertRaisesRegex(Hold, "missing live capture"):
            await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)
        await self.open_recovered(lease)
        self.rotated.write_bytes(self.encode([self.old]))
        with self.assertRaisesRegex(Hold, "multiple checkpoints"):
            await replay_trial.check_settlement(lease, self.cut, self.evidence, self.progress, closed=True)

    async def test_short_read_size_limit_and_deadline(self):
        for size, reason in ((1, "file length changed"), (64 * 1024 * 1024 + 1, "file size")):
            with self.subTest(size=size):
                lease = self.log_fixture()
                info = self.current.stat()
                reported = SimpleNamespace(st_ino=info.st_ino, st_dev=info.st_dev,
                                           st_size=info.st_size + size)
                original = os.fstat

                def measure(fd):
                    st = original(fd)
                    return reported if st.st_ino == info.st_ino else st

                with patch.object(ev.os, "fstat", measure):
                    error = await self.open_recovered(lease, Hold)
                self.assertEqual(str(error), reason)
        lease = self.log_fixture()
        lease.deadline = asyncio.get_running_loop().time() - 1
        with patch.object(ev, "service_rows") as scan:
            await self.open_recovered(lease, TimeoutError)
            scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
