"""Offline settlement evidence. No host, storage or native client required."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch
from uuid import UUID

import replay_case
import replay_evidence as ev
import replay_trial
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
            if path in segments:
                return b"".join(json.dumps(r).encode() + b"\n" for r in segments[path])
            if path.name.endswith(".checkpoint"):
                return b"x" * 166
            return self.evidence.raw

        with patch.object(ev, "inspect", return_value=(10, 20)), patch.object(ev, "read", read), \
                patch.object(ev, "witness", return_value=(4, None)), \
                patch.object(Path, "iterdir", return_value=()), patch.object(Path, "glob", return_value=sorted(segments)):
            ev.settled(self.fixture, self.target, self.cut, self.evidence, self.progress, self.restart)

    def refused(self, label):
        try:
            self.verify()
        except Hold as exc:
            self.assertEqual(replay_case.first_failure(exc), (label, "REFUSED"))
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
            with self.subTest(size=len(rows)), self.assertRaises(Hold):
                ev.restart_baseline(self.cut, self.writer, rows)
        for wrong in (uid(5), uid(99)):
            with self.assertRaises(Hold):
                ev.restart_baseline(self.cut, wrong, self.live[:2])

    def test_counter(self):
        for value in ("0", "7", "9", "08", "8.0", "-1", None, True, 8):
            with self.subTest(value=value), patch.dict(self.live[4]["details"], recovered_count=value):
                self.refused("ORDER")
        with patch.dict(self.live[0]["details"], recovered_count="6"):
            self.refused("ORDER")
        with patch.dict(self.live[4]["details"], completeness="COMPLETE", unresolved_count="0"):
            self.refused("ORDER")
        extra = dict(self.live[4], sequence="8", record_id=uid(200))
        with patch.object(self, "live", self.live + [extra]):
            self.refused("ORDER")

    def test_missing_and_wrong_writer(self):
        for i in (0, 1, 3, 4, 5, 6):
            label = "COMPLETION" if i == 6 else "ORDER"
            with self.subTest(i=i), patch.object(self, "live", self.live[:i] + self.live[i+1:]):
                self.refused(label)
            with self.subTest(i=i), patch.dict(self.live[i], writer_id=uid(77)):
                self.refused(label)

    def test_order_and_attribution(self):
        for a, b in ((3, 4), (4, 5), (5, 6), (4, 6)):
            with self.subTest(a=a, b=b), patch.dict(self.live[a], sequence=str(b+1)), \
                    patch.dict(self.live[b], sequence=str(a+1)):
                self.refused("ORDER")
        for changes in (dict(sequence="6"), dict(record_id=uid(107)), dict(sink="DATABASE")):
            with patch.dict(self.live[4], changes):
                self.refused("ORDER")
        for i in (3, 5):
            extra = dict(self.live[i], writer_id=uid(61), record_id=uid(62))
            with patch.object(self, "live", self.live + [extra]):
                self.refused("ORDER")
        with patch.dict(self.live[3], generation_id=uid(90)):
            self.refused("ORDER")
        with patch.object(self, "live", self.live + [self.live[-1]]):
            self.refused("COMPLETION")
        with patch.dict(self.live[-1], generation_id=uid(11)):
            self.refused("COMPLETION")

    def test_exact_original_evidence(self):
        for field in ("writer_id", "record_id", "database_id", "location_id", "generation_id", "replay_id"):
            with self.subTest(field=field), patch.dict(self.old, {field: uid(99)}):
                self.refused("CHECKPOINT")
        for field in ("history_revision", "checkpoint_id", "applied_event_count"):
            with self.subTest(field=field), patch.dict(self.old["details"], {field: "99"}):
                self.refused("CHECKPOINT")
        with patch.dict(self.old, evidence_origin="OBSERVED"):
            self.refused("CHECKPOINT")
        for other in (self.old, dict(self.old, record_id=uid(20), event="OTHER")):
            with patch.object(self, "live", self.live + [other]):
                self.refused("CHECKPOINT")
        with patch.object(self, "evidence", ev.Reservation((1, 2), b"receipt", self.evidence.chain, uid(9))):
            self.refused("CANDIDATE")
        with patch.object(self, "evidence", ev.Reservation((10, 20), b"receipt", (4, b"x"*32), uid(9))):
            self.refused("WITNESS")

    async def test_failed_order_never_allows_reopen(self):
        self.live[4]["details"]["recovered_count"] = "7"
        async def observe(fn, *args):
            self.assertIs(fn, ev.settled)
            self.assertIs(args[-1], self.restart)
            self.verify()

        lease = SimpleNamespace(read=observe, fixture=self.fixture, target=self.target,
                                restart=self.restart, require_client=AsyncMock())
        with patch.object(replay_trial, "message", AsyncMock(return_value="reconstruct")) as msg, \
                patch.object(replay_trial, "startup_remaining", return_value=5), \
                patch.object(replay_trial, "ready", AsyncMock(return_value=self.progress)):
            with self.assertRaises(Hold):
                await replay_trial.open_actor(lease, None, 5, [1], self.cut.replay, self.cut, self.evidence)
            msg.assert_awaited_once_with(None, timeout=5)
            lease.require_client.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
