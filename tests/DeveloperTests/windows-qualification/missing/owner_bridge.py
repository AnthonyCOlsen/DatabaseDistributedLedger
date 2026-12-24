"""Inactive private owner-side orchestration. No SCM, installer, storage or process APIs.

Only the separately reviewed trusted parent may provide the operations below.
There is deliberately no default provider, CLI or grant. Do not load a provider
from product files. Inputs here are private, never an alternate log or score.
"""
from dataclasses import dataclass
from hashlib import sha256
import asyncio
import json
import math
import re

from binding import Hold, require, nonzero
from restart_join import graded_cut, restart_events


class EarlierEpisode(Hold):
    """Observed activity before OPEN. Do not attribute it to this call."""


@dataclass(frozen=True)
class Registration:
    # From independent stopped SCM checks plus read-back of original resources.
    job: str
    registry: str
    registry_digest: str
    target_digest: str
    location: str
    dispatch: str
    sid: str
    receipt_id: tuple
    receipt_digest: str
    configuration: str

    def match(self, lease):
        require(self.job == str(lease.base) and self.registry == nonzero(lease.fixture.registry_id)
                and self.registry_digest == lease.registry_pin and self.target_digest == lease.binding
                and self.location == nonzero(lease.bound_location) and self.sid == lease.fixture.service_sid
                and self.dispatch == f'"{lease.package / "ledgerctl.exe"}" service dispatch --registry "{lease.fixture.registry}"'
                and len(self.receipt_id) == 2 and self.receipt_id[1]
                and all(re.fullmatch("[a-f0-9]{64}", v) for v in
                        (self.receipt_digest, self.configuration, self.registry_digest, self.target_digest)),
                "wrong retained installation")


@dataclass(frozen=True)
class Stopped:
    # Parent binds the retained process handle, exit code and SCM state separately.
    registration: Registration
    service_pid: int
    host_pid: int
    host_start: str
    host_exit: int

    def match(self, lease):
        self.registration.match(lease)
        require(type(self.service_pid) is int and self.service_pid == 0 and
                self.host_pid == lease.pid > 0 and self.host_start == lease.incarnation and
                type(self.host_exit) is int and self.host_exit == 0 and not lease.pending_read,
                "unconfirmed clean stopped owner")


class Window:
    """Already-qualified, deduplicated retained originals, including rotated segments.
    Health, time, sequence, path, process identity and completeness must be
    established by the parent collector. Comparison here cannot supply them.
    """
    def __init__(self, service, database, earlier=None):
        self.service = tuple(service)
        self.records = {}
        self.rows = []
        for sink, originals in (("SERVICE",self.service), ("DATABASE",tuple(database))):
            require(originals, "missing route")
            for line in originals:
                require(type(line) is bytes and line.endswith(b"\n") and line.count(b"\n")==1,
                        "incomplete original")
                row = json.loads(line.decode("utf-8"))
                key = nonzero(row["record_id"])
                require(row["sink"] == sink and key not in self.records, "misrouted or duplicate")
                self.records[key] = (sink, sha256(line).digest())
                self.rows.append(row)
        if earlier is not None:
            require(earlier.records.items() <= self.records.items(), "lost or replaced record")

    def check_before_call(self, original, lease):
        for row in self.rows:
            if (row["record_id"] not in original.records and
                    row["event"] in {"REPLAY_REQUESTED","REPLAY_STARTED","REPLAY_COMPLETED"} and
                    row["database_id"] == lease.target["instance_guid"] and
                    row["location_id"] == lease.bound_location):
                raise EarlierEpisode("replay activity before measured OPEN")


class RecoveryOwner:
    """Pass to lifecycle.case only under the independent fixture parent."""
    def __init__(self, parent, runner):
        self.parent, self.runner = parent, runner
        self.work_deadline, self.cleanup_deadline = parent.work_deadline, parent.cleanup_deadline
        self.probe_digest, self.probe_fileid = parent.probe_digest, parent.probe_fileid
        self.phase = "new"
        self.child_requested = False

    def _take(self, prior, current):
        require(self.phase == prior, "wrong owner phase or repeated call")
        self.phase = current

    def claim_case_once(self):
        self._take("new","claimed")
        require(asyncio.get_running_loop().time() < self.work_deadline < self.cleanup_deadline
                and math.isfinite(self.cleanup_deadline), "no bounded cleanup reserve")
        self.parent.claim_case_once()  # one fresh job, no other side effects

    async def graded_baseline(self):
        self._take("claimed","baseline")
        # Require a stopped but still registered baseline. No second seed.
        (self.old, saved, status, checkpoint, blocks, spool) = await self.parent.baseline_and_stop_once()
        self.first = await self.parent.stopped_observation()
        self.first.match(self.old)
        self.original = self.last = Window(*await self.parent.qualified_originals("baseline"))
        _, image = await self.old.read(graded_cut,self.old,saved,status,checkpoint,blocks,self.runner)
        self.old.phase = "baseline-drained"
        self.phase = "graded"
        return self.old,status,blocks,image,spool,frozenset(self.original.records)

    async def _still_stopped(self):
        evidence = await self.parent.stopped_observation()
        evidence.match(self.old)
        require(evidence == self.first, "changed stopped binding")

    async def preservation_barrier(self, original):
        self._take("graded","preserving")
        await self._still_stopped()
        # Parent must retain this exact closed synthetic file without overwrite.
        await self.parent.preserve_closed_once(original)
        self.phase = "preserved"

    async def normal_restart_once(self):
        self._take("preserved","restarting")
        await self._still_stopped()
        self.new, registration = await self.parent.restart_installed_once()
        registration.match(self.new)
        require(registration == self.first.registration and self.new.base == self.old.base
                and self.new.incarnation != self.old.incarnation, "wrong restart")
        self.ready = self.last = Window(*await self.parent.qualified_originals("restart-host"),
                                        earlier=self.last)
        restart_events(self.original.service,self.ready.service,self.old.host_id,self.new.host_id)
        self.phase = "restarted"
        return self.new

    async def retain_window(self, name):
        prior = {"pre-client":"restarted","before-open":"pre-client","after-read":"before-open"}
        self._take(prior[name],name)
        self.last = Window(*await self.parent.qualified_originals(name),earlier=self.last)
        if name != "after-read":
            self.last.check_before_call(self.original,self.new)

    def child_once(self, argv, cwd):
        require(self.phase == "pre-client" and not self.child_requested, "unexpected child")
        self.child_requested = True
        return self.parent.child_once(argv,cwd)

    async def live_identity(self, child):
        return await self.parent.live_identity(child)

    async def observe_client(self, child, exe, ledger):
        return await self.parent.observe_client(child,exe,ledger)

    async def record_present_without_open(self):
        await self.parent.record_present_without_open()

    async def stop_and_drain_once(self, live_status):
        self._take("after-read","stopping")
        stopped, writers = await self.parent.stop_and_drain_once(live_status)
        stopped.match(self.new)
        require(stopped.registration == self.first.registration, "lost registration")
        end = Window(*await self.parent.qualified_originals("final"),earlier=self.last)
        restart_events(self.original.service,self.ready.service,self.old.host_id,self.new.host_id,
                       drained=end.service)
        self.phase = "drained"
        return end.rows,writers

    async def reconcile_attribution(self, replay, saved):
        self._take("drained","joining")
        # Negative prechecks alone never prove causation. Original independent
        # OPEN interval + connection/attempt + target evidence remains required.
        return await self.parent.reconcile_attribution(replay,saved)

    async def close_and_verify_removal_once(self):
        require(self.phase != "closing", "duplicate removal")
        self.phase = "closing"
        await self.parent.close_and_verify_removal_once()
