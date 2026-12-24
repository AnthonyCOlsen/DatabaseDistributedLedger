"""Candidate in-process callbacks only. No process launcher, installer or mutable IO."""
import asyncio
import os
from pathlib import Path
import time

import binding
from binding import ROLE, require, nonzero
from owned_image import (before_open, detached, recovered, seal,
                         PresentBeforeOpen)


class ProjectorUnavailable(binding.Hold):
    """Exact native unavailability. This sample did not qualify reconstruction."""


def unique_record(rows, name):
    hits = [r for r in rows if r["event"] == name]
    require(len(hits) == 1, "missing or ambiguous reconstruction record")
    return hits[0]


def correlate(rows, prior_ids, writers, target, location, cut):
    """Only consume independently qualified records for this job and both routes.
    A missing or ambiguous join is a hold, never a product verdict here.
    """
    current = [r for r in rows if r["record_id"] not in prior_ids and
               r["writer_id"] in writers and r["sink"] == writers[r["writer_id"]] and
               r["evidence_origin"] == "OBSERVED" and r["database_id"] == target["instance_guid"]
               and r["location_id"] == location]
    done = unique_record([r for r in current if r["generation_id"] == cut[1] and
                          r["details"].get("checkpoint_id") == cut[0]], "REPLAY_COMPLETED")
    rid = nonzero(done["replay_id"])
    replay = [r for r in current if r["replay_id"] == rid]
    for name in ("REPLAY_REQUESTED","REPLAY_STARTED"):
        require(unique_record(replay,name)["details"]["reason"] == "MISSING_DATABASE",
                "not an evidenced missing-image episode")
    require(not any(r["event"] == "REPLAY_FAILED" for r in replay), "conflicting replay result")
    require(any(r["event"] == "FILE_MISSING_DETECTED" and r["details"]["artifact"] == "DATABASE"
                for r in current), "missing-file trigger not attributed")
    cp = unique_record([r for r in current if r["generation_id"] == cut[1] and
                        r["details"].get("checkpoint_id") == cut[0]],"PROJECTION_CHECKPOINT_COMMITTED")
    # Public status has a numeric count. EventLogSchema.Number is invariant decimal text.
    require(cp.get("replay_id") == rid and cp["details"]["history_revision"] == cut[2] and
            type(cut[3]) is int and cut[3] > 0 and
            cp["details"].get("applied_event_count") == str(cut[3]), "wrong checkpoint evidence")
    return rid


async def host_again(lease, base, runner, spool_id):
    """Run only after the installer, registration, stop and receipt are reverified by owner."""
    require(lease.phase == "launched" and lease.host_id != base.host[2]
            and lease.incarnation != base.host[1], "not an independently restarted host")
    # Compare the HOST QPC against QPC. The outer timeout_at still owns the job bound.
    async with asyncio.timeout(min(lease.deadline-asyncio.get_running_loop().time(),
                                   lease.started+300-time.perf_counter())):
        obs = await lease.observe("service",lease.pid,lease.started)
        require(obs.executable == lease.package/"ledgerctl.exe" and
                obs.incarnation == lease.incarnation and obs.writer_id == lease.host_id,
                "wrong restarted host")
        await lease.read(runner.checks.readiness_pair,obs.records,lease.started,obs.writer_id)
        lease.service_writer = obs.writer_id
    # Do not run require_owned_host_ready() a second time. Its last operation
    # provisions a *new* client spool. Keep the exact prior one on restart.
    spool = Path(os.environ["APPLICATION_ROOT"])/"UDDL/ClientRequests"/lease.binding
    require(await lease.read(runner.checks.inspect,spool,True) == spool_id, "changed client profile")
    await lease.recheck_package()
    await lease.read(before_open,lease,runner.checks,base)
    lease.phase = "recovery-host-ready"


async def exercise(lease, base, runner, controller, owner, exe_sha, exe_id):
    """owner is a future trusted supervisor, not a CLI or candidate-supplied object.
    Caller supplies the original pinned controller/runner and enforces the common
    outer deadline, cleanup and separate failure accounting on every exit.
    """
    require(lease.phase == "recovery-host-ready" and not lease.clients, "order or repeat")
    lease.phase = "recovery-claimed"
    checks = runner.checks
    await lease.recheck_package()
    require(await lease.read(binding.pin,lease,checks,exe_sha) == exe_id, "wrong executable")
    rows = await lease.read(runner.records,lease.root/"eventlog")
    prior = runner.starts(rows)
    await owner.retain_window("pre-client")
    exe = binding.role_exe(lease)
    argv = (str(exe),str(lease.root.with_suffix(".DLDB")),ROLE,str(lease.package/"sqlite3.dll"))
    # The owner holds and rechecks the live child handle and retains the
    # controller.supervise diagnostics and bounded wait/exit behavior.
    async with owner.child_once(argv,lease.package) as proc:
        msg = controller.message
        require(await msg(proc) == "reconstruct-six waiting", "unexpected role")
        actor = await owner.live_identity(proc)
        require(actor[0] == proc.pid and actor[1] > 0 and actor[2:] == (exe,argv)
                and proc.returncode is None, "wrong waiting client")
        await owner.retain_window("before-open")
        await lease.read(before_open,lease,checks,base)
        require(proc.returncode is None, "process exited")
        earliest = time.perf_counter()
        lease.clients[ROLE] = None
        async with asyncio.timeout_at(lease.deadline):
            marker = await msg(proc,"open",timeout=None)
        if marker == "present before open":
            raise PresentBeforeOpen("reappeared at call boundary")
        deadline = lease.first_open(ROLE,earliest,marker)  # QPC. Outer work limit remains active.
        async with controller.startup_window(deadline):
            outcome = await msg(proc,timeout=controller.startup_remaining(deadline))
            if outcome == "reconstruct 14/14 PROJECTOR_UNAVAILABLE":
                raise ProjectorUnavailable("incomplete reconstruction: 14/14 PROJECTOR_UNAVAILABLE")
            require(outcome in ("reconstruct 0/0 six","reconstruct 5/5 REPLAY_IN_PROGRESS"),
                    "native result unavailable or unexpected")
            cp = await controller.ready(lease,base.cut[3],startup_deadline=deadline)
            require(cp["generation"] != base.cut[1], "old generation")
            require(await msg(proc,"ready",timeout=controller.startup_remaining(deadline))
                    == "fresh six", "typed reopen")
            data = await owner.observe_client(proc,exe,lease.package/"UserDimensions.Ledger.dll")
            require(await owner.live_identity(proc) == actor and proc.returncode is None,
                    "client incarnation changed")
            rows = await lease.read(runner.records,lease.root/"eventlog")
            writer = await lease.read(binding.live,lease,runner,actor,data,rows,prior,
                                      cp["generation"],lease.clients[ROLE],exe_sha,exe_id)
        service = await lease.observe("service",lease.pid,time.perf_counter())
        require(service.incarnation == lease.incarnation and service.writer_id == lease.service_writer
                and service.executable == lease.package/"ledgerctl.exe" and
                [p for p in service.modules if p.name.lower() == "sqlite3.projector.dll"] ==
                [lease.fixture.service/"sqlite3.projector.dll"], "wrong active projector")
        await lease.recheck_package()
        status = await controller.manage(lease,"status")
        require(status["projection"]["applied_checkpoint"] == cp, "unstable checkpoint")
        state = await lease.read(recovered,lease,checks,base,status,controller.inventory,True)
        await owner.retain_window("after-read")
        require(await owner.live_identity(proc) == actor and proc.returncode is None,
                "lost client before close")
        require(await msg(proc,"close") == "closed", "native cleanup")
        proc.stdin.close()
        require(await asyncio.wait_for(proc.wait(),30) == 0, "child exit")
    await lease.recheck_package()
    lease.phase = "recovery-read-closed"
    return state, writer, outcome, status


def drained(lease, base, checks, inventory, saved, qualified, prior_ids, writers):
    """Owner calls only after affirmative clean host stop and qualified log drain."""
    state,writer,outcome,status = saved
    require(writers[writer] == "DATABASE" and writers[lease.host_id] == "SERVICE", "writer routes")
    require(recovered(lease,checks,base,status,inventory,False) == state, "drained image changed")
    return correlate(qualified,prior_ids,writers,lease.target,lease.bound_location,state[0])
