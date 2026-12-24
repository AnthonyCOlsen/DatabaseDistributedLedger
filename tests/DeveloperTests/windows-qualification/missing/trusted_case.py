"""Staged test-only controller. Not installed or released. No SCM API here.
The private PowerShell owner alone retains both process handles and registration.
"""
import asyncio
from contextlib import asynccontextmanager, redirect_stdout
import io
import json
import math
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time

from binding import ROLE, require, Hold, nonzero, pin, role_exe
from owner_bridge import Registration, Stopped, RecoveryOwner, EarlierEpisode
from recovery_session import ProjectorUnavailable
from owned_image import (checkpoint, seal, stable, PresentBeforeOpen, fingerprint, no_companions)
from lifecycle import case
from owner_windows import receipt, Capture, strict


class RetainedPair(Hold):
    pass


def preserve_without_companions(lease, expected, reserve_id, original_inventory):
    # Windows os.rename has NO replace or copy fallback. Never quarantine a
    # partial set, checkpoint SQLite, move sidecars, or synthesize an image.
    checks = lease.checks
    main = lease.root.with_suffix(".DLDB")
    reserve = lease.base / "reserve"
    require(os.name=="nt" and not lease.pending_read and lease.phase=="baseline-drained"
            and lease.root==lease.base/"work/data/ABC"
            and checks.inspect(reserve,True)==reserve_id and reserve_id[0]==expected[0][0]
            and not list(reserve.iterdir()) and set(main.parent.iterdir())=={main,lease.root},
            "ambiguous storage")
    require(original_inventory()==expected and fingerprint(checks,main)==expected,
            "unbound predecessor")
    no_companions(lease.root,checks)
    require(asyncio.get_running_loop().time()<lease.deadline,"late preservation")
    os.rename(main,reserve/main.name)


def opening_snapshot(lease, config, dispatch):
    lease.verify_files()
    fid,digest = receipt(lease,config)
    r = Registration(str(lease.base),lease.fixture.registry_id,lease.registry_pin,lease.binding,
                     lease.bound_location,dispatch,lease.fixture.service_sid,fid,digest,config)
    r.match(lease)
    return r


def verify_reply(lease,verb,row):
    require(row["verb"]==verb and row["job"]==lease.fixture.registry_id and
            row["service_sid"]==lease.fixture.service_sid and
            row["config"]==lease.config and row["dispatch"]==lease.dispatch,
            "foreign owner reply")
    if verb=="RESTART":
        require(type(row["pid"]) is int and row["pid"]>0 and row["stamp"].isdigit()
                and int(row["stamp"])>int(lease.incarnation) and nonzero(row["writer"])!=lease.host_id
                and math.isfinite(float(row["clock"])) and lease.started<float(row["clock"])<=time.perf_counter(),
                "stale restart")
    else:
        require(row["pid"]==lease.pid and row["stamp"]==lease.incarnation and
                row["writer"]==lease.host_id and row["state"]=="Stopped" and
                type(row["current"]) is int and row["current"]==0 and
                type(row["exit"]) is int and row["exit"]==0, "not a verified stop")


def typed_role(child, exe, argv, raw):
    data = strict(raw)
    require(child.returncode is None and data["pid"]==child.pid and
            type(data["started"]) is int and data["started"]>0 and
            data["exe"]==str(exe) and data["line"]==subprocess.list2cmdline(argv),
            "client identity changed")
    return child.pid,data["started"],exe,argv


def checkpoint_detail(projection, expected):
    # Only classify the existing observation. Never copy arbitrary JSON into output.
    missing = object()

    def kind(value):
        if value is missing:
            return "MISSING"
        return {dict: "OBJECT", list: "ARRAY", str: "STRING", int: "INTEGER",
                bool: "BOOLEAN", float: "FLOAT", type(None): "NULL"}.get(type(value), "OTHER")

    def category(obj, key, choices):
        value = obj.get(key, missing) if type(obj) is dict else missing
        if type(value) is str:
            return value.upper() if value in choices.split() else "OTHER"
        return kind(value) if value is missing or value is None else "OTHER"

    def compare(value, reference):
        if value is missing or value is None:
            return kind(value)
        if type(value) is not type(reference):
            return kind(value) + "_TYPE"
        return kind(value) + ("_MATCH" if value == reference else "_DIFFER")

    current = projection.get("applied_checkpoint", missing)
    fields = current if type(current) is dict else {}
    keys = "NA" if type(current) is not dict else ("MATCH" if fields.keys() == expected.keys() else "DIFFER")
    state = category(projection, "state", "ready rebuilding reconciling failed not_installed unavailable")
    reason = category(projection.get("read_gate"), "reason",
                      "REPLAY_IN_PROGRESS RECOVERY_REQUIRED RECONSTRUCTION_REQUIRED REPLAY_FAILED "
                      "NOT_INSTALLED PROJECTOR_UNAVAILABLE")
    availability = category(projection.get("projector"), "availability",
                            "available ownership_unresolved application_offline connection_unavailable unknown")
    history = compare(projection.get("last_completed_generation", missing), expected["generation"])
    return " ".join((
        "CHECKPOINT", kind(current), "KEYS", keys,
        *(key.upper() + " " + compare(fields.get(key, missing), expected[key])
          for key in ("id", "generation", "history_revision", "applied_event_count")),
        "STATE", state, "GATE", reason, "PROJECTOR", availability,
        "LAST_GENERATION", history, "CURRENT_GENERATION", kind(projection.get("generation", missing)),
        "CURRENT_COUNT", kind(projection.get("applied_count", missing))))


def require_completed(episode, rid, generation):
    require(type(episode) is dict and episode["replay_id"] == rid and
            episode["state"] == "completed" and episode["result_generation"] == generation,
            "replay outcome not corroborated")


def require_ready(target, status, cp, rid):
    # Validate the entire current checkpoint while the application owner is connected.
    checkpoint(target, status)
    p = status["projection"]
    require(set(cp) == {"id", "generation", "history_revision", "applied_event_count"} and
            stable(p["applied_checkpoint"]) == stable(cp) and
            p["projector"]["availability"] == "available" and
            p["last_completed_generation"] == cp["generation"], "baseline changed")
    require_completed(p["replay"], nonzero(rid), cp["generation"])


def require_lookup(status, rid, generation):
    lookup = status["replay_lookup"]
    require(lookup["result"] == "found" and lookup["replay_id"] == rid, "wrong replay lookup")
    require_completed(lookup["replay"], rid, generation)


def require_after_close(target, status, cp, rid):
    # The replay remains historical evidence even when admission has closed.
    p = status["projection"]
    try:
        require(stable(status["target"]) == stable(target) and
                p["last_completed_generation"] == cp["generation"], "baseline changed")
        require_lookup(status, rid, cp["generation"])
        if p["state"] == "ready":
            require_ready(target, status, cp, rid)
            return
        require(p["state"] == "unavailable" and
                p["projector"]["availability"] == "application_offline" and
                p["read_gate"] == {"state": "blocked", "reason": "PROJECTOR_UNAVAILABLE"} and
                p["generation"] is None and p["applied_checkpoint"] is None and
                p["applied_count"] is None, "baseline changed")
        require_completed(p["replay"], rid, cp["generation"])
    except Hold as error:
        try:
            error.checkpoint_detail = checkpoint_detail(p, cp)
        except Exception:
            pass  # Never replace the original failure.
        raise


class HostedParent:
    def __init__(self,runner,controller,lease,probe_digest,probe_fileid,channel):
        self.runner,self.controller = runner,controller
        self.old = self.current = lease
        self.probe_digest,self.probe_fileid = probe_digest,probe_fileid
        self.work_deadline = lease.deadline
        self.cleanup_deadline = lease.deadline+75
        self.channel = channel
        self.capture = Capture()
        self.used = self.moved = self.removed = False
        self.native = None
        self.index = 0
        self.plan = ("STOP1","OBSERVE","OBSERVE","OBSERVE","RESTART","STOP2","REMOVE")

    def claim_case_once(self):
        require(not self.used and self.old.phase=="launched","reentry")
        self.used = True

    async def exchange(self,verb):
        require(self.used and self.index<len(self.plan) and self.plan[self.index]==verb,
                "parent command out of order")
        self.index += 1  # Never retry a command with uncertain outcome.
        require(asyncio.get_running_loop().time() < (self.cleanup_deadline if verb=="REMOVE" else self.work_deadline), "late request")
        self.channel.write(verb+"\n")
        self.channel.flush()
        # Parent also bounds a lost/late console reply and reaps the observer.
        raw = await asyncio.to_thread(sys.stdin.buffer.readline,4097)
        require(len(raw)<=4096 and raw.endswith(b"\n"), "bad owner frame")
        row = strict(raw)
        verify_reply(self.current,verb,row)
        return row

    async def registration(self):
        lease = self.current
        value = await lease.read(opening_snapshot,lease,lease.config,lease.dispatch)
        if hasattr(self,"pinned"):
            require(value==self.pinned,"changed receipt or target")
        return value

    async def baseline_and_stop_once(self):
        l = self.old
        self.runner.phase("REGISTRY")
        self.pinned = await self.registration()
        self.runner.phase("RESERVE")
        self.reserve = l.checks.inspect(l.base/"reserve",True)
        require(not list((l.base/"reserve").iterdir()),"nonempty reserve")
        # Run stock controller.exercise unmodified including both publications,
        # snapshot cursor, manual replay, exact MCP and original client shutdown.
        batches = []
        self.runner.phase("BINDINGS")
        pins = l.retain()
        verify = l.verify_reopened
        async def keep(cp,history,rid):
            require(not hasattr(self,"previous"),"duplicate baseline")
            await verify(cp,history,rid)
            live = await self.controller.manage(l,"status","--replay-id",rid)
            require_ready(l.target,live,cp,rid)
            require_lookup(live,rid,cp["generation"])
            self.live_status = live
            self.previous = cp,history,rid
        l.verify_reopened = keep
        self.runner.phase("CLIENTS")
        await self.controller.exercise(l,batches)
        self.runner.phase("BASELINE")
        cp,blocks,rid = self.previous
        self.runner.phase("REPLAY_LOOKUP")
        status = self.live_status
        closed = await self.controller.manage(l,"status","--replay-id",rid)
        episode = closed["replay_lookup"]["replay"]
        self.runner.phase("REPLAY_STATE")
        require(episode["state"]=="completed" and episode["replay_id"]==rid,"baseline changed")
        self.runner.phase("REPLAY_GENERATION")
        require(episode["result_generation"]==cp["generation"],"baseline changed")
        self.runner.phase("FINAL_CHECKPOINT")
        require_after_close(l.target,closed,cp,rid)
        self.runner.phase("BATCH_COUNT")
        require(len(batches)==2,"baseline changed")
        self.runner.phase("FINAL_BINDINGS")
        require(l.retain()==pins,"baseline changed")
        self.runner.phase("FINAL_HISTORY")
        require(await l.verified_history()==blocks,"baseline changed")
        self.runner.phase("SPOOL")
        spool = Path(os.environ["APPLICATION_ROOT"])/"UDDL/ClientRequests"/l.binding
        spool_id = await l.read(l.checks.inspect,spool,True)
        self.runner.phase("RESULT_ENCODE")
        saved = json.loads(stable(dict(pins=pins,writer=l.writer,image=l.image,history=l.history,
                                       effects=[sorted(b) for b in batches])))
        self.runner.phase("RESULT_EXCLUSIVE")
        with (l.base/"result.json").open("x",encoding="utf-8") as out:
            out.write(stable(saved))
        self.runner.phase("PRE_STOP")
        await self.exchange("STOP1")
        self.cut = status,blocks,tuple(saved["image"])
        return l,saved,status,cp,blocks,spool_id

    async def stopped_observation(self,verb="OBSERVE"):
        r = await self.exchange(verb)
        return Stopped(await self.registration(),r["current"],r["pid"],r["stamp"],r["exit"])

    async def qualified_originals(self,name):
        l = self.current
        await self.registration()
        routes = await l.read(self.capture.take,l,name)
        if name=="baseline":
            require(self.capture.routes.get(l.host_id)=="SERVICE" and
                    self.capture.routes.get(l.writer)=="DATABASE","baseline routes")
            self.old_writers = set(self.capture.routes)
            root = l.root
            names = {p.name.casefold() for p in root.iterdir()}
            self.has_pair = {"abc.dldb-wal","abc.dldb-shm"} <= names
        return routes

    async def preserve_closed_once(self,original):
        require(not self.moved and self.index==3,"repeated preservation")
        self.moved = True
        l = self.old
        before = await l.read(seal,l,l.checks,*self.cut)
        require(before.original==original and before.custody_dir==self.reserve,"changed before preservation")
        # Never perform an effect in a background observation that could time out.
        require(asyncio.get_running_loop().time()<self.work_deadline,"out of time")
        preserve_without_companions(l,original,before.custody_dir,
                                      lambda: seal(l,l.checks,*self.cut).original)

    async def restart_installed_once(self):
        require(self.moved and self.current is self.old,"restart order")
        r = await self.exchange("RESTART")
        os.environ.update(HOST_PID=str(r["pid"]),HOST_START=r["stamp"],
                          HOST_WRITER=r["writer"],LAUNCH_QPC=r["clock"])
        self.current = new_lease(self.runner,self.old.base,self.old.verifier,self.work_deadline)
        require(self.current.pid==r["pid"] and self.current.host_id not in self.old_writers,
                "wrong restart actor")
        return self.current,await self.registration()

    @asynccontextmanager
    async def child_once(self,argv,cwd):
        l = self.current
        exe = role_exe(l)
        require(self.native is None and l is not self.old and cwd==l.package and
                argv==(str(exe),str(l.root.with_suffix(".DLDB")),ROLE,str(l.package/"sqlite3.dll")),
                "unauthorized client")
        self.native = argv
        p = await asyncio.create_subprocess_exec(*argv,cwd=cwd,stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        async with self.controller.supervise(p,ROLE):
            yield p
        require(p.returncode==0,"unclean client")

    async def live_identity(self,child):
        require(child.returncode is None,"exited child")
        raw = await self.runner.command(os.environ["PW_EXECUTABLE"],"-NoProfile","-NonInteractive",
                "-File",self.runner.HERE/"Read-Actor.ps1","-Actor",child.pid,
                "-ParentId",os.getpid(),cwd=self.current.base)
        return typed_role(child,role_exe(self.current),self.native,raw)

    async def observe_client(self,child,exe,ledger):
        raw = await self.runner.command(os.environ["PW_EXECUTABLE"],"-NoProfile","-NonInteractive",
                "-File",self.runner.HERE/"Observe.ps1","-Actor",child.pid,"-Expected",exe,
                "-Ledger",ledger,cwd=self.current.base)
        return strict(raw)

    async def record_present_without_open(self):
        self.before_call = True

    async def stop_and_drain_once(self, live_status):
        l = self.current
        observed = [r for r in self.capture.views["after-read"].rows
                    if r["record_id"] not in self.capture.views["before-open"].records
                    and r["event"]=="REPLAY_COMPLETED" and r["writer_id"]==l.host_id
                    and r["database_id"]==l.target["instance_guid"] and
                    r["location_id"]==l.bound_location and r["evidence_origin"]=="OBSERVED"]
        require(len(observed)==1,"ambiguous completed replay")
        done, = observed
        rid = nonzero(done["replay_id"])
        require(rid!=self.previous[2],"previous replay")
        cp = live_status["projection"]["applied_checkpoint"]
        require_ready(l.target,live_status,cp,rid)
        require(cp["generation"]==done["generation_id"] and
                cp["id"]==done["details"]["checkpoint_id"],"replay outcome not corroborated")
        closed = await self.controller.manage(l,"status","--replay-id",rid)
        require_after_close(l.target,closed,cp,rid)
        self.recovered_replay = rid,cp
        stop = await self.stopped_observation("STOP2")
        routes = self.capture.routes
        require(set(routes)-self.old_writers=={self.current.host_id}|
                {k for k,v in routes.items() if k not in self.old_writers and v=="DATABASE"}
                and len(set(routes)-self.old_writers)==2,"unexpected recovery writer")
        return stop,{k:v for k,v in routes.items() if k not in self.old_writers}

    async def reconcile_attribution(self,replay,saved):
        require(self.recovered_replay==(replay,saved[3]["projection"]["applied_checkpoint"]),
                "changed outcome")
        return self.capture.join(self.current,replay,saved)

    async def close_and_verify_removal_once(self):
        # On earlier failure close the observer channel. The outer finally
        # always settles its retained child and verifies registration removal.
        if self.index!=6 or self.current.pending_read or "final" not in self.capture.views:
            return
        require(not self.removed,"second removal")
        r = await self.exchange("REMOVE")
        require(r["absent"] is True and r["query"]==1060,"registration remains")
        self.removed = True


def new_lease(runner,root,verifier,deadline):
    l = runner.Lease(root,verifier,deadline)
    l.checks = runner.checks
    l.config = os.environ["INSTALL_CONFIG"]
    l.dispatch = os.environ["OWNER_DISPATCH"]
    l.checks.inspect(root/"initial.json")
    require(strict((root/"initial.json").read_bytes())==json.loads(stable(l.binding_state())),
            "preflight drift")
    l.bind()
    return l


async def observe(runner,root,channel):
    # Invoked only by the future independently pinned, reviewed test controller.
    require(os.name=="nt" and sys.version_info[:2]==(3,12) and sys.maxsize>2**32 and
            os.environ.get("UDDL_TEST_RELEASE")=="REVIEWED_LOCAL_SERVICE_ONCE" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            os.environ["SOURCE_TREE"]==runner.checks.SOURCE and
            root.parent==Path(os.environ["RUNNER_TEMP"]),"out of scope")
    deadline = asyncio.get_running_loop().time()+900
    runner.checks.inspect(root,True)
    verifier = runpy.run_path(str(Path.cwd()/"tests/DeveloperTests/windows-qualification/openssl_verifier.py"))["bound_tool"]()
    verifier.check_vector()
    lease = new_lease(runner,root,verifier,deadline)
    require(root.name=="UDDL-"+lease.fixture.registry_id.replace("-",""),"wrong job")
    digest = os.environ["RECONSTRUCTION_PIN"]
    exeid = pin(lease,runner.checks,digest)
    parent = HostedParent(runner,runner.controller,lease,digest,exeid,channel)
    try:
        await case(RecoveryOwner(parent,runner),runner,runner.controller)
    except Hold as e:
        if str(e)=="unresolved live sidecar" and getattr(parent,"has_pair",False):
            raise RetainedPair("closed companion set retained") from e
        raise
    require(parent.removed,"missing removal confirmation")
