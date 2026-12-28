"""Private host portion only. Consumed by one independently admitted owner."""
from dataclasses import dataclass, field
import os
from pathlib import Path
import signal
import subprocess as sp
import time

import controller as guest
from contracts import need, decode, receipt
import trial_port as port
import visual_checks

PRODUCT = "daeaa6dac58175932ed3a1f39d3cd191cbc3e253"
ENDPOINT = "127.0.0.1"
INACTIVE = ("stopped", "disabled")
ACTIVE = ("running",)


def remaining(until, seconds):
    left = (until - time.monotonic_ns()) / 1e9
    need(left > 0, "HOST_LIMIT")
    return min(left, seconds)


def small(path):
    with path.open("rb") as stream:
        raw = stream.read(16385)
    need(len(raw) <= 16384, "CONSOLE_LIMIT")
    return raw


@dataclass(frozen=True, slots=True)
class ConsoleDrain:
    owner: tuple
    registry: str
    transcript: bytes = field(repr=False)


class EmptyConsole:
    """One instance per admitted fresh build. Outer watchdog owns all blocking calls."""
    def __init__(self, grant, root):
        need(port.QUALIFIED is not None and grant is port.QUALIFIED, "UNBOUND")
        self.root = root
        self.dest = root / "host"
        self.exe = self.dest / "UDDL.DashboardHost.exe"
        self.out, self.err = root / "host.out", root / "host.err"
        self.started = self.settled = self.forced = self.active = False
        self.start_attempted = False
        self.proc = self.born = None
        self.commands, self.records, self.misses = [], {}, []

    def guard(self, active):
        p = self.proc
        need(p.poll() is None and guest.birth(p) == self.born and
             guest.namespace() == guest.PIPES, "HOST_OWNER")
        expected = [(ENDPOINT, p.pid)] if active else []
        need(guest.listeners(8787) == expected and p.poll() is None and
             guest.birth(p) == self.born, "BINDING")
        return (p.pid, self.born)

    def command(self, verb, states, before, after, until):
        guest.verify(self.cli, self.build["cli"][self.cli.name])
        proof = tuple(guest.pipe_owner(self.proc, self.identity, name) for name in sorted(guest.PIPES))
        host = self.guard(before)
        need(len(proof) == 2 and all(tuple(x[1:]) == host and
             0 <= time.monotonic_ns()-x[0] < 2_000_000_000 for x in proof), "PIPE_OWNER")
        remaining(until, 25)
        if verb == "start":
            need(not self.start_attempted, "REPEAT_START")
            self.start_attempted = True  # any following exception leaves the outcome unknown
        child = sp.Popen([self.cli, "service", "dashboard", verb], stdout=sp.PIPE, stderr=sp.PIPE)
        try:
            sample = guest.probe(child, self.modules)
            out, err = child.communicate(timeout=remaining(until, 25))
            need(not err and sample["birth"] == guest.birth(child) and
                 sample["pid"] == child.pid and self.guard(after) == host, "CLI_OWNER")
            receipt(child.returncode, out, verb, states)
            remaining(until, 1)
            record = (verb, host, child.returncode, out)
            self.commands.append((record, proof, sample))
            return self.commands[-1]
        except BaseException:
            if child.poll() is None:
                self.forced = True
                try:
                    child.kill()
                    child.wait(timeout=remaining(until, 5))
                except Exception:
                    self.misses.append("cli_retirement")
            raise
        finally:
            try:
                child.stdout.close()
                child.stderr.close()
                if child.poll() is not None:
                    child._handle.Close()
                    need(child._handle.closed is True, "CLI_HANDLE")
            except Exception:
                self.misses.append("cli_handle")

    def start(self, policy, env, recheck, until):
        # No use of the legacy controller.run, driver, export or historical grant.
        need(not self.started and not self.settled and os.name == "nt" and
             env["GITHUB_SHA"] == policy["commit"] and policy["sdk"] == "10.0.405" and
             self.root.parent == Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
             and self.root.resolve(strict=True) == self.root and not any(self.root.iterdir()), "FRESH")
        self.started = True
        recheck()
        remaining(until, 1)
        (self.files, self.cli, self.registry, self.rid, self.modules, self.validate,
         self.build, self.retire) = guest.prepare(policy, self.root, env, recheck)
        recheck()
        self.validate()
        guest.inventory(self.dest, self.files)
        self.prior = (guest.namespace(), guest.listeners(8787))
        need(self.prior == (set(), []) and not guest._FORCED, "BUSY")
        expected = {n.lower():(self.dest/n, self.files[n])
                    for n in (self.exe.name, "coreclr.dll", "hostpolicy.dll")}
        remaining(until, 1)
        with self.out.open("xb") as out, self.err.open("xb") as err:
            self.proc = sp.Popen([self.exe, "service", "run", "--registry", self.registry],
                                 stdout=out, stderr=err, creationflags=sp.CREATE_NEW_PROCESS_GROUP)
        self.born = guest.birth(self.proc)
        self.identity = guest.probe(self.proc, expected)
        deadline = min(until, time.monotonic_ns()+30_000_000_000)
        while not small(self.out).endswith(b"\n") or guest.namespace() != guest.PIPES:
            need(self.proc.poll() is None, "HOST_EXIT")
            time.sleep(remaining(deadline, .05))
        remaining(deadline, 1)
        owner = self.guard(False)
        self.initial = small(self.out)
        created = decode(self.initial)
        need(owner == (self.identity["pid"], self.identity["birth"]) and created["ok"] is True
             and created["operation"] == "service.host_created" and created["registry_id"] == self.rid
             and type(created["contexts"]) is type(created["configured_contexts"]) is int
             and created["contexts"] == created["configured_contexts"] == 0 and not small(self.err)
             and created["degraded"] is False and created["publication"] == "not_implied"
             and created["projection"] == "not_installed", "EMPTY_HOST")
        self.command("status", INACTIVE, False, False, until)
        self.initial_state = (owner, created, expected, policy, recheck)

    def activate(self, until):
        need(not self.settled and not self.start_attempted, "ACTIVATION")
        owner, created, expected, policy, recheck = self.initial_state
        self.command("start", ACTIVE, False, True, until)
        self.active = True
        self.command("status", ACTIVE, True, True, until)
        self.validate()
        recheck()
        need(self.guard(True) == owner and len(self.commands) == 3 and not self.forced and not self.misses, "ACTIVE")
        # This is a projection only after all native checks above. Preserve originals.
        self.facts = dict(fixture="synthetic-zero", product=PRODUCT, host=owner, registry=self.rid,
                          created=created, cli=tuple(x[0] for x in self.commands),
                          fixture_checks=dict(same_build=self.build["tree"] == policy["tree"],
                            pinned_modules=self.identity["modules"] == {k:v[1] for k,v in expected.items()},
                            disposable=self.registry == self.root/"fixture/state/registry.json",
                            cli_settled=all(x[0][2] == 0 for x in self.commands),
                            both_pipe_owners=all(len(x[1]) == 2 for x in self.commands),
                            no_prior_listener=self.prior == (set(), []),
                            exclusive_loopback=self.guard(True) == owner,
                            pristine_registry=created["registry_id"] == self.rid))
        visual_checks.host(self.facts)
        remaining(until, 1)
        return self.facts

    def shutdown(self, until, retire_allowed):
        """Called exactly once by the custodian, also on partial startup or browser failure."""
        need(not self.settled, "REPEAT")
        self.settled = True
        p = self.proc
        def observe(name, fn):
            try:
                remaining(until, 1)
                value = fn()
                tick = time.monotonic_ns()
                need(tick < until and value is not None, "UNOBSERVED")
                self.records[name] = (tick, value)
                return True
            except Exception:
                self.misses.append(name)
                return False
        def stop():
            result = self.command("stop", INACTIVE, True, False, until)
            self.active = False
            return result
        def drain():
            need(p.poll() is None and guest.birth(p) == self.born, "NOT_OWNED")
            p.send_signal(signal.CTRL_BREAK_EVENT)
            status = p.wait(timeout=remaining(until, 45))
            need(status == 0 and guest.birth(p) == self.born, "HOST_EXIT")
            return p.pid, self.born, status
        def transcript():
            raw = small(self.out)
            lines = raw.splitlines(keepends=True)
            need(len(lines) == 2 and lines[0] == self.initial and lines[1].endswith(b"\n") and
                 not small(self.err), "DRAIN")
            stopped = decode(lines[1])
            need(stopped == dict(ok=True, operation="service.stopped", registry_id=self.rid)
                 and stopped["ok"] is True, "STOPPED")
            owner = (p.pid, self.born)
            need(visual_checks.same_host(owner, self.records["console_exit_zero"][1][:2]),
                 "DRAIN_OWNER")
            return ConsoleDrain(owner, self.rid, raw)
        def free():
            need(not guest.namespace() and not guest.listeners(8787), "RESIDUAL")
            return (p.pid, self.born, guest.PIPES.copy())
        def inventory():
            guest.inventory(self.dest, self.files)
            return self.files.copy()
        def registry():
            self.validate()
            return self.rid, guest.digest_path(self.registry)
        def retire():
            self.retire(self.records["logs_drained"][1][1])
            need(not (self.root/"fixture").exists(), "REMAINS")
            return self.rid, self.root
        if self.start_attempted and not self.active and p is not None:
            # One observation only. Never issue a second start or credit this as a
            # successful admission. A conflicting socket owner forbids the command.
            self.misses.append("start_unconfirmed")
            try:
                active = bool(guest.listeners(8787))
                self.guard(active)
                self.reconciliation = self.command("status", ACTIVE if active else INACTIVE,
                                                   active, active, until)
                self.active = active
            except Exception:
                self.misses.append("status_unconfirmed")
        if self.active and observe("dashboard_stop", stop):
            observe("inactive", lambda:self.command("status", INACTIVE, False, False, until))
        if p is None:
            self.misses.append("console_unavailable")
            return
        if observe("console_exit_zero", drain):
            observe("console_drained", transcript)
        elif p.poll() is None:
            self.forced = True
            try:
                p.kill()  # exact retained child handle only, never a process-name search
                p.wait(timeout=remaining(until, 5))
            except Exception:
                self.misses.append("console_retirement")
        if p.poll() is not None:
            try:
                p._handle.Close()
                need(p._handle.closed is True, "HANDLE")
            except Exception:
                self.misses.append("console_handle")
        observe("endpoints_free", free)
        observe("inventory", inventory)
        observe("registry", registry)
        observe("archive", lambda:guest.verify(self.root/"same-job.zip", self.build["archive"]))
        observe("manifest", lambda:guest.verify(self.root/"stage/host-manifest.json", self.build["manifest"]))
        observe("logs_drained", lambda:guest.closed_log(self.root))
        if (retire_allowed is True and not self.forced and not guest._FORCED and not self.misses
                and len(self.records) == 10 and len(self.commands) == 5):
            observe("fixture_retired", retire)
        # The external owner verifies the original records and closes the combined journal.
        # Missing events never receive entries. No local success or public export.
