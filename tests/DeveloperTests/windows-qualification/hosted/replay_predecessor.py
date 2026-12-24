"""Foreground-only observation and authenticated six-row predecessor. No dispatch entry."""
import asyncio
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import time

from controller import client, inventory, manage, message, ready, startup_remaining, startup_window
from evidence import row_effects
from owner_preflight import digest, inspect, need
from replay_evidence import document, unique
from replay_host import Foreground, check_route, cleanup, receipt
from replay_owner import OwnerLease, inputs
from replay_reservation import build, value
from runner import command, records, starts, target_digest


class Rundown:
    """Only B04's retained and independently identified actor may reach this callback."""
    def __init__(self, tool, pin, assembly, assembly_pin, *, deadline):
        self.tool, self.pin = tool, pin
        self.assembly, self.assembly_pin = assembly, assembly_pin
        self.deadline = deadline
        self.pending = False
        self.child = self.work = None
        self.stop = "unused"

    async def _capture(self, pid, stamp, assembly):
        self.child = await asyncio.create_subprocess_exec(
            self.tool, str(pid), str(stamp), assembly, cwd=self.tool.parent,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, close_fds=True)
        return await self.child.communicate()

    async def _settle(self, end):
        # Keep the same task draining its pipes. Give the PID-filtered
        # collector time to stop its own trace before one last-resort stop.
        loop = asyncio.get_running_loop()
        need(self.stop == "unused", "observer cleanup already attempted")
        await asyncio.wait({self.work}, timeout=max(0, min(3, end - loop.time())))
        child = self.child
        need(child is not None, "observer launch unconfirmed")
        if child.returncode is None:
            need(loop.time() < end, "observer settlement expired")
            self.stop = "uncertain"
            # asyncio's Windows transport retains this direct child's process
            # handle. Never target the observed PID, a name or a trace session.
            try:
                child.terminate()
            except OSError:
                # A racing exit or refusal permits observation only.
                pass
            else:
                self.stop = "requested"
        async with asyncio.timeout_at(end):
            if child.returncode is None:
                await child.wait()
            need(child.returncode is not None, "observer exit unconfirmed")
            if not self.work.done():
                await asyncio.shield(self.work)
            self.work.result()
        need(loop.time() < end, "late observer settlement")

    async def __call__(self, pid, stamp, assembly):
        loop = asyncio.get_running_loop()
        need(not self.pending and pid > 0 and stamp > 0 and assembly == self.assembly
             and digest(assembly) == self.assembly_pin and digest(self.tool) == self.pin, "observer pin")
        due = min(loop.time() + 20, self.deadline - 8)
        need(loop.time() < due, "insufficient observation budget")
        self.pending = True
        self.child = None
        self.work = asyncio.create_task(self._capture(pid, stamp, assembly))
        try:
            async with asyncio.timeout_at(due):
                out, err = await asyncio.shield(self.work)
                need(self.child.returncode == 0 and out == b"REPLAY_CLR_MATCH_NO_LOSS_STOPPED\r\n"
                     and err == b"" and digest(assembly) == self.assembly_pin
                     and digest(self.tool) == self.pin and loop.time() < due,
                     "CLR proof or shutdown missing")
        except BaseException as primary:
            # An exit after expiry never makes this observation usable.
            # A forced process exit cannot prove the ETW session stopped.
            with cleanup(primary, "observer child exit or drain unconfirmed"):
                await self._settle(min(self.deadline, loop.time() + 8))
            if self.stop != "unused":
                primary.add_note("Observer stop requested or uncertain, trace closure unconfirmed")
            raise
        self.pending = False
        self.child = self.work = None
        return pid, stamp, assembly, self.assembly_pin, "CLR_LEDGER_MATCH", "NO_LOSS", "STOPPED"


class SeedLease(OwnerLease):
    """Before the very first native CREATE only the initialized ABC/ may exist.
    A replay trial always uses the unchanged B04 lease and an existing main image.
    """
    def initial(self):
        f = self.fixture
        pin = build(f.checkout, self.package, self.checks, self.config, self.approval)
        expected, selection, endpoint = inputs(f, self.target, self.pipe)
        need(document(f.registry, 2*1024*1024) == expected and document(selection) == endpoint,
             "predecessor binding")
        actual = (hashlib.sha256(value()).digest(), digest(f.registry), digest(selection),
                  digest(f.root / "instance.identity.json"))
        need(actual == self.approval.route, "changed seed authority")
        inspect(f.root, True)
        siblings = set(f.root.parent.iterdir())
        if siblings != {f.root}:
            need(check_route(self) == actual, "unexpected initial layout")
        return pin

    async def _command(self):
        need(not self.used, "seed cannot run a replay trial")
        pin = await self.read(self.initial)
        return [self.checks / "UserDimensions.Ledger.Tests.exe", "--windows-replay-owner",
                self.pipe, self.fixture.registry_id, pin, self.config]

    async def before_client(self, role):
        need(role == "writer" and self.prepared and not self.clients and self.proc.poll() is None,
             "one original writer")
        await self._route()
        await self.verify_build()
        folder = self.root / "eventlog"
        try:
            folder.lstat()
        except FileNotFoundError:
            self.prior[role] = set()
        else:
            self.prior[role] = starts(await self.read(records, folder))
        self.clients[role] = None
        return time.perf_counter()

    async def provision(self):
        binding = target_digest(self.target)
        profile = Path(os.environ["LOCALAPPDATA"])
        inspect(profile, True)
        spool = profile / "UDDL/ClientRequests" / binding
        need(not os.path.lexists(spool), "existing client state")
        await self._route()
        raw = await command(self.package / "ledgerctl.exe", "service", "client-provision",
                            "--database", self.root.with_suffix(".DLDB"), cwd=self.package, timeout=40)
        reply = json.loads(raw, object_pairs_hook=unique)
        inspect(spool, True)
        need(reply["ok"] is True and reply["operation"] == "service.client-provision"
             and reply["outcome"] == "provisioned_and_read_back" and reply["submission"] == "not_started"
             and reply["target_digest"] == binding, "client provisioning")


async def six_rows(lease):
    async with client(lease, "writer") as (actor, deadline):
        async with startup_window(deadline):
            signal = await message(actor, timeout=startup_remaining(deadline))
            if signal == "reconstruct":
                await ready(lease, 0, startup_deadline=deadline)
                signal = await message(actor, "ready", timeout=startup_remaining(deadline))
            need(signal == "opened", "seed open")
            first = await ready(lease, 0, startup_deadline=deadline)
            await lease.require_client("writer", actor, first["generation"])
        cfg = await manage(lease, "config", "set", "--name", "projection_delay_seconds", "--value", "0")
        need(cfg["durable"] and cfg["projection"]["projection_delay_seconds"] == 0, "projection delay")
        need(await message(actor, "seed") == "schema", "schema")
        schema = await lease.verified_history()
        need(lease.original_history.items() < schema.items(), "schema history")
        await ready(lease, len(schema)-1)
        need(await message(actor, "insert") == "inserted", "initial insert")
        prior = await lease.verified_history()
        batch = await lease.read(row_effects, schema, prior)
        old = await ready(lease, len(prior)-1)
        image = await lease.read(inventory, lease.root, True)
        need(await message(actor, "append") == "committed", "append")
        history = await lease.verified_history()
        need(batch.isdisjoint(await lease.read(row_effects, prior, history)), "duplicate rows")
        position = await ready(lease, len(history)-1)
        need(old["generation"] == position["generation"] and old["history_revision"] != position["history_revision"]
             and await lease.read(inventory, lease.root, True) == image, "changed seed image")
        need(await message(actor, "finish") == "finished", "writer exit")
    return history, position, image


async def predecessor(scope, fixture, target, genesis, approval, package, config, checks,
                      writer, writer_pin, observer, verifier, deadline):
    """Caller enters scope.actors() once for seed plus trial, after offline binding."""
    need(deadline == scope.deadline == observer.deadline and asyncio.get_running_loop().time() < deadline,
         "owner deadline changed")
    need(scope.state == "active" and scope.proc.returncode is None and scope.raw == value()
         and not observer.pending and writer != fixture.client, "seed ownership")
    lease = SeedLease(replace(fixture, client=writer, client_sha256=writer_pin), package, config,
                      target, genesis, {}, verifier, deadline,
                      approval=replace(approval, reader_client=writer_pin), pipe=scope.profile["pipe_name"],
                      checks=checks, collect_clr=observer)
    marker = document(fixture.registry.parent / "eventlog-host.v1.json", 2*1024*1024)
    location, = marker["locations"]
    need(location["target_digest"] == target_digest(target) and marker["registry_id"] == fixture.registry_id,
         "seed location")
    lease.location = location["location_id"]
    await lease.prepare()
    await lease.before_host()
    host = Foreground(lease, None)
    primary = None
    try:
        host.start()
        await lease.read(receipt, host.child, "service.host_created", fixture.registry_id)
        await lease.verify_host(host.child)
        await lease.provision()
        history, position, image = await six_rows(lease)
    except BaseException as exc:
        primary = exc
        raise
    finally:
        with cleanup(primary, "predecessor stop unconfirmed"):
            await host.close(True)
    need(not observer.pending and await lease.read(check_route, lease) == approval.route
         and await lease.read(inventory, lease.root, False) == image
         and await lease.verified_history() == history, "predecessor stop continuity")
    # B03 validates the six typed rows on fresh OPEN before arming a cut.
    return history, position
