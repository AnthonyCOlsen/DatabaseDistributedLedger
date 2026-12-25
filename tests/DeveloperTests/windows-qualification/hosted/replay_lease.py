"""Inputs from the independent disposable fixture owner, never from SCM or a database setting."""
import asyncio
from pathlib import Path
import stat
import time

import owner_preflight as checks
from owner_preflight import need
from controller import client, message, ready, startup_remaining
from runner import Lease as Installed, records, starts


class ReplayLease:
    # Reuse only the common bounded read, signature and QPC implementations.
    read = Installed.read
    verified_history = Installed.verified_history
    first_open = Installed.first_open

    def __init__(self, fixture, package, config, target, history, position, verifier,
                 package_hashes, observe, deadline):
        # The caller independently verifies source/build pins, native exports,
        # test-only managed metadata and the unmodified production exclusion.
        # observe(pid, executable, assembly) must return live module paths after
        # verifying the actor incarnation, executable and CLR assembly.
        self.fixture = fixture
        self.package = package
        self.config = config
        self.client = fixture.client
        self.root = fixture.root
        self.target = dict(target)
        self.original_history = dict(history)
        self.original_position = dict(position)
        self.verifier = verifier
        self.pins = dict(package_hashes)
        self.observe = observe
        self.deadline = deadline
        self.pending_read = self.used = False
        self.clients = {}
        self.prior = {}
        self.proc = None
        self.service_writer = None
        self.snapshot = None
        self.runtime = None
        self.log = fixture.registry.parent / "eventlog"

    def inventory(self):
        files = {}
        checks.inspect(self.package, True)
        pending = [self.package]
        while pending:
            for path in pending.pop().iterdir():
                if stat.S_ISDIR(path.lstat().st_mode):
                    checks.inspect(path, True)
                    pending.append(path)
                    continue
                key = str(path.relative_to(self.package)).casefold()
                need(key not in files, "ambiguous package")
                files[key] = (checks.inspect(path), path.stat().st_size, checks.digest(path))
        need({name: item[2] for name, item in files.items()} == self.pins, "changed test package")
        need({"ledgerctl.exe", "userdimensions.ledger.dll", "sqlite3.dll", "nethost.dll"} <= files.keys()
             and files["sqlite3.dll"][2] != files[r"projector\sqlite3.projector.dll"][2], "WAL roles")
        for name in ("sqlite3.projector.dll", "projection-engine.v1.json"):
            need(checks.digest(self.fixture.service / name) == files["projector\\" + name][2],
                 "projector installation")
        need(checks.digest(self.client) == self.fixture.client_sha256 and
             set(self.client.parent.iterdir()) == {self.client}, "native client inventory")
        return files, checks.registered_runtime(self.package)

    async def verify_build(self):
        files, runtime = await self.read(self.inventory)
        if self.snapshot is None:
            self.snapshot, self.runtime = files, runtime
        need((self.snapshot, self.runtime) == (files, runtime), "package or runtime changed")

    async def before_host(self):
        self.previous = {row["writer_id"] for row in await self.read(records, self.log)
                         if row["event"] == "COMPONENT_STARTED"}
        self.started = time.perf_counter()

    async def modules(self, pid, exe):
        async with asyncio.timeout(30):
            return tuple(Path(p) for p in await self.observe(pid, exe, self.package / "UserDimensions.Ledger.dll"))

    async def verify_host(self, proc):
        self.proc = proc
        modules = await self.modules(proc.pid, self.package / "ledgerctl.exe")
        core, = [p for p in modules if p.name.casefold() == "coreclr.dll"]
        need(await self.read(checks.digest, core) == self.runtime["coreclr.dll"][core]
             and proc.poll() is None, "host binding")
        rows = await self.read(records, self.log)
        writer, = {r["writer_id"] for r in rows if r["event"] == "COMPONENT_STARTED"} - self.previous
        checks.readiness_pair(rows, self.started, writer)
        self.service_writer = writer
        # Preserve the restart baseline from the same verified process observation.
        self.service_start = tuple(r for r in rows if r["writer_id"] == writer and
                                   r["event"] in ("EVENT_LOG_RESUMED", "COMPONENT_STARTED"))

    async def before_client(self, role):
        need(role in ("hold", "recover", "control") and role not in self.clients
             and not ({"recover", "control"} & self.clients.keys()) and self.proc.poll() is None,
             "unexpected native client")
        await self.verify_build()
        self.prior[role] = starts(await self.read(records, self.root / "eventlog"))
        self.clients[role] = None
        return time.perf_counter()

    async def require_client(self, role, proc, generation):
        need(proc.returncode is None and self.proc.poll() is None, "missing live actors")
        reader = await self.modules(proc.pid, self.client)
        await self.read(checks.reader_modules, reader, self.package, self.snapshot, self.runtime)
        service = await self.modules(self.proc.pid, self.package / "ledgerctl.exe")
        need([p for p in service if p.name.casefold() == "sqlite3.projector.dll"] ==
             [self.fixture.service / "sqlite3.projector.dll"], "wrong live projector")
        need(proc.returncode is None and self.proc.poll() is None, "actor continuity")
        rows = await self.read(records, self.root / "eventlog")
        writer, = starts(rows) - self.prior[role]
        location, = {r["location_id"] for r in rows if r["writer_id"] == writer and
                     r["event"] == "COMPONENT_READY" and r["details"]["ready_scope"] == "DATABASE"}
        checks.readiness_pair(rows, self.clients[role], writer, self.target, location, generation)
        if role == "hold":
            self.location = location
        else:
            need(location == self.location, "location changed")

    async def verify_fresh_read(self, position, rid):
        # The original application has exited. Keep this new worker alive across
        # the one exact projector-unavailable handshake, on its first OPEN clock.
        async with client(self, "control") as (actor, deadline):
            first = await message(actor, timeout=startup_remaining(deadline))
            need(first in ("opened", "reconstruct"), "fresh OPEN after control")
            need(await ready(self, len(self.original_history) - 1, rid, startup_deadline=deadline)
                 == position, "control recovery position")
            if first == "reconstruct":
                need(await message(actor, "ready", timeout=startup_remaining(deadline)) == "opened",
                     "control OPEN after readiness")
                need(await ready(self, len(self.original_history) - 1, rid, startup_deadline=deadline)
                     == position, "control post-OPEN position")
            startup_remaining(deadline)
            await self.require_client("control", actor, position["generation"])
            need(await message(actor, "verify") == "verified" and
                 await message(actor, "close") == "closed", "control projection")
