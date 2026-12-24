"""Prepare one already authorized, exclusively owned replay fixture. No run entry point."""
import asyncio
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess

from owner_preflight import digest, inspect, need, registry_input
from replay_evidence import document, unique
from replay_host import check_route, cleanup
from replay_lease import ReplayLease

LEDGER = "userdimensions.ledger.dll"
WRITER = r"projector\sqlite3.projector.dll"


@dataclass(frozen=True)
class Review:
    revision: str
    manifest: str
    reader_client: str
    package: dict  # private test package postimages, independent of stock manifest
    checks: dict   # separate test project build inventory
    config: str
    route: tuple   # independently retained reservation, registry, selection and identity digests


def inputs(f, target, pipe):
    """Only construct data. Never provision trust or write a registry or database."""
    need(re.fullmatch("[a-z0-9][a-z0-9_-]{0,95}", pipe) and pipe != "uddl-ledger-service-v1",
         "disposable pipe required")
    data = registry_input(f.root, f.service, f.checkpoint, target, f.service_sid, f.registry_id)
    data.update(version=4, endpoint=dict(pipe_name=pipe))
    data["databases"][0]["automatic_first_setup"] = False
    return data, f.root / "ABC.DLDB.uddl-endpoint.json", dict(version=1, pipe_name=pipe)


def package_binding(manifest, pins, helpers):
    need(manifest["format"] == "uddl-step2-build-package-v1" and manifest["platform"] == "win-x64"
         and manifest["nativeSelection"] == "UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1"
         and manifest["qualification"] == "compile_and_link_only" and manifest["tests"] == "NOT_RUN"
         and manifest["installed"] is manifest["serviceStarted"] is manifest["wal"]["installed"] is False,
         "wrong package build")
    stock = {}
    for item in manifest["files"]:
        name = item["path"].casefold()
        need(name not in stock, "duplicate stock entry")
        stock[name] = item["sha256"].lower()
    for pin in (*stock.values(), *pins.values(), *helpers.values()):
        need(re.fullmatch("[0-9a-f]{64}", pin) and pin != "0"*64, "missing real build pin")
    need(pins.keys() == stock.keys() and helpers[LEDGER] == pins[LEDGER] != stock[LEDGER],
         "wrong test library or inventory")
    for name, sha in stock.items():
        if name not in (LEDGER, "ledgerctl.dll", "ledgerctl.exe", "ledgerctl.pdb", "userdimensions.ledger.pdb"):
            need(pins[name] == sha, "unexpected change outside test assembly pair")
    need(pins[WRITER] == manifest["wal"]["projector_sha256"] and
         pins["sqlite3.dll"] == manifest["wal"]["reader_sha256"] != pins[WRITER], "WAL package roles")
    return pins[WRITER]


def helper_inventory(folder):
    pending = [folder]
    result = {}
    while pending:
        parent = pending.pop()
        inspect(parent, True)
        for p in parent.iterdir():
            if stat.S_ISDIR(p.lstat().st_mode):
                pending.append(p)
                continue
            key = str(p.relative_to(folder)).casefold()
            need(key not in result, "ambiguous helper")
            result[key] = digest(p)
    return result


def validate(lease, pipe, checks, approval):
    f = lease.fixture
    need(f.revision == approval.revision and re.fullmatch("[0-9a-f]{40}", f.revision)
         and f.client_sha256 == approval.reader_client and f.manifest_sha256 == approval.manifest
         and lease.pins == approval.package, "source or build drift")
    need(check_route(lease) == approval.route, "changed machine or target")
    expected, endpoint, selection = inputs(f, lease.target, pipe)
    need(document(f.registry, 2*1024*1024) == expected and document(endpoint) == selection,
         "wrong disposable binding")
    need(digest(lease.config) == approval.config and lease.config.name == "uddl.test.config.json",
         "changed test config")
    path = f.checkout / "artifacts" / "wal-pilot" / "package-manifest.json"
    need(digest(path) == approval.manifest, "build receipt")
    manifest = document(path, 2*1024*1024)
    need(Path(manifest["sourceRoot"]) == f.checkout, "checkout binding")
    need(helper_inventory(checks) == approval.checks and
         "userdimensions.ledger.tests.exe" in approval.checks, "test helper drift")
    writer = package_binding(manifest, lease.pins, approval.checks)
    need(document(lease.package / "projector" / "projection-engine.v1.json") ==
         dict(format="UDDL-PROJECTION-ENGINE", version=1, sqlite_sha256=writer), "descriptor")
    return writer


async def console_exchange(child):
    need(child.pid > 0 and await child.stdout.readline() == f"READY {child.pid}\r\n".encode()
         and child.returncode is None, "no shared console or dead probe")
    # Only this newly created process group. Never broadcast or retry.
    child.send_signal(signal.CTRL_BREAK_EVENT)
    need(await child.stdout.readline() == f"BREAK {child.pid}\r\n".encode(), "targeted break not received")


async def probe(command, console=False):
    # Test helper only. It has its own 10s console watchdog. No signal on failure.
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL", "UDDL_TEST_RELEASE")}
    child = await asyncio.create_subprocess_exec(
        *command, cwd=command[0].parent, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, close_fds=True, limit=256*1024,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    primary = None
    try:
        async with asyncio.timeout(15):
            if console:
                await console_exchange(child)
            reply = await child.stdout.readline()
            need(await child.stdout.read(1) == b"" and await child.wait() == 0, "helper failure")
            return reply
    except BaseException as error:
        primary = error
        raise
    finally:
        if child.returncode is None:
            with cleanup(primary, "preflight exit unconfirmed, quarantine fixture"):
                async with asyncio.timeout(12):
                    await child.wait()


def attribution(first, last, evidence, pid, exe, assembly, assembly_hash):
    for row in (first, last):
        need(row["pid"] == pid and Path(row["image"]) == exe and type(row["stamp"]) is int
             and row["stamp"] > 0 and row["stamp"] == first["stamp"], "changed actor")
    # The independent collector must attest this incarnation, exact managed
    # path and successful bounded completion. A module list cannot replace it.
    need(evidence == (pid, first["stamp"], assembly, assembly_hash, "CLR_LEDGER_MATCH",
                      "NO_LOSS", "STOPPED"), "unconfirmed CLR attribution")
    for row in (first, last):
        paths = tuple(map(Path, row["modules"]))
        need(paths and all(p.is_absolute() for p in paths) and paths.count(exe) == 1,
             "unbound module list")
    return tuple(map(Path, last["modules"]))


class OwnerLease(ReplayLease):
    """Outer reviewer supplies immutable build pins, a seeded target and approved CLR observer."""
    def __init__(self, fixture, package, config, target, history, position, verifier, deadline,
                 *, approval, pipe, checks, collect_clr):
        super().__init__(fixture, package, config, target, history, position, verifier,
                         approval.package, self._observe, deadline)
        self.approval = approval
        self.pipe = pipe
        self.checks = checks
        self.collect_clr = collect_clr
        self.attempted = self.prepared = False

    async def _command(self):
        pin = await self.read(validate, self, self.pipe, self.checks, self.approval)
        return [self.checks / "UserDimensions.Ledger.Tests.exe", "--windows-replay-owner",
                self.pipe, self.fixture.registry_id, pin, self.config]

    async def _route(self):
        command = await self._command()
        reply = await probe([*command, "route", self.fixture.registry, self.root.with_suffix(".DLDB")])
        need(reply == b"ROUTED\r\n", "unconfirmed protected route")

    async def prepare(self):
        need(not self.attempted and not self.used, "no repeated preflight")
        self.attempted = True
        need(os.name == "nt" and callable(self.collect_clr) and
             not any(k.upper() in ("UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL", "UDDL_TEST_RELEASE")
                     for k in os.environ), "foreground owner prerequisites")
        async with asyncio.timeout_at(self.deadline):
            await self.verify_build()
            command = await self._command()
            need(await probe([*command, "reservation"]) == b"RESERVED\r\n", "profile unavailable")
            await self._route()
            need(await self.verified_history() == self.original_history, "synthetic predecessor")
            need(await probe([*command, "console", str(os.getpid())], console=True) == b"",
                 "console preflight")
            await self.verify_build()
            await self._route()
            self.prepared = True

    async def before_host(self):
        need(self.prepared, "owner preflight required")
        await self._route()
        await super().before_host()

    async def before_client(self, role):
        need(self.prepared, "owner preflight required")
        await self._route()
        return await super().before_client(role)

    async def _observe(self, pid, exe, assembly):
        need(self.prepared and pid > 0 and exe in (self.package / "ledgerctl.exe", self.client)
             and assembly == self.package / "UserDimensions.Ledger.dll", "unexpected actor")
        # B03 caller retains the actor throughout and checks it is still alive
        # after collection. No PID-only stop operations are exposed here.
        await self.verify_build()
        command = [*await self._command(), "actor", str(pid), exe]
        first = json.loads(await probe(command), object_pairs_hook=unique)
        need(first["pid"] == pid and Path(first["image"]) == exe and first["stamp"] > 0, "actor binding")
        evidence = await self.collect_clr(pid, first["stamp"], assembly)
        last = json.loads(await probe(command), object_pairs_hook=unique)
        await self.verify_build()
        return attribution(first, last, evidence, pid, exe, assembly, self.pins[LEDGER])
