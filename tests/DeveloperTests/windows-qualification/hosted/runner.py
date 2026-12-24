"""One private hosted fixture. PowerShell retains the SCM process across both phases."""
import asyncio
from contextlib import redirect_stdout
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
from threading import Thread
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import owner_preflight as checks
from owner_preflight import need
import controller
from controller import exercise, inventory, ready
from evidence import publication_test

@dataclass(frozen=True)
class Fixture:
    checkout: Path
    revision: str
    manifest_sha256: str
    client: Path
    client_sha256: str
    root: Path
    service: Path
    checkpoint: Path
    registry: Path
    registry_id: str
    service_sid: str


@dataclass(frozen=True)
class Observation:
    # Collected by an authorized owner from the live incarnation. Managed
    # assembly attribution is separate from a native module listing.
    pid: int
    incarnation: str
    executable: Path
    modules: tuple[Path, ...]
    assembly: Path
    writer_id: str
    records: tuple[dict, ...]
    location: str | None = None


def target_digest(target):
    # MutationCallBinding.WriteTarget uses BinaryWriter UTF-8 byte lengths and big-endian GUIDs.
    data = bytearray(b"UDDL-DATABASE-BINDING-v1")
    for key in ("database_path", "instance_root"):
        encoded = target[key].encode("utf-8")
        size = len(encoded)
        while size >= 128:
            data.append((size & 127) | 128)
            size >>= 7
        data.append(size)
        data.extend(encoded)
    data.extend(UUID(target["instance_guid"]).bytes)
    for key, length in (("public_key_hex", 32), ("ledger_id_hex", 32), ("genesis_sha512", 64)):
        raw = bytes.fromhex(target[key])
        need(len(raw) == length and raw.hex() == target[key], "invalid binding field")
        data.extend(raw)
    return hashlib.sha256(data).hexdigest()


def bind_target(root, identity, genesis):
    need(identity["operation"] == "instance.init" and identity["durable"] is True
         and identity["instance_root"] == str(root) and UUID(identity["instance_guid"]).int
         and genesis["operation"] == "ledger.init" and genesis["durable"] is True
         and genesis["binding_durable"] is True, "incomplete synthetic initialization")
    return dict(instance_root=str(root), database_path=str(root.with_suffix(".DLDB")),
                instance_guid=identity["instance_guid"], public_key_hex=identity["public_key_hex"],
                ledger_id_hex=genesis["ledger_id_hex"], genesis_sha512=genesis["genesis_sha512"])


def published(fixture, registry, receipt):
    need(receipt["ok"] is True and receipt["operation"] == "service.registry-publish"
         and receipt["registry_id"] == fixture.registry_id and receipt["contexts"] == 1
         and receipt["activation"] == "not_started" and receipt["publication"] == "not_implied"
         and receipt["outcome"] == "published_and_read_back"
         and receipt["sha256"] == checks.digest(fixture.registry)
         and json.loads(fixture.registry.read_bytes()) == registry, "offline publication mismatch")
    state = fixture.registry.parent
    for name in ("eventlog-host.v1.json", "eventlog/rotation.v1.json", "eventlog/allocation.lock"):
        checks.inspect(state / name)


PHASE = "ADMISSION"


def phase(label):
    global PHASE
    PHASE = label


def records(path):
    checks.writer_check = "LOG_DIRECTORY"
    checks.inspect(path, True)
    rows = []
    for leaf in sorted(path.glob("*.jsonl")):
        checks.writer_check = "LOG_SEGMENT"
        checks.inspect(leaf)
        checks.writer_check = "LOG_OPEN"
        with leaf.open("rb") as stream:
            for line in stream:
                checks.writer_check = "LOG_COMPLETE"
                need(line.endswith(b"\n"), "partial record")
                checks.writer_check = "LOG_JSON"
                rows.append(json.loads(line))
    checks.writer_check = "LOG_SEQUENCE"
    return sorted(rows, key=lambda row: int(row["sequence"]))


def starts(rows):
    ids = [r["writer_id"] for r in rows if r["component"] == "SQLITE_FORK"
           and r["sink"] == "DATABASE" and r["event"] == "COMPONENT_STARTED"
           and r["evidence_origin"] == "OBSERVED"]
    need(len(ids) == len(set(ids)) and all(UUID(w).int for w in ids), "ambiguous writer")
    return set(ids)


async def command(exe, *args, cwd, timeout=30, env=None):
    proc = await asyncio.create_subprocess_exec(
        str(exe), *map(str, args), cwd=cwd, env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        need(proc.returncode == 0 and not err and len(out) <= 1048576, "child outcome")
        return out
    finally:
        if proc.returncode is None:
            proc.kill()
            await asyncio.wait_for(proc.wait(), 10)


def history_digest(history):
    return {key: hashlib.sha512(value).hexdigest() for key, value in history.items()}


def mcp_lines(raw):
    return raw.decode("ascii").splitlines() == [
        "refused 4 REFUSED", "PASS Windows MCP 6 typed rows, denied update, unchanged rows and clean shutdown"]


def observed_ledger(data, package):
    expected = package / "UserDimensions.Ledger.dll"
    need(data.get("clr") == "CLR_LEDGER_MATCH" and data.get("ledger") == str(expected),
         "missing or conflicting CLR evidence")
    return expected


def disjoint(receipts, batches):
    first, second = receipts
    need(first[0] != second[0] and first[1] != second[1] and first[2].isdisjoint(second[2])
         and batches[0].isdisjoint(batches[1]), "reused batch identities")


class Lease:
    def __init__(self, outer, verifier, deadline):
        self.base = outer
        work = outer / "work"
        self.root = work / "data/ABC"
        self.state = work / "state"
        self.package = outer / "bin"
        self.client = outer / "client/snapshot.exe"
        self.service_eventlog = self.state / "eventlog"
        self.fixture = Fixture(Path.cwd(), os.environ["SOURCE_TREE"], os.environ["MANIFEST_PIN"],
                               self.client, os.environ["CLIENT_PIN"].lower(), self.root,
                               work / "service/instance", work / "checkpoints/instance",
                               self.state / "registry.json", str(UUID(outer.name[5:])), "S-1-5-19")
        self.verifier = verifier
        self.deadline = deadline
        self.pending_read = False
        self.clients = {}
        self.prior = {}
        self.live = self.fixture.checkout / "tools/ai/uddl-mcp/tests/windows-live.py"
        self.mcp = self.fixture.checkout / "artifacts/mcp-live"
        self.pin = os.environ["MCP_PIN"]
        self.files = self.snapshot()
        self.runtime = checks.registered_runtime(self.package)
        self.check_client()
        self.check_mcp()

    def check_mcp(self):
        checks.inspect(self.live)
        need(checks.digest(self.mcp / "mcp-package.json") == self.pin.lower(), "MCP pin")
        verify = runpy.run_path(str(self.live))["verify"]
        os.environ["UDDL_LIBRARY_SHA256"] = self.files["sqlite3.dll"][2]
        verify(self.mcp, self.pin, self.package / "sqlite3.dll")

    def bind(self):
        f = self.fixture
        for path in (self.state / "binding.json", f.registry, self.state / "eventlog-host.v1.json"):
            checks.inspect(path)
        meta = json.loads((self.state / "binding.json").read_bytes())
        self.target = bind_target(self.root, meta["identity"], meta["genesis"])
        self.binding = target_digest(self.target)
        expected = checks.registry_input(self.root, f.service, f.checkpoint, self.target,
                                         f.service_sid, f.registry_id)
        published(f, expected, meta["receipt"])
        host = json.loads((self.state / "eventlog-host.v1.json").read_bytes())
        location, = host["locations"]
        need(location["target_digest"] == self.binding and UUID(location["location_id"]).int,
             "target location")
        self.bound_location = location["location_id"]
        self.pair = self.installed_pair()
        self.registry_pin = checks.digest(f.registry)
        self.phase = "launched"
        self.started = float(os.environ["LAUNCH_QPC"])
        self.pid = int(os.environ["HOST_PID"])
        self.incarnation = os.environ["HOST_START"]
        self.host_id = os.environ["HOST_WRITER"]

    async def read(self, fn, *args, cleanup=False):
        # Only side-effect-free observations. No default executor shutdown wait
        # on a blocked filesystem. A timed-out read quarantines the fixture.
        need(not self.pending_read, "unresolved observation")
        loop = asyncio.get_running_loop()
        limit = loop.time() + 45
        if not cleanup:
            limit = min(limit, self.deadline)
        if loop.time() >= limit:
            raise TimeoutError("observation budget exhausted")
        done = loop.create_future()

        def collect():
            try:
                result = (True, fn(*args))
            except BaseException as error:
                result = (False, error)
            try:
                loop.call_soon_threadsafe(lambda: None if done.done() else done.set_result(result))
            except RuntimeError:
                pass  # Loop closed after an abandoned read. No further work.

        self.pending_read = True
        Thread(target=collect, daemon=True).start()
        async with asyncio.timeout_at(limit):
            ok, value = await done
        self.pending_read = False
        if loop.time() > limit:
            raise TimeoutError("late observation")
        if not ok:
            raise value
        return value

    def snapshot(self):
        f = self.fixture
        return checks.package_snapshot(f.checkout, f.revision, f.manifest_sha256, self.package)

    def installed_pair(self):
        result = {}
        for name in ("sqlite3.projector.dll", "projection-engine.v1.json"):
            path = self.fixture.service / name
            need(checks.digest(path) == self.files["projector\\" + name][2], "installed pair mismatch")
            result[name] = checks.inspect(path)
        return result

    def check_client(self):
        need(checks.digest(self.client) == self.fixture.client_sha256 and
             set(self.client.parent.iterdir()) == {self.client}, "unexpected native client directory")

    async def verified_history(self):
        return await self.read(checks.verified_history, self.root, self.target, self.verifier)

    async def recheck_package(self, cleanup=False):
        await self.read(self.verify_files, cleanup=cleanup)

    def verify_files(self):
        need(self.snapshot() == self.files and checks.registered_runtime(self.package) == self.runtime
             and self.installed_pair() == self.pair, "retained package or runtime changed")
        self.check_client()
        self.check_mcp()
        need(self.registry_pin == checks.digest(self.fixture.registry), "registry drift")

    async def observe(self, role, pid, started):
        phase("MODULE_" + role.upper())
        exe = self.package / "ledgerctl.exe" if role == "service" else self.client
        raw = await command(os.environ["PW_EXECUTABLE"], "-NoProfile", "-NonInteractive",
                            "-File", HERE / "Observe.ps1", "-Actor", pid, "-Expected", exe,
                            "-Ledger", self.package / "UserDimensions.Ledger.dll", cwd=self.base)
        data = json.loads(raw)
        modules = tuple(Path(path) for path in data["modules"])
        # The managed assembly must be actually observed, never inferred from its presence on disk.
        assembly = observed_ledger(data, self.package)
        phase("LOG_" + role.upper())
        if role == "service":
            writer = self.host_id
            rows = await self.read(records, self.service_eventlog)
        else:
            checks.writer_check = "LOG_READ"
            rows = await self.read(records, self.root / "eventlog")
            checks.writer_check = "START_RECORDS"
            current = starts(rows)
            checks.writer_check = "START_SET"
            need(self.prior[role] < current, "missing new component start")
            checks.writer_check = "START_UNIQUE"
            writer, = current - self.prior[role]
        checks.writer_check = "OBSERVATION"
        obs = Observation(data["pid"], str(data["started"]), exe, modules, assembly, writer,
                          tuple(rows), self.bound_location)
        checks.writer_check = "PROCESS"
        need(obs.pid == pid and obs.incarnation and time.perf_counter() <= started + 300,
             "process attribution")
        checks.writer_check = "ASSEMBLY"
        await self.read(self.verify_modules, role, obs)
        return obs

    async def provision_reader(self):
        phase("CLIENT_PROVISION")
        profile = Path(os.environ["APPLICATION_ROOT"])
        checks.inspect(profile, True)
        spool = profile / "UDDL/ClientRequests" / self.binding
        need(not os.path.lexists(spool), "preexisting target profile")
        body = await command(self.package / "ledgerctl.exe", "service", "client-provision",
                             "--database", self.root.with_suffix(".DLDB"), cwd=self.package, timeout=40)
        checks.inspect(spool, True)
        return json.loads(body)

    def verify_modules(self, role, obs):
        assembly = "UserDimensions.Ledger.dll"
        need(obs.assembly == self.package / assembly and
             checks.inspect(obs.assembly) == self.files[assembly.lower()][0] and
             checks.digest(obs.assembly) == self.files[assembly.lower()][2], "managed image mismatch")
        if role == "service":
            cores = [p for p in obs.modules if p.name.casefold() == "coreclr.dll"]
            allowed = self.runtime["coreclr.dll"]
            need(len(cores) == 1 and cores[0] in allowed and checks.digest(cores[0]) == allowed[cores[0]],
                 "SCM runtime attribution")

    async def require_owned_host_ready(self):
        need(self.phase == "launched", "host startup order")
        remaining = self.started + 300 - time.perf_counter()
        if remaining <= 0:
            raise TimeoutError("HOST observation window expired")
        async with asyncio.timeout(remaining):
            host = await self.observe("service", self.pid, self.started)
            need(host.executable == self.package / "ledgerctl.exe", "unexpected service image")
            need(host.incarnation == self.incarnation, "changed SCM process")
            self.phase = "owned"
            await self.read(checks.readiness_pair, host.records, self.started, host.writer_id)
        self.service_writer = host.writer_id
        async with asyncio.timeout(45):
            receipt = await self.provision_reader()
        need(receipt["ok"] is True and receipt["operation"] == "service.client-provision"
             and receipt["outcome"] == "provisioned_and_read_back" and receipt["submission"] == "not_started"
             and receipt["target_digest"] == self.binding, "unverified client provisioning")
        self.phase = "host-ready"

    async def before_client(self, role):
        need((role, self.phase) in (("writer", "host-ready"), ("reader", "database-ready"))
             and role not in self.clients, "unexpected client start")
        await self.recheck_package()
        folder = self.root / "eventlog"
        try:
            folder.lstat()
        except FileNotFoundError:
            # Only the first native module may be the creator of this sink.
            need(role == "writer", "lost database logs")
            self.prior[role] = set()
        else:
            self.prior[role] = starts(await self.read(records, folder))
        phase("OPEN_" + role.upper())
        self.clients[role] = None
        return time.perf_counter()

    def first_open(self, role, earliest, marker):
        fields = marker.split()
        need(len(fields) == 3 and fields[0] == "open-clock" and fields[1].isdigit()
             and fields[2].isdigit() and int(fields[2]) > 0 and self.clients[role] is None,
             "missing or repeated OPEN clock")
        start = int(fields[1]) / int(fields[2])
        need(earliest <= start <= time.perf_counter(), "unattributed OPEN time")
        self.clients[role] = start
        return start + 300

    async def require_client(self, role, proc, generation):
        start = self.clients[role]
        need(proc.returncode is None, "native client exited")
        obs = await self.observe(role, proc.pid, start)
        checks.writer_check = "CLIENT_BINDING"
        need(proc.returncode is None and obs.executable == self.client, "native client binding")
        checks.writer_check = "MODULES"
        await self.read(checks.reader_modules, obs.modules, self.package, self.files, self.runtime)
        checks.writer_check = "READY"
        await self.read(checks.readiness_pair, obs.records, start, obs.writer_id, self.target,
                        obs.location, generation)
        if role == "writer":
            self.location = obs.location
            self.writer = obs.writer_id
            self.phase = "database-ready"
        else:
            need(obs.location == self.location and obs.writer_id != self.writer, "reader attribution")
        # Observe the actual owner while the target is active. No inference
        # from a successful build or a descriptor present on disk.
        async with asyncio.timeout(45):
            service = await self.observe("service", self.pid, time.perf_counter())
        need(service.incarnation == self.incarnation and service.writer_id == self.service_writer
             and service.executable == self.package / "ledgerctl.exe",
             "service incarnation changed")
        hits = [path for path in service.modules if path.name.lower() == "sqlite3.projector.dll"]
        need(hits == [self.fixture.service / "sqlite3.projector.dll"] and await self.read(self.installed_pair) == self.pair,
             "missing live projector evidence")
        phase("BASE_COMMIT" if role == "writer" else "APPEND_REPLAY")

    async def verify_reopened(self, cp, history, rid):
        phase("REOPEN")
        await self.recheck_package()
        self.image = await self.read(inventory, self.root, True)
        self.history = history_digest(history)
        phase("MCP")
        env = dict(os.environ, UDDL_LIBRARY=str(self.package / "sqlite3.dll"),
                   UDDL_DATABASE=str(self.root.with_suffix(".DLDB")))
        output = await command(sys.executable, "-IBu", self.live, self.mcp, self.pin,
                               cwd=self.package, timeout=125, env=env)
        need(mcp_lines(output), "MCP typed data, refusal or shutdown")
        phase("POST_MCP")
        need(await ready(self, len(history) - 1, rid) == cp and await self.verified_history() == history
             and await self.read(inventory, self.root, True) == self.image, "MCP changed state")
        await self.recheck_package()
        phase("CLIENT_CLOSE")

    def binding_state(self):
        return dict(package=self.files, runtime={name: {str(path): digest for path, digest in values.items()}
                    for name, values in self.runtime.items()}, reader=checks.inspect(self.client),
                    verifier=[str(self.verifier.path), self.verifier.digest.hex()],
                    mcp=checks.inspect(self.mcp / "mcp-package.json"))

    def retain(self):
        return dict(binding=self.binding_state(), host=self.host_id, registry=self.registry_pin,
                    location=self.bound_location, pair=self.pair, root=checks.inspect(self.root, True))

    def grade(self, saved):
        need(json.loads(json.dumps(self.retain())) == saved["pins"], "resource drift")
        need(history_digest(checks.verified_history(self.root, self.target, self.verifier))
             == saved["history"], "changed history at shutdown")
        need(list(inventory(self.root, False)) == saved["image"], "changed image")
        batches = list(map(set, saved["effects"]))
        need(len(batches) == 2 and all(len(b) == 3 for b in batches), "missing batch")
        receipts = [publication_test(self.root, self.target, self.service_eventlog, b,
                                     saved["writer"], self.host_id, self.bound_location) for b in batches]
        disjoint(receipts, batches)
        self.verify_files()


async def run(mode, outer):
    need(os.name == "nt" and sys.version_info[:2] == (3, 12) and sys.maxsize > 2**32
         and os.environ.get("UDDL_TEST_RELEASE") == "REVIEWED_LOCAL_SERVICE_ONCE"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ["SOURCE_TREE"] == checks.SOURCE, "fixture scope")
    base = Path(os.environ["RUNNER_TEMP"])
    need(outer.parent == base and outer.name == "UDDL-" + UUID(outer.name[5:]).hex, "fixture path")
    checks.inspect(outer, True)
    phase("VERIFIER")
    api = runpy.run_path(str(Path.cwd() / "tests/DeveloperTests/windows-qualification/openssl_verifier.py"))
    verifier = api["bound_tool"]()
    phase("PINS")
    deadline = asyncio.get_running_loop().time() + (900 if mode == "exercise" else 90)
    async with asyncio.timeout_at(deadline):
        lease = Lease(outer, verifier, deadline)
        baseline = outer / "initial.json"
        effects = outer / "result.json"
        if mode == "preflight":
            verifier.check_vector()
            with baseline.open("x", encoding="utf-8") as output:
                json.dump(lease.binding_state(), output)
            return
        checks.inspect(baseline)
        need(json.loads(baseline.read_bytes()) == json.loads(json.dumps(lease.binding_state())),
             "preflight binding changed")
        phase("BIND")
        lease.bind()
        if mode == "exercise":
            batches = []
            pins = lease.retain()
            try:
                await exercise(lease, batches)
            except Exception:
                if PHASE == "OPEN_WRITER":
                    try:
                        await controller.failed_open_status(lease)
                    except (Exception, asyncio.CancelledError):
                        pass  # Supplemental evidence cannot replace the original hold.
                raise
            need(pins == lease.retain() and len(batches) == 2, "changed binding")
            with effects.open("x", encoding="utf-8") as output:
                json.dump(dict(pins=pins, writer=lease.writer, image=lease.image, history=lease.history,
                               effects=[sorted(b) for b in batches]), output)
            return
        need(mode == "grade", "mode")
        phase("DRAINED_EVIDENCE")
        checks.inspect(effects)
        lease.grade(json.loads(effects.read_bytes()))


def append_reason(error):
    # Only return fixed labels. Never copy a message, exception name or path.
    if isinstance(error, (TimeoutError, controller.StartupIncomplete)):
        return "TIMEOUT"
    if isinstance(error, (BrokenPipeError, ConnectionResetError)):
        return "CLIENT_PIPE"
    if isinstance(error, OSError):
        return "IO"
    if isinstance(error, (ValueError, KeyError, TypeError)):
        return "FORMAT"
    if type(error) is RuntimeError and len(error.args) == 1 and type(error.args[0]) is str:
        return {
            "incomplete client signal": "CLIENT_SIGNAL",
            "management failure, do not retry mutations": "MANAGEMENT",
            "management binding": "TARGET",
            "projection failed": "PROJECTION_FAILED",
            "replay failed": "REPLAY_FAILED",
            "unexpected database sibling": "SIBLINGS",
            "redirected path": "REDIRECTION",
            "invalid file kind or link": "FILE_KIND",
            "ambiguous file identity": "IDENTITY",
            "unresolved stage": "STAGING",
            "rollback journal": "JOURNAL",
            "incomplete companion pair": "COMPANIONS",
            "schema history changed": "PRIOR_HISTORY",
            "expected three new signed row effects": "EFFECT_COUNT",
            "invalid signed payload": "PAYLOAD",
            "expected INSERT_ROW": "EVENT_KIND",
        }.get(error.args[0], "ASSERTION")
    return "OTHER"


if __name__ == "__main__":
    try:
        with redirect_stdout(io.StringIO()):
            asyncio.run(run(sys.argv[1], Path(sys.argv[2])))
        print("VERIFIED", sys.argv[1].upper())
    except Exception as error:
        if PHASE == "OPEN_WRITER":
            print("HOLD", PHASE, controller.writer_stage, controller.writer_clock,
                  controller.writer_exit, controller.writer_native)
            if controller.writer_status or controller.writer_log_suffix:
                print("OPEN_STATUS", controller.writer_status or "SKIPPED",
                      "LOG_SUFFIX_1" if controller.writer_log_suffix else "LOG_SUFFIX_0")
            if controller.writer_bridge and controller.writer_stage == "FIRST_RESPONSE":
                print(controller.writer_bridge)
        else:
            print("HOLD", PHASE)
            if PHASE == "LOG_WRITER":
                print("WRITER_CHECK", checks.writer_check)
            elif PHASE == "APPEND_REPLAY":
                print("APPEND_CHECK", controller.append_stage, append_reason(error))
                if controller.append_stage == "SNAPSHOTS":
                    print("SNAP_CHECK", controller.snapshot_result, controller.snapshot_exit)
                    print("SNAP_DETAIL", controller.snapshot_detail)
        sys.exit(1)
