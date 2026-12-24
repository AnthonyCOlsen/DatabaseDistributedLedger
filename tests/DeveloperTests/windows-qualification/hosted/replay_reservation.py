"""Private reservation controller. No dispatch, standalone launcher or machine setup."""
import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import UUID

from owner_preflight import inspect, digest, need
from replay_evidence import document, unique
from replay_host import cleanup
from replay_owner import inputs, helper_inventory, package_binding
from runner import Fixture, bind_target, command, published, target_digest


def verify_profile(response, raw, root):
    need(len(raw) <= 4096 and len(response) <= 1024, "profile bound")
    expected = json.loads(response, object_pairs_hook=unique)
    profile = json.loads(raw, object_pairs_hook=unique)
    scope = UUID(expected["scope_id"])
    need(scope.version == 4 and expected["scope_id"] == str(scope)
         and expected["pipe_name"] == "uddl-replay-" + scope.hex
         and expected["profile_sha256"] == hashlib.sha256(raw).hexdigest()
         and set(expected) == {"scope_id", "pipe_name", "service_principal", "profile_sha256"}
         and isinstance(expected["service_principal"], str) and expected["service_principal"], "reservation")
    need(profile == dict(version=1, root=str(root), scope_id=str(scope), pipe_name=expected["pipe_name"],
                         service_principal=expected["service_principal"]), "wrong reservation")
    return profile


def value():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\UDDL\LedgerService", 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        raw, kind = winreg.QueryValueEx(key, "DisposableHost")
    need(kind == winreg.REG_BINARY, "reservation type")
    return raw


def build(checkout, package, checks, config, approval):
    need(os.environ["GITHUB_SHA"] == approval.revision and re.fullmatch("[0-9a-f]{40}", approval.revision)
         and helper_inventory(checks) == approval.checks and helper_inventory(package) == approval.package
         and "userdimensions.ledger.tests.exe" in approval.checks
         and digest(config) == approval.config, "unreviewed fixture")
    path = checkout / "artifacts/wal-pilot/package-manifest.json"
    need(digest(path) == approval.manifest, "receipt")
    manifest = document(path, 2*1024*1024)
    need(Path(manifest["sourceRoot"]) == checkout, "source")
    return package_binding(manifest, approval.package, approval.checks)


def exclusive(path, data):
    inspect(path.parent, True)
    raw = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    with path.open("xb") as stream:
        need(stream.write(raw) == len(raw), "short input write")
        stream.flush()
        os.fsync(stream.fileno())
    need(document(path, 2*1024*1024) == data, "input readback")


def config_failure(rc, out, err, empty_header):
    # Exact two-line stderr from an exited holder, before its first frame.
    # No exception text, path, ACL principal or unverified suffix is relayed.
    if not empty_header or rc != 1 or out or len(err) > 1024:
        return None
    lines = err.split(b"\r\n")
    if len(lines) != 3 or lines[0] != b"HOLD RESERVATION CONFIG" or lines[2]:
        return None
    fields = lines[1].split(b" ")
    if len(fields) != 4 or fields[:2] != [b"HOLD", b"CONFIG"]:
        return None
    points = set(b"""OPEN LOCAL_PATH STREAM_PATH ANCESTRY FILE_WRITER_SCOPE
        FILE_LINKS HOOK_JSON HOOK_OBJECT HOOK_VERSION_TYPE
        HOOK_VERSION HOOK_ARRAY HOOK_TYPE HOOK_NAME HOOK_UNIQUE HOOK_MEMBER HOOK_HAS_VERSION
        HOOK_HAS_LIST HOOK_ENABLED""".split())
    points.update(area + b"_" + check for area in (b"ROOT", b"ANCESTOR", b"PARENT", b"FILE")
                  for check in b"""OPEN DISK INFO REPARSE DIRECTORY DEVICE IDENTITY LOCATION ACL_READ
                      DESCRIPTOR OWNER_PRESENT DACL DACL_PRESENT RULES CONTINUITY""".split())
    if fields[2] in points and fields[3] in b"ACCESS_DENIED SECURITY JSON REJECTED IO MISSING OTHER".split():
        return lines[1].decode("ascii")
    return None


def key_failure(rc, out, err, empty_header):
    # A failed pre-ownership reservation is never a successful owner handshake.
    if not empty_header or rc != 1 or out or len(err) > 1024:
        return ()
    lines = err.split(b"\r\n")
    if (len(lines) not in (4, 5) or lines[0] != b"HOLD PRIMARY KEY_PROTECTION"
            or lines[-2:] != [b"HOLD RESERVATION KEY_PROTECTION", b""]):
        return ()
    absent = b"VERIFIED KEY_PROTECTION KEYS_ABSENT"
    if len(lines) == 5 and lines[2] not in (absent, b"HOLD RESERVATION_CLEANUP"):
        return ()
    fields = lines[1].split(b" ")
    if len(fields) != 5 or fields[:2] != [b"HOLD", b"KEY"]:
        return ()
    role, point, category = fields[2:]
    shared = b"""OPEN SECURITY_READ DESCRIPTOR OWNER DACL_NULL DACL_PRESENT ACE_TABLE
        ACE_TYPE ACE_QUALIFIER WRITE_ALLOW WRITE_ALLOW_INHERITED WRITE_ALLOW_INHERIT_ONLY
        WRITE_ALLOW_INHERITED_ONLY""".split()
    allowed = {b"MACHINE": [b"OPEN"], b"SOFTWARE": [b"OPEN"], b"PRODUCT": shared,
               b"SERVICE": shared + b"VALUE_NAMES PROFILE_READ PROFILE_DECODE PROFILE_ABSENT NO_SUBKEYS NO_VALUES".split()}
    if point not in allowed.get(role, ()) or category not in b"ACCESS_DENIED SECURITY REJECTED IO OTHER".split():
        return ()
    result = (lines[1].decode("ascii"),)
    return result + (absent.decode("ascii"),) if lines[2] == absent else result


async def finish_holder(proc, ready, *, empty_header=False):
    rc = await proc.wait()
    out = await proc.stdout.read(1)
    err = await proc.stderr.read(1025)
    stages = {"ADMISSION", "CONFIG", "FRESH_AREAS", "PROTECTED_ROOTS", "ACCOUNT_NTFS",
              "REGISTRY_ACCESS", "HOST_VACANCY", "FRESH_KEYS", "KEY_PROTECTION", "PROFILE_READBACK",
              "OWNER_CHANNEL", "ROUTE", "STOP_BARRIER", "CLEANUP"}
    messages = {f"HOLD {prefix} {stage}".encode() for prefix in ("PRIMARY", "RESERVATION")
                for stage in stages} | {b"HOLD RESERVATION_CLEANUP"}
    for line in err.splitlines():
        if line in messages:
            print(line.decode("ascii"))
    detail = config_failure(rc, out, err, empty_header and not ready)
    if detail:
        print(detail, flush=True)
        print("HOLDER EXITED_BEFORE_OWNERSHIP REGISTRY_NOT_REACHED", flush=True)
    for line in key_failure(rc, out, err, empty_header and not ready):
        print(line, flush=True)
    need(ready and rc == 0 and out == err == b"", "reservation cleanup HOLD")


@dataclass
class Scope:
    proc: object
    root: Path
    profile: dict
    raw: bytes
    state: str = "fresh"
    deadline: float = 0

    async def frame(self, data, expected):
        need(self.proc.returncode is None and value() == self.raw, "lost reservation")
        line = (data + "\n").encode("ascii")
        need(len(line) <= 128, "owner frame bound")
        self.proc.stdin.write(line)
        await self.proc.stdin.drain()
        need(await self.proc.stdout.readline() == (expected + "\r\n").encode("ascii"),
             "owner barrier")

    async def bind(self, registry):
        need(self.state == "offline" and registry == self.root / "registry/registry.json", "binding state")
        self.state = "binding"
        scope = self.profile["scope_id"]
        await self.frame(f"BOUND {scope} {digest(registry)}", f"VERIFIED {scope}")
        self.state = "bound"

    @asynccontextmanager
    async def actors(self):
        need(self.state == "bound" and value() == self.raw and self.proc.returncode is None, "scope")
        self.state = "active"
        # Success must follow confirmed, owned client, collector and host exits.
        yield
        need(self.proc.returncode is None and value() == self.raw, "lost holder")
        self.state = "finished"

    async def close(self):
        # No STOPPED frame on loss, timeout or unresolved child/collector.
        # EOF tells the holder to report HOLD and retain machine state.
        ready = self.state in ("fresh", "bound", "finished")
        self.state = "closing"
        primary = None
        try:
            if ready:
                scope = self.profile["scope_id"]
                async with asyncio.timeout(15):
                    await self.frame(f"STOPPED {scope}", f"REMOVED {scope}")
        except BaseException as exc:
            primary = exc
            raise
        finally:
            with cleanup(primary, "holder exit unconfirmed"):
                self.proc.stdin.close()
                async with asyncio.timeout(15):
                    await finish_holder(self.proc, ready)
        self.state = "removed"


@asynccontextmanager
async def reservation(checkout, package, checks, config, approval):
    # One absolute clock for admission, provisioning, predecessor, trial and
    # teardown. Reserve the last 90 seconds solely for bounded cleanup.
    loop = asyncio.get_running_loop()
    end = loop.time() + 35*60
    work = end - 90
    async with asyncio.timeout_at(end):
        async with _holder(checkout, package, checks, config, approval, work) as scope:
            need(loop.time() < work, "owner preflight expired")
            async with asyncio.timeout_at(work):
                yield scope
                need(scope.deadline == work and loop.time() < work, "late owner completion")
        need(loop.time() < end, "late holder exit")


@asynccontextmanager
async def _holder(checkout, package, checks, config, approval, work):
    need(os.name == "nt" and os.environ.get("UDDL_REPLAY_RESERVATION") == "REVIEWED_DISPOSABLE_ONCE",
         "unreleased")
    pin = build(checkout, package, checks, config, approval)
    root = Path(os.environ["RUNNER_TEMP"]) / ("uddl-replay-" + os.environ["GITHUB_RUN_ID"])
    inspect(root, True)
    exe = checks / "UserDimensions.Ledger.Tests.exe"
    need(asyncio.get_running_loop().time() < work, "no remaining fixture budget")
    child = await asyncio.create_subprocess_exec(
        exe, "--windows-replay-reservation", root, pin, config, cwd=checks, close_fds=True,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        limit=4096)
    header = None
    primary = scope = None
    try:
        async with asyncio.timeout_at(min(work, asyncio.get_running_loop().time()+30)):
            header = await child.stdout.readline()
            need(header.endswith(b"\r\n") and child.returncode is None, "reservation refused")
            raw = value()
            scope = Scope(child, root, verify_profile(header, raw, root), raw, deadline=work)
        yield scope
    except BaseException as exc:
        primary = exc
        raise
    finally:
        with cleanup(primary, "reservation cleanup unconfirmed, isolate runner"):
            if scope is not None:
                await scope.close()
            else:
                child.stdin.close()
                async with asyncio.timeout(15):
                    await finish_holder(child, False, empty_header=header == b"")
                raise RuntimeError("reservation ownership unconfirmed")


async def offline(scope, checkout, package, checks, config, approval, client, verifier):
    """Only a new synthetic predecessor under the independent holder."""
    need(scope.state == "fresh" and scope.proc.returncode is None and scope.raw == value(), "offline scope")
    profile = scope.profile
    f = Fixture(checkout, approval.revision, approval.manifest, client, approval.reader_client,
                scope.root / "database/ABC", scope.root / "service/instance", scope.root / "checkpoints/instance",
                scope.root / "registry/registry.json", profile["scope_id"], profile["service_principal"])
    scope.state = "offline"

    async def ctl(*argv):
        need(scope.proc.returncode is None and scope.raw == value(), "owner drift")
        build(checkout, package, checks, config, approval)
        raw = await command(package / "ledgerctl.exe", *argv, cwd=package, timeout=60)
        reply = json.loads(raw, object_pairs_hook=unique)
        need(reply["ok"] is True, "offline setup receipt")
        return reply

    first = ("--instance-root", f.root)
    identity = (await ctl(*first, "instance", "init"))["data"]
    genesis = (await ctl(*first, "ledger", "init"))["data"]
    target = bind_target(f.root, identity, genesis)
    binding = target_digest(target)
    need(target["public_key_hex"] == target["ledger_id_hex"], "fresh signer")
    registry, path, endpoint = inputs(f, target, profile["pipe_name"])
    source = f.registry.with_name("input.json")
    exclusive(path, endpoint)
    exclusive(source, registry)
    made = await ctl("service", "provision", "--registry", source)
    need(made["operation"] == "service.provision" and made["registry_id"] == f.registry_id and
         made["target_digest"] == binding and made["outcome"] == "provisioned" and
         made["publication"] == "not_implied" and made["activation"] == "not_started", "offline target")
    result = await ctl("service", "registry-publish", "--input", source, "--output", f.registry)
    published(f, registry, result)
    host = document(f.registry.parent / "eventlog-host.v1.json", 2*1024*1024)
    location, = host["locations"]
    need(host["registry_id"] == f.registry_id and host["service_principal"] == f.service_sid and
         UUID(location["location_id"]).int and location["target_digest"] == binding, "host location")
    from owner_preflight import verified_history
    history = verified_history(f.root, target, verifier)
    need(len(history) == 1 and hashlib.sha512(next(iter(history.values()))).hexdigest()
         == target["genesis_sha512"], "independent genesis")
    await scope.bind(f.registry)
    route = (hashlib.sha256(scope.raw).digest(), result["sha256"], digest(path),
             digest(f.root / "instance.identity.json"))
    return f, target, history, replace(approval, route=route)
