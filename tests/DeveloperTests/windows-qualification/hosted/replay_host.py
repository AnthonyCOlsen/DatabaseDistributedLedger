"""Owned foreground process. No CLI entry point, SCM registration or provisioning."""
import asyncio
from contextlib import asynccontextmanager, contextmanager, nullcontext
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from uuid import UUID

from owner_preflight import digest, inspect, need, registry_input
from replay_evidence import document, unique
from windows_channel import private_channel


def profile_path():
    # FOLDERID_ProgramData, the same OS-known location as CommonApplicationData.
    # No environment, CLI argument, catalog or database selects this path.
    folder = (c.c_ubyte * 16).from_buffer_copy(UUID("62ab5d82-fdc1-4dc3-a9dd-070d1d495d97").bytes_le)
    known = c.WinDLL("shell32").SHGetKnownFolderPath
    known.argtypes = [c.c_void_p, w.DWORD, w.HANDLE, c.POINTER(c.c_void_p)]
    known.restype = c.c_long
    free = c.WinDLL("ole32").CoTaskMemFree
    free.argtypes = [c.c_void_p]
    free.restype = None
    address = c.c_void_p()
    try:
        need(known(c.byref(folder), 0x4000, None, c.byref(address)) == 0 and address.value,
             "common application data unavailable")
        return Path(c.wstring_at(address)) / "UDDL" / "disposable-host.json"
    finally:
        free(address)


def profile_bytes():
    path = profile_path()
    identity = inspect(path)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        need((info.st_dev, info.st_ino) == identity and info.st_nlink == 1 and
             0 < info.st_size <= 4096, "reservation identity or size")
        raw = stream.read(4097)
        need(len(raw) == info.st_size and inspect(path) == identity, "changed reservation")
    return raw


def check_route(lease):
    """The separately provisioned Windows fixture is a prerequisite, never created here."""
    f = lease.fixture
    need(os.name == "nt" and f.root == lease.root and f.root.name == "ABC", "disposable root")
    raw = profile_bytes()
    profile = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    need(set(profile) == {"version", "scope_id", "pipe_name", "service_principal", "root"}
         and type(profile["version"]) is int, "reservation fields")
    pipe = profile["pipe_name"]
    base = Path(profile["root"])
    inspect(base, True)
    need(profile["version"] == 1 and profile["scope_id"] == f.registry_id and
         profile["service_principal"] == f.service_sid and re.fullmatch("[a-z0-9][a-z0-9_-]{0,95}", pipe)
         and pipe != "uddl-ledger-service-v1", "disposable binding")
    for path, area in ((f.registry, "registry"), (f.root, "database"), (f.service, "service"),
                       (f.checkpoint, "checkpoints")):
        need(base / area in path.parents, "scope mismatch")
        inspect(path, path != f.registry)
    expected = registry_input(f.root, f.service, f.checkpoint, lease.target, f.service_sid, f.registry_id)
    expected.update(version=4, endpoint=dict(pipe_name=pipe))
    expected["databases"][0]["automatic_first_setup"] = False
    need(document(f.registry, 2 * 1024 * 1024) == expected, "disposable registry")
    endpoint = f.root / "ABC.DLDB.uddl-endpoint.json"
    need(document(endpoint) == dict(version=1, pipe_name=pipe), "disposable client endpoint")
    need(set(f.root.parent.iterdir()) == {f.root, f.root.with_suffix(".DLDB")}, "adjacent artifacts")
    return (hashlib.sha256(raw).digest(), digest(f.registry), digest(endpoint),
            digest(f.root / "instance.identity.json"))


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("test arm expired")
    return seconds


def _rejected_receipt(data, operation, expected, phase):
    # Only fixed labels. A service.run failure can legitimately omit registry_id.
    fields = data if isinstance(data, dict) else {}
    phase_tag = {"PREDECESSOR": "PREDECESSOR", "ARMED": "ARMED",
                 "RECOVERY": "RECOVERY"}.get(phase, "PHASE_OTHER")
    wanted = {"service.host_created": "EXPECT_HOST_CREATED",
              "service.stopped": "EXPECT_STOPPED"}.get(operation, "EXPECT_OTHER")
    ok = ("OK_ABSENT" if "ok" not in fields else "OK_TRUE" if fields["ok"] is True else
          "OK_FALSE" if fields["ok"] is False else "OK_INVALID")
    actual = fields.get("operation")
    op = ("OP_ABSENT" if "operation" not in fields else "OP_MATCH" if actual == operation else
          "OP_MISMATCH_RUN" if actual == "service.run" else "OP_MISMATCH")
    registry = ("REGISTRY_ABSENT" if "registry_id" not in fields else
                "REGISTRY_MATCH" if fields["registry_id"] == expected else "REGISTRY_MISMATCH")
    code = fields.get("code")
    label = "CODE_ABSENT" if "code" not in fields else "CODE_OTHER"
    if type(code) is str:
        label = {
            "EVENT_LOG_PERSISTENCE_FAILED": "CODE_EVENT_LOG",
            "SERVICE_CONFIGURATION_UNAVAILABLE": "CODE_CONFIGURATION",
            "SERVICE_REGISTRY_INVALID": "CODE_REGISTRY",
            "SERVICE_IDENTITY_REQUIRED": "CODE_IDENTITY",
            "SERVICE_BINDING_MISMATCH": "CODE_BINDING",
            "IO_ERROR": "CODE_IO",
            "INTERNAL_ERROR": "CODE_INTERNAL",
        }.get(code, "CODE_OTHER")
    print("HOLD HOST_RECEIPT", phase_tag, wanted, ok, op, registry, label, flush=True)


def receipt(host, operation, expected, phase="PREDECESSOR"):
    line = host.stdout.readline(4097)
    need(line.endswith(b"\n") and len(line) <= 4096, "host response framing")
    data = json.loads(line, object_pairs_hook=unique)
    try:
        need(data["ok"] is True and data["operation"] == operation and
             data["registry_id"] == expected, "host receipt")
        if operation == "service.host_created":
            need(data["degraded"] is False and data["contexts"] == data["configured_contexts"] == 1,
                 "single healthy host required")
    except Exception:
        try:
            _rejected_receipt(data, operation, expected, phase)
        except Exception:
            pass  # Diagnostic failures cannot replace the original refusal.
        raise


@contextmanager
def cleanup(primary, label):
    """A cleanup failure must never replace the original trial failure."""
    try:
        yield
    except BaseException as error:
        if primary is None:
            raise
        primary.add_note(f"{label} failed ({type(error).__name__})")


class Foreground:
    # No caller-supplied PID or process name is accepted as a termination target.
    def __init__(self, lease, control, *, phase="PREDECESSOR"):
        self.phase = phase
        self.lease = lease
        self.control = control
        self.child = None
        self.termination = "unused"

    def start(self):
        env = {k: v for k, v in os.environ.items()
               if k.upper() not in ("UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL")}
        options = (self.control.launch_options(self.lease.config, env) if self.control
                   else nullcontext(dict(env=env, close_fds=True)))
        with options as kwargs:
            self.child = subprocess.Popen(
                [self.lease.package / "ledgerctl.exe", "service", "run", "--registry",
                 self.lease.fixture.registry], cwd=self.lease.package,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **kwargs)

    async def interrupt(self, deadline):
        # The retained Popen handle keeps this incarnation bound. Recheck it on
        # both sides of acquiring the Windows handle. Never issue a second stop.
        proc = self.child
        need(self.control and self.termination == "unused" and proc.poll() is None, "not a live trial")
        kernel = c.WinDLL("kernel32", use_last_error=True)
        acquire = kernel.OpenProcess
        acquire.argtypes, acquire.restype = (w.DWORD, w.BOOL, w.DWORD), w.HANDLE
        terminate = kernel.TerminateProcess
        terminate.argtypes, terminate.restype = (w.HANDLE, w.UINT), w.BOOL
        close = kernel.CloseHandle
        close.argtypes, close.restype = (w.HANDLE,), w.BOOL
        handle = acquire(1, False, proc.pid)  # PROCESS_TERMINATE on this direct child only
        need(handle, "owned child unavailable")
        primary = None
        try:
            need(proc.poll() is None, "premature exit")
            self.control.require_quiet(deadline)
            # Once the call starts, only a definite FALSE permits normal
            # shutdown. An exception or delayed exit never permits a retry.
            self.termination = "unknown"
            accepted = terminate(handle, 0x5A17)
            self.termination = "accepted" if accepted else "refused"
            need(accepted, "interruption refused")
            await wait_exit(proc, min(deadline, time.monotonic() + 30))
            remaining(deadline)
            need(proc.returncode == 0x5A17 and await self.lease.read(proc.stdout.read, 1) == b"", "unexpected host exit")
            remaining(deadline)
        except BaseException as error:
            primary = error
            raise
        finally:
            with cleanup(primary, "termination handle cleanup"):
                need(close(handle), "owned handle cleanup")

    async def close(self, complete):
        proc = self.child
        if proc is None:
            return
        primary = None
        try:
            if self.termination in ("accepted", "unknown"):
                # Cleanup can confirm a delayed exit but cannot turn a missed
                # boundary or unknown API outcome into a successful trial.
                if proc.poll() is None:
                    await wait_exit(proc, time.monotonic() + 30)
                need(proc.poll() == 0x5A17, "uncertain interrupted host")
                return
            if proc.poll() is None:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
                await wait_exit(proc, time.monotonic() + 30)
            if complete or self.termination == "refused":
                need(proc.returncode == 0, "unclean foreground exit")
                await self.lease.read(receipt, proc, "service.stopped", self.lease.fixture.registry_id,
                                      self.phase)
        except BaseException as error:
            primary = error
            raise
        finally:
            with cleanup(primary, "stdout close"):
                if not self.lease.pending_read:
                    proc.stdout.close()


async def wait_exit(proc, deadline):
    while proc.poll() is None:
        await asyncio.sleep(min(0.02, remaining(deadline)))
    remaining(deadline)


@asynccontextmanager
async def foreground(lease, route, *, armed):
    need(await lease.read(check_route, lease) == route, "changed scope")
    await lease.verify_build()
    await lease.before_host()
    with private_channel() if armed else nullcontext(None) as channel:
        owner = Foreground(lease, channel, phase="ARMED" if armed else "RECOVERY")
        primary = None
        try:
            owner.start()
            await lease.read(receipt, owner.child, "service.host_created", lease.fixture.registry_id,
                             owner.phase)
            need(owner.child.poll() is None, "host startup failed")
            await lease.verify_host(owner.child)
            yield owner
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                with cleanup(primary, "control disconnect"):
                    if channel:
                        channel.disconnect()
            finally:
                with cleanup(primary, "foreground cleanup"):
                    await owner.close(primary is None)
