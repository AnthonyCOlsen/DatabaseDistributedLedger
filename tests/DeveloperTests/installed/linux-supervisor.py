"""Source-only custody controls. No processes, sockets or filesystem mutations."""
import ast
from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace as Object
import posixpath
import stat
import struct

source = Path(__file__).resolve().parents[3] / "build/installation/linux_supervisor.py"
module = ast.parse(source.read_bytes())
module.body = [n for n in module.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))
               and n.name in ("Custody", "require", "listeners")]


def check(ok):
    if not ok:
        raise AssertionError("installed listener custody")


def table_controls():
    header = b"Num RefCount Protocol Flags Type St Inode Path\n"
    live = b"0000: 00000002 00000000 00010000 0001 01 55 /run/a b\n"
    other = b"0000: 00000002 00000000 00000000 0001 03 42\n"
    env = dict(os=Object(fsencode=str.encode))
    exec(compile(module, str(source), "exec"), env)

    def read(data):
        env["open"] = lambda *args: io.BytesIO(data)
        return env["listeners"]("/run/a b", 55)

    check(read(header + other + live) == [(55, [b"00010000", b"0001", b"01"], [b"/run/a b"])])
    check(read(header + other) == [])
    check(len(read(header + live.replace(b"55", b"57") + live.replace(b"a b", b"moved"))) == 2)
    for data in (b"", b"unknown\n", header + live[:-1], header + b"short\n"):
        try:
            read(data)
        except ValueError:
            continue
        raise AssertionError("accepted ambiguous kernel table")
    print("PASS kernel listener evidence")


def attempt(case):
    nodes = {1: [0o100600, 1], 2: [0o40700, 2], 3: [0o140666, 1], 4: [0o100600, 1]}
    calls = []
    locked = False

    def opened(stack, name, flags, directory):
        fd = {"normal-host.lock": 1, "ledger.sock": 3, "registry": 4}[name]
        if locked and case == "missing":
            raise FileNotFoundError()
        return 9 if locked and case == name else fd

    def current(stack, path):
        return 9 if locked and case == "parent" else 2

    def fstat(fd):
        mode, links = nodes[fd]
        return Object(st_mode=mode, st_nlink=links, st_size=3, st_ino=fd)

    def flock(fd, flags):
        nonlocal locked
        check(fd == 1 and flags == 6)
        if case == "contended":
            raise BlockingIOError()
        if case == "denied":
            raise PermissionError()
        locked = True
        if case == "alias":
            nodes[3][1] = 2

    def unlink(name, *, dir_fd):
        check(locked and name == "ledger.sock" and dir_fd == 2)
        calls.append(name)
        nodes[3][1] = 0

    def listeners(path, inode):
        if locked and case == "unknown":
            raise OSError()
        if locked and case != "live":
            return []
        return [(inode, [b"00010000", b"0001", b"01"], [path.encode()])]

    report = struct.Struct("<7Q")
    wire = report.pack(8, 1, 8, 2, 8, 9 if case == "foreign" else 3, 55)
    data = iter([wire[:4], wire[4:], b"" if case == "incomplete" else b"\x02"])
    channel = Object(recv=lambda n: next(data), sendall=lambda b: check(b == b"\x01"))
    child = Object(poll=lambda: None, returncode=None)
    fake = Object(fstat=fstat, path=posixpath, fsencode=str.encode, unlink=unlink,
                  pread=lambda *a: b"bad" if locked and case == "changed" else b"reg")
    env = dict(ExitStack=ExitStack, stat=stat, hashlib=hashlib, opened=opened, os=fake,
               fcntl=Object(flock=flock, LOCK_EX=2, LOCK_NB=4), REPORT=report, PIN=0,
               identity=lambda fd: (8, fd), parent_fd=current, LOCK="/private/normal-host.lock")
    exec(compile(module, str(source), "exec"), env)
    env["listeners"] = listeners
    cls = env["Custody"]
    obj = cls.__new__(cls)
    obj.__dict__.update(path="/run/ledger.sock", leaf="ledger.sock", lock=1, directory=2,
                        stack=None, confirmed=False, entry=None, registry="/state/registry",
                        registry_fd=4, digest=hashlib.sha256(b"reg").hexdigest())
    try:
        obj.receive(channel, child)
        if case != "running":
            child.returncode = -9
        if case == "clean":
            child.returncode = 0
            nodes[3][1] = 0
            def absent(*a, **kw):
                raise FileNotFoundError()
            fake.stat = absent
        obj.after_exit(Object(returncode=-9) if case == "wrong-child" else child)
    except (ValueError, OSError) as error:
        check(case not in ("own", "clean") and not calls)
        if case == "denied":
            check(isinstance(error, PermissionError))
        return
    check(case in ("own", "clean") and calls == (["ledger.sock"] if case == "own" else []))
    try:
        obj.after_exit(child)
    except ValueError:
        return
    raise AssertionError("reused custody")


table_controls()
for scenario in ("own", "clean", "running", "wrong-child", "incomplete", "foreign", "live", "unknown",
                 "contended", "denied", "missing", "normal-host.lock", "parent", "ledger.sock", "alias",
                 "registry", "changed"):
    attempt(scenario)
    print("PASS", scenario)
