"""One verified installed launch. Only Ledger owns the listening socket."""
from contextlib import ExitStack
import fcntl
import hashlib
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

LOCK = "/run/uddl/private/normal-host.lock"
PIN = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
REPORT = struct.Struct("<7Q")


def require(ok):
    if not ok:
        raise ValueError("uncertain installed listener custody")


def opened(stack, path, flags=PIN, parent=None):
    fd = os.open(path, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def identity(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        mount, = [int(line.split()[1]) for line in info if line.startswith("mnt_id:")]
    return mount, os.fstat(fd).st_ino


def parent_fd(stack, path):
    # Search only. Do not require directory enumeration or follow aliases.
    fd = opened(stack, "/", PIN | os.O_DIRECTORY)
    for part in os.path.dirname(path).split("/")[1:]:
        if part:
            fd = opened(stack, part, PIN | os.O_DIRECTORY, fd)
    return fd


def listeners(path, kernel_inode):
    # Count the kernel listener independently of the filesystem inode.
    # Missing or malformed observations are not evidence of absence.
    with open("/proc/net/unix", "rb") as table:
        require(next(table, b"").split() == [b"Num", b"RefCount", b"Protocol", b"Flags",
                                               b"Type", b"St", b"Inode", b"Path"])
        rows = []
        for line in table:
            require(line.endswith(b"\n"))
            fields = line[:-1].split(None, 7)
            require(len(fields) >= 7)
            inode = int(fields[6])
            if inode == kernel_inode or fields[7:] == [os.fsencode(path)]:
                rows.append((inode, fields[3:6], fields[7:]))
        return rows


class Custody:
    def __init__(self, stack, settings):
        path = settings["socket_path"]
        self.registry = settings["registry"]
        self.digest = settings["registry_sha256"]
        self.registry_fd = opened(stack, self.registry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        require(os.path.isabs(path) and os.path.normpath(path) == path and "\n" not in path)
        self.path = path
        self.leaf = os.path.basename(path)
        self.stack = stack
        self.directory = parent_fd(stack, path)
        self.lock = opened(stack, LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.entry = None
        self.confirmed = False
        self.check_names()

    def check_names(self):
        with ExitStack() as current:
            registry = os.fstat(self.registry_fd)
            require(stat.S_ISREG(registry.st_mode) and registry.st_nlink == 1 and
                    registry.st_size <= 2 * 1024 * 1024 and
                    identity(self.registry_fd) == identity(opened(current, os.path.basename(self.registry), PIN,
                                                                  parent_fd(current, self.registry))) and
                    hashlib.sha256(os.pread(self.registry_fd, registry.st_size, 0)).hexdigest() == self.digest)
            lock = os.fstat(self.lock)
            require(stat.S_ISREG(lock.st_mode) and lock.st_nlink == 1 and
                    identity(self.lock) == identity(opened(current, os.path.basename(LOCK), PIN,
                                                           parent_fd(current, LOCK))))
            require(identity(self.directory) == identity(parent_fd(current, self.path)))
            if self.entry is not None:
                node = os.fstat(self.entry)
                require(stat.S_ISSOCK(node.st_mode) and node.st_nlink == 1 and
                        identity(self.entry) == identity(opened(current, self.leaf, PIN, self.directory)))

    def receive(self, channel, child):
        raw = bytearray()
        while len(raw) < REPORT.size:
            data = channel.recv(REPORT.size - len(raw))
            require(data)
            raw.extend(data)
        *reported, kernel = REPORT.unpack(raw)
        self.entry = opened(self.stack, self.leaf, PIN, self.directory)
        observed = (*identity(self.lock), *identity(self.directory), *identity(self.entry))
        require(tuple(reported) == observed and kernel != 0)
        self.kernel = kernel
        require(listeners(self.path, kernel) == [
            (kernel, [b"00010000", b"0001", b"01"], [os.fsencode(self.path)])])
        self.check_names()
        require(child.poll() is None)
        channel.sendall(b"\x01")
        require(channel.recv(1) == b"\x02")
        self.confirmed = True
        self.child = child

    def after_exit(self, child):
        # Only a reaped direct child can reach this point. Reacquire the original
        # provisioned host lock nonblocking. Never substitute a new lock file.
        require(self.confirmed and child is self.child and child.returncode is not None)
        self.confirmed = False
        if child.returncode == 0:
            require(os.fstat(self.entry).st_nlink == 0)
            self.entry = None
            self.check_names()
            try:
                os.stat(self.leaf, dir_fd=self.directory, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise ValueError("unexpected entry after orderly shutdown")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.check_names()
        require(not listeners(self.path, self.kernel))
        self.check_names()
        # Only the observed single entry in the pinned directory. No directory
        # disposal, fallback path, repeat on failure, or replay resubmission.
        os.unlink(self.leaf, dir_fd=self.directory)
        require(os.fstat(self.entry).st_nlink == 0)


def supervise(settings, control=None):
    # Run with the same dropped credentials as the verified child. The channel
    # is private to this launch and never carries authentication or SQL.
    with ExitStack() as stack:
        custody = Custody(stack, settings)
        parent, worker = socket.socketpair()
        stack.callback(parent.close)
        stack.callback(worker.close)
        fd = worker.fileno()
        inherited = (fd,) if control is None else (fd, control)
        pending = set()
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(sig, lambda number, frame: pending.add(number))
            stack.callback(signal.signal, sig, previous)
        child = subprocess.Popen(settings["argv"], env=dict(settings["env"], UDDL_LINUX_BINDING_FD=str(fd)),
                                 pass_fds=inherited)
        worker.close()
        if control is not None:
            os.close(control)
        failed = False
        try:
            deadline = time.monotonic() + 300
            while not select.select([parent], [], [], 0.25)[0]:
                if pending:
                    child.send_signal(pending.pop())
                require(time.monotonic() < deadline and child.poll() is None)
            parent.settimeout(10)
            custody.receive(parent, child)
        except (OSError, ValueError, OverflowError) as error:
            failed = True
            print("Listener handoff failed", type(error).__name__, file=sys.stderr)
        finally:
            parent.close()
        while child.poll() is None:
            if pending:
                child.send_signal(pending.pop())
            try:
                child.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                pass
        if not failed:
            try:
                custody.after_exit(child)
            except (OSError, ValueError) as error:
                failed = True
                print("Listener retirement unconfirmed", type(error).__name__, file=sys.stderr)
        status = child.returncode
        return (128 - status if status < 0 else status) or int(failed)
