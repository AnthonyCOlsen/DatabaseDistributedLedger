"""Private byte transport for a single foreground replay-test child.

Use only inside an isolated, single-threaded supervisor. Create both ends before
launch. No listener, credential or control name is passed to the test host.
The outer fixture owns the exact child process and all lifecycle decisions.
"""
import asyncio
from contextlib import contextmanager, ExitStack
import ctypes as c
from ctypes import wintypes as w
import os
import subprocess
import time
from uuid import uuid4


class _Kernel:
    def __init__(self):
        kernel = c.WinDLL("kernel32", use_last_error=True)

        def api(name, result, *args):
            func = getattr(kernel, name)
            func.restype, func.argtypes = result, args
            return func

        ref = c.POINTER(w.DWORD)
        self.server = api("CreateNamedPipeW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD,
                          w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.LPVOID)
        self.client = api("CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                          w.DWORD, w.DWORD, w.HANDLE)
        self.pid = api("GetNamedPipeClientProcessId", w.BOOL, w.HANDLE, ref)
        self.mode = api("SetNamedPipeHandleState", w.BOOL, w.HANDLE, ref, ref, ref)
        self.peek = api("PeekNamedPipe", w.BOOL, w.HANDLE, w.LPVOID, w.DWORD, ref, ref, ref)
        self.read = api("ReadFile", w.BOOL, w.HANDLE, w.LPVOID, w.DWORD, ref, w.LPVOID)
        self.write = api("WriteFile", w.BOOL, w.HANDLE, w.LPVOID, w.DWORD, ref, w.LPVOID)
        self.close = api("CloseHandle", w.BOOL, w.HANDLE)


def _checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def _own(stack, api, handle):
    _checked(handle not in (None, w.HANDLE(-1).value))
    stack.callback(lambda: _checked(api.close(handle)))
    return handle


@contextmanager
def private_channel():
    if os.name != "nt":
        raise OSError("Windows foreground fixture only")
    api = _Kernel()
    name = "\\\\.\\pipe\\uddl-replay-" + uuid4().hex
    with ExitStack() as outer:
        # DUPLEX | FIRST_PIPE_INSTANCE, byte type, REJECT_REMOTE_CLIENTS.
        parent = _own(outer, api, api.server(name, 3 | 0x80000, 8, 1, 4096, 4096, 0, None))
        with ExitStack() as child:
            # Connecting here completes the sole instance before inheritance.
            end = _own(child, api, api.client(name, 0xc0000000, 0, None, 3, 0, None))
            pid = w.DWORD()
            _checked(api.pid(parent, c.byref(pid)))
            if pid.value != os.getpid():
                raise OSError("unexpected control peer")
            # PIPE_NOWAIT on the supervisor end only. No blocking ReadFile or
            # FlushFileBuffers may outlive the original arm budget.
            _checked(api.mode(parent, c.byref(w.DWORD(1)), None, None))
            channel = Channel(api, parent, end, child)
            channel.owner = outer.pop_all()
            try:
                yield channel
            finally:
                channel.disconnect()


class Channel:
    def __init__(self, api, parent, end, child):
        self.api, self.pipe, self.end, self.child = api, parent, end, child
        self.used = self.closed = False

    @contextmanager
    def launch_options(self, config, env):
        """For exactly one synchronous Popen in the foreground supervisor."""
        if self.used or self.closed or not config.is_absolute() or config.name != "uddl.test.config.json":
            raise ValueError("invalid replay launch")
        if {"UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL"}.intersection(key.upper() for key in env):
            raise ValueError("ambiguous replay environment")
        self.used = True
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {"handle_list": [self.end]}
        try:
            os.set_handle_inheritable(self.end, True)
            yield dict(close_fds=True, startupinfo=startup,
                       env=dict(env, UDDL_TEST_CONFIG=str(config), UDDL_TEST_CONTROL=str(self.end)))
        finally:
            # No local duplicate masking an early host exit or disconnect.
            self.child.close()

    def disconnect(self):
        if not self.closed:
            self.closed = True
            self.owner.close()

    def require_quiet(self, deadline):
        self._check(deadline)
        available = w.DWORD()
        _checked(self.api.peek(self.pipe, None, 0, None, c.byref(available), None))
        if available.value:
            raise ValueError("unexpected trailing reply")
        self._check(deadline)

    def _check(self, deadline):
        if self.closed or not self.used:
            raise RuntimeError("inactive replay channel")
        if not time.monotonic() < deadline:
            raise TimeoutError("replay channel deadline")

    def send(self, line, deadline):
        self._check(deadline)
        if not line or not line.isascii() or not line.isprintable() or len(line) >= 128:
            raise ValueError("invalid command frame")
        data = (line + "\n").encode("ascii")
        count = w.DWORD()
        _checked(self.api.write(self.pipe, data, len(data), c.byref(count), None))
        if count.value != len(data):
            raise OSError("short replay command")
        self._check(deadline)

    async def expect_expiry(self, deadline, observation_end):
        # Distinguish a closed peer from an unexpected reply or early loss.
        while True:
            try:
                self.require_quiet(observation_end)
            except OSError as exc:
                if getattr(exc, "winerror", None) not in (109, 233) or time.monotonic() < deadline:
                    raise
                return
            await asyncio.sleep(0.01)

    async def receive(self, limit, deadline):
        if limit not in (128, 640):
            raise ValueError("invalid reply bound")
        data = bytearray()
        available, count = w.DWORD(), w.DWORD()
        byte = c.create_string_buffer(1)
        while len(data) < limit:
            self._check(deadline)
            _checked(self.api.peek(self.pipe, None, 0, None, c.byref(available), None))
            if not available.value:
                await asyncio.sleep(min(0.01, max(0, deadline - time.monotonic())))
                continue
            _checked(self.api.read(self.pipe, byte, 1, c.byref(count), None))
            if count.value != 1:
                raise EOFError("incomplete replay reply")
            value = byte.raw[0]
            if value == 10:
                self._check(deadline)
                return data.decode("ascii")
            if not 32 <= value <= 126:
                raise ValueError("invalid replay reply")
            data.append(value)
        raise ValueError("oversized replay reply")
