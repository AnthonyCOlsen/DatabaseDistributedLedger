"""In-memory only. No OS channel or process calls."""
import asyncio
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import windows_channel as wc


def count(ref, value):
    c.cast(ref, c.POINTER(w.DWORD))[0] = value


class Memory:
    def __init__(self):
        self.data = bytearray()
        self.sent = []
        self.closes = 0
        self.short = False

    def peek(self, pipe, buf, size, read, available, left):
        count(available, len(self.data))
        return True

    def read(self, pipe, buf, size, out, ov):
        if self.short:
            count(out, 0)
        else:
            buf[0] = self.data.pop(0)
            count(out, 1)
        return True

    def write(self, pipe, data, size, out, ov):
        self.sent.append(data)
        count(out, size - int(self.short))
        return True

    def close(self):
        self.closes += 1


async def check():
    passed = 0

    def verify(ok):
        nonlocal passed
        if not ok:
            raise AssertionError("channel mismatch")
        passed += 1

    async def reject(expected, func, *args):
        try:
            result = func(*args)
            if asyncio.iscoroutine(result):
                await result
        except expected:
            verify(True)
        else:
            raise AssertionError("expected refusal")

    future = wc.time.monotonic() + 10
    fake = Memory()
    ch = wc.Channel(fake, 7, 9, fake)
    config = Path.cwd() / "uddl.test.config.json"

    def launch(environment):
        with ch.launch_options(config, environment) as opts:
            return opts

    await reject(RuntimeError, ch.send, "ARM", future)
    await reject(ValueError, launch, {"uddl_Test_control":"7"})
    await reject(ValueError, launch, {"UDDL_TEST_CONFIG":"other"})
    with patch.object(wc.subprocess, "STARTUPINFO", SimpleNamespace, create=True), \
            patch.object(wc.os, "set_handle_inheritable", create=True) as inherit:
        original = {}
        opts = launch(original)
        inherit.assert_called_once_with(9, True)
        verify(not original and opts["env"] == {"UDDL_TEST_CONFIG": str(config), "UDDL_TEST_CONTROL":"9"})
        verify(opts["close_fds"] and opts["startupinfo"].lpAttributeList == {"handle_list":[9]})
        verify(fake.closes == 1)
        await reject(ValueError, launch, {})
    ch.send("A"*127, future)
    verify(fake.sent == [b"A"*127 + b"\n"])
    for line in ("", "A"*128, "ARM\r", "A\n", "\0", "\x80"):
        await reject(ValueError, ch.send, line, future)
    await reject(TimeoutError, ch.send, "ARM", 0)
    verify(len(fake.sent) == 1)
    fake.data[:] = b"A"*127 + b"\nHELD\n"
    verify(await ch.receive(128, future) == "A"*127)
    verify(await ch.receive(128, future) == "HELD")
    for data in (b"x"*128 + b"\n", b"x\r\n", b"x\x7f\n", b"\xff\n"):
        fake.data[:] = data
        await reject(ValueError, ch.receive, 128, future)
    fake.short = True
    fake.data[:] = b"\n"
    await reject(EOFError, ch.receive, 128, future)
    await reject(OSError, ch.send, "ARM", future)
    await reject(TimeoutError, ch.receive, 128, 0)
    fake.data.clear()
    task = asyncio.create_task(ch.receive(128, future))
    await asyncio.sleep(0)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        verify(True)
    else:
        raise AssertionError("cancellation lost")
    ch.closed = True
    await reject(RuntimeError, ch.receive, 128, future)
    await reject(RuntimeError, ch.send, "ARM", future)
    print(passed, "offline channel checks passed")


if __name__ == "__main__":
    asyncio.run(check())
