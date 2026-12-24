"""Isolated Windows replay-test pipe controls. No host, database or reservation."""
import asyncio
import ctypes as c
from ctypes import wintypes as w
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import windows_channel as wc


class Refusal(Exception):
    """Only constant control labels, never subprocess output."""


def require(condition, label):
    if not condition:
        raise Refusal(label)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def query(handle, size):
    basic = c.WinDLL("ntdll").NtQueryObject
    basic.restype = w.DWORD
    basic.argtypes = (w.HANDLE, w.DWORD, w.LPVOID, w.DWORD, c.POINTER(w.DWORD))
    data = c.create_string_buffer(size)
    returned = w.DWORD()
    status = basic(handle, 0, data, size, c.byref(returned))
    return status, returned.value, int.from_bytes(data.raw[4:8], "little") & 3


def verify_handle(handle, duplex):
    # Query the same still-owned endpoint that launch_options will pass to the driver.
    oversized = query(handle, 128)[0] if duplex else None
    status, count, access = query(handle, 56)
    require(status == 0 and count == 56, "BASIC_SIZE")
    require(access == (3 if duplex else 1), "GRANTED_ACCESS")
    if duplex:
        if oversized == 0xC0000004:
            print("PASS BASIC_128 LENGTH_MISMATCH BASIC_56 DUPLEX", flush=True)
        else:
            # Still exercise both driver paths. Do not attribute a previous failure
            # to size if this machine accepts the old input or reports another error.
            print("HOLD BASIC_128", "ACCEPTED" if oversized == 0 else "OTHER_STATUS", flush=True)
    return oversized


@contextmanager
def one_way():
    import msvcrt
    with ExitStack() as parent, ExitStack() as child:
        reader, writer = os.pipe()
        parent.callback(os.close, writer)
        child.callback(os.close, reader)
        channel = wc.Channel(wc._Kernel(), msvcrt.get_osfhandle(writer),
                             msvcrt.get_osfhandle(reader), child)
        channel.owner = parent.pop_all()
        try:
            # Prove the inherited end is readable and connected, not a bad handle.
            wc._checked(channel.api.peek(channel.end, None, 0, None, c.byref(w.DWORD()), None))
            yield channel
        finally:
            channel.disconnect()


async def wait_ready(proc, api, deadline):
    import msvcrt
    stream = msvcrt.get_osfhandle(proc.stdout.fileno())
    while True:
        remaining(deadline)
        require(proc.poll() is None, "EARLY_EXIT")
        buf = c.create_string_buffer(16)
        read = w.DWORD()
        wc._checked(api.peek(stream, buf, len(buf), c.byref(read), None, None))
        if b"\n" in buf.raw:
            require(buf.raw[:read.value] in (b"READY\n", b"READY\r\n"), "READY")
            return  # Leave stdout intact for the final exact comparison.
        await asyncio.sleep(0.01)


async def exchange(channel, deadline):
    run, replay = str(uuid4()), str(uuid4())
    require(run != replay, "IDS")
    channel.send(f"ARM {run} {replay}", deadline)
    require(await channel.receive(128, deadline) == f"ARMED {run}", "ARMED")
    channel.require_quiet(deadline)
    channel.send(f"CANCEL {run}", deadline)
    require(await channel.receive(128, deadline) == f"CANCELED {run}", "CANCELED")


def verify_exit(duplex, code, out, err):
    if duplex:
        require(code == 0 and out in (b"READY\r\n", b"READY\n") and not err, "CLEAN_EXIT")
    else:
        require(code == 2 and not out and err in (b"InvalidDataException\r\n", b"InvalidDataException\n"),
                "ONE_WAY_REFUSAL")


async def check(driver, config, duplex):
    deadline = time.monotonic() + 30
    proc = None
    with wc.private_channel() if duplex else one_way() as channel:
        original = verify_handle(channel.end, duplex)
        try:
            with channel.launch_options(config, os.environ.copy()) as opts:
                proc = subprocess.Popen([driver, "--replay-hold-control"], cwd=driver.parent,
                                        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, **opts)
            if duplex:
                await wait_ready(proc, channel.api, deadline)
                await exchange(channel, deadline)
            # EOF on stdin is the driver's ordinary stop. Require its actual exit.
            out, err = proc.communicate(timeout=remaining(deadline))
            remaining(deadline)
            verify_exit(duplex, proc.returncode, out, err)
            if duplex:
                await channel.expect_expiry(time.monotonic(), deadline)  # Closed peer, no trailing bytes.
        finally:
            if proc is not None and proc.poll() is None:
                # Failure only. Never credit a forced exit or target a process by name.
                proc.terminate()
                proc.wait(timeout=5)
    print("PASS DUPLEX READY ARMED CANCELED EXIT_0" if duplex else
          "PASS ONE_WAY REJECTED_BEFORE_READY EXIT_2", flush=True)
    return original


async def main():
    require(os.name == "nt" and c.sizeof(c.c_void_p) == 8 and sys.flags.isolated
            and sys.dont_write_bytecode and len(sys.argv) == 1, "PLATFORM")
    driver = Path.cwd() / "artifacts" / "pipe-control" / "replay-checks" / "UserDimensions.Ledger.Tests.exe"
    config = Path(os.environ["RUNNER_TEMP"]) / ("uddl-pipe-" + os.environ["GITHUB_RUN_ID"]) / "uddl.test.config.json"
    require(driver.is_file() and config.read_bytes() == b'{"version":1,"enabled_hooks":["REPLAY_HOLD"]}', "INPUT")
    original = await check(driver, config, True)
    await check(driver, config, False)
    require(original == 0xC0000004, "OVERSIZED_RESULT")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Refusal as error:
        print("HOLD PIPE_CONTROL", error.args[0], flush=True)
        sys.exit(1)
    except Exception as error:
        label = "TIMEOUT" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)) else "DRIVER"
        print("HOLD PIPE_CONTROL", label, flush=True)
        sys.exit(1)
