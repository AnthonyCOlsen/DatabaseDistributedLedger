"""Windows x64 private test adapter. Importing this module makes no native calls."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from pipe_proof import PIN, VERSION, Plan, need
from pipe_channel import Channel

H, D, S, W, P = c.c_void_p, c.c_uint32, c.c_size_t, c.c_wchar_p, c.byref
IMAGE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PY = "7c2fc2b303a4ee3cc14cc17b47bc6e8bca98c78792edd123b846a560da44b203"
DLL = "26026530507a7389e7892ce130e7c1753b32a2df03ec3721d45ad8c1705d40eb"
MAX = H(-1).value
KILL_ON_CLOSE = 0x2000
JOB_LIST, HANDLE_LIST = 0x2000d, 0x20002
SUSPENDED_EX = 0x00080004


class Startup(c.Structure):
    # STARTUPINFOEXW, zero-filled except StartUpInfo.cb and lpAttributeList.
    _fields_ = [("cb", D), ("pad", c.c_byte * 100), ("attrs", H)]


class Info(c.Structure):
    _fields_ = [("process", H), ("thread", H), ("pid", D), ("tid", D)]


def api(name, ret, *args, lib="kernel32"):
    dll = c.WinDLL(lib, use_last_error=True, winmode=0x800)
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = ret, args
    return fn


def ok(value):
    need(bool(value), "NATIVE")
    return value


def pins(env):
    need(sys.platform == "win32" and c.sizeof(H) == 8 and c.sizeof(c.c_wchar) == 2
         and c.sizeof(Startup) == 112 and Startup.attrs.offset == 104 and c.sizeof(Info) == 24
         and sys.version_info[:3] == (3, 13, 17) and sys.flags.isolated
         and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize, "RUNTIME")
    required = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                    RUNNER_OS="Windows", RUNNER_ARCH="X64", ImageOS="win25-vs2026",
                    ImageVersion="20261213.340.1", GITHUB_RUN_ATTEMPT="1",
                    GITHUB_RUN_NUMBER="1", GITHUB_EVENT_NAME="workflow_dispatch",
                    GITHUB_REF="refs/heads/main", GITHUB_ACTOR="AnthonyCOlsen",
                    GITHUB_TRIGGERING_ACTOR="AnthonyCOlsen",
                    GITHUB_REPOSITORY="AnthonyCOlsen/DatabaseDistributedLedger")
    need(all(env.get(k) == v for k, v in required.items()), "HOST")
    folder = Path(env["RUNNER_TOOL_CACHE"]) / "Python/3.13.17/x64"
    name = c.create_unicode_buffer(32768)
    n = api("GetModuleFileNameW", D, H, W, D)(sys.dllhandle, name, len(name))
    need(0 < n < len(name) and Path(name.value) == folder/"python313.dll"
         and Path(sys.executable) == folder/"python.exe", "PYTHON_PATH")
    for f, digest in ((sys.executable, PY), (name.value, DLL), (IMAGE, PIN)):
        with open(f, "rb") as src:
            need(hashlib.file_digest(src, "sha256").hexdigest() == digest, "HASH")
    # ProductVersion from VS_FIXEDFILEINFO. Browser.getVersion is a separate gate.
    size = api("GetFileVersionInfoSizeW", D, W, H, lib="version")(IMAGE, None)
    need(52 <= size <= 4 << 20, "VERSION_SIZE")
    data, ptr, length = c.create_string_buffer(size), H(), D()
    ok(api("GetFileVersionInfoW", D, W, D, D, H, lib="version")(IMAGE, 0, size, data))
    ok(api("VerQueryValueW", D, H, W, H, H, lib="version")(data, "\\", P(ptr), P(length)))
    need(length.value == 52 and ptr.value, "VERSION")
    fixed = struct.unpack("<13I", c.string_at(ptr, 52))
    fields = [v for pair in fixed[4:6] for v in (pair >> 16, pair & 65535)]
    need(fixed[0] == 0xfeef04bd and ".".join(map(str,fields)) == VERSION, "VERSION")


def address(p):
    need(p.is_absolute() and p.drive.upper() in {"C:", "D:"}, "LOCAL")
    need(len(p.parts) >= 2 and ".." not in p.parts and p.resolve(strict=True) == p,
         "FINAL_PATH")
    for d in (p, *p.parents):
        need(not (d.lstat().st_file_attributes & 1024), "REPARSE")


def file_key(handle):
    data = c.create_string_buffer(24)
    ok(api("GetFileInformationByHandleEx", D, H, D, H, D)(handle, 18, data, 24))
    key = int.from_bytes(data.raw[:8], "little"), int.from_bytes(data.raw[8:], "little")
    need(all(key), "FILE_KEY")
    return key


def members(job):
    query = api("QueryInformationJobObject", D, H, D, H, D, H)
    buf = c.create_string_buffer(144)
    ok(query(job, 9, buf, 144, None))
    need(struct.unpack_from("<I", buf, 16)[0] == KILL_ON_CLOSE, "JOB_FLAGS")
    ids = c.create_string_buffer(8 + 256*8)
    ok(query(job, 3, ids, len(ids), None))
    count, obtained = struct.unpack_from("<II", ids)
    need(count == obtained <= 256, "JOB_SIZE")
    result = set(struct.unpack_from("<%dQ" % count, ids, 8))
    need(len(result) == count and 0 not in result, "JOB_IDS")
    return result


def no_tcp(owners):
    table = api("GetExtendedTcpTable", D, H, H, D, D, D, D, lib="iphlpapi")
    # TCP_TABLE_OWNER_PID_ALL. Reject any sampled TCP row, including listeners.
    for family, stride in ((2, 24), (23, 56)):
        size = D(4 << 20)
        buf = c.create_string_buffer(size.value)
        need(table(buf, P(size), 0, family, 5, 0) == 0, "TCP_QUERY")
        n, = struct.unpack_from("<I", buf)
        need(4+n*stride <= size.value <= len(buf), "TCP_SIZE")
        need(not any(struct.unpack_from("<I", buf, (i+1)*stride)[0] in owners
                     for i in range(n)), "TCP_OBSERVED")


def admitted_worker():
    # One controller handoff, after both processes checked hosted authority and pins.
    import __main__ as entry
    if (sys.argv[1:] != ["child"] or not hasattr(entry, "consume_worker") or
            Path(entry.__file__).resolve(strict=True) != Path(__file__).resolve(strict=True).with_name("runner.py")):
        raise PermissionError("UNAPPROVED")
    need(entry.consume_worker() is True, "ADMISSION")


class Owner:
    """One-shot. The enclosing dedicated worker must exit on every failed outcome."""
    def __init__(self):
        self.live = set()
        self.channel = self.info = self.job = None
        self.resumed = self.started = self.force = False
        self.release_attempted = self.job_close_attempted = self.job_closed = False
        self.failed_closes = set()
        self.clock = time.monotonic

    def keep(self, h):
        need(h and h != MAX and h not in self.live, "HANDLE")
        self.live.add(h)
        return h

    def drop(self, h):
        need(h in self.live, "NOT_OWNED")
        need(h not in self.failed_closes, "CLOSE_UNKNOWN")
        is_job = h == self.job
        if is_job:
            self.job_close_attempted = True
        try:
            ok(api("CloseHandle", D, H)(h))
        except Exception:
            self.failed_closes.add(h)
            raise
        self.live.remove(h)
        if is_job:
            # A subsequent file open can reuse the same numeric handle.
            self.job = None
            self.job_closed = True

    def lock(self, path, access=0x80, share=3):
        address(path)
        return self.keep(api("CreateFileW", H, W, D, D, H, D, D, H)(
            str(path), access, share, None, 3, 0x02200000, None))

    def binding(self, path, expected):
        current = self.lock(path, share=7)
        try:
            need(file_key(current) == expected, "CHANGED")
        except Exception:
            try:
                self.drop(current)
            except Exception:
                # Preserve the binding fault. Never retry an uncertain CloseHandle.
                self.failed_closes.add(current)
            raise
        self.drop(current)

    def custody(self, name="profile"):
        self.binding(self.root, self.root_key)
        self.binding(self.root / name, self.key)
        need(file_key(self.profile) == self.key and
             set(self.root.iterdir()) == {self.root / name}, "CUSTODY")

    def flags(self, h, inherited):
        bits = D()
        ok(api("GetHandleInformation", D, H, H)(h, P(bits)))
        need(bits.value == int(inherited), "INHERIT")

    def pair(self):
        r, w = H(), H()
        ok(api("CreatePipe", D, H, H, H, D)(P(r), P(w), None, 65536))
        return self.keep(r.value), self.keep(w.value)

    def bind(self):
        need(not self.started, "REPEAT")
        admitted_worker()
        self.started = True
        pins(os.environ)
        # Hold executable without write/delete sharing throughout creation and checks.
        self.image = self.lock(Path(IMAGE), access=0x80000000, share=1)
        self.image_key = file_key(self.image)
        pins(os.environ)
        temp = Path(os.environ["RUNNER_TEMP"])
        address(temp)
        self.root = temp / ("uddl-blank-" + os.urandom(16).hex())
        self.root.mkdir()
        self.root_handle = self.lock(self.root)
        self.root_key = file_key(self.root_handle)
        profile = self.root / "profile"
        profile.mkdir()
        self.profile = self.lock(profile)
        self.key = file_key(self.profile)
        self.custody()
        need(not any(profile.iterdir()), "PREEXISTING")
        self.job = self.keep(api("CreateJobObjectW", H, H, W)(None, None))
        buf = c.create_string_buffer(144)
        struct.pack_into("<I", buf, 16, KILL_ON_CLOSE)
        ok(api("SetInformationJobObject", D, H, D, H, D)(self.job, 9, buf, len(buf)))
        need(not members(self.job), "NONEMPTY")
        cr, pw = self.pair()
        pr, cw = self.pair()
        for h in (cr, cw):
            ok(api("SetHandleInformation", D, H, D, D)(h, 1, 1))
        for h in self.live:
            self.flags(h, h in (cr, cw))
        for h in (cr, cw, pr, pw):
            need(api("GetFileType", D, H)(h) == 3, "PIPE_TYPE")
        self.plan = Plan(IMAGE, str(self.root), str(profile), self.key,
                         self.job, cr, cw, pr, pw)
        return self.plan

    def spawn(self, limit):
        need(self.info is None, "REPEAT")
        p = self.plan
        attrs = api("InitializeProcThreadAttributeList", D, H, D, D, H)
        update = api("UpdateProcThreadAttribute", D, H, D, S, H, S, H, H)
        size = S()
        need(not attrs(None, 2, 0, P(size)) and c.get_last_error() == 122
             and 0 < size.value <= 65536, "ATTRIBUTE_SIZE")
        block = c.create_string_buffer(size.value)
        handles = (H * 2)(p.child_read, p.child_write)
        jobs = (H * 1)(self.job)
        si, pi = Startup(), Info()
        si.cb, si.attrs = c.sizeof(si), c.addressof(block)
        cmd = c.create_unicode_buffer(subprocess.list2cmdline(p.argv()))
        ok(attrs(block, 2, 0, P(size)))
        try:
            for key, values in ((HANDLE_LIST, handles), (JOB_LIST, jobs)):
                ok(update(block, 0, key, values, c.sizeof(values), None, None))
            create = api("CreateProcessW", D, W, W, H, H, D, D, H, W, H, H)
            need(self.clock() < limit, "TIMEOUT")
            ok(create(IMAGE, cmd, None, None, 1, SUSPENDED_EX, None,
                      str(self.root), P(si), P(pi)))
            self.info = pi
            self.keep(pi.process)
            self.keep(pi.thread)
        finally:
            api("DeleteProcThreadAttributeList", None, H)(block)
        self.identity = self.check(suspended=True)
        need(api("GetProcessIdOfThread", D, H)(pi.thread) == pi.pid and
             api("GetThreadId", D, H)(pi.thread) == pi.tid != 0, "THREAD")
        # Compare the child's two inherited objects while its primary thread is suspended.
        duplicate = api("DuplicateHandle", D, H, H, H, H, D, D, D)
        same = api("CompareObjectHandles", D, H, H, lib="kernelbase")
        for h in handles:
            copy = H()
            ok(duplicate(pi.process, h, MAX, P(copy), 0, 0, 2))
            self.keep(copy.value)
            need(same(h, copy.value), "INHERITED_OBJECT")
            self.drop(copy.value)
        self.drop(p.child_read)
        self.drop(p.child_write)
        self.channel = Channel(p.parent_read, p.parent_write)
        need(not any((self.root/"profile").iterdir()), "PREEXISTING")
        need(self.check(suspended=True) == self.identity and self.clock() < limit, "PRE_RESUME")
        need(api("ResumeThread", D, H)(pi.thread) == 1, "RESUME")
        self.resumed = True
        self.drop(pi.thread)
        self.check()

    def process_key(self):
        pi = self.info
        need(api("GetProcessId", D, H)(pi.process) == pi.pid > 0, "PID")
        times = [c.c_uint64() for _ in range(4)]
        ok(api("GetProcessTimes", D, H, H, H, H, H)(pi.process, *(P(t) for t in times)))
        need(times[0].value > 0, "BIRTH")
        return pi.pid, times[0].value

    def check(self, suspended=False):
        pi = self.info
        key = self.process_key()
        need(suspended != self.resumed and (suspended or key == self.identity), "OWNER")
        owned = D()
        ok(api("IsProcessInJob", D, H, H, H)(pi.process, self.job, P(owned)))
        group = members(self.job)
        need(owned.value and pi.pid in group and (not suspended or group == {pi.pid}), "JOB")
        path, n = c.create_unicode_buffer(32768), D(32768)
        ok(api("QueryFullProcessImageNameW", D, H, D, W, H)(pi.process, 0, path, P(n)))
        need(Path(path.value) == Path(IMAGE), "IMAGE")
        self.binding(Path(path.value), self.image_key)
        self.custody()
        try:
            (self.root/"profile"/"DevToolsActivePort").lstat()
        except FileNotFoundError:
            pass
        else:
            need(False, "DEBUG_PORT")
        no_tcp(group | members(self.job))
        need(api("WaitForSingleObject", D, H, D)(pi.process, 0) == 258, "EARLY_EXIT")
        return key

    def settle(self, end):
        pi = self.info
        wait = api("WaitForSingleObject", D, H, D)
        need(self.clock() < end and wait(pi.process, int(max(0, end-self.clock())*1000)) == 0,
             "EXIT_WAIT")
        code = D()
        ok(api("GetExitCodeProcess", D, H, H)(pi.process, P(code)))
        need(code.value == 0 and self.process_key() == self.identity, "EXIT")
        while members(self.job):
            need(self.clock() < end, "DESCENDANTS")
            time.sleep(0.02)
        need(self.channel.eof and not self.channel.loss and self.channel.idle(), "PIPE_END")
        for h in (self.plan.parent_read, self.plan.parent_write, pi.process):
            self.drop(h)
        need(not members(self.job) and not self.force and self.clock() < end, "JOB_EXIT")
        self.drop(self.job)
        self.drop(self.image)
        need(self.live == {self.root_handle, self.profile}, "EXTRA_HANDLE")
        self.custody()

    def retire(self, end):
        need(self.clock() < end and self.live == {self.root_handle, self.profile}, "RETIRE")
        self.custody()
        # No DELETE right held over Chrome lifetime. Reacquire and require exact FileId.
        self.drop(self.profile)
        self.profile = self.lock(self.root/"profile", access=0x10080)
        self.custody()
        target = self.root/"retired"
        encoded = str(target).encode("utf-16le")
        # FILE_RENAME_INFO x64. No replace. Rename the held directory, never traverse its contents.
        info = c.create_string_buffer(24+len(encoded))
        struct.pack_into("<I", info, 16, len(encoded))
        info[20:20+len(encoded)] = encoded
        ok(api("SetFileInformationByHandle", D, H, D, H, D)(
            self.profile, 3, info, len(info)))
        self.custody("retired")
        self.drop(self.profile)
        self.drop(self.root_handle)
        need(not self.live and self.clock() < end, "RETIRE_END")

    def abandon(self, end):
        # Never credit failure cleanup as normal exit. Close the job first, including
        # for a suspended child. Uncertain endpoints stay owned until worker exit.
        if self.job in self.live and self.job not in self.failed_closes:
            self.release_attempted = True
            try:
                self.drop(self.job)
            except Exception:
                # Retain the job reference. Still supervise any outstanding I/O.
                self.failed_closes.add(self.job)
            else:
                self.force = self.job_closed and self.job is None
        if self.channel:
            self.channel.cancel(end)
        for h in list(self.live):
            if h != self.job and h not in self.failed_closes:
                try:
                    self.drop(h)
                except Exception:
                    # An independent handle must not be stranded by another failed close.
                    self.failed_closes.add(h)
        need(not self.live and not self.failed_closes and self.job is None, "CLOSE_UNKNOWN")
