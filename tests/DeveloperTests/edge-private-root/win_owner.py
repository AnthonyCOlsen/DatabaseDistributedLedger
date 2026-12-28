"""Windows x64 private test adapter. Importing this module makes no native calls."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import struct
import sys
import time
from edge_proof import PIN, VERSION, Plan, need

H, D, S, W, P = c.c_void_p, c.c_uint32, c.c_size_t, c.c_wchar_p, c.byref
from edge_trust import publisher
IMAGE=MODULE=None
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
    global IMAGE,MODULE
    selected=layout()
    need((IMAGE,MODULE)==(None,None) or selected==(IMAGE,MODULE),'INSTALL_DRIFT')
    IMAGE,MODULE=selected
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
    for f, digest in ((sys.executable, PY), (name.value, DLL), (IMAGE, PIN), (MODULE, "3d6afd3cf1f3aca01482162a7bca5bb1abb258f7163264fc6f3ed4eb10695186")):
        with open(f, "rb") as src:
            need(hashlib.file_digest(src, "sha256").hexdigest() == digest, "HASH")
    for file in (IMAGE,MODULE):
        version(file)

def version(IMAGE):
    # FileVersion from VS_FIXEDFILEINFO. Browser.getVersion is a separate gate.
    size = api("GetFileVersionInfoSizeW", D, W, H, lib="version")(IMAGE, None)
    need(52 <= size <= 4 << 20, "VERSION_SIZE")
    data, ptr, length = c.create_string_buffer(size), H(), D()
    ok(api("GetFileVersionInfoW", D, W, D, D, H, lib="version")(IMAGE, 0, size, data))
    ok(api("VerQueryValueW", D, H, W, H, H, lib="version")(data, "\\", P(ptr), P(length)))
    need(length.value == 52 and ptr.value, "VERSION")
    fixed = struct.unpack("<13I", c.string_at(ptr, 52))
    check_file_version(fixed)


def check_file_version(fixed):
    fields = [v for pair in fixed[2:4] for v in (pair >> 16, pair & 65535)]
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


def layout():
    choices=[p for p in (Path(r'C:\Program Files (x86)\Microsoft\Edge\Application'),
                          Path(r'C:\Program Files\Microsoft\Edge\Application')) if (p/'msedge.exe').is_file()]
    need(len(choices)==1,'LAYOUT')
    root=choices[0]
    for path in (root/'msedge.exe',root/VERSION/'msedge.dll'):
        address(path)
    return str(root/'msedge.exe'),str(root/VERSION/'msedge.dll')

def isolation_policy(seen):
    # Called only after complete reads of both views and both hives.
    allowed={'SitePerProcess':1,'NetworkServiceSandboxEnabled':1,
             'StartupBoostEnabled':0,'BackgroundModeEnabled':0}
    need(type(seen) is dict and all(k in allowed and type(v) is int and v==allowed[k]
                                   for k,v in seen.items()),'POLICY_CONFLICT')

def machine_policy():
    # Conservative prerequisite. No writes. Reject conflicting user/recommended/cloud policy.
    import winreg as reg
    seen={}
    for hive in (reg.HKEY_LOCAL_MACHINE,reg.HKEY_CURRENT_USER):
        for view in (reg.KEY_WOW64_64KEY,reg.KEY_WOW64_32KEY):
            for key in (r'SOFTWARE\Policies\Microsoft\Edge',r'SOFTWARE\Policies\Microsoft\Edge\Recommended',
                        r'SOFTWARE\Policies\Microsoft\Edge\Cloud'):
                try:
                    handle=reg.OpenKey(hive,key,0,reg.KEY_READ|view)
                except FileNotFoundError:
                    continue
                with handle:
                    initial=reg.QueryInfoKey(handle)
                    sub,count,_=initial
                    need(sub==0 and count<=128,'POLICY')
                    for i in range(count):
                        name,v,kind=reg.EnumValue(handle,i)
                        need(hive==reg.HKEY_LOCAL_MACHINE and key.endswith('\\Edge')
                             and kind==reg.REG_DWORD and type(v) is int
                             and seen.get(name,v)==v,'POLICY')
                        seen[name]=v
                    need(reg.QueryInfoKey(handle)==initial,'POLICY_DRIFT')
    isolation_policy(seen)

def edge_pids():
    snap=api('CreateToolhelp32Snapshot',H,D,D)(2,0)
    need(snap and snap!=MAX,'PROCESS_LIST')
    ids=set()
    try:
        item=c.create_string_buffer(568)
        struct.pack_into('<I',item,0,568)
        first=api('Process32FirstW',D,H,H)
        nxt=api('Process32NextW',D,H,H)
        ok(first(snap,item))
        for _ in range(8192):
            if c.wstring_at(c.addressof(item)+44,260).split('\0')[0].casefold()=='msedge.exe':
                ids.add(struct.unpack_from('<I',item,8)[0])
            if not nxt(snap,item):
                need(c.get_last_error()==18,'PROCESS_LIST')
                return ids
        need(False,'PROCESS_LIMIT')
    finally:
        ok(api('CloseHandle',D,H)(snap))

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
        self.stage = 'ADMISSION'
        self.created = []
        self.trust = []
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
        self.stage = 'PINS'
        pins(os.environ)
        # Hold executable without write/delete sharing throughout creation and checks.
        self.stage = 'EXE_LOCK'
        self.image = self.lock(Path(IMAGE), access=0x80000000, share=1)
        self.image_key = file_key(self.image)
        self.stage = 'DLL_LOCK'
        self.module=self.lock(Path(MODULE),access=0x80000000,share=1)
        self.module_key=file_key(self.module)
        need(self.module_key!=self.image_key,'ALIAS')
        for path,h,key in ((IMAGE,self.image,self.image_key),(MODULE,self.module,self.module_key)):
            self.stage = 'EXE_LOCK' if path==IMAGE else 'DLL_LOCK'
            self.binding(Path(path),key)
            self.stage = 'EXE_PUBLISHER' if path==IMAGE else 'DLL_PUBLISHER'
            outcome = publisher(path,h)
            self.trust.append(outcome)
            need(outcome == ('','CLOSED'), 'PUBLISHER')
            self.stage = 'EXE_LOCK' if path==IMAGE else 'DLL_LOCK'
            self.binding(Path(path),key)
        self.stage = 'POLICY'
        machine_policy()
        self.stage = 'EDGE_SCAN'
        found = edge_pids()
        self.stage = 'EXISTING'
        need(not found,'EXISTING')
        self.stage = 'PINS'
        pins(os.environ)
        self.stage = 'PROFILE'
        temp = Path(os.environ["RUNNER_TEMP"])
        address(temp)
        self.root = temp / ("uddl-blank-" + os.urandom(16).hex())
        self.root.mkdir()
        self.created.append((self.root,'root_handle','root_key'))
        self.root_handle = self.lock(self.root)
        self.root_key = file_key(self.root_handle)
        profile = self.root / "profile"
        profile.mkdir()
        self.created.append((profile,'profile','key'))
        self.profile = self.lock(profile)
        self.key = file_key(self.profile)
        self.custody()
        need(not any(profile.iterdir()), "PREEXISTING")
        self.stage = 'JOB'
        self.job = self.keep(api("CreateJobObjectW", H, H, W)(None, None))
        buf = c.create_string_buffer(144)
        struct.pack_into("<I", buf, 16, KILL_ON_CLOSE)
        ok(api("SetInformationJobObject", D, H, D, H, D)(self.job, 9, buf, len(buf)))
        need(not members(self.job), "NONEMPTY")
        self.stage = 'PIPE'
        cr, pw = self.pair()
        pr, cw = self.pair()
        self.stage = 'INHERIT'
        for h in (cr, cw):
            ok(api("SetHandleInformation", D, H, D, D)(h, 1, 1))
        for h in self.live:
            self.flags(h, h in (cr, cw))
        self.stage = 'PIPE_TYPE'
        for h in (cr, cw, pr, pw):
            need(api("GetFileType", D, H)(h) == 3, "PIPE_TYPE")
        self.stage = 'PLAN'
        self.plan = Plan(IMAGE, str(self.root), str(profile), self.key,
                         self.job, cr, cw, pr, pw)
        return self.plan


    def dispose_empty(self, path, field, key_field):
        held = getattr(self, field)
        expected = getattr(self, key_field)
        need(file_key(held) == expected, 'KEY')
        self.binding(path, expected)
        self.drop(held)
        # Reacquire DELETE only on the exact same empty directory. No path deletion.
        handle = self.lock(path, access=0x10080)
        need(file_key(handle) == expected and not any(path.iterdir()), 'OWNED_EMPTY')
        mark = c.c_ubyte(1)
        ok(api("SetFileInformationByHandle", D, H, D, H, D)(handle, 4, P(mark), 1))
        self.drop(handle)
        try:
            path.lstat()
        except FileNotFoundError:
            return
        need(False, 'PENDING')

    def release(self, end):
        # No process can have been created. Never retry a failed close.
        complete = self.info is None and self.channel is None
        if self.job is not None:
            try:
                need(not members(self.job), 'JOB')
            except BaseException:
                complete = False
        for path, field, key_field in reversed(self.created):
            try:
                self.dispose_empty(path, field, key_field)
            except BaseException:
                complete = False
                break  # Never remove the parent of an unsettled child.
        for h in list(self.live):
            if h not in self.failed_closes:
                try:
                    self.drop(h)
                except BaseException:
                    complete = False
        return (complete and not self.live and not self.failed_closes and self.job is None
                and self.job_close_attempted == self.job_closed and self.clock() < end)
