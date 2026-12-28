"""Windows x64 private test adapter. Importing this module makes no native calls."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from edge_proof import Plan, need, supported
from pipe_channel import Channel

H, D, S, W, P = c.c_void_p, c.c_uint32, c.c_size_t, c.c_wchar_p, c.byref
from edge_modules import module_paths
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
    for f, digest in ((sys.executable, PY), (name.value, DLL)):
        with open(f, "rb") as src:
            need(hashlib.file_digest(src, "sha256").hexdigest() == digest, "HASH")
    for file in (IMAGE,MODULE):
        need(version(file)==Path(MODULE).parent.name,"VERSION")

def version(IMAGE):
    # FileVersion from VS_FIXEDFILEINFO. Browser.getVersion is a separate gate.
    size = api("GetFileVersionInfoSizeW", D, W, H, lib="version")(IMAGE, None)
    need(52 <= size <= 4 << 20, "VERSION_SIZE")
    data, ptr, length = c.create_string_buffer(size), H(), D()
    ok(api("GetFileVersionInfoW", D, W, D, D, H, lib="version")(IMAGE, 0, size, data))
    ok(api("VerQueryValueW", D, H, W, H, H, lib="version")(data, "\\", P(ptr), P(length)))
    need(length.value == 52 and ptr.value, "VERSION")
    fixed = struct.unpack("<13I", c.string_at(ptr, 52))
    return check_file_version(fixed)


def check_file_version(fixed):
    fields = [v for pair in fixed[2:4] for v in (pair >> 16, pair & 65535)]
    need(fixed[0] == 0xfeef04bd, "VERSION")
    return supported(".".join(map(str,fields)))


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


def tcp_tables():
    table = api("GetExtendedTcpTable", D, H, H, D, D, D, D, lib="iphlpapi")
    rows=[]
    for family, stride in ((2, 24), (23, 56)):
        size = D(4 << 20)
        buf = c.create_string_buffer(size.value)
        need(table(buf, P(size), 0, family, 5, 0) == 0, "TCP_QUERY")
        n, = struct.unpack_from("<I", buf)
        need(4+n*stride <= size.value <= len(buf), "TCP_SIZE")
        rows.append((family,stride,buf[:4+n*stride],4+n*stride))
    return rows


def check_tcp(owner, owners):
    from edge_view import tcp_sample
    root=owner.info.pid
    pairs,listeners=tcp_sample(owner.dashboard,owners,tcp_tables(),root)
    if not pairs:
        return
    # Reobserve the exact pairs while holding the participating job members.
    need(owners==members(owner.job)==edge_pids(),"DRIFT")
    held=[]
    try:
        for pid in set(pairs.values()):
            if pid==root:
                need(command(owner.info.process)==owner.plan.argv(),"ROOT_CMD")
                continue
            h=owner.keep(api("OpenProcess",H,D,D,D)(0x101010,0,pid))
            held.append(h)
            member=D()
            ok(api("IsProcessInJob",D,H,H,H)(h,owner.job,P(member)))
            need(member.value and api("GetProcessId",D,H)(h)==pid,"JOB")
            path,n=c.create_unicode_buffer(32768),D(32768)
            ok(api("QueryFullProcessImageNameW",D,H,D,W,H)(h,0,path,P(n)))
            need(path.value==IMAGE,"CHILD_IMAGE")
            role=child_role(command(h),owner.plan.profile)
            need(role in ("network","renderer") and
                 (pid not in listeners.values() or role=="network"),"ROLE")
            confined(h,role=="network")
        need(tcp_sample(owner.dashboard,owners,tcp_tables(),root)==(pairs,listeners),"DRIFT")
        need(all(api("WaitForSingleObject",D,H,D)(h,0)==258 for h in [owner.info.process,*held])
             and owners==members(owner.job)==edge_pids(),"DRIFT")
        owner.custody()
    finally:
        for h in held:
            owner.drop(h)


def require_x64(src):
    dos=src.read(64)
    need(len(dos)==64 and dos[:2]==b'MZ','MACHINE')
    pos=int.from_bytes(dos[60:64],'little')
    need(64<=pos<=1048576,'MACHINE')
    src.seek(pos)
    header=src.read(26)
    need(len(header)==26 and header[:6]==b'PE\0\0\x64\x86'
         and header[24:26]==b'\x0b\x02','MACHINE')

def layout():
    choices=[p for p in (Path(r'C:\Program Files (x86)\Microsoft\Edge\Application'),
                          Path(r'C:\Program Files\Microsoft\Edge\Application')) if (p/'msedge.exe').is_file()]
    need(len(choices)==1,'LAYOUT')
    root=choices[0]
    exe=root/'msedge.exe'
    address(exe)
    installed=version(str(exe))
    module=root/installed/'msedge.dll'
    address(module)
    need(version(str(module))==installed,'VERSION')
    return str(exe),str(module)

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

def command(h):
    # ProcessCommandLineInformation. Only on processes proven members of this job.
    buf=c.create_string_buffer(131104)
    size=D()
    query=api('NtQueryInformationProcess',c.c_int,H,D,H,D,H,lib='ntdll')
    need(query(h,60,buf,len(buf),P(size))==0 and 16<=size.value<=len(buf),'COMMAND')
    n,cap,ptr=struct.unpack_from('<HH4xQ',buf)
    need(0<n<=cap and not n%2 and c.addressof(buf)+16<=ptr<=c.addressof(buf)+size.value-n,'CMD_SIZE')
    raw=c.wstring_at(ptr,n//2)
    need('\0' not in raw,'CMD_NUL')
    count=c.c_int()
    out=api('CommandLineToArgvW',H,W,H,lib='shell32')(raw,P(count))
    need(out,'CMD_PARSE')
    try:
        need(0<count.value<=512,'CMD_COUNT')
        return tuple(c.cast(out,c.POINTER(W))[i] for i in range(count.value))
    finally:
        need(not api('LocalFree',H,H)(out),'CMD_FREE')

def confined(h,network):
    adv='advapi32'
    token=H()
    ok(api('OpenProcessToken',D,H,D,H,lib=adv)(h,8,P(token)))
    try:
        def info(kind):
            b=c.create_string_buffer(512)
            n=D()
            ok(api('GetTokenInformation',D,H,D,H,D,H,lib=adv)(token,kind,b,len(b),P(n)))
            need(4<=n.value<=len(b),'TOKEN')
            return b
        il=info(25)
        sid=H.from_buffer(il).value
        need(sid and c.addressof(il)<=sid<=c.addressof(il)+len(il)-12,'IL')
        need(c.string_at(sid,8)==bytes.fromhex('0101000000000010'),'IL_SID')
        rid=D.from_address(sid+8).value
        app=D.from_buffer(info(29)).value
        restricted=api('IsTokenRestricted',D,H,lib=adv)(token)
        check_token(rid,app,restricted,network)
    finally:
        ok(api('CloseHandle',D,H)(token))

def check_token(rid,app,restricted,network):
    need(type(rid) is int and 0<=rid<=4096 and type(app) is int and app in (0,1)
         and type(restricted) is int and restricted in (0,1) and (app==1 if network else restricted==1),'CONFINEMENT')


def reject_overrides(args):
    for value in args:
        low=value.lower()
        if low.startswith(('-', '/')):
            low='--'+low.lstrip('-/')
        need(not low.startswith(('--no-sandbox','--disable-sandbox','--disable-site-isolation',
             '--disable-web-security','--single-process','--in-process','--remote-debugging-port',
             '--disable-gpu-sandbox','--disable-seccomp-filter-sandbox')),'SWITCH')
        if low.startswith('--disable-features'):
            need(low.startswith('--disable-features=') and len(low)>len('--disable-features='),'FEATURE')
            need(not any(x in low.replace("-","").replace("_","") for x in ('isolation','sandbox','siteperprocess')),'FEATURE')

def child_role(args,profile):
    reject_overrides(args)
    fields={}
    for arg in args:
        if not arg.startswith(('-','/')):
            continue
        raw,sep,value=arg.partition('=')
        key=raw.lstrip('-/').lower()
        if key in ('type','utility-sub-type','service-sandbox-type','user-data-dir'):
            need(raw=='--'+key and sep and value and key not in fields,'DUPLICATE_ROLE')
            fields[key]=value
    need(fields.get('user-data-dir',profile)==profile,'FOREIGN_PROFILE')
    kind=fields.get('type')
    sub=fields.get('utility-sub-type')
    mode=fields.get('service-sandbox-type')
    need(kind and (kind=='utility')==(sub is not None) and
         (mode is None or kind=='utility'),'ROLE')
    if sub=='network.mojom.NetworkService' or mode=='network':
        # Identity comes from the service interface. Never infer it from a sandbox hint.
        # inspect_runtime must still verify the held process token with confined(h, True).
        need(kind=='utility' and sub=='network.mojom.NetworkService' and mode in (None,'network'),'NET_ROLE')
        return 'network'
    need(not (sub and 'networkservice' in sub.lower()) and
         (mode is None or not mode.lower().startswith('none')),'SANDBOX')
    return 'renderer' if kind=='renderer' else 'other'


def inspect_runtime(owner,renderer):
    machine_policy()
    pi=owner.info
    group=members(owner.job)
    need(group==edge_pids() and pi.pid in group,'UNOWNED')
    check_tcp(owner,group)
    need(command(pi.process)==owner.plan.argv(),'ROOT_CMD')
    paths=module_paths(pi.process)
    need(paths[0]==IMAGE,'ROOT_PATH')
    for f,k in ((IMAGE,owner.image_key),(MODULE,owner.module_key)):
        need([s for s in paths if Path(s).name.lower()==Path(f).name.lower()]==[f],'MODULE')
        owner.binding(Path(f),k)
    count=network=0
    for pid in group-{pi.pid}:
        h=owner.keep(api('OpenProcess',H,D,D,D)(0x1010,0,pid))
        try:
            member=D()
            ok(api('IsProcessInJob',D,H,H,H)(h,owner.job,P(member)))
            need(member.value and api('GetProcessId',D,H)(h)==pid,'JOB')
            path,n=c.create_unicode_buffer(32768),D(32768)
            ok(api('QueryFullProcessImageNameW',D,H,D,W,H)(h,0,path,P(n)))
            need(path.value==IMAGE,'CHILD_IMAGE')
            args=command(h)
            role=child_role(args,owner.plan.profile)
            if role=='renderer':
                confined(h,False)
                count+=1
            if role=='network':
                confined(h,True)
                network+=1
        finally:
            owner.drop(h)
    need(group==members(owner.job)==edge_pids(),'DRIFT')
    if renderer:
        need(count>0 and network==1,'RENDERER')
        address(owner.root/'profile'/'Local State')
        address(owner.root/'profile'/'Default')
        need(any((owner.root/'profile'/'Default').iterdir()),'PROFILE_UNUSED')
    owner.custody()
    check_tcp(owner,group)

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
        self.channel = self.info = self.job = self.dashboard = None
        self.facts = {}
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
        self.module=self.lock(Path(MODULE),access=0x80000000,share=1)
        self.module_key=file_key(self.module)
        need(self.module_key!=self.image_key,'ALIAS')
        for path,h,key in ((IMAGE,self.image,self.image_key),(MODULE,self.module,self.module_key)):
            self.binding(Path(path),key)
            with open(path,'rb') as src:
                require_x64(src)
            need(version(path)==Path(MODULE).parent.name,'VERSION')
            self.binding(Path(path),key)
        machine_policy()
        need(not edge_pids(),'EXISTING')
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
                         self.job, cr, cw, pr, pw, Path(MODULE).parent.name)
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
        machine_policy()
        need(not edge_pids(),'EXISTING')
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
        self.channel = Channel(p.parent_read, p.parent_write, limit)
        need(not any((self.root/"profile").iterdir()), "PREEXISTING")
        need(self.check(suspended=True) == self.identity and self.clock() < limit, "PRE_RESUME")
        need(command(pi.process)==p.argv() and edge_pids()=={pi.pid},'SUSPENDED_CMD')
        machine_policy()
        need(self.clock()<limit,'TIMEOUT')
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
        check_tcp(self,group | members(self.job))
        need(api("WaitForSingleObject", D, H, D)(pi.process, 0) == 258, "EARLY_EXIT")
        return key

    def pre_discovery(self):
        self.check()
        inspect_runtime(self,False)
        self.check()

    def rendered(self):
        self.check()
        inspect_runtime(self,True)
        self.check()

    def settle(self, end):
        pi = self.info
        wait = api("WaitForSingleObject", D, H, D)
        need(self.clock() < end and wait(pi.process, int(max(0, end-self.clock())*1000)) == 0,
             "EXIT_WAIT")
        code = D()
        ok(api("GetExitCodeProcess", D, H, H)(pi.process, P(code)))
        need(code.value == 0 and self.process_key() == self.identity, "EXIT")
        self.facts["exit_zero"] = (time.monotonic_ns(), (self.identity, code.value))
        while members(self.job):
            need(self.clock() < end, "DESCENDANTS")
            time.sleep(0.02)
        need(self.channel.eof and not self.channel.loss and self.channel.idle(), "PIPE_END")
        for h in (self.plan.parent_read, self.plan.parent_write, pi.process):
            self.drop(h)
        group = members(self.job)
        need(not group and not self.force and self.clock() < end, "JOB_EXIT")
        self.facts["job_empty"] = (time.monotonic_ns(), (self.job, frozenset(group)))
        self.drop(self.job)
        pins(os.environ)
        self.binding(Path(MODULE),self.module_key)
        self.binding(Path(IMAGE),self.image_key)
        need(not edge_pids(),'SURVIVOR')
        self.drop(self.module)
        self.drop(self.image)
        need(self.live == {self.root_handle, self.profile}, "EXTRA_HANDLE")
        self.custody()

    def retire(self, end):
        need(self.clock() < end and self.live == {self.root_handle, self.profile}, "RETIRE")
        self.custody()
        # No DELETE right held over Edge lifetime. Reacquire and require exact FileId.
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
        self.facts["profile_retired"] = (time.monotonic_ns(), (self.root_key, self.key, target))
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
