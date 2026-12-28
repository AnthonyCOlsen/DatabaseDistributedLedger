"""Private integrated empty-host candidate. Single integrated manual allocation only."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

REPO = "AnthonyCOlsen/DatabaseDistributedLedger"
FLOW = ".github/workflows/edge-dashboard-return.yml"
SUITE = "tests/DeveloperTests/edge-dashboard-return"
OWNER = "AnthonyCOlsen"
BASE = "5bf3e4738c6cc7c19be960fcf6c1aa64259512bd"
BASE_TREE = "382998cc2302f1cb2246e1062c5671a89a3177e2"

PINS = {
    "browser.py": "ebca41f97ede37f3b13f48c0def96ba428f62d26c9719ee0fa5c7331f8913d4c",
    "contracts.py": "7765857cf7c7a76e191026951f7a839fbb7f20328596d7ea348464659f82c05a",
    "controller.py": "d0ef9173c9cbb30340d6343d81f88e793f53dbfe94f7137a80950afc113bf46e",
    "dashboard_observe.py": "cf265cf3d40633013bcafa8fcc01dfd9d09d19dc17e540e1f0ff5519ed19181e",
    "dom.js": "fe41d78cafa0a90abad9ecfc583407bdf98192469cbf741a407326af285435c6",
    "edge_blank.py": "548b87adf9119b9115d138c8800facc5c81c76e712f6f5d8a6b3d7c5572689c6",
    "edge_modules.py": "8eeb04793e41f6040a63577a9a7945360f8a6b0df65af6f4ddf56ef9cfe9d8cc",
    "edge_proof.py": "72de91d44f461bf131e53af703d663f1a1b2fd20ec9117c209d8a7f1d8029240",
    "edge_view.py": "cf127f727b00d9dc6b2b8ec3a19467743715931acae373bf3d0bfdc69382a99a",
    "empty_console.py": "266bbbbc1e7fde90b427f4dc444ce5bf90ee20bee076ed8187c194dd7dcca737",
    "native.py": "bc6fc708233b6aec79a57599afe0c0411bcabc14d4e865ec85929ddca382d572",
    "pipe_channel.py": "f3e69ab3ce9e8497cff3ea2b6ef4205271760d69181eada6e0b9efb10c4e8597",
    "read_clock.py": "ad460171c955b7a92c1af92c708c6b390554c267f93cd436de6f9334843cc1a2",
    "roots.ps1": "24103d03b2ffc11fead297343fef6c58f793075d83a8074cd6133104d46eeec9",
    "stage.ps1": "f135c1966b74481e8a1755954c59fe469d6d7f59ce9c4e3c3a266209114c2669",
    "trial_port.py": "711221b49d16e8debae8f6b9cd6341f3880907e772c3b5a8d9778d15905b2893",
    "visual_checks.py": "08f365447d935ad886d9e90e172d3c125a5f2a6e61f6d9346e323805689d513a",
    "win_owner.py": "f1a093b76e3ea4032d910b028f1a7b951315d3b2a1927bbc14c0bac67f71b2c4"
}
SEC = 1_000_000_000
PASS = b"PASS EMPTY BLANK HOST ASSETS SSE SNAPSHOT DOM BOTH_PNG CLEAN_19 NO_EXPORT\n"
HOST_STAGES = frozenset("SETUP PACKAGE CONSOLE EDGE BLANK ACTIVATE CLAIM BIND NAVIGATE INITIAL SNAPSHOT RESIZE CAPTURE BETWEEN FINAL VERIFY RETURN CLOSE OBSERVE CLEANUP".split())
REFUSE = b"HOLD RECEIPT CLEANUP_UNCONFIRMED CONSOLE_CLI_UNCONFIRMED\n"
WATCH = b"HOLD WATCHDOG CLEANUP_UNCONFIRMED CONSOLE_CLI_UNCONFIRMED\n"
BOOT = b"HOLD SETUP CLEANUP_UNCONFIRMED\n"


STAGES = ("BIND", "CREATE_VERIFY", "BLANK", "SETTLE", "RETIRE")
OPERATIONS = frozenset("""
BROWSER_GETVERSION CAPTURE CLOSE EOF FENCE JOIN NETWORK_ENABLE NETWORK_SETCACHEDISABLED
PAGE_ENABLE PAGE_GETFRAMETREE PERFORMANCE_ENABLE PERFORMANCE_GETMETRICS PNG PREPARE
PRE_DISCOVERY RECHECK RENDERED RUNTIME_EVALUATE TARGET_ATTACHTOTARGET TARGET_CLOSETARGET
TARGET_CREATETARGET TARGET_GETTARGETS TARGET_SETDISCOVERTARGETS UNKNOWN VIEWPORT
""".split())
REASONS = frozenset("""
ADMISSION ALIAS ANCILLARY ATTACH ATTACHED_STATE ATTACH_ID ATTRIBUTE_SIZE BEFORE_RESUME BIRTH
BITNESS BLANK_DRIFT BLANK_TRAFFIC BOUNDARY BROWSER_UI BUDGET CANCEL CDP_ERROR CHANGED
CHILD_IMAGE CHUNK CHUNKS CHUNK_GAP CLOCK CLOCK_LOST CLOCK_REGRESSION CLOSE_UNKNOWN CMD_COUNT
CMD_FREE CMD_NUL CMD_PARSE CMD_SIZE COMMAND CONFINEMENT CONTAINMENT CRC CREATE_ID
CREATE_STATE CUSTODY DEAD_TARGET DEBUG_PORT DESCENDANTS DETACH DIMENSIONS DISCONNECT
DISCOVERY_ACK DOCUMENT DRIFT DUPLICATE_KEY DUPLICATE_ROLE EARLY_EXIT EARLY_LIFECYCLE
EARLY_REPLY EDGE_VERSION END ENVELOPE EOF_RACE EVENT_LIMIT EVENT_LOSS EVENT_SHAPE EXISTING
EXISTING_ATTACHMENT EXIT EXIT_WAIT EXTRA_HANDLE EXTRA_TARGET FEATURE FENCE FILE_KEY FINAL
FINAL_PATH FIRST_READ_TIMEOUT FOREIGN_FRAME FOREIGN_PROFILE FOREIGN_SESSION FRAME
FRAME_LENGTH FRAME_LIMIT FRAME_TIMEOUT GAMMA HANDLE HANDLES HASH HEADER HOST IDENTITY IL
IL_SID IMAGE INGRESS INGRESS_RACE INHERIT INHERITED_OBJECT INITIAL_INVENTORY
INITIAL_INVENTORY_DED INITIAL_INVENTORY_SHR INITIAL_INVENTORY_SVC INSPECTOR_LOSS
INSTALL_DRIFT INVENTORY INVENTORY_ATTACHMENT INVENTORY_DED INVENTORY_SHR INVENTORY_SVC JOB
JOB_EXIT JOB_FLAGS JOB_IDS JOB_SIZE JOIN JOIN_TIMEOUT JSON LAYOUT LOADER_REUSE LOCAL LOSS
LOST_TARGET MACHINE MARK MODULE MODULES MODULE_NAME NATIVE NET_ROLE NONEMPTY NONFINITE
NOT_BLANK NOT_OWNED OPENER_FRAME OPENER_ID OWNER PAGE_CONTEXT PAGE_PARENT PAGE_PARENT_FRAME
PARTIAL_EOF PARTIAL_TIMEOUT PATH PEEK PEEK_TIMEOUT PHYS PID PIPE_END PIPE_OWNER PIPE_TYPE
PNG_SIZE POLICY POLICY_CONFLICT POLICY_DRIFT POLICY_FIELDS PREEXISTING PRE_RESUME PROCESS
PROCESS_LIMIT PROCESS_LIST PROFILE PROFILE_ID PROFILE_UNUSED PROTOCOL PYTHON_PATH RASTER
READ READERS READ_CLOCK READ_LIMIT READ_SIZE READ_TIME REATTACHED RENDERER REPARSE REPEAT
REPLY REPLY_ID REPLY_TIMEOUT RESUME RETIRE RETIRE_END ROLE ROOT_CMD ROOT_PATH RUNTIME
SAME_TARGET SANDBOX SCREENSHOT SETTLEMENT SHORT_WRITE SIGNATURE SRGB STALE_PROCESS
START_DRIFT START_LIMIT SUBTYPE SURVIVOR SUSPENDED_CMD SWITCH TARGET_CHANGE TARGET_FILTER
TARGET_SHAPE TARGET_TYPE TARGET_URL TCP_OBSERVED TCP4_LISTEN_ANY TCP4_LISTEN_LOOP TCP4_LISTEN_OTHER TCP4_UNKNOWN TCP4_SYN_LOOP TCP4_SYN_MIXED TCP4_SYN_UNSPEC TCP4_SYN_OTHER TCP4_EST_LOOP TCP4_EST_MIXED TCP4_EST_UNSPEC TCP4_EST_OTHER TCP4_END_LOOP TCP4_END_MIXED TCP4_END_UNSPEC TCP4_END_OTHER TCP6_LISTEN_ANY TCP6_LISTEN_LOOP TCP6_LISTEN_OTHER TCP6_UNKNOWN TCP6_SYN_LOOP TCP6_SYN_MIXED TCP6_SYN_UNSPEC TCP6_SYN_OTHER TCP6_EST_LOOP TCP6_EST_MIXED TCP6_EST_UNSPEC TCP6_EST_OTHER TCP6_END_LOOP TCP6_END_MIXED TCP6_END_UNSPEC TCP6_END_OTHER TCP_QUERY TCP_SIZE THREAD TIMEOUT TOKEN
UNCLOSED UNEXPECTED_EVENT UNKNOWN UNOWNED UNSOLICITED_TARGET VERSION VERSION_SIZE VIEW
VIEWPORT WIRE_LIMIT WORKER_DED WORKER_SHR WORKER_SVC WRITE WRITE_LIMIT WRITE_TIMEOUT
WRONG_CLOSURE
""".split())
CLEANUP = ("UNCONFIRMED","UNRESOLVED")
WORKER = re.compile(
    r"(WORKER|INITIAL_INVENTORY|INVENTORY):(?:PRE|ZERO|ONE|TWO|RET|SOLE|POST):"
    r"(?:NEW|CHG|ATT|LIST):(SVC|DED|SHR):[NMYX]{2}:(?:NA|EQ|NE):"
    r"(?:NA|BAD|EMPTY|WEB|UI|FILE|DATA|BLOB|ABOUT|OTHER|EXT:(?:HANGOUT|SPEECH|GLIC|TASKS|UNKNOWN))")


def fixed_reason(code):
    match = WORKER.fullmatch(code)
    if match:
        code = "_".join(match.groups())
    return code if code in REASONS else "UNKNOWN"


def failure(wire):
    fields = wire[:-1].split(b" ")
    if not wire.endswith(b"\n") or len(fields)!=5 or fields[0]!=b"HOLD" or not wire.isascii():
        return False
    stage, op, code, cleanup = (v.decode("ascii") for v in fields[1:])
    return (stage in STAGES and cleanup in CLEANUP and code in REASONS and
            (op in OPERATIONS if stage=="BLANK" else op=="LOCAL"))

def reason_fields(stage, detail, error):
    from edge_proof import Hold
    code=error.args[0] if type(error) is Hold and len(error.args)==1 else None
    reason=fixed_reason(code) if type(code) is str and len(code)<=96 else "UNKNOWN"
    op="LOCAL" if stage!="BLANK" else (
        detail if type(detail) is str and detail in OPERATIONS else "UNKNOWN")
    return stage,op,reason


def require(ok):
    if not ok:
        raise ValueError("HOLD")


def unique(pairs):
    d = {}
    for k, v in pairs:
        require(k not in d)
        d[k] = v
    return d


def event_ok(env, raw):
    expected = dict(GITHUB_ACTOR=OWNER, GITHUB_TRIGGERING_ACTOR=OWNER, GITHUB_JOB="empty",
                    GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_NUMBER="1",
                    GITHUB_REPOSITORY=REPO, GITHUB_REF="refs/heads/main",
                    GITHUB_WORKFLOW_REF=REPO+"/"+FLOW+"@refs/heads/main",
                    GITHUB_RUN_ATTEMPT="1", RUNNER_ENVIRONMENT="github-hosted",
                    GITHUB_ACTIONS="true", RUNNER_OS="Windows", RUNNER_ARCH="X64",
                    ImageOS="win25-vs2026", ImageVersion="20261213.340.1",
                    W_BASE=BASE, W_BASE_TREE=BASE_TREE, W_APPROVE="true")
    require(all(env.get(k)==v for k,v in expected.items()))
    require(re.fullmatch("[1-9][0-9]{0,18}",env["GITHUB_RUN_ID"]))
    require(re.fullmatch("[1-9][0-9]{0,8}",env["W_PR"]))
    require(0<len(raw)<=262144)
    event = json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique)
    require(env["W_PIXELS"] in ("true","false"))
    require(event["inputs"]==dict(empty="true",approved_pr=env["W_PR"],synthetic_artifact=env["W_PIXELS"]))
    require(event["sender"]["login"]==OWNER and event["sender"]["id"]==184775404 and env["GITHUB_ACTOR_ID"]=="184775404" and event["repository"]["id"]==1428503975 and event["repository"]["full_name"]==REPO
            and event["repository"]["private"] is False and event["ref"]=="refs/heads/main")
    require(env["GITHUB_WORKFLOW_SHA"]==env["GITHUB_SHA"]==env["W_MERGE"])
    ids = (BASE,BASE_TREE,env["W_SOURCE"],env["W_SOURCE_TREE"],env["W_HEAD"],env["W_MERGE"])
    require(len(set(ids))==6 and all(re.fullmatch("[a-f0-9]{40}",s) and int(s,16) for s in ids))


def files_ok(root, pins):
    require(set(root.iterdir())=={root/p for p in pins})
    for name,digest in pins.items():
        p = root/name
        require(p.is_file() and p.resolve(strict=True)==p and not p.is_symlink()
                and 0<p.stat().st_size<=65536)
        require(hashlib.sha256(p.read_bytes()).hexdigest()==digest)


def gate():
    require(BASE is not None and BASE_TREE is not None)
    require(os.environ.get("W_SOURCE") and os.environ.get("W_HEAD"))
    if __name__ != "__main__" or sys.argv[1:] not in ([], ["child"]):
        raise PermissionError("UNAPPROVED")
    env = os.environ
    root = Path(env["GITHUB_WORKSPACE"])/SUITE
    require(sys.platform=="win32" and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and __debug__ and sys.version_info[:3]==(3,13,17))
    require(root.is_absolute() and Path(__file__).resolve(strict=True)==root/"runner.py")
    with open(env["GITHUB_EVENT_PATH"],"rb") as stream:
        event_ok(env,stream.read(262145))
    files_ok(root,PINS|{"runner.py":env["W_RUNNER"]})
    sys.path.insert(0,str(root))
    import win_owner
    win_owner.pins(env)


def token(env, pid, expiry):
    return (" ".join(("ARM",env["GITHUB_RUN_ID"],env["W_MERGE"],str(pid),str(expiry)))+"\n").encode()


def accept(data,env,pid,now):
    require(0<len(data)<=160)
    expiry=int(data.split()[-1])
    require(data==token(env,pid,expiry) and now < expiry <= now+8_000_000_000)


_lock=threading.Lock()
_handoff=None
_spent=False


def consume_worker():
    global _handoff
    with _lock:
        require(_handoff is not None)
        data, _handoff = _handoff, None
    require(__name__=="__main__" and sys.argv[1:]==["child"])
    accept(data,os.environ,os.getpid(),time.monotonic_ns())
    return True


def build_inputs(env):
    import shutil
    import controller
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects",*args],
            cwd=env["GITHUB_WORKSPACE"],timeout=10,stderr=subprocess.DEVNULL).decode("ascii").strip()
    source, head, merge = (env[k] for k in ("W_SOURCE","W_HEAD","W_MERGE"))
    require(git("rev-parse","HEAD")==merge)
    for rev,parents in ((merge,[BASE,head]),(head,[source]),(source,[BASE])):
        require(git("show","-s","--format=%P",rev).split()==parents)
    tree=git("rev-parse",merge+"^{tree}")
    require(tree==git("rev-parse",head+"^{tree}") and
            git("rev-parse",BASE+"^{tree}")==BASE_TREE and
            git("rev-parse",source+"^{tree}")==env["W_SOURCE_TREE"])
    require(git("diff","--no-renames","--name-only",source,head)==FLOW and
            git("diff","--no-renames","--name-only",BASE,source).splitlines()==
            sorted(SUITE+"/"+n for n in (*PINS,"runner.py")))
    for path,oid in {
            "src":"4671128a97d664187ca3cbedc28de6346c520f90",
            "build":"59926787ae1defc5c7560d631523fe16e620ee11",
            "tests/DeveloperTests/Test-DashboardHost.ps1":"6afae56b31a83067b72fc53334b80b13fa97ee5f",
            "tests/DeveloperTests/Test-DashboardBundle.ps1":"27d59ff054d8d4325b87f273644d8c9db9f7a82d",
            "tests/DeveloperTests/dashboard-zero":"dd36775a09b2d6a13ec5ea09bebb7348ef33f127"}.items():
        require(git("rev-parse",merge+":"+path)==oid)
    dot = Path(env["ProgramFiles"])/"dotnet"
    pwsh = Path(shutil.which("pwsh.exe")).resolve(strict=True)
    runtime = dot/"shared/Microsoft.NETCore.App/10.0.16"
    policy = dict(commit=merge,tree=tree,sdk="10.0.405",scripts=PINS,
        dotnet=dot/"dotnet.exe",pwsh=pwsh,
        dotnet_sha="64A0B49BE5CCE1C90C1D980FC195EB851BE503FC6C66A314DF5CCFD06308B0CD",
        pwsh_sha="D654A4B483453F5DDE56C8529100387E3996023DCE1C4B414156FDC0CC44B734",
        runtime={runtime/"coreclr.dll":"14E0754BF3A6AC6643D16B1813AC716EB20193EC741E2614C73F1B6E3B4495B2",
             runtime/"hostpolicy.dll":"B73A6A481080D43C40AA2DCB23FA77AF724C1061C8174FED8AB84F87519DA703"})
    def recheck():
        files_ok(Path(__file__).parent,PINS|{"runner.py":env["W_RUNNER"]})
        for path,digest in {**policy["runtime"],pwsh:policy["pwsh_sha"],
            policy["dotnet"]:policy["dotnet_sha"],
            dot/"sdk/10.0.405/dotnet.dll":"BA8C6BE097A3C96E5A21F8762C314D22D42B045373712CEF1C1CC3D57EBCE40C"}.items():
            controller.verify(path,digest)
    recheck()
    sid=subprocess.check_output([pwsh,"-NoProfile","-NonInteractive","-Command",
        "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],timeout=10).decode().strip()
    require(re.fullmatch("S-1-[0-9]+(?:-[0-9]+)+",sid))
    return dict(policy,sid=sid),recheck


def send(stream, data):
    require(stream.write(data)==len(data))
    stream.flush()


def hold(stage, unresolved=False):
    suffix=b" CLEANUP_UNRESOLVED\n" if unresolved else b" CLEANUP_UNCONFIRMED\n"
    return b"HOLD "+(stage if stage in HOST_STAGES else "OBSERVE").encode()+suffix


class Watch:
    current = staticmethod(threading.current_thread)
    def __init__(self, grant):
        self.thread,self.grant = self.current(), grant
        self.release=threading.Event()
        self.record=None
        self.detail="PREPARE"
        self.first=None
        self.unresolved=False

    def mark(self, operation):
        self.detail=operation

    def remember(self, stage, error):
        if self.first is None:
            self.first=reason_fields(stage,self.detail,error)

    def abandon(self, edge):
        try:
            edge.abandon((self.start+75*SEC)/SEC)
        except Exception:
            self.unresolved=True

    def refusal(self, stage, primary=""):
        # Encode only after abandonment. A later release error cannot replace
        # the first observed failure or make any retirement successful.
        if primary or self.first is None:
            return hold(primary or stage,self.unresolved)
        phase,op,reason=self.first
        cleanup="UNRESOLVED" if self.unresolved else "UNCONFIRMED"
        wire=f"HOLD {phase} {op} {reason} {cleanup}\n".encode("ascii")
        return wire if failure(wire) else REFUSE

    def arm(self):
        global _handoff,_spent
        send(sys.stdout.buffer,b"READY\n")
        data=sys.stdin.buffer.readline(161)
        accept(data,os.environ,os.getpid(),time.monotonic_ns())
        with _lock:
            require(not _spent and _handoff is None)
            _spent,_handoff=True,data
        self.start=int(data.split()[-1])-8*SEC
        def monitor():
            if not self.release.wait(max(0,self.start+80*SEC-time.monotonic_ns())/SEC):
                os._exit(2)
        threading.Thread(target=monitor,daemon=True).start()

    def drained(self,normal):
        require(not self.release.is_set())
        self.release.set()
        send(sys.stdout.buffer,b"DRAINED\n" if normal else b"UNRESOLVED\n")

    def confirm(self,digest):
        require(self.release.is_set() and not self.record)
        line=b"INDEX "+digest.encode()+b"\n"
        send(sys.stdout.buffer,line)
        answer=sys.stdin.buffer.readline(96)
        require(answer==b"ACK "+line)
        self.record=(self.start,time.monotonic_ns(),answer)
        return self.record


PUBLIC=PASS.replace(b"NO_EXPORT",b"SYNTHETIC_READY")
def release_allowed(env):
    require(env["W_PIXELS"] in ("true","false"))
    if env["W_PIXELS"]=="false":
        return False
    require(time.time()<1799071200)  # 2027-01-04 14:00 UTC
    return True


def pack(views):
    require(len(views)==2 and all(type(p) is bytes and 0<len(p)<=6000000 for p in views))
    return PUBLIC+b"".join(len(p).to_bytes(4,"big")+p for p in views)


def unpack(stream):
    views=[]
    for _ in (1440,390):
        header=stream.read(4)
        require(len(header)==4)
        n=int.from_bytes(header,"big")
        require(0<n<=6000000)
        data=stream.read(n)
        require(len(data)==n)
        views.append(data)
    return views


def clean_png(png,w):
    from browser import pixels
    import zlib,struct
    rows=[]
    pixels(png,w,rows)
    require(len(rows)==820 and len(set(rows))>1)
    def chunk(tag,data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data))
    # Rebuild from opaque raster only. Discard all ancillary data and original streams.
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",w,820,8,2,0,0,0))+
            chunk(b"IDAT",zlib.compress(b"".join(b"\0"+row for row in rows)))+chunk(b"IEND",b""))


def public_files(views,env):
    require(release_allowed(env) and len(views)==2)
    run,commit=env["GITHUB_RUN_ID"],env["W_MERGE"]
    require(re.fullmatch("[1-9][0-9]{0,18}",run) and re.fullmatch("[0-9a-f]{40}",commit))
    files={str(w)+".png":clean_png(p,w) for w,p in zip((1440,390),views)}
    summary=dict(scope="synthetic empty Dashboard functional trial",run=run,commit=commit,
                 registrations=0,assets=True,stream=True,snapshot=True,empty_dom=True,
                 cleanup_witnesses=19,forced=False,visual_review="pending",
                 sha256={name:hashlib.sha256(b).hexdigest() for name,b in files.items()})
    files["summary.json"]=(json.dumps(summary,sort_keys=True)+"\n").encode("ascii")
    return files


def export(views,env):
    files=public_files(views,env)
    folder=Path(env["RUNNER_TEMP"]).resolve(strict=True)/("synthetic-"+env["GITHUB_RUN_ID"])
    folder.mkdir()
    require(folder.resolve(strict=True)==folder and not folder.is_junction())
    for name,data in files.items():
        with (folder/name).open("xb") as f:
            require(f.write(data)==len(data))
    require(set(folder.iterdir())=={folder/n for n in files})
    for name,data in files.items():
        p=folder/name
        require(p.resolve(strict=True)==p and p.stat().st_nlink==1 and p.read_bytes()==data)


PAGE_FAILURE = re.compile(rb"HOLD (?:RETURN NEED_(?:ACK|COMMIT|ABORT|ACK_COMMIT|ACK_ABORT|COMMIT_ABORT|ACK_COMMIT_ABORT) (?:EMPTY|FRAGMENT|LOSS) I132|(?:NAVIGATE|INITIAL|SNAPSHOT|RESIZE|CAPTURE|BETWEEN|FINAL|RETURN|VERIFY) (?:LOCAL|STREAM|BODY|NAV|EVAL|PNG|FRAME|CLOCK|SIZE|LIST|REQ|REQX|RESP|RESPX|DATA|FAIL|END|PRIORITY|POLICY|COMMIT|LOAD|TARGET|START|STOP|BEGIN|DOM|RESIZE|CACHE|HINTS|EVENT|CMD|OTHER|READY) (?:CHECK|PIPE|KEY|TYPE|VALUE|INDEX|ATTR|TIME|IO|OTHER|BODY|BODY_ID|BODY_LIMIT|ASSET_BYTES|STREAM_ID|STREAM_BYTES|STREAM_BUDGET|BUFFERED|PREFIX|PRE_STREAM|READY|PARTIAL|DEADLINE|TIMEOUT|PHASE_LIMIT|REQUEST|ROUTE|CONTEXT|INITIATOR|ORPHAN|REPLY|REPLY_ID|NO_RESPONSE|EARLY_ABORT|COMMIT|LOAD|ORDER|CLOCK|EARLY_EOF|SPAN|TERMINAL|FINISH|RENDER_TIME|TRAFFIC|CHUNK|GAP|AGE|AUX|PAGE_SCOPE|OWNER|CUSTODY|SESSION|HEADER|LOADER) (?:NONE|[DVBCEPHNWIRG][0-9]{3})) INCOMPLETE JOB_[DU] HOST_[YU] EP_[YU]\n")


# A pre-close failure cannot earn normal retirement. Report separately
# only observed job-handle drop, graceful host stop and endpoint absence.
def partial(stage, detail, host, edge):
    job=console=endpoints="U"
    try:
        if (edge.release_attempted is True and edge.force is True and
                edge.job_close_attempted is True and edge.job_closed is True and edge.job is None):
            job="D"
    except Exception:
        pass
    try:
        from empty_console import ConsoleDrain
        from contracts import receipt
        import controller
        records=host.records
        owner=host.facts["host"]
        if (host.settled is True and "endpoints_free" in records and
                records["endpoints_free"][1]==(*owner,controller.PIPES)):
            endpoints="Y"
        drain=records["console_drained"][1]
        if (host.settled is True and host.forced is False and controller._FORCED is False and
                type(drain) is ConsoleDrain and drain.owner==owner and drain.registry==host.rid and
                records["console_exit_zero"][1]==(*owner,0) and host.proc._handle.closed is True):
            for key,verb in (("dashboard_stop","stop"),("inactive","status")):
                action,identity,code,raw=records[key][1][0]
                require(action==verb and identity==owner)
                receipt(code,raw,verb,("disabled","stopped"))
            console="Y"
    except Exception:
        pass
    line=f"HOLD {stage} {detail} INCOMPLETE JOB_{job} HOST_{console} EP_{endpoints}\n".encode("ascii")
    return line if PAGE_FAILURE.fullmatch(line) else None


def child():
    gate()
    env=os.environ
    setup=sys.stdin.buffer.readline(201)
    require(re.fullmatch(rb"SETUP [a-f0-9]{32} ARM [0-9]+ [a-f0-9]{40} [0-9]+ [0-9]+\n",setup))
    accept(setup[39:],env,os.getpid(),time.monotonic_ns())
    import trial_port as port
    import edge_blank
    from empty_console import EmptyConsole
    from native import Native
    from win_owner import Owner
    stage="PACKAGE"
    primary=""
    host=edge=native=None
    require(port.QUALIFIED is None)
    port.QUALIFIED=port.Admission(env["W_MERGE"],int(env["GITHUB_RUN_ID"]),env["W_SOURCE"],int(env["W_PR"]))
    watch=Watch(port.QUALIFIED)
    try:
        policy,recheck=build_inputs(env)
        root=Path(env["RUNNER_TEMP"]).resolve(strict=True)/("visual-"+setup[6:38].decode("ascii"))
        root.mkdir()
        env["VISUAL_RESULT"]=str(root)+".result"
        host=EmptyConsole(port.QUALIFIED,root)
        stage="CONSOLE"
        host.start(policy,env,recheck,time.monotonic_ns()+1400*SEC)
        stage="EDGE"
        watch.arm()
        edge=Owner()
        limit=(watch.start+60*SEC)/SEC
        stage="BIND"
        edge.bind()
        stage="CREATE_VERIFY"
        require(_handoff is None and _spent and edge.clock()<limit)
        edge.spawn(limit)
        stage="BLANK"
        prepared=edge_blank.blank(edge,limit,watch.mark)
        stage="ACTIVATE"
        host.activate(min(watch.start+60*SEC,edge.channel.until))
        stage="CLAIM"
        native=Native(host,edge,prepared,watch)
        views=native.view.observe(Path(__file__).with_name("dom.js").read_bytes())
        stage="CLEANUP"
        require(native.state=="sealed" and native.outcome==("",()) and watch.record)
        if release_allowed(env):
            # Only the supervised child uses this private, length-delimited pipe.
            require(host.settled and len(views)==2)
            return 0,pack(views)
        return 0,PASS
    except BaseException as error:
        # A failed observation outranks a later error releasing the browser.
        if native and native.outcome:
            primary,_ = native.outcome
            stage="CLEANUP"
        if stage in STAGES:
            watch.remember(stage,error)
    finally:
        # The original worker owns pre-transfer failures as well as revoked claims.
        if hasattr(watch,"start") and not watch.release.is_set():
            if edge is not None:
                watch.abandon(edge)
            try:
                watch.drained(False)
            except Exception:
                pass
        if host and not host.settled:
            try:
                host.shutdown(time.monotonic_ns()+130*SEC,False)
            except Exception:
                pass
        port.QUALIFIED=None
    if primary and native and native.outcome[1]:
        wire=partial(primary,native.fault,host,edge)
        if wire:
            return 1,wire
    return 1,watch.refusal(stage,primary)


def supervise():
    # Bound process creation too. No setup permit without a held child.
    clock=time.monotonic_ns
    start=clock()
    deadline=start+8*SEC
    active=[]
    result=[]
    cancel=threading.Event()
    def drive():
        nonlocal deadline
        try:
            p=subprocess.Popen([sys.executable,"-I","-B","-S",str(Path(__file__).resolve()),"child"],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                cwd=os.environ["GITHUB_WORKSPACE"],shell=False,close_fds=True)
            active.append(p)
            require(not cancel.is_set() and clock()<deadline and p.poll() is None)
            nonce=os.urandom(16).hex()
            folder=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)/("visual-"+nonce)
            require(not os.path.lexists(folder))
            send(p.stdin,b"SETUP "+nonce.encode()+b" "+token(os.environ,p.pid,deadline))
            deadline=start+1500*SEC
            line=p.stdout.readline(128)
            confirmed=False
            abnormal=False
            if line==b"READY\n":
                arm=clock()
                require(arm<deadline and not cancel.is_set() and p.poll() is None)
                deadline=arm+90*SEC
                send(p.stdin,token(os.environ,p.pid,arm+8*SEC))
                line=p.stdout.readline(128)
                if line in (b"DRAINED\n",b"UNRESOLVED\n"):
                    require(clock()<deadline and not cancel.is_set())
                    drained=line==b"DRAINED\n"
                    abnormal=not drained
                    deadline=arm+225*SEC
                    line=p.stdout.readline(128)
                    if drained and re.fullmatch(rb"INDEX [a-f0-9]{64}\n",line):
                        require(clock()<arm+220*SEC and not cancel.is_set() and p.poll() is None)
                        from visual_checks import CLEAN
                        path=folder/"settled.index"
                        require(path.resolve(strict=True)==path and path.stat().st_nlink==1)
                        with path.open("rb") as src:
                            raw=src.read(2049)
                        require(len(raw)<=2048 and hashlib.sha256(raw).hexdigest().encode()==line[6:-1])
                        entries=[row.split(" ") for row in raw.decode("ascii").splitlines()]
                        require(len(entries)==18 and {name for name,_ in entries}==set(CLEAN)-{"journal_closed"})
                        ticks=[int(t) for _,t in entries]
                        require(ticks==sorted(ticks) and arm<=ticks[0]<=ticks[-1]<=clock()<arm+220*SEC)
                        send(p.stdin,b"ACK "+line)
                        confirmed=True
                        line=p.stdout.readline(128)
            views=None
            if confirmed and line==PUBLIC and release_allowed(os.environ):
                views=unpack(p.stdout)
            p.stdin.close()
            require(not p.stdout.read(1) and not p.stderr.read(1))
            p.stdout.close()
            p.stderr.close()
            code=p.wait()
            p._handle.Close()
            require(clock()<deadline and not cancel.is_set())
            if code==2 and not line:
                result.append((1,WATCH))
            elif code==0 and confirmed and line==PUBLIC and views and release_allowed(os.environ):
                export(views,os.environ)
                result.append((0,PUBLIC))
            elif code==0 and confirmed and line==PASS and not release_allowed(os.environ):
                result.append((0,PASS))
            elif code==1 and abnormal and not confirmed and len(line)<=91 and PAGE_FAILURE.fullmatch(line):
                result.append((1,line))
            elif code==1 and (line in {hold(s,u) for s in HOST_STAGES for u in (False,True)} or
                              (len(line)<=91 and failure(line))):
                result.append((1,line))
        except BaseException:
            pass
    thread=threading.Thread(target=drive,daemon=True)
    thread.start()
    while thread.is_alive() and clock()<deadline:
        thread.join(.05)
    if result and not thread.is_alive() and clock()<deadline:
        return result[0]
    # Never inspect or return a late receipt after the watchdog selects cancellation.
    cancel.set()
    def stop():
        if active:
            p=active[0]
            if p.poll() is None:
                p.kill()  # exact held worker only. Never release a normal receipt here.
            p.wait(timeout=2)
    t=threading.Thread(target=stop,daemon=True)
    t.start()
    t.join(2)
    return 1,WATCH if clock()>=deadline or thread.is_alive() else REFUSE


def parent():
    gate()
    return supervise()


if __name__=="__main__":
    try:
        rc,wire=child() if sys.argv[1:]==["child"] else parent()
    except BaseException:
        rc,wire=1,BOOT
    sys.stdout.buffer.write(wire)
    sys.stdout.buffer.flush()
    os._exit(rc)
