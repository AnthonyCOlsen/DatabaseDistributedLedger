"""One manual owner-dispatched blank diagnostic. No standalone launch."""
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
FLOW = ".github/workflows/edge-blank-evidence.yml"
SUITE = "tests/DeveloperTests/edge-blank-evidence"
OWNER = "AnthonyCOlsen"
BASE = "4a2991ee0b58338ce1c366bf8f25f8e5e4102d11"
BASE_TREE = "3ab02fe0b1cd747a030805a571c3e1774e45d911"

PINS = {
    "edge_proof.py": "235bd5cce3d3e2709358a2f8618cd3e597367b74871106632ee5cb8da8cebe54",
    "edge_blank.py": "ffd990522ccbf2351dfc109cb98c50dbc19b3cea6f6c7d03b2905404e11e0c24",
    "edge_modules.py": "8eeb04793e41f6040a63577a9a7945360f8a6b0df65af6f4ddf56ef9cfe9d8cc",
    "win_owner.py": "282e872c804a587bb7ed76c12e4704c167d29ef0277a427d6e5ad275d7647c95",
    "pipe_channel.py": "f3e69ab3ce9e8497cff3ea2b6ef4205271760d69181eada6e0b9efb10c4e8597",
    "read_clock.py": "ad460171c955b7a92c1af92c708c6b390554c267f93cd436de6f9334843cc1a2"
}
PASS = (b"BLANK PNG VERIFIED\n"
        b"CLEAN CLOSE_ACK EOF EXIT_ZERO JOB_EMPTY IO_JOINED HANDLES_CLOSED PROFILE_RETIRED\n")
STAGES = ("BIND", "CREATE_VERIFY", "BLANK", "SETTLE", "RETIRE")
MILESTONES = ("BOUND", "RUNNING", "PNG_CLOSE_EOF", "SETTLED", "RETIRED")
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
TARGET_SHAPE TARGET_TYPE TARGET_URL TCP_OBSERVED TCP_QUERY TCP_SIZE THREAD TIMEOUT TOKEN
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

BOOT = b"HOLD CONTROLLER UNKNOWN\n"
WATCH = b"HOLD WATCHDOG UNKNOWN\n"
REFUSE = b"HOLD RECEIPT UNKNOWN\n"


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
    expected = dict(GITHUB_ACTOR=OWNER, GITHUB_TRIGGERING_ACTOR=OWNER, GITHUB_JOB="blank",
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
    require(event["inputs"]==dict(blank="true",approved_pr=env["W_PR"]))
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


def encode(r):
    flags=(r.job_close_attempted,r.job_closed,r.containment_attempted,
           r.containment_release,r.handle_close_failed)
    require(all(type(x) is bool for x in flags))
    if (r.reached==MILESTONES and r.primary==r.cleanup=="" and
            flags==(True,True,False,False,False) and r.passed is True):
        return 0,PASS
    if (type(r.primary) is str and len(r.primary)<=112 and
            type(r.cleanup) is str and r.cleanup in CLEANUP):
        for phase in STAGES:
            if r.primary.startswith(phase+"_"):
                op = "LOCAL"
                if phase=="BLANK":
                    op = r.detail if type(r.detail) is str and r.detail in OPERATIONS else "UNKNOWN"
                reason = fixed_reason(r.primary[len(phase)+1:])
                return 1,f"HOLD {phase} {op} {reason} {r.cleanup}\n".encode("ascii")
    return 1,REFUSE


def decode(code, out, err):
    if type(code) is int and type(out) is bytes and len(out)<=len(PASS) and type(err) is bytes and err==b"":
        if code==0 and out==PASS:
            return 0,PASS
        if code==1 and failure(out):
            return 1,out
    return 1,REFUSE


def token(env, pid, expiry):
    return (" ".join(("BLANK",env["GITHUB_RUN_ID"],env["W_MERGE"],str(pid),str(expiry)))+"\n").encode()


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


def child():
    global _handoff, _spent
    gate()
    require(sys.argv[1:]==["child"])
    data=sys.stdin.buffer.read(161)
    accept(data,os.environ,os.getpid(),time.monotonic_ns())
    import edge_blank as blank_check
    with _lock:
        require(not _spent and _handoff is None)
        _spent=True
        _handoff=data
    result=blank_check.dedicated_process()
    with _lock:
        require(_spent and _handoff is None)
    return encode(result)


def exchange(spawn, env, clock, stop, state, started):
    # Only this worker blocks on Popen. Nothing is sent until the handle exists.
    p=spawn()
    state.append(p)
    expiry=started+8_000_000_000
    require(not stop.is_set() and 0<p.pid and p.poll() is None and clock()<expiry)
    auth=token(env,p.pid,expiry)
    require(p.stdin.write(auth)==len(auth))
    p.stdin.close()
    # Never print subprocess output. Cap both streams and require EOF.
    raw=p.stdout.read(len(PASS)+1)
    err=p.stderr.read(1)
    require(len(raw)<=len(PASS) and not err)
    p.stdout.close()
    p.stderr.close()
    code=p.wait()
    result=decode(code,raw,err)
    require(clock()<started+90_000_000_000)
    return result


def supervise(spawn,env,clock=time.monotonic_ns,wait_ns=90_000_000_000):
    active, result, cancel = [], [], threading.Event()
    start=clock()
    def drive():
        try:
            result.append(exchange(spawn,env,clock,cancel,active,start))
        except Exception:
            result.append((1,REFUSE))
    t=threading.Thread(target=drive,daemon=True)
    t.start()
    t.join(max(0,start+wait_ns-clock())/1e9)
    overdue=t.is_alive() or clock()>=start+wait_ns
    if overdue or not result or result[0]==(1,REFUSE):
        cancel.set()
        if active:
            p=active[0]
            def settle():
                try:
                    if p.poll() is None:
                        p.kill()  # exact retained controller process handle, never a PID search
                    p.wait(timeout=2)
                except Exception:
                    pass
            cleanup=threading.Thread(target=settle,daemon=True)
            cleanup.start()
            cleanup.join(2)
        return (1,WATCH) if overdue else (1,REFUSE)
    return result[0]


def parent():
    gate()
    require(not sys.argv[1:])
    def spawn():
        return subprocess.Popen([sys.executable,"-I","-B","-S",str(Path(__file__).resolve()),"child"],
                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                 shell=False, close_fds=True, cwd=str(Path(__file__).resolve().parent))
    return supervise(spawn,os.environ)


if __name__=="__main__":
    try:
        require(sys.argv[1:] in ([],["child"]))
        rc,wire=child() if sys.argv[1:] else parent()
    except BaseException:
        rc,wire=1,BOOT
    sys.stdout.buffer.write(wire)
    sys.stdout.buffer.flush()
    os._exit(rc)
