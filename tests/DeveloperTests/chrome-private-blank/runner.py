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
FLOW = ".github/workflows/chrome-blank-hangouts.yml"
SUITE = "tests/DeveloperTests/chrome-private-blank"
OWNER = "AnthonyCOlsen"
BASE = "7c568b1e4800f0628d12164d91e2da2f9edef37d"
BASE_TREE = "f50d5b2a87c29dbabc1a542a32919095f06a3ac9"
PINS = {
    "blank_check.py": "8566fb406a0d12c89c761ad3b73f3db233a79e724afa6f8e49da074d6627606c",
    "pipe_channel.py": "809af64efd9dc12beb76faef42352418807134f4ec12882df24be766aba6cb04",
    "pipe_proof.py": "5bb76c85e45ccd26bbe2f34f863a585a2eb901ee5612c1f589b3d464a7614cf4",
    "win_owner.py": "9cb4169cb643fffdb3e5810db85ec1e57b34d5752fd69ea2e6e33ea3bb69a84d",
}
PASS = (b"BLANK PNG VERIFIED\n"
        b"CLEAN CLOSE_ACK EOF EXIT_ZERO JOB_EMPTY IO_JOINED HANDLES_CLOSED PROFILE_RETIRED\n")
STAGES = ("BIND", "CREATE_VERIFY", "BLANK", "SETTLE", "RETIRE")
MILESTONES = ("BOUND", "RUNNING", "PNG_CLOSE_EOF", "SETTLED", "RETIRED")
FAILURES = {("HOLD "+stage+" "+status+"\n").encode() for stage in STAGES
            for status in ("UNCONFIRMED","UNRESOLVED")}
DETAILS = frozenset("PREPARE BROWSER_GETVERSION TARGET_SETDISCOVERTARGETS TARGET_GETTARGETS TARGET_ATTACHTOTARGET NETWORK_ENABLE NETWORK_SETCACHEDISABLED PAGE_ENABLE PERFORMANCE_ENABLE PAGE_GETFRAMETREE RUNTIME_EVALUATE PERFORMANCE_GETMETRICS TARGET_CREATETARGET TARGET_CLOSETARGET FENCE VIEWPORT CAPTURE PNG RECHECK CLOSE EOF JOIN UNKNOWN".split())
REASONS = frozenset("ADMISSION ANCILLARY ATTACH ATTACHED_STATE ATTACH_ID ATTRIBUTE_SIZE BEFORE_RESUME BIRTH BLANK_DRIFT BLANK_TRAFFIC BOUNDARY CANCEL CDP_ERROR CHANGED CHUNK CHUNKS CHUNK_GAP CHUNK_LIMIT CLEANUP_ID CLOCK CLOSE_UNKNOWN COMMAND CONTAINMENT CRC CUSTODY DEAD_TARGET DEBUG_PORT DESCENDANTS DETACH DIMENSIONS DISCONNECT DOCUMENT DRIFT DUPLICATE_KEY EARLY_EXIT EARLY_LIFECYCLE EARLY_REPLY END ENVELOPE EVENT_LIMIT EVENT_LOSS EVENT_SHAPE EXISTING_ATTACHMENT EXIT EXIT_OR_DESCENDANTS EXIT_WAIT EXTRA_HANDLE EXTRA_TARGET FENCE FILE_KEY FINAL FINAL_PATH FOREIGN_FRAME FOREIGN_SESSION FRAME FRAME_LENGTH FRAME_LIMIT GAMMA HANDLE HANDLES HASH HEADER HOST IDENTITY IMAGE INGRESS_RACE INHERIT INHERITED_OBJECT INSPECTOR_LOSS INVENTORY INVENTORY_ATTACHMENT IO JOB JOB_CREATE JOB_EXIT JOB_FLAGS JOB_IDS JOB_SIZE JOIN JOIN_TIMEOUT JSON LOADER_REUSE LOCAL LOST_TARGET MISSING_MARK NATIVE NONEMPTY NONFINITE NOT_BLANK TARGET_FILTER DISCOVERY_ACK PAGE_CONTEXT PAGE_PARENT PAGE_PARENT_FRAME TARGET_SHAPE BROWSER_UI WORKER TARGET_TYPE OPENER_ID OPENER_FRAME SUBTYPE TARGET_URL UNSOLICITED_TARGET CREATE_STATE CREATE_ID INITIAL_INVENTORY NOT_OWNED OWNER PARTIAL_EOF PATH PEEK PHYS PID PIPE_END PIPE_OWNER PIPE_SETTLEMENT PIPE_TYPE PNG_SIZE POLICY_FIELDS PREEXISTING PRESERVE_EVIDENCE PRE_RESUME PROCESS PROFILE PROFILE_CLEANUP PROFILE_CREATE PROFILE_DRIFT PROFILE_ID PYTHON_PATH QUEUED_LIMIT RASTER READ READ_SIZE REATTACHED REPARSE REPEAT REPLY REPLY_ID RESUME RETIRE RETIRE_END RUNTIME SAME_TARGET SCREENSHOT SHORT_WRITE SIGNATURE SRGB STALE_PROCESS START_DRIFT TARGET_CHANGE TCP_OBSERVED TCP_QUERY TCP_SIZE THREAD START_LIMIT PEEK_TIMEOUT WRITE_TIMEOUT FIRST_READ_TIMEOUT PARTIAL_TIMEOUT FRAME_TIMEOUT REPLY_TIMEOUT TIMEOUT UNCLOSED UNEXPECTED_EVENT UNKNOWN VERSION VERSION_SIZE VIEW VIEWPORT WIRE_LIMIT WRITE WRITE_LIMIT WRONG_CLOSURE".split())


WORKER_REASON = r"(?:(?:INITIAL_INVENTORY:ZERO:LIST|INVENTORY:(?:ONE|TWO|SOLE|POST):LIST|WORKER:(?:PRE|ZERO|ONE|TWO|RET|SOLE|POST):(?:NEW|CHG|ATT|LIST)):(?:(?:DED|SHR|SVC):[NYXM]{2}:(?:EQ|NE|NA):(?:NA|EMPTY|BAD|EXT:UNKNOWN|WEB|UI|DATA|BLOB|FILE|ABOUT|OTHER)|SVC:[NYXM]{2}:(?:EQ|NE|NA):EXT:(?:HANGOUT|SPEECH|GLIC|TASKS)))"
WORKER_LINE = re.compile(("HOLD BLANK (?:" + "|".join(sorted(DETAILS)) + ") " +
                          WORKER_REASON + r" (?:UNCONFIRMED|UNRESOLVED)\n").encode())


def blank_line(detail, reason, cleanup):
    if detail not in DETAILS:
        detail = "UNKNOWN"
    if reason not in REASONS and not re.fullmatch(WORKER_REASON, reason):
        reason = "UNKNOWN"
    return f"HOLD BLANK {detail} {reason} {cleanup}\n".encode()


BLANK_FAILURES = {blank_line(d, f, c) for d in DETAILS for f in REASONS
                  for c in ("UNCONFIRMED","UNRESOLVED")}
FAILURES = {v for v in FAILURES if not v.startswith(b"HOLD BLANK ")} | BLANK_FAILURES
assert max(map(len, FAILURES)) <= len(PASS)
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
    require(event["sender"]["login"]==OWNER and event["repository"]["full_name"]==REPO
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
    for i,phase in enumerate(STAGES):
        if (r.reached==MILESTONES[:i] and r.primary.startswith(phase+"_")
                and r.cleanup in ("UNCONFIRMED","UNRESOLVED") and r.passed is False):
            if phase=="BLANK":
                return 1,blank_line(getattr(r,"detail","UNKNOWN"),r.primary[6:],r.cleanup)
            return 1,("HOLD "+phase+" "+r.cleanup+"\n").encode()
    return 1,REFUSE


def decode(code, out, err):
    if type(code) is int and err==b"":
        if code==0 and out==PASS:
            return 0,PASS
        if code==1 and (out in FAILURES or (len(out)<=len(PASS) and WORKER_LINE.fullmatch(out))):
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
    import blank_check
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
    return decode(code,raw,err)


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
