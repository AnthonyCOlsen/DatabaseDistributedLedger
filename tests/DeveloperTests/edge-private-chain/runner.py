"""One manual owner-dispatched binding diagnostic. No Edge creation."""
import errno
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
FLOW = ".github/workflows/edge-private-chain.yml"
SUITE = "tests/DeveloperTests/edge-private-chain"
OWNER = "AnthonyCOlsen"
BASE = "a2ffb8907056964c310729bdee2d1ff0e363ff7e"
BASE_TREE = "c56fe86cb47c50c1ea5a1abd5bfcddf2fcbe505a"

PINS = {
    "edge_proof.py": "6c096be360a1b07cd1014e21a2c518fc337ee4888e837629695976958cabe725",
    "win_owner.py": "b896874833749d2ad5558ac215e9e8ec6d1efe24fd794985f400e9e19ecf59fb",
    "edge_trust.py": "5c2e3e446acb3ec9f3dd7c972958c012ba7cc3b49cbd5ddf2808211706d53207",
}
PASS = b"BIND VERIFIED NO_BROWSER\nCLEAN BOTH_TRUST_CLOSED OWNED_HANDLES_CLOSED EMPTY_DIRECTORIES_RETIRED\n"
STAGES = "ADMISSION TICKET PINS EXE_LOCK DLL_LOCK POLICY EDGE_SCAN EXISTING PROFILE JOB PIPE PIPE_TYPE INHERIT PLAN DEADLINE UNKNOWN".split()
RELEASABLE = frozenset("ADMISSION EXE_LOCK DLL_LOCK EXISTING PROFILE JOB PIPE PIPE_TYPE INHERIT PLAN DEADLINE".split())
FAILURES = {("HOLD BIND "+stage+" UNCONFIRMED\n").encode() for stage in STAGES}
FAILURES.update(("HOLD BIND "+stage+" RELEASED\n").encode() for stage in RELEASABLE)
FAILURES.add(b"HOLD BIND RELEASE UNCONFIRMED\n")
PUBLISHERS = ('EXE_PUBLISHER','DLL_PUBLISHER')
PRE = 'ABI API SETUP'.split()
VERIFIED_CALL = 'VERIFY_CALL VERIFY_RESULT STATE PROVIDER SIGNER CHAIN_COUNT SIGNER_ERROR CHAIN_CONTEXT ROOT_API LEAF LEAF_CONTEXT CN ORG'.split()
VERIFIED_CALL.extend(('ROOT_UNTRUSTED','ROOT_OTHER'))
VERIFIED_CALL.extend('CHAIN_STATUS '+v for v in 'REV_OFFLINE REV_UNKNOWN REV_BOTH REVOKED SIGNATURE TIME ROOT PARTIAL OTHER_MIXED'.split())
PAIRS = {(key,'NOT_STARTED') for key in PRE}
PAIRS.update((key,state) for key in VERIFIED_CALL for state in ('CLOSED','UNCONFIRMED'))
PAIRS.add(('CLOSE','UNCONFIRMED'))


def publisher_failure(stage, history, released):
    # The trust status describes this binary only. A second check requires a
    # successful first validation AND closure. OWNED refers to binding resources.
    if stage not in PUBLISHERS or type(history) is not list or len(history)!=PUBLISHERS.index(stage)+1:
        return 1,REFUSE
    if history[:-1] != [('','CLOSED')]*PUBLISHERS.index(stage):
        return 1,REFUSE
    pair=history[-1]
    if type(pair) is not tuple or len(pair)!=2 or any(type(v) is not str for v in pair) or pair not in PAIRS:
        return 1,REFUSE
    status='RELEASED' if released is True else 'UNCONFIRMED'
    return 1,('HOLD BIND '+stage+' '+pair[0]+' TRUST_'+pair[1]+' OWNED_'+status+'\n').encode()


BOOT = b"HOLD CONTROLLER UNKNOWN\n"
WATCH = b"HOLD WATCHDOG UNKNOWN\n"
REFUSE = b"HOLD RECEIPT UNKNOWN\n"


for index,stage in enumerate(PUBLISHERS):
    for pair in PAIRS:
        for released in (False,True):
            FAILURES.add(publisher_failure(stage,[('','CLOSED')]*index+[pair],released)[1])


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
    try:
        win_owner.pins(env)
    except Exception:
        raise PinFailure from None


class PinFailure(Exception):
    pass


def failure(stage, released=False):
    if type(stage) is not str or stage not in STAGES:
        stage = "UNKNOWN"
    status = "RELEASED" if released is True and stage in RELEASABLE else "UNCONFIRMED"
    return 1,("HOLD BIND "+stage+" "+status+"\n").encode()


def observe(owner):
    start = owner.clock()
    first = 'UNKNOWN'
    bound = False
    try:
        plan = owner.bind()
        require(plan is owner.plan and owner.started and owner.job in owner.live
                and owner.trust == [("","CLOSED")]*2 and len(owner.created)==2 and len(owner.live)==9)
        owner.stage = "DEADLINE"
        require(owner.clock() < start+60)
        bound = True
    except BaseException:
        first = owner.stage
    try:
        released = owner.release(start+75) is True
    except BaseException:
        released = False
    if not bound:
        if first in PUBLISHERS:
            return publisher_failure(first,owner.trust,released)
        return failure(first, released)
    if not released:
        return 1,b"HOLD BIND RELEASE UNCONFIRMED\n"
    return 0,PASS


def decode(code, out, err):
    if type(code) is int and err==b"":
        if code==0 and out==PASS:
            return 0,PASS
        if code==1 and out in FAILURES:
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
    import win_owner
    try:
        data=sys.stdin.buffer.read(161)
        accept(data,os.environ,os.getpid(),time.monotonic_ns())
    except Exception:
        return failure("TICKET")
    with _lock:
        require(not _spent and _handoff is None)
        _spent=True
        _handoff=data
    result=[]
    thread=threading.Thread(target=lambda: result.append(observe(win_owner.Owner())),daemon=True)
    thread.start()
    thread.join(80)
    if thread.is_alive() or not result:
        os._exit(2)
    if result[0][0]==0:
        with _lock:
            require(_spent and _handoff is None)
    return result[0]


def exchange(spawn, env, clock, stop, state, started):
    # Only this worker blocks on Popen. Nothing is sent until the handle exists.
    p=spawn()
    state.append(p)
    expiry=started+8_000_000_000
    exited = p.poll() is not None
    expired = not exited and clock() >= expiry
    sent = False
    # Windows may report early reader closure as EINVAL on write or flush.
    # Only the bounded no-ticket failure decoder below may credit a receipt.
    if not exited and not expired and not stop.is_set() and p.pid > 0:
        auth=token(env,p.pid,expiry)
        try:
            sent = p.stdin.write(auth)==len(auth)
        except BrokenPipeError:
            sent = False
        except OSError as exc:
            if sys.platform != "win32" or exc.errno != errno.EINVAL:
                raise
            sent = False
    try:
        p.stdin.close()
    except BrokenPipeError:
        sent = False
    except OSError as exc:
        if sys.platform != "win32" or exc.errno != errno.EINVAL:
            raise
        sent = False
    # Never print subprocess output. Cap both streams and require EOF.
    raw=p.stdout.read(len(PASS)+1)
    err=p.stderr.read(1)
    p.stdout.close()
    p.stderr.close()
    code=p.wait()
    result=decode(code,raw,err)
    require(clock()<started+90_000_000_000)
    if not sent:
        # Only pins can fail before the worker tries to read its ticket.
        if result == failure("PINS"):
            return result
        if expired and result == failure("TICKET"):
            return result
        return 1,REFUSE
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
    except PinFailure:
        rc,wire=failure("PINS")
    except BaseException:
        rc,wire=1,BOOT
    sys.stdout.buffer.write(wire)
    sys.stdout.buffer.flush()
    os._exit(rc)
