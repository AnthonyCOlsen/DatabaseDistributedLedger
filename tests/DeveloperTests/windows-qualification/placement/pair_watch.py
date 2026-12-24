"""Private Operator-only mailbox outside the watched tree. No service operations."""
import asyncio
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
import owner_preflight as checks
from observations import Incomplete, need
from ntfs_pair import Watch, ORDER, replay, FS, sample


def box(root):
    need(root.parent == Path(os.environ["RUNNER_TEMP"]) and
         root.name == "UDDL-" + UUID(root.name[5:]).hex, "watch scope")
    checks.inspect(root / "trace", True)
    return root / "trace"


def empty(path):
    checks.inspect(path)
    need(path.stat().st_size == 0, "mailbox format")


class WatchAckTimeout(TimeoutError):
    pass


async def mark(root, phase):
    need(phase in ORDER[1:-1], "wrong live phase")
    directory = box(root)
    empty(directory / (ORDER[ORDER.index(phase)-1] + ".ack"))
    response = directory / (phase + ".ack")
    need(not os.path.lexists(response), "stale reply")
    with (directory / (phase + ".req")).open("xb"):
        pass
    ack = asyncio.timeout(30)
    try:
        async with ack:
            while not os.path.lexists(response):
                await asyncio.sleep(.025)
    except TimeoutError as error:
        if ack.expired():
            raise WatchAckTimeout() from error
        raise
    empty(response)


def preserve(directory, watch, result):
    with (directory / "stream.bin").open("xb") as output:
        if watch.feed:
            for raw in watch.feed.buffers:
                output.write(len(raw).to_bytes(4, "little"))
                output.write(raw)
    with (directory / "cuts.json").open("x", encoding="ascii") as output:
        json.dump(dict(root=directory.parent.name, result=result, fences=watch.fences, keys=getattr(watch,"keys",None),
                       probes=watch.probes, state=getattr(watch.feed,"state",None)), output)


def verify_archive(root):
    directory = box(root)
    for path in ("stream.bin","cuts.json"):
        checks.inspect(directory / path)
        need((directory / path).stat().st_size <= 36*1024**2, "oversized evidence")
    saved = json.loads((directory / "cuts.json").read_bytes())
    need(saved["root"] == root.name and saved["result"] and saved["state"] == "drained", "trace scope")
    buffers = []
    with (directory / "stream.bin").open("rb") as source:
        while head := source.read(4):
            n = int.from_bytes(head, "little")
            need(len(head)==4 and 0<n<=65536 and len(buffers)<32768, "damaged stream")
            buffers.append(source.read(n))
            need(len(buffers[-1]) == n, "short read")
    raw = SimpleNamespace(buffers=buffers, state=saved["state"], total=sum(map(len,buffers)))
    keys = saved["keys"]
    samples = {}
    previous = 0
    fs = FS()
    for phase, name, fid in saved["fences"]:
        first, second, tick = saved["probes"][phase]
        need(first == second and first[0] == keys and tick > previous, "probe continuity")
        previous = tick
        need(name.startswith(".pair-") and name == ".pair-"+UUID(name[6:]).hex and
             fs.identity(root / "work" / name) == (keys[1], fid), "marker identity")
        empty(root / "work" / name)
        if phase != "armed":
            samples[phase] = first[1]
        else:
            need(not first[1] and not first[2], "prior activity")
    need(json.loads(json.dumps(sample(fs, root / "work", True))) == second, "terminal identities")
    result = replay(raw, list(map(tuple,saved["fences"])), *keys, samples)
    need(json.loads(json.dumps(result)) == saved["result"], "reduction mismatch")
    return samples


# Only exact fixture predicates can produce a named reason. Never print an
# exception, path, file name, notification, receipt or arbitrary OS value.
_REASONS = {s: s.upper().replace(" ", "_").replace("-", "_").replace("/", "_") for s in (
    "watch scope", "stale trace", "mailbox format", "local path", "redirected path",
    "directory required", "ordinary distinct file required", "Windows x64", "watch budget",
    "watch reuse", "watch drift", "manual event", "unbound handles", "observer start",
    "directory event reset", "cannot queue extended observation", "directory wait failed",
    "directory operation failed", "lost notifications", "invalid completion", "observer cap",
    "observer inactive", "observer deadline", "late observation", "overflow or missing notification",
    "short notification", "unbound notification", "unsafe notification", "bad record span",
    "bad next record", "invalid UTF-16", "ambiguous path", "root mutation", "marker count",
    "marker order", "root drift", "unverified marker", "unstable marker", "watch wait expired",
    "late fence", "database siblings", "stage unsettled", "support names", "unexpected file",
    "missing ancestor", "volume drift", "aliased image or root", "unverified local NTFS path",
    "link or file type", "unbound file ID", "observer thread unresolved", "observer I/O unresolved",
    "uncertain read state", "cancel unresolved", "unresolved observer shutdown",
    "late observer shutdown", "handle close", "unconfirmed abort", "abandoned observation",
    "changed fence", "late drain", "raw drain", "fence identities", "missing marker",
    "root or marker drift", "data outside fences", "unexpected work sibling or misplaced image",
    "unpaired physical snapshot", "ordinary commit changed identity",
    "stage not settled", "misplaced companion", "probe continuity", "marker identity",
    "terminal identities", "reduction mismatch", "trace scope", "ambiguous fence",
)}


def report(watch, phase, operation, error):
    try:
        reason = "OTHER"
        if type(error) in (Incomplete, checks.Hold):
            key = error.args[0] if len(error.args) == 1 else None
            reason = _REASONS.get(key, "PREDICATE") if type(key) is str else "PREDICATE"
        elif isinstance(error, OSError):
            code = getattr(error, "winerror", None)
            reason = ("WIN32_" + str(code) if type(code) is int and
                      code in (2, 3, 5, 32, 33, 80, 87, 183, 995, 1022) else "OS_ERROR")
        elif isinstance(error, (TypeError, ValueError, KeyError, IndexError, AttributeError)):
            reason = "FORMAT"
        state = getattr(watch.feed, "state", None)
        feed = state.upper() if type(state) is str and state in (
            "new", "arming", "armed", "waiting", "completed", "draining", "drained") else "UNKNOWN"
        source = "PUMP" if watch.failure is error else "OWNER"
        cut = phase.upper() if type(phase) is str and phase in ORDER else "UNKNOWN"
        if type(operation) is not str or operation not in (
                "BEGIN", "WAIT_REQUEST", "ABORT_REQUEST", "REQUEST", "MARK", "ACK",
                "ABORT_DRAIN", "FINISH", "PRESERVE", "ARCHIVE", "CLOSE_ACK"):
            operation = "UNKNOWN"
        print("WATCH_HOLD", cut, operation, source, reason, feed, flush=True)
    except BaseException:
        pass  # Never replace the original failure or prevent cleanup.


def observe(root):
    need(sys.platform == "win32" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
         os.environ.get("PAIR_WATCH") == root.name and sys.version_info[:2] == (3,12), "watch release")
    directory = box(root)
    need(not any(directory.iterdir()), "stale trace")
    deadline = time.monotonic() + 1470
    watch = Watch(root, deadline, deadline + 15)
    complete = aborted = False
    result = None
    phase, operation = "armed", "BEGIN"
    try:
        watch.begin()
        for index, phase in enumerate(ORDER):
            if index:
                operation = "WAIT_REQUEST"
                while not os.path.lexists(directory / (phase + ".req")):
                    watch.wait(lambda: True)
                    if os.path.lexists(directory / "abort.req"):
                        operation = "ABORT_REQUEST"
                        empty(directory / "abort.req")
                        aborted = True
                        return 3  # Only if finish and preservation both complete below.
                    time.sleep(.025)
                operation = "REQUEST"
                empty(directory / (phase + ".req"))
                operation = "MARK"
                watch.mark(phase)
            if phase != "close":
                operation = "ACK"
                with (directory / (phase + ".ack")).open("xb"):
                    pass
        complete = True
    except BaseException as error:
        report(watch, phase, operation, error)
        raise
    finally:
        try:
            result = watch.finish(complete, abort=aborted)
        except BaseException as error:
            report(watch, phase, "ABORT_DRAIN" if aborted else "FINISH", error)
            raise
        finally:
            try:
                preserve(directory, watch, result)
            except BaseException as error:
                report(watch, phase, "PRESERVE", error)
                raise
    operation = "ARCHIVE"
    try:
        verify_archive(root)
        operation = "CLOSE_ACK"
        with (directory / "close.ack").open("xb"):
            pass
    except BaseException as error:
        report(watch, phase, operation, error)
        raise


if __name__ == "__main__":
    try:
        need(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
             os.environ.get("GITHUB_REF") == "refs/heads/main" and
             os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "paired job scope")
        outcome = observe(Path(sys.argv[1]))
    except BaseException:
        sys.exit(2)  # All uncertain exits, including unconfirmed cancellation.
    sys.exit(outcome)
