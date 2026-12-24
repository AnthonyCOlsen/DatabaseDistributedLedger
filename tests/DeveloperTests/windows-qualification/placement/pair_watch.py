"""Private Operator-only mailbox outside the watched tree. No service operations."""
import asyncio
import json
import os
from pathlib import Path
import sys
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
import owner_preflight as checks
from observations import Incomplete, decode, need, _STAGE
from windows_feed import frames, PHYSICAL, EXPANDED, EVENTS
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
            need(not watch.thread or not watch.thread.is_alive(), "observer thread unresolved")
            with watch.feed.archive.getbuffer() as stream:
                need(len(stream) <= PHYSICAL and output.write(stream) == len(stream), "short archive write")
    with (directory / "cuts.json").open("x", encoding="ascii") as output:
        json.dump(dict(root=directory.parent.name, result=result, fences=watch.fences, keys=getattr(watch,"keys",None),
                       probes=watch.probes, state=getattr(watch.feed,"state",None)), output)


def verify_archive(root):
    directory = box(root)
    for path in ("stream.bin","cuts.json"):
        checks.inspect(directory / path)
        need((directory / path).stat().st_size <= (PHYSICAL if path == "stream.bin" else 36*1024**2), "oversized evidence")
    saved = json.loads((directory / "cuts.json").read_bytes())
    need(saved["root"] == root.name and saved["result"] and saved["state"] == "drained", "trace scope")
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
    with (directory / "stream.bin").open("rb") as source:
        result = replay(source, list(map(tuple,saved["fences"])), *keys, samples)
    need(json.loads(json.dumps(result)) == saved["result"], "reduction mismatch")
    return samples


# Only exact fixture predicates can produce a named reason. Never print an
# exception, path, file name, notification, receipt or arbitrary OS value.
_REASONS = {s: s.upper().replace(" ", "_").replace("-", "_").replace("/", "_") for s in (
    "oversized or trailing archive", "corrupt archive", "damaged stream", "expansion cap",
    "raw event budget", "incomplete archive", "short archive write", "capture mismatch",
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
    "repeated watch close", "cross-linked marker", "scope", "aliased directories", "event cap",
    "unmatched replacement", "unjoined parent change", "foreign support", "support drift",
    "wrong stage", "stage origin", "foreign stage member", "aliased stage member",
    "lost stage member", "aliased companion", "lost companion", "unresolved cut",
    "missing independent target", "control changed", "unsettled closure", "unclassified tail",
    "different trace", "paired roots required", "ambiguous root binding", "unknown interval",
    "interval regression", "capture budget", "event budget", "unexpected sibling or root drift",
    "initial image identity", "unexpected image change", "unknown target",
    "support or staging root drift", "stage outside staging root", "stage location",
    "unexpected staging activity", "stage creation", "stage departure", "unknown stage entry",
    "duplicate companion", "unpaired companion", "unobserved live companions",
    "unverified final images",
    "stage removal order", "image addition order", "replay predecessor", "replay physical binding",
    "stage not settled", "misplaced companion", "probe continuity", "marker identity",
    "terminal identities", "reduction mismatch", "trace scope", "ambiguous fence",
)}


def report_cap(feed):
    cap = getattr(feed, "cap", None)
    if type(cap) is not tuple or len(cap) != 6:
        return
    label, count, total, events, physical, incoming = cap
    if type(label) is not str or label not in ("COUNT", "BYTES", "EVENTS", "EXPANDED"):
        return
    if not all(type(n) is int and 0 <= n <= top for n, top in
               zip(cap[1:], (EVENTS, EXPANDED, EVENTS, PHYSICAL, 2*65536))):
        return
    print("WATCH_CAP", label, "BUFFERS", count, "FRAMED", total, "EVENTS", events,
          "PHYSICAL", physical, "INCOMING", incoming, flush=True)
    # At most 1 MiB. This diagnostic sample never contributes to a verdict.
    tail = tuple(feed.tail)
    counts = dict(ROOT=0, DATA=0, STATE=0, SERVICE=0, CHECKPOINTS=0, OTHER=0)
    for raw in tail:
        for *_, path in decode(raw):
            if len(path) == 1:
                counts["ROOT"] += 1
            elif path[0] in ("data", "state", "service", "checkpoints"):
                counts[path[0].upper()] += 1
            else:
                counts["OTHER"] += 1
    print("WATCH_TAIL BUFFERS", len(tail), *(v for item in counts.items() for v in item), flush=True)


def report_grade(error):
    grade = getattr(error, "grade", None)
    if type(grade) is not tuple or len(grade) != 2:
        return
    phase, target = grade
    phase = phase.upper() if type(phase) is str and phase in ORDER else "UNKNOWN"
    target = target if type(target) is str and target in ("ABC", "DEF") else "UNKNOWN"
    print("WATCH_GRADE PHASE", phase, "TARGET", target, flush=True)
    detail = getattr(error, "transition", None)
    if type(detail) is not tuple or len(detail) != 6:
        return
    action, count, expected, match, moved, replaced = detail
    if (type(action) is not int or type(count) is not int or not 0 <= count <= 3 or
            not all(type(v) is bool for v in (expected, match, moved, replaced))):
        return
    event = {1: "ADDED", 2: "REMOVED", 4: "RENAME_OLD", 5: "RENAME_NEW"}.get(action, "UNKNOWN")
    print("WATCH_TRANSITION ACTION", event, "COMPANIONS", count,
          "EXPECTED_ID", ("MATCH" if match else "MISMATCH") if expected else "ABSENT",
          "DEPARTURE", "PRESENT" if moved else "ABSENT",
          "PRIOR_REPLACEMENT", "PRESENT" if replaced else "ABSENT", flush=True)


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
        if type(error) is Incomplete:
            report_grade(error)
        if reason == "OBSERVER_CAP":
            report_cap(watch.feed)
    except BaseException:
        pass  # Never replace the original failure or prevent cleanup.


def report_sequence(watch):
    """Failure-only, after preservation. No successful grade or ACK from this pass."""
    try:
        if watch.feed.state != "drained" or tuple(k for k, _, _ in watch.fences) != ORDER:
            return
        work, volume, parent, roots = watch.keys
        old, new = (watch.samples[k]["ABC"] for k in ("ordinary", "replay"))
        stage = None
        cut = count = shown = 0
        limit = min(watch.cleanup, time.monotonic() + 3)
        source = watch.feed.archive
        source.seek(0)
        for buf in frames(source):
            for action, fid, base, directory, path in decode(buf):
                count += 1
                if count > EVENTS or time.monotonic() >= limit:
                    print("WATCH_SEQUENCE INCOMPLETE", flush=True)
                    return
                if len(path) == 1:
                    if (cut >= len(ORDER) or action != 1 or directory or base != work or
                            watch.fences[cut][1:] != (path[0], fid)):
                        print("WATCH_SEQUENCE UNBOUND", flush=True)
                        return
                    cut += 1
                    continue
                if cut != ORDER.index("replay") or path[0] != "data":
                    continue
                if path[1:] == ("ABC.DLDB",):
                    role, anchor = "IMAGE", parent
                elif path[1:3] == ("ABC", ".uddl-wal-stages") and len(path) == 4:
                    role, anchor = "STAGE_MEMBER", roots["ABC"][1]
                    if _STAGE.fullmatch(path[3]):
                        role = "STAGE"
                        if stage is None and action == 1:
                            stage = fid
                elif path[1] == "ABC" and path[-1].startswith("ABC.DLDB-"):
                    role, anchor = "LIVE_SIDE", roots["ABC"][0]
                else:
                    continue
                if shown == 24:
                    print("WATCH_SEQUENCE TRUNCATED", flush=True)
                    return
                shown += 1
                event = {1: "ADDED", 2: "REMOVED", 4: "RENAME_OLD", 5: "RENAME_NEW"}[action]
                print("WATCH_SEQUENCE REPLAY ABC", count, role, event,
                      "PARENT", int(base == anchor and not directory), "OLD", int(fid == old[1]),
                      "STAGE", int(fid == stage), "NEW", int(fid == new[1]),
                      "VOLUME", int(old[0] == volume == new[0]), flush=True)
        print("WATCH_SEQUENCE END" if cut == len(ORDER) else "WATCH_SEQUENCE INCOMPLETE", flush=True)
    except BaseException:
        try:
            print("WATCH_SEQUENCE UNAVAILABLE", flush=True)
        except BaseException:
            pass


def observe(root):
    need(sys.platform == "win32" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
         os.environ.get("PAIR_WATCH") == root.name and sys.version_info[:2] == (3,12), "watch release")
    directory = box(root)
    need(not any(directory.iterdir()), "stale trace")
    deadline = time.monotonic() + 1470
    watch = Watch(root, deadline, deadline + 15)
    complete = aborted = grade_failed = False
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
            grade_failed = complete and type(error) is Incomplete
            report(watch, phase, "ABORT_DRAIN" if aborted else "FINISH", error)
            raise
        finally:
            try:
                preserve(directory, watch, result)
                if grade_failed:
                    report_sequence(watch)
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
