"""Offline CDP pre-navigation proof. No native launcher, socket, browser or Dashboard."""
from dataclasses import dataclass
from pathlib import PureWindowsPath as Path
from math import isfinite
import json
import re
from urllib.parse import urlsplit
from queue import Empty, Full, Queue
from threading import Event

PIN = "7f26a37051ac798bbe82b870f1eb7743634ae79902c635f30235c96451b203d4"
VERSION = "159.0.8154.59"
BLANK = "about:blank"
FRAME, CHUNK, BUDGET, COUNT = 8 << 20, 65536, 64 << 20, 4096


class Hold(Exception):
    """Only fixed labels may leave the diagnostic."""


def need(ok, label):
    if not ok:
        raise Hold(label)


def number(x):
    return type(x) in (int, float) and isfinite(x)


def ident(x):
    need(type(x) is str and 0 < len(x) <= 128 and x.isascii()
         and x.isalnum(), "IDENTITY")
    return x


@dataclass(frozen=True)
class Plan:
    image: str
    root: str
    profile: str
    profile_key: tuple
    job: int
    child_read: int
    child_write: int
    parent_read: int
    parent_write: int

    def argv(self):
        image, root = Path(self.image), Path(self.root)
        need(image.is_absolute() and image.name.lower() == "chrome.exe"
             and root.is_absolute() and len(root.parts) >= 2
             and all('"' not in t and '\0' not in t and '..' not in Path(t).parts
                     for t in (self.image, self.root, self.profile))
             and self.profile == str(root / "profile"), "PATH")
        handles = (self.job, self.child_read, self.child_write, self.parent_read, self.parent_write)
        need(all(type(h) is int and 0 < h < 0xffffffff for h in handles)
             and len(set(handles)) == 5, "HANDLES")
        need(len(self.profile_key) == 2 and all(type(i) is int and i > 0
                                                  for i in self.profile_key), "PROFILE_ID")
        return (self.image, "--headless=new", "--no-first-run", "--no-default-browser-check",
                "--disable-background-networking", "--disable-features=BackForwardCache,ApiGlicPrivate",
                "--enable-features=RemoveHangoutsExtension",
                "--user-data-dir=" + self.profile, "--remote-debugging-pipe",
                f"--remote-debugging-io-pipes={self.child_read},{self.child_write}", "--no-startup-window")


@dataclass(frozen=True)
class Observation:
    """Synthetic independent OS observations, never derived from a CDP message."""
    pid: int
    birth: int
    image: str
    digest: str
    version: str
    argv: tuple
    profile_key: tuple
    job: int
    member_pids: frozenset
    inherited: tuple
    parent_ends: tuple
    suspended: bool
    no_breakaway: bool
    exact_pipe_pairs: bool
    child_copies_closed: bool
    profile_owned: bool
    no_debug_listener: bool


def verify(plan, seen, identity=None):
    need(type(seen.pid) is int and seen.pid > 0 and type(seen.birth) is int
         and seen.birth > 0 and seen.image == plan.image and seen.digest == PIN
         and seen.version == VERSION and seen.argv == plan.argv(), "PROCESS")
    need(seen.job == plan.job and seen.pid in seen.member_pids
         and seen.no_breakaway is True and seen.no_debug_listener is True, "CONTAINMENT")
    need(seen.inherited == (plan.child_read, plan.child_write)
         and seen.parent_ends == (plan.parent_read, plan.parent_write)
         and seen.exact_pipe_pairs is True and seen.child_copies_closed is True, "PIPE_OWNER")
    need(seen.profile_owned is True and seen.profile_key == plan.profile_key, "PROFILE")
    key = seen.pid, seen.birth
    if identity is None:
        need(seen.suspended is True and seen.member_pids == {seen.pid}, "BEFORE_RESUME")
    else:
        need(seen.suspended is False and key == identity, "STALE_PROCESS")
    return key


def unique(items):
    out = {}
    for k, v in items:
        need(k not in out, "DUPLICATE_KEY")
        out[k] = v
    return out


def finite(s):
    v = float(s)
    need(isfinite(v), "NONFINITE")
    return v


class Inbox:
    """One reader, one consumer. Bounded FIFO of raw event/reply chunks, never evict."""
    def __init__(self, clock):
        self.clock = clock
        self.stopped = Event()
        self.queue = Queue(maxsize=128)
        self.eof = False
        self.produced = 0

    @property
    def loss(self):
        return self.stopped.is_set()

    def push(self, seq, chunk):
        # Called by the sole producer, including a zero-byte EOF marker.
        if self.eof or self.loss or type(chunk) is not bytes or len(chunk) > CHUNK:
            self.stopped.set()
            return False
        try:
            self.produced += len(chunk)
            self.queue.put_nowait((seq, chunk))
        except Full:
            self.stopped.set()
            return False
        self.eof = not chunk
        return True

    def read(self, until):
        need(not self.loss, "EVENT_LOSS")
        try:
            return self.queue.get(timeout=max(0, until-self.clock()))
        except Empty:
            raise Hold("TIMEOUT") from None


@dataclass(frozen=True)
class Frame:
    origin: int  # Absolute offset of the first byte, including across reads.
    message: dict


@dataclass(frozen=True)
class Command:
    method: str
    target: str | None
    watermark: int
    until: float

    def require(self, frame, method, target=None):
        need(self.method == method and self.target == target
             and frame.origin >= self.watermark, "EARLY_LIFECYCLE")


# Public Chromium 159.0.8154.59 MV3 manifest script URLs. A literal
# match does not prove installation source or grant a worker admission.
PUBLIC_SCRIPTS = {
    "chrome-extension://nkeimhogjdpnpccoofpliimaahmaaome/thunk.js": "HANGOUT",
    "chrome-extension://fignfifoniblkonapihmkfakmlgkbkcf/service_worker.js": "SPEECH",
    "chrome-extension://admccjkmockfdflocgggjfgdacdodkdf/background.js": "GLIC",
    "chrome-extension://glbjnfimcajjenihimblfaponejbkoph/background.js": "TASKS",
}


def worker_category(info):
    scheme = worker_scheme(info)
    if scheme != "EXT":
        return scheme
    # No normalization, URL decoding, prefix matching or origin inference.
    match = "UNKNOWN"
    if info.get("type") == "service_worker":
        match = PUBLIC_SCRIPTS.get(info["url"], "UNKNOWN")
    return "EXT:" + match


def worker_scheme(info):
    # Lexical category only. Neither a validated origin nor a trust decision.
    if "url" not in info:
        return "NA"
    raw = info["url"]
    if type(raw) is not str or len(raw) > 4096 or not raw.isascii() or not raw.isprintable():
        return "BAD"
    if not raw:
        return "EMPTY"
    if " " in raw or "\\" in raw or re.search(r"%(?![0-9a-fA-F]{2})", raw):
        return "BAD"
    try:
        u = urlsplit(raw)
        if not u.scheme or not raw.partition(":")[2]:
            return "BAD"
        if u.scheme in ("http", "https", "chrome-extension", "chrome", "chrome-untrusted"):
            if not u.hostname or u.username is not None or u.netloc.endswith(":"):
                return "BAD"
            if u.port is not None and u.scheme not in ("http", "https"):
                return "BAD"
            if u.scheme == "chrome-extension":
                return "EXT" if re.fullmatch("[a-p]{32}", u.netloc) else "BAD"
            return "WEB" if u.scheme in ("http", "https") else "UI"
        return {"file": "FILE", "data": "DATA", "blob": "BLOB", "about": "ABOUT"}.get(u.scheme, "OTHER")
    except ValueError:
        return "BAD"


WORKERS = (("worker", "DED"), ("shared_worker", "SHR"), ("service_worker", "SVC"))


def target_filter():
    # CDP first match. Preserve browser/tab defaults and exclude browser_ui only.
    # The final catch-all keeps workers, frames and unexpected target types visible.
    return [{"type": "browser", "exclude": True},
            {"type": "tab", "exclude": True},
            {"type": "browser_ui", "exclude": True},
            {}]


class Pipe:
    """One outstanding command. The mock returns ordered read chunks or explicit loss."""
    def __init__(self, io, limit):
        self.io, self.limit = io, limit
        self.buf = bytearray()
        self.last = io.clock()
        self.consumed = 0
        self.sent = self.chunks = self.total = self.frames = 0

    def check(self, deadline):
        now = self.io.clock()
        need(number(now) and 0 <= self.last <= now < deadline <= self.limit, "TIMEOUT")
        self.last = now
        need(self.io.loss is False, "EVENT_LOSS")

    def read(self, until, closing=False):
        self.check(until)
        while 0 not in self.buf:
            if self.buf:
                self.wait_stage = "PARTIAL_TIMEOUT"
            seq, data = self.io.read(until)
            if type(data) is bytes and data:
                self.wait_stage = "FRAME_TIMEOUT" if 0 in data else "PARTIAL_TIMEOUT"
            self.check(until)
            self.chunks += 1
            need(type(seq) is int and seq == self.chunks, "CHUNK_GAP")
            need(type(data) is bytes and len(data) <= CHUNK, "CHUNK")
            if not data:
                need(not self.buf, "PARTIAL_EOF")
                need(closing, "DISCONNECT")
                return None
            self.total += len(data)
            need(self.total <= BUDGET, "WIRE_LIMIT")
            self.buf.extend(data)
            need(len(self.buf) <= FRAME or 0 in self.buf[:FRAME+1], "FRAME_LIMIT")
        n = self.buf.index(0)
        need(0 < n <= FRAME, "FRAME_LENGTH")
        self.frames += 1
        need(self.frames <= COUNT, "EVENT_LIMIT")
        origin = self.consumed
        self.consumed += n+1
        raw = bytes(self.buf[:n])
        del self.buf[:n+1]
        try:
            msg = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                             parse_constant=finite, parse_float=finite)
        except (ValueError, RecursionError):
            raise Hold("JSON") from None
        need(type(msg) is dict, "ENVELOPE")
        self.check(until)
        return Frame(origin, msg)

    def call(self, method, session=None, **params):
        # The first handshake shares the original observation deadline, never a new window.
        startup = self.sent == 0 and method == "Browser.getVersion" and session is None
        until = self.limit if startup else min(self.limit, self.io.clock() + 5)
        self.wait_stage = "START_LIMIT"
        try:
            return self._exchange(method, session, params, until)
        except Hold as exc:
            if startup and str(exc) == "TIMEOUT":
                raise Hold(self.wait_stage) from None
            raise

    def _exchange(self, method, session, params, until):
        self.check(until)
        need(method in {"Browser.getVersion", "Target.setDiscoverTargets",
             "Target.getTargets", "Target.attachToTarget", "Network.enable",
             "Network.setCacheDisabled", "Page.enable", "Performance.enable",
             "Page.getFrameTree", "Runtime.evaluate", "Performance.getMetrics",
             "Target.createTarget", "Target.closeTarget", "Browser.close", "Page.captureScreenshot"}, "COMMAND")
        if method in ("Target.setDiscoverTargets", "Target.getTargets"):
            discover = method == "Target.setDiscoverTargets"
            keys = {"discover", "filter"} if discover else {"filter"}
            entries = params.get("filter")
            need(session is None and set(params) == keys and
                 (not discover or params["discover"] is True) and
                 type(entries) is list and len(entries) == 4 and
                 type(entries[-1]) is dict and not entries[-1], "TARGET_FILTER")
            for item, kind in zip(entries[:3], ("browser", "tab", "browser_ui")):
                need(type(item) is dict and set(item) == {"type", "exclude"} and
                     item["type"] == kind and item["exclude"] is True, "TARGET_FILTER")
        self.sent += 1
        req = dict(id=self.sent, method=method, params=params)
        if session is not None:
            req["sessionId"] = session
        packet = json.dumps(req, allow_nan=False, separators=(",", ":")).encode() + b"\0"
        self.total += len(packet)
        need(len(packet) <= CHUNK and self.total <= BUDGET, "WRITE_LIMIT")
        # Watermark includes unread bytes in the FIFO and partial frames.
        self.wait_stage = "PEEK_TIMEOUT"
        self.command = Command(method, params.get("targetId"), self.io.produced, until)
        self.check(until)
        self.wait_stage = "WRITE_TIMEOUT"
        need(self.io.write(packet, until) == len(packet), "SHORT_WRITE")
        self.check(until)
        self.wait_stage = "FIRST_READ_TIMEOUT"
        while True:
            frame = self.read(until)
            msg = frame.message
            if "id" not in msg:
                self.event(frame)
                self.wait_stage = "REPLY_TIMEOUT"
                continue
            need(frame.origin >= self.command.watermark, "EARLY_REPLY")
            need(type(msg["id"]) is int and msg["id"] == self.sent
                 and msg.get("sessionId") == session, "REPLY_ID")
            need("error" not in msg, "CDP_ERROR")
            need(set(msg) == ({"id", "result"} if session is None else
                               {"id", "result", "sessionId"})
                 and type(msg["result"]) is dict, "REPLY")
            self.wait_stage = "REPLY_TIMEOUT"
            self.check(until)
            return msg["result"]


class BlankProof(Pipe):
    """Stops at a checked subscription. This proof cannot navigate the Dashboard."""
    def __init__(self, io, limit):
        super().__init__(io, limit)
        self.tabs = set()
        self.settled = set()
        self.page_context = {}
        self.seen = set()
        self.sessions = {}
        self.attaching = self.retiring = self.creating = None
        self.destroyed = set()
        self.detached = set()
        self.inspectors_gone = set()
        self.disconnected = set()
        self.closing = False

        self.window = "PRE"
        self.proven_pages = set()
        self.proven_frames = set()

    def worker_fault(self, info, source, reason):
        # Never grant ownership. Compare only against corroborated page IDs,
        # including retired pages. Frames count only after a frame-tree check.
        def valid(x):
            return type(x) is str and 0 < len(x) <= 128 and x.isascii() and x.isalnum()

        def relation(key, known):
            if key not in info:
                return "N"
            x = info[key]
            if not valid(x):
                return "M"
            return "Y" if x in known else "X"

        kind = next(code for raw, code in WORKERS if raw == info.get("type"))
        parent = relation("parentId", self.proven_pages)
        frame = relation("parentFrameId", self.proven_frames)
        contexts = {self.page_context.get(t) for t in self.proven_pages}
        context = info.get("browserContextId")
        match = "NA"
        if valid(context) and contexts and None not in contexts:
            match = "EQ" if context in contexts else "NE"
        raise Hold(":".join((reason, self.window, source, kind, parent + frame, match,
                             worker_category(info))))

    def inventory_fault(self, infos, reason):
        # Preserve the earlier shape/count fault, even with an extra worker.
        for info in infos[:16]:
            if type(info) is dict and any(info.get("type") == raw for raw, _ in WORKERS):
                self.worker_fault(info, "LIST", reason)
        raise Hold(reason)

    def target(self, info, source, pending=False):
        need(type(info) is dict, "TARGET_SHAPE")
        tid = ident(info.get("targetId"))
        kind = info.get("type")
        if kind != "page":
            if kind == "browser_ui":
                raise Hold("BROWSER_UI")
            if kind in ("worker", "shared_worker", "service_worker"):
                self.worker_fault(info, source, "WORKER")
            raise Hold("TARGET_TYPE")
        need("parentId" not in info, "PAGE_PARENT")
        need("parentFrameId" not in info, "PAGE_PARENT_FRAME")
        context = ident(info["browserContextId"]) if "browserContextId" in info else None
        need(self.page_context.setdefault(tid, context) == context, "PAGE_CONTEXT")
        need("openerId" not in info and info.get("canAccessOpener", False) is False, "OPENER_ID")
        need("openerFrameId" not in info, "OPENER_FRAME")
        need("subtype" not in info, "SUBTYPE")
        url = info.get("url")
        need(url == BLANK or (pending and tid not in self.settled and url == ""), "TARGET_URL")
        if url == BLANK:
            self.settled.add(tid)
        return tid

    def closing_event(self, frame, tid):
        if self.closing:
            self.command.require(frame, "Browser.close")
        else:
            need(self.retiring == tid, "WRONG_CLOSURE")
            self.command.require(frame, "Target.closeTarget", tid)

    def event(self, frame):
        msg = frame.message
        method, p = msg["method"], msg["params"]
        sid = msg.get("sessionId")
        need(type(p) is dict and set(msg) == ({"method", "params"} if sid is None
             else {"method", "params", "sessionId"}), "EVENT_SHAPE")
        if sid is not None:
            need(sid in self.sessions and sid not in self.detached, "FOREIGN_SESSION")
            tid = self.sessions[sid]
            if method == "Inspector.detached":
                self.closing_event(frame, tid)
                need(sid not in self.inspectors_gone, "INSPECTOR_LOSS")
                self.inspectors_gone.add(sid)
                self.disconnected.add(tid)
                return
            need(tid in self.tabs and tid not in self.disconnected
                 and sid not in self.inspectors_gone, "DEAD_TARGET")
            if method == "Network.policyUpdated":
                need(not p, "POLICY_FIELDS")
            else:
                need(method in {"Page.loadEventFired", "Page.domContentEventFired",
                                "Page.frameStoppedLoading", "Page.frameResized"}, "BLANK_TRAFFIC")
                if "frameId" in p:
                    need(p["frameId"] == self.sessions[sid], "FOREIGN_FRAME")
            return
        if method in ("Target.targetCreated", "Target.targetInfoChanged"):
            source = "NEW" if method == "Target.targetCreated" else "CHG"
            tid = self.target(p["targetInfo"], source, pending=self.creating is not None)
            if method == "Target.targetCreated":
                need(self.creating is not None, "UNSOLICITED_TARGET")
                need(tid not in self.seen and len(self.seen) == self.creating, "EXTRA_TARGET")
                self.command.require(frame, "Target.createTarget")
                need(p["targetInfo"].get("attached") is False, "EXISTING_ATTACHMENT")
                self.tabs.add(tid)
                self.seen.add(tid)
            else:
                need(tid in self.tabs, "TARGET_CHANGE")
                attached = p["targetInfo"].get("attached")
                need(type(attached) is bool, "ATTACHED_STATE")
                if tid in self.sessions.values():
                    if not attached:
                        self.closing_event(frame, tid)
                        self.disconnected.add(tid)
                    else:
                        need(tid not in self.disconnected, "REATTACHED")
                elif attached:
                    self.command.require(frame, "Target.attachToTarget", tid)
        elif method == "Target.attachedToTarget":
            tid = self.target(p["targetInfo"], "ATT")
            token = ident(p["sessionId"])
            need(tid == self.attaching and tid in self.tabs and token not in self.sessions
                 and tid not in self.sessions.values() and p["waitingForDebugger"] is False, "ATTACH")
            self.command.require(frame, "Target.attachToTarget", tid)
            need(p["targetInfo"].get("attached") is True, "ATTACHED_STATE")
            self.sessions[token] = tid
        elif method == "Target.detachedFromTarget":
            token = ident(p["sessionId"])
            need(token in self.sessions and token not in self.detached
                 and (self.closing or self.sessions[token] == self.retiring)
                 and p.get("targetId", self.sessions[token]) == self.sessions[token], "DETACH")
            self.closing_event(frame, self.sessions[token])
            self.disconnected.add(self.sessions[token])
            self.detached.add(token)
        elif method == "Target.targetDestroyed":
            tid = ident(p["targetId"])
            need(tid in self.tabs and (self.closing or tid == self.retiring), "LOST_TARGET")
            self.closing_event(frame, tid)
            self.destroyed.add(tid)
            self.tabs.remove(tid)
        else:
            raise Hold("UNEXPECTED_EVENT")

    def wait_for(self, predicate):
        until = self.command.until
        while not predicate():
            self.event(self.read(until))
        self.check(until)

    def create_blank(self, prior):
        need(self.creating is None and self.tabs == self.seen == prior, "CREATE_STATE")
        self.creating = len(prior)
        params = {"url": BLANK, "newWindow": not prior}
        reply = self.call("Target.createTarget", **params)
        tid = ident(reply.get("targetId"))
        need(tid not in prior, "SAME_TARGET")
        self.wait_for(lambda: len(self.seen) > len(prior))
        self.creating = None
        need(self.tabs == self.seen == prior | {tid}, "CREATE_ID")
        self.proven_pages.add(tid)
        return tid

    def inventory(self, expected):
        reply = self.call("Target.getTargets", filter=target_filter())
        need(set(reply) == {"targetInfos"} and type(reply["targetInfos"]) is list, "INVENTORY")
        infos = reply["targetInfos"]
        if not expected and (infos or self.seen or self.tabs):
            self.inventory_fault(infos, "INITIAL_INVENTORY")
        if len(infos) != len(expected):
            self.inventory_fault(infos, "INVENTORY")
        need({self.target(t, "LIST") for t in infos}
             == self.tabs == expected, "INVENTORY")
        live = {tid for sid, tid in self.sessions.items() if sid not in self.detached
                and sid not in self.inspectors_gone and tid not in self.disconnected}
        need(all(t.get("attached") is (t["targetId"] in live) for t in infos),
             "INVENTORY_ATTACHMENT")

    def attach(self, tid):
        self.attaching = tid
        reply = self.call("Target.attachToTarget", targetId=tid, flatten=True)
        sid = ident(reply["sessionId"])
        self.wait_for(lambda: sid in self.sessions)
        need(self.sessions[sid] == tid, "ATTACH_ID")
        self.attaching = None
        self.call("Network.enable", sid, maxTotalBufferSize=8388608, maxResourceBufferSize=1048576)
        self.call("Network.setCacheDisabled", sid, cacheDisabled=True)
        self.call("Page.enable", sid)
        self.call("Performance.enable", sid, timeDomain="timeTicks")
        return sid

    def blank(self, sid):
        tree = self.call("Page.getFrameTree", sid)["frameTree"]
        frame = tree["frame"]
        need(frame["id"] == self.sessions[sid] and frame["url"] == BLANK
             and "parentId" not in frame and not tree.get("childFrames"), "FRAME")
        js = "[location.href,document.readyState,window.opener===null]"
        value = self.call("Runtime.evaluate", sid, expression=js, returnByValue=True)
        need("exceptionDetails" not in value and value["result"]["value"] == [BLANK,"complete",True]
             and value["result"]["value"][2] is True, "DOCUMENT")
        loader = ident(frame["loaderId"])
        self.proven_frames.add(frame["id"])
        return loader

    def ticks(self, sid):
        metrics = self.call("Performance.getMetrics", sid)["metrics"]
        values = [m["value"] for m in metrics if m["name"] == "Timestamp"]
        need(len(values) == 1 and number(values[0]) and values[0] > 0, "CLOCK")
        return values[0]

    def prepare(self):
        need(self.call("Browser.getVersion")["product"] in
             ("Chrome/"+VERSION, "HeadlessChrome/"+VERSION), "VERSION")
        # Scope is the reported non-UI inventory and the two owned page sessions.
        # No delivered target event is ignored, including any leaked browser_ui.
        reply = self.call("Target.setDiscoverTargets", discover=True, filter=target_filter())
        need(reply == {}, "DISCOVERY_ACK")
        self.window = "ZERO"
        self.inventory(set())
        self.window = "ONE"
        first = self.create_blank(set())
        self.inventory({first})
        a = self.attach(first)
        old = self.blank(a)
        start = self.ticks(a)
        need(old == self.blank(a), "START_DRIFT")
        self.window = "TWO"
        second = self.create_blank({first})
        self.inventory({first, second})
        b = self.attach(second)
        fresh = self.blank(b)
        need(fresh != old, "LOADER_REUSE")
        self.window = "RET"
        self.retiring = first
        need(self.call("Target.closeTarget", targetId=first)["success"] is True, "RETIRE")
        self.wait_for(lambda: first in self.destroyed and a in self.detached)
        self.retiring = None
        self.window = "SOLE"
        self.inventory({second})
        self.window = "POST"
        after = self.ticks(b)
        need(self.blank(b) == fresh, "BLANK_DRIFT")
        fence = self.ticks(b)
        need(start < after < fence and not self.buf and not self.io.eof
             and self.io.produced == self.consumed, "FENCE")
        return second, b, fresh, fence

    def finish(self):
        self.closing = True
        self.call("Browser.close")
        while (frame := self.read(self.limit, closing=True)) is not None:
            self.event(frame)

@dataclass(frozen=True)
class Receipt:
    first_fault: str
    cleanup_fault: str
    observed_blank: bool
    close_ack_and_eof: bool

    @property
    def passed(self):
        return (self.observed_blank and self.close_ack_and_eof and
                not self.first_fault and not self.cleanup_fault)


def offline(plan, model):
    """Inputs are mock assertions. No capability to create a process or remove a file."""
    first = cleanup = ""
    observed = closed = False
    identity = None
    start = model.clock()
    limit = start + 60
    end = limit + 15
    try:
        args = plan.argv()
        need(model.fresh_empty_profile(plan) is True, "PROFILE_CREATE")
        need(model.atomic_job_and_handle_list(plan, args) is True, "JOB_CREATE")
        identity = verify(plan, model.inspect())
        need(start <= model.clock() < limit, "TIMEOUT")
        need(model.resume_once() is True, "RESUME")
        verify(plan, model.inspect(), identity)
        pipe = BlankProof(model, limit)
        target, session, loader, stamp = pipe.prepare()
        verify(plan, model.inspect(), identity)
        pipe.check(limit)
        need(not model.eof and model.produced == pipe.consumed, "FENCE")
        need(model.boundary(identity, target, session, loader, stamp) is True, "BOUNDARY")
        observed = True
        pipe.check(limit)
        pipe.finish()
        closed = True
    except Exception as exc:
        first = str(exc) if isinstance(exc, Hold) else "MODEL_OR_PROTOCOL"
    try:
        # No second close on an ambiguous write, no guessed reclamation.
        report = model.settle(end)
        need(identity is not None and report["identity"] == identity, "CLEANUP_ID")
        need(report["job"] == plan.job and report["empty"] is True
             and report["forced"] is False and type(report["exit"]) is int
             and report["exit"] == 0, "EXIT_OR_DESCENDANTS")
        need(report["joined"] is True and report["pipes_closed"] is True
             and model.loss is False and start <= model.clock() < end, "PIPE_SETTLEMENT")
        need(closed and observed and not first, "PRESERVE_EVIDENCE")
        need(report["profile_key"] == plan.profile_key and report["owned"] is True,
             "PROFILE_DRIFT")
        need(model.retire_profile(plan.profile_key, end) is True
             and start <= model.clock() < end, "PROFILE_CLEANUP")
    except Exception as exc:
        cleanup = str(exc) if isinstance(exc, Hold) else "SETTLEMENT_UNKNOWN"
    return Receipt(first, cleanup, observed, closed)
