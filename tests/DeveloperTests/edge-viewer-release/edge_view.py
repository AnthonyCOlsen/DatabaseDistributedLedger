"""Test-only continuation at the owned, verified blank fence before Browser.close."""
from bisect import bisect_left
from json import dumps
import dashboard_observe as observe
from http.client import HTTPResponse
import socket
from threading import Timer
from contracts import need, URL
from edge_proof import Command, Frame, CHUNK, BUDGET, target_filter
import trial_port as port

BLANK = "about:blank"


class EdgeView:
    """Share the original decoder, read clock, buffers, command counter and close state."""
    def __init__(self, fixture, edge, pipe, tid, sid, loader, tick, native):
        need(port.QUALIFIED is not None and edge.channel is pipe.io and
             not pipe.closing and pipe.window == "POST" and not pipe.buf and
             not pipe.io.eof and not pipe.io.loss and pipe.io.produced == pipe.consumed and
             pipe.total > pipe.consumed == pipe.io.taken > 0, "BLANK_FENCE")
        other, token, self.other_loader = pipe.keeper
        self.other, self.token, self.retired = other, token, False
        need(tid != other and sid != token and pipe.tabs == pipe.seen == {tid,other}
             and pipe.sessions == {sid:tid,token:other}
             and not pipe.destroyed and not pipe.detached and not pipe.disconnected
             and not pipe.inspectors_gone, "SOLE")
        self.host, self.edge, self.pipe, self.io = fixture, edge, pipe, pipe.io
        self.target, self.sid, self.loader, self.tick = tid, sid, loader, tick
        self.native = native
        self.clock = self.io.stamps
        self.retirement_started = False
        self.location = BLANK
        self.visit = 0
        self.sampled = False
        self.owner = (*edge.identity, *edge.key)
        self.last, self.offset = pipe.sent, pipe.consumed
        self.used = False
        self.close_cut = None

    def custody(self, until, closing):
        # Native remains the sole owner. During close check retained handles, even after exit.
        e, p = self.edge, self.pipe
        need(self.clock() < until and e.channel is p.io is self.io and
             self.owner == (*e.identity, *e.key) and closing is p.closing and
             not self.io.loss and not e.force and not e.release_attempted, "OWNER")
        h = self.host.guard(True)
        self.native.verify_current(self, until, closing)
        need(self.clock() < until and self.native.handles.channel is self and
             self.native.handles.dispatcher is p and self.native.handles.fixture is self.host,
             "LEASE")
        return port.Custody(self.native.lifetime, self.native.handles,
                            (h, ("127.0.0.1", 8787, h[0]), self.owner), self.io.loss)

    def send(self, method, session, params, until, *, exact_ingress):
        p = self.pipe
        need(not p.closing and session == (None if method in ("Browser.close","Target.getTargets","Target.closeTarget")
             else self.token if self.retired else self.sid) and self.clock() < until <= self.io.until, "BOUND")
        if method == "Page.navigate":
            need(self.visit == 0 and params == {"url":URL}, "NAV")
            self.visit += 1
        elif method == "Target.closeTarget":
            need(self.visit==1 and not self.retired and self.location==URL and
                 params=={"targetId":self.target} and p.tabs=={self.target,self.other}, "TAB")
        elif method == "Target.getTargets":
            need(self.visit == 1 and self.retired and params == self.inventory_params(), "FILTER")
        elif method == "Browser.close":
            need(self.visit == 1 and self.retired and self.location == BLANK and not params and
                 exact_ingress == p.consumed, "CLOSE")
            p.closing = True
        else:
            need(self.visit and method in {"Page.getFrameTree", "Performance.getMetrics",
                 "Runtime.evaluate",
                 "Network.getResponseBody", "Network.streamResourceContent"}, "COMMAND")
        p.sent += 1
        message = dict(id=p.sent, method=method, params=params)
        if session is not None:
            message["sessionId"] = session
        packet = dumps(message, allow_nan=False, separators=(",",":")).encode()+b"\0"
        p.total += len(packet)
        need(len(packet) <= CHUNK and p.total <= BUDGET, "BUDGET")
        if method in ('Page.navigate','Target.closeTarget','Browser.close'):
            self.edge.rendered()
        mark = self.io.produced
        need(exact_ingress is None or mark == exact_ingress, "INGRESS")
        end = min(p.limit, until / 1e9)
        p.command = Command(method, None, mark, end)
        at = self.clock()
        need(at < until and self.io.write(packet, end) == len(packet)
             and self.clock() < until, "WRITE")
        cut = port.Cut(self.native.lifetime, p.sent, mark, at)
        if p.closing:
            self.close_cut = cut
        return cut

    def receive(self, until, *, wait):
        p, io = self.pipe, self.io
        if not wait and not p.buf and io.produced == p.consumed:
            return None
        f = p.read(min(p.limit, until/1e9), closing=p.closing)
        # Channel.times records absolute exclusive ends, including an equal end for EOF.
        spans = io.times
        if f is None:
            seq, end, times = spans[-1]
            need(io.eof and io.idle() and end == p.consumed and seq == p.chunks, "EOF")
            eof = port.End(self.native.lifetime, end, times.acquisition)
            self.native.end_of_stream(eof)
            return eof
        def acquired(byte):
            i = bisect_left(spans, byte+1, key=lambda row:row[1])
            seq, end, times = spans[i]
            need(seq == i+1 and byte < end and times.pre_read <= times.acquisition
                 <= times.post_read < until, "BYTE")
            return times.acquisition
        result = port.Received(self.native.lifetime, f.origin, p.consumed,
                             acquired(f.origin), acquired(p.consumed-1), f.message)
        if p.closing and "id" in f.message:
            self.native.close_ack(self.close_cut, result)
        return result

    def verify_lifecycle(self, frame, phase, cut, until, *, during_capture):
        p, msg = self.pipe, frame.message
        method, data = msg["method"], msg["params"]
        need(frame.first >= cut.watermark and cut.sent_ns <= frame.first_ns
             and self.clock() < until, "LIFECYCLE")
        if p.closing:
            need(phase == "CLOSE", "CLOSE_PHASE")
            p.event(Frame(frame.first, msg))
        elif method == "Target.targetInfoChanged":
            info = data["targetInfo"]
            url = info["url"]
            if info.get("targetId")==self.other:
                need(set(data)=={"targetInfo"} and info.get("attached") is True,"KEEPER")
                p.event(Frame(frame.first,msg))
                return
            need(set(msg) == {"method","params"} and set(data) == {"targetInfo"}
                 and info["targetId"] == self.target and info["type"] == "page"
                 and info["attached"] is True and info.get("browserContextId") ==
                 p.page_context[self.target] and info.get("canAccessOpener",False) is False
                 and not {"parentId","parentFrameId","openerId","openerFrameId","subtype"}.intersection(info)
                 and self.target in p.tabs and self.target not in p.disconnected and url in (self.location, URL),
                 "PAGE_SCOPE")
            self.location = url
        else:
            need(set(msg) == {"method","params","sessionId"} and msg["sessionId"] == self.sid
                 and method in {"Page.frameStartedNavigating","Page.frameStartedLoading",
                    "Page.frameStoppedLoading","Page.domContentEventFired","Page.frameResized"}
                 and data.get("frameId",self.target) == self.target, "AUX")
            if method in {"Page.frameStartedNavigating","Page.frameStartedLoading","Page.frameStoppedLoading"}:
                need(data["frameId"] == self.target, "FRAME")
            if method == "Page.frameStartedNavigating":
                need(not during_capture and data["url"] == URL, "FRAME_URL")

    def inventory_params(self):
        return {"filter":target_filter()}

    def verify_sole(self, reply, blank, url, until):
        info, = reply["targetInfos"]
        need(self.clock() < until and self.visit == 1 and self.retired and url == BLANK and
             self.pipe.target(info,"LIST") == self.other and self.pipe.tabs == {self.other}
             and self.token not in self.pipe.detached and self.pipe.destroyed=={blank.target}
             and self.pipe.detached=={blank.sid} and self.other not in self.pipe.disconnected
             and info["attached"] is True, "KEEPER")
        self.location = url

    def snapshot(self, until):
        need(not self.sampled and self.visit == 1, "SNAPSHOT_ONCE")
        self.sampled = True
        owner = self.host.guard(True)
        begin, low = self.clock(), self.io.produced
        need(begin < until, "SNAPSHOT_LIMIT")
        deadline = min(until, begin+5_000_000_000)
        headers, body = snapshot_once(self.clock, deadline)
        high, end = self.io.produced, self.clock()
        need(end < deadline and self.host.guard(True) == owner and self.clock()<deadline, "SNAPSHOT_OWNER")
        return port.Snapshot(self.native.lifetime, self.pipe, begin, end, low, high, headers, body)

    def retire_edge(self, deadline_ns):
        # Called by the same native supervisor only after its independent ACK and EOF checks.
        need(not self.retirement_started, "REPEAT")
        self.retirement_started = True
        e, p, io = self.edge, self.pipe, self.io
        need(deadline_ns == self.native.edge_end and self.clock() < deadline_ns
             and e.channel is p.io is io and p.closing and p.command.method == "Browser.close"
             and not p.buf and io.eof and io.idle() and not io.loss
             and (*e.process_key(), *e.key) == self.owner, "RETIREMENT")
        end = deadline_ns / 1e9
        step = "SETTLE"
        try:
            e.settle(end)
            step = "RETIRE"
            e.retire(end)
        except Exception as error:
            self.native.watch.remember(step, error)
            raise
        need(e.job_close_attempted and e.job_closed and not e.failed_closes and
             not e.force and not e.release_attempted and not e.live and
             self.clock() < deadline_ns, "UNCLEAN")

    def observe(self, dom):
        # Native consumes one capability and owns final release, including all error paths.
        need(not self.used, "REUSE")
        self.used = True
        n, h = self.native, self.native.handles
        need(h.dispatcher is self.pipe and h.channel is self and h.fixture is self.host and
             self.pipe.sent == self.last and self.io.produced == self.offset == self.pipe.consumed
             and not self.pipe.buf and not self.io.loss and not self.io.eof, "HANDOFF")
        blank = port.Blank(n.lifetime, self.owner, h, self.target, self.sid, self.loader,
                           self.tick, self.offset, self.last,
                           n.operation_end, n.cleanup_end, self.host.facts)
        need(self.clock() < n.operation_end <= self.io.until and
             n.operation_end < n.cleanup_end, "WATCH")
        supervisor = n.bind_once(blank)
        result = observe.after_blank(supervisor, self, dom)
        self.native.fault = result.fault
        self.native.outcome = (result.first_failure, result.cleanup_missing)
        need(not result.first_failure and not result.cleanup_missing and
             result.private_views == () and self.retired and self.controls_clean is True, "GUEST_INCOMPLETE")
        return result.private_views


def snapshot_once(clock, deadline):
    """Private numeric socket. An absolute alarm also interrupts a trickling read."""
    def left():
        remaining = deadline-clock()
        need(remaining > 0, "SNAPSHOT_TIMEOUT")
        return remaining / 1e9
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        def expire():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        alarm = Timer(left(), expire)
        alarm.daemon = True
        alarm.start()
        try:
            sock.settimeout(left())
            sock.connect(("127.0.0.1",8787))
            sock.settimeout(left())
            sock.sendall(b"GET /snapshot HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nConnection: close\r\n\r\n")
            sock.settimeout(left())
            with HTTPResponse(sock, method="GET") as response:
                response.begin()
                need(response.status == 200, "SNAPSHOT_HTTP")
                sock.settimeout(left())
                headers = response.getheaders()
                body = response.read(524281)
                need(0 < len(body) <= 524280 and response.length in (0,None), "SNAPSHOT_SIZE")
        finally:
            alarm.cancel()
            alarm.join(max(0,(deadline-clock())/1e9))
        need(not alarm.is_alive() and clock()<deadline, "SNAPSHOT_TIMEOUT")
        return headers, body
