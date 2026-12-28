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
        (old,) = pipe.destroyed
        (gone,) = pipe.detached
        need(pipe.tabs == {tid} and tid != old and sid != gone and
             pipe.sessions == {sid:tid, gone:old} and pipe.seen == {tid,old} and
             tid not in pipe.disconnected and sid not in pipe.inspectors_gone, "SOLE")
        self.host, self.edge, self.pipe, self.io = fixture, edge, pipe, pipe.io
        self.target, self.sid, self.loader, self.tick = tid, sid, loader, tick
        self.retired, self.native = old, native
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
        need(not p.closing and session == (None if method in ("Browser.close","Target.getTargets")
             else self.sid) and self.clock() < until <= self.io.until, "BOUND")
        if method == "Page.navigate":
            need(self.visit < 2 and params == {"url":(URL, BLANK)[self.visit]}, "NAV")
            self.visit += 1
        elif method == "Target.getTargets":
            need(self.visit == 2 and params == self.inventory_params(), "FILTER")
        elif method == "Browser.close":
            need(self.visit == 2 and self.location == BLANK and not params and
                 exact_ingress == p.consumed, "CLOSE")
            p.closing = True
        else:
            need(self.visit and method in {"Page.getFrameTree", "Performance.getMetrics",
                 "Runtime.evaluate", "Emulation.setDeviceMetricsOverride", "Page.captureScreenshot",
                 "Network.getResponseBody", "Network.streamResourceContent"}, "COMMAND")
        p.sent += 1
        message = dict(id=p.sent, method=method, params=params)
        if session is not None:
            message["sessionId"] = session
        packet = dumps(message, allow_nan=False, separators=(",",":")).encode()+b"\0"
        p.total += len(packet)
        need(len(packet) <= CHUNK and p.total <= BUDGET, "BUDGET")
        if method in ('Page.navigate','Page.captureScreenshot','Browser.close'):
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
            need(set(msg) == {"method","params"} and set(data) == {"targetInfo"}
                 and info["targetId"] == self.target and info["type"] == "page"
                 and info["attached"] is True and info.get("browserContextId") ==
                 p.page_context[self.target] and info.get("canAccessOpener",False) is False
                 and not {"parentId","parentFrameId","openerId","openerFrameId","subtype"}.intersection(info)
                 and self.target in p.tabs and url in (self.location, (URL,BLANK)[self.visit-1]),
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
                need(not during_capture and data["url"] == (URL,BLANK)[self.visit-1], "FRAME_URL")

    def inventory_params(self):
        return {"filter":target_filter()}

    def verify_sole(self, reply, blank, url, until):
        info, = reply["targetInfos"]
        need(self.clock() < until and self.visit == 2 and url == BLANK and
             self.pipe.target(info,"LIST") == blank.target == self.target and
             self.pipe.tabs == {self.target} and self.sid not in self.pipe.detached
             and self.target not in self.pipe.disconnected and info["attached"] is True, "RETURN")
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
                           self.retired, self.tick, self.offset, self.last,
                           n.operation_end, n.cleanup_end, self.host.facts)
        need(self.clock() < n.operation_end <= self.io.until and
             n.operation_end < n.cleanup_end, "WATCH")
        supervisor = n.bind_once(blank)
        result = observe.after_blank(supervisor, self, dom)
        self.native.outcome = (result.first_failure, result.cleanup_missing)
        need(not result.first_failure and not result.cleanup_missing and
             len(result.private_views) == 2, "GUEST_INCOMPLETE")
        # Do not write, return or advertise pixels.
        return ("EMPTY_DOM_SSE", "1440x820", "390x820", "GUEST_PENDING_OUTER_REVIEW")


def tcp_refusal(family, stride, table, offset):
    """Describe an already refused OWNER_PID row. Never grants access."""
    from struct import unpack_from
    if (family, stride) == (2, 24):
        tag = "TCP4_"
        state, = unpack_from("<I", table, offset)
        local = table[offset+4:offset+8]
        peer = table[offset+12:offset+16]
        loop = b"\x7f\x00\x00\x01"
    elif (family, stride) == (23, 56):
        tag = "TCP6_"
        state, = unpack_from("<I", table, offset+48)
        local = table[offset:offset+16]
        peer = table[offset+24:offset+40]
        loop = bytes(15)+b"\x01"
    else:
        return "TCP_OBSERVED"
    # MIB_TCP_STATE_LISTEN has no meaningful remote endpoint.
    if state == 2:
        return tag + ("LISTEN_ANY" if not any(local) else
                      "LISTEN_LOOP" if local == loop else "LISTEN_OTHER")
    if state in (3, 4):
        phase = "SYN_"
    elif state == 5:
        phase = "EST_"
    elif state in (1, 6, 7, 8, 9, 10, 11, 12):
        phase = "END_"
    else:
        return tag + "UNKNOWN"
    kind = ("UNSPEC" if not any(peer) else
            "LOOP" if local == peer == loop else
            "MIXED" if peer == loop else "OTHER")
    return tag + phase + kind



def tcp_sample(host, owners, tables, root_pid):
    """Return internal endpoints requiring live process corroboration, never raw diagnostics."""
    from struct import unpack_from
    from edge_proof import need as insist
    insist(root_pid in owners and all(type(p) is int and p>0 for p in owners), "UNOWNED")
    insist(tuple((f,s) for f,s,_,_ in tables)==((2,24),(23,56)), "TCP_SIZE")
    expected = None
    if host is not None:
        insist(port.QUALIFIED is not None and host.active, "HOST")
        expected = host.guard(True)
    pairs, listeners, foreign = {}, {}, set()
    for family,stride,table,size in tables:
        insist(4<=size<=len(table), "TCP_SIZE")
        count, = unpack_from("<I",table)
        insist(4+count*stride<=size, "TCP_SIZE")
        v4 = family==2
        loop = b"\x7f\x00\x00\x01" if v4 else bytes(15)+b"\x01"
        for i in range(count):
            off = 4+i*stride
            pid, = unpack_from("<I",table,off+stride-4)
            state, = unpack_from("<I",table,off+(0 if v4 else 48))
            local = table[off+4:off+8] if v4 else table[off:off+16]
            peer = table[off+12:off+16] if v4 else table[off+24:off+40]
            src, = unpack_from(">H",table,off+(8 if v4 else 20))
            dst, = unpack_from(">H",table,off+(16 if v4 else 44))
            if pid not in owners:
                # Reject any competing ownership of an internal port, including
                # wildcard listeners, unassigned PIDs and mapped-family aliases.
                foreign.add(src)
                if state!=2 and ((v4 and peer[0]==127) or (not v4 and (peer==loop or peer.startswith(bytes(10)+b"\xff\xff")))):
                    foreign.add(dst)
                continue
            if (host is not None and v4 and 3<=state<=11 and local==peer==loop
                    and src not in (0,8787) and dst==8787):
                foreign.add(src)
                continue
            reason = tcp_refusal(family,stride,table,off)
            insist(local==loop and src>=49152 and
                   (v4 or table[off+16:off+20]==bytes(4)),reason)
            if state==2:
                # Remote fields of a listening row are undefined.
                insist(pid!=root_pid and (family,src) not in listeners,reason)
                listeners[family,src]=pid
                continue
            insist(state==5 and peer==loop and dst>=49152 and src!=dst and
                   (v4 or table[off+40:off+44]==bytes(4)),reason)
            key=(family,src,dst)
            insist(key not in pairs,reason)
            pairs[key]=pid
    bound={}
    for (family,src,dst),pid in pairs.items():
        label="TCP4_EST_LOOP" if family==2 else "TCP6_EST_LOOP"
        insist((family,dst,src) in pairs and src not in foreign and
               bound.setdefault(src,(family,pid))==(family,pid),label)
    for (family,src),pid in listeners.items():
        insist(bound.get(src)==(family,pid),
               "TCP4_LISTEN_LOOP" if family==2 else "TCP6_LISTEN_LOOP")
    if host is not None:
        insist(host.guard(True)==expected,"HOST_CHANGED")
    return pairs,listeners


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
