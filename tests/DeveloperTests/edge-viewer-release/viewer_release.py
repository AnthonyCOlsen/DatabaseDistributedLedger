"""One saturated Dashboard, one real departing page. No redirects, reconnects or retries."""
from contextlib import ExitStack
from http.client import HTTPResponse
from io import BytesIO
from socket import socket, AF_INET, SOCK_STREAM, SHUT_RDWR
from threading import Lock, Thread
from time import monotonic_ns as now, sleep
from contracts import PageFence, need, sse
from visual_checks import Observation

S = 1_000_000_000
DEST = ("127.0.0.1",8787)
GET = b"GET /events HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"


def begin_refusal(r):
    # HTTPResponse alone accepts EOF as the end of headers and skips 100.
    # Witness one complete response head on the original buffered stream.
    wire = r.fp
    head = bytearray()
    while len(head)<16384:
        line = wire.readline(16384-len(head))
        need(line.endswith(b"\r\n") and b"\r" not in line[:-2] and
             b"\n" not in line[:-2],"FULL_CRLF")
        if not head:
            need(line.startswith(b"HTTP/1.1 503 "),"FULL_STATUS")
        head.extend(line)
        if line==b"\r\n":
            break
    else:
        need(False,"FULL_HEAD")
    # Parse exactly the witnessed bytes. Leave any prefetched body on wire.
    with BytesIO(head) as captured:
        r.fp = captured
        try:
            r.begin()
        finally:
            r.fp = wire


class Drain:
    """Own exactly one connection. Only the reader touches its response."""
    def __init__(self, origin, end, probe=False):
        self.origin, self.end, self.probe = origin,end,probe
        self.lock = Lock()
        self.frames = {}
        self.first = self.last = self.sub = self.peer = None
        self.stop = self.bad = self.closed = self.refused = False
        self.thread = Thread(target=self.read,daemon=True)
        self.sock = socket(AF_INET,SOCK_STREAM)

    def records(self, response):
        buf = bytearray()
        total = 0
        while True:
            chunk = response.read1(8192)
            tick = now()
            need(bool(chunk),"CONTROL_EOF")
            total += len(chunk)
            need(tick < self.end and total <= 4_194_304,"CONTROL_LIMIT")
            buf.extend(chunk)
            while (i := buf.find(b"\n\n")) >= 0:
                self.sample = tick
                yield bytes(buf[:i+2])
                del buf[:i+2]
            need(len(buf)<524288,"CONTROL_PARTIAL")
            # Retire locally only on a complete frame. Never translate a broken
            # chunk, early EOF, or a timeout into a successful intentional close.
            if not buf and self.stop:
                return

    def read(self):
        try:
            s = self.sock
            s.settimeout(5)
            s.connect(DEST)
            need(s.getpeername()==DEST and s.getsockname()[0]==DEST[0],"CONTROL_ADDRESS")
            with self.lock:
                self.peer = s.getsockname()
            s.sendall(GET)
            with HTTPResponse(s,method="GET") as r:
                if self.probe:
                    begin_refusal(r)
                else:
                    r.begin()
                h = r.getheaders()
                need(r.version==11 and not r.headers.defects and len(h)<=32 and
                     len({k.lower() for k,v in h})==len(h) and
                     not any(k.lower() in ("location","content-encoding") for k,v in h),
                     "CONTROL_HEADERS")
                if self.probe:
                    # The single probe requests Connection: close. Inspect the buffered
                    # wire suffix through EOF rather than trusting a decoded empty body
                    # (HTTPResponse gives chunked precedence over Content-Length).
                    fields = {k.lower():v for k,v in h}
                    length = fields.get("content-length")
                    coding = fields.get("transfer-encoding")
                    need(r.status==503 and not any(k.startswith("dashboard-") for k in fields)
                         and "trailer" not in fields and not any("\r" in v or "\n" in v for v in fields.values()),
                         "FULL")
                    if coding is None:
                        need(not r.chunked and ((length=="0" and r.length==0) or
                             (length is None and r.length is None and r.will_close)), "FULL_LENGTH")
                        suffix = b""
                    else:
                        need(coding.lower()=="chunked" and r.chunked and length is None
                             and r.length is None, "FULL_ENCODING")
                        suffix = b"0\r\n\r\n"
                    need(r.fp.read(len(suffix)+1)==suffix,"FULL_BODY")
                    self.refused = True
                    return
                need(r.status==200 and r.chunked and r.length is None and
                     "Content-Length" not in r.headers,"CONTROL_HTTP")
                *origin, sub = Observation.headers(h,"text/event-stream")
                need(tuple(origin)==self.origin,"CONTROL_ORIGIN")
                f = PageFence()
                for x,rows in sse(self.records(r),h,None,self.origin,f,lambda _:self.stop):
                    n = int(x["sequence"])
                    with self.lock:
                        need(not rows and not f.incomplete and not f.duplicates and
                             len(self.frames)<96 and n not in self.frames,"CONTROL_STREAM")
                        self.sub = sub
                        if self.first is None:
                            self.first = n
                        self.last = n
                        self.frames[n] = (self.sample,x["snapshot"])
                need(self.stop and not f.duplicates,"CONTROL_END")
        except BaseException:
            self.bad = True
        finally:
            try:
                self.sock.close()
                self.closed = self.sock.fileno()==-1
            except BaseException:
                self.bad = True

    def readback(self):
        with self.lock:
            need(not self.stop and not self.bad and not self.closed and self.thread.is_alive()
                 and now()<self.end,"CONTROL_LOST")
            if self.peer is None:
                need(self.sub is None and not self.frames,"CONTROL_STATE")
                return None,{}
            need(self.sock.getpeername()==DEST and self.peer==self.sock.getsockname(),"CONTROL_LOST")
            return self.sub, self.frames.copy()

    def retire(self):
        if not self.probe:
            with self.lock:
                self.stop = True


    def join(self, deadline):
        self.thread.join(max(0,deadline-now())/S)
        need(not self.thread.is_alive() and not self.bad and self.closed and now()<deadline
             and (self.refused if self.probe else self.stop and self.last>self.first),"CONTROL_JOIN")


class Audience:
    def __init__(self, session, viewer):
        self.s, self.viewer = session, viewer
        self.members = []
        self.probe = None
        self.original = None
        self.last = 0
        self.replacement_floor = None
        self.joined = []

    def open(self,probe=False):
        self.s.guard(self.s.limit())
        c = Drain(self.s.o.origin,self.s.b.operation_end,probe)
        if probe:
            self.probe = c
        else:
            self.members.append(c)
        try:
            if not probe and len(self.members)==16:
                # Freeze publication only for the pre-open cut. No I/O or join
                # under these locks. Each reader takes only its own lock.
                with ExitStack() as held:
                    for member in self.members[:15]:
                        held.enter_context(member.lock)
                    need(self.original is not None and self.replacement_floor is None and
                         all(type(m.last) is int and m.last>=self.last for m in self.members[:15]),
                         "CONTROL_FENCE")
                    self.replacement_floor=max(m.last for m in self.members[:15])
            c.thread.start()
        except BaseException:
            c.sock.close()
            raise
        return c

    def snapshot(self, include_page):
        s,o = self.s,self.s.o
        s.pump()
        s.guard(s.limit())
        ids,sets = [],[]
        for c in self.members:
            sub,rows = c.readback()
            if sub is None:
                continue
            ids.append((c,c.thread,c.sock,c.peer,sub))
            sets.append(rows)
        if len(ids)!=len(self.members):
            return None
        tokens = [self.viewer,o.snapshot[1]] + [i[-1] for i in ids]
        need(len(set(tokens))==len(tokens) and len({i[-2] for i in ids})==len(ids),"CONTROL_REUSE")
        if self.original is None:
            need(len(ids)==15 and include_page,"AUDIENCE")
            self.original = tuple(ids)
        need(tuple(ids[:15])==self.original,"CONTROL_DRIFT")
        if include_page:
            if not s.complete():
                return None
            o.ready()
            docs = o.decode_prefix()
            need(len(s.packet_times)==len(docs),"PAGE_TIMES")
            sets.append({n:(t[0],x) for (n,x),t in zip(docs.items(),s.packet_times.values())})
        return sets

    def advance(self, include_page, count, after, minimum=0):
        # Discard the high watermark as evidence, never discard its history.
        # Samples must advance beyond every stream already visible at this barrier.
        s = self.s
        end = min(s.limit(),after+8*S)
        floor = None
        while now()<end:
            sets = self.snapshot(include_page)
            if sets is not None:
                need(len(sets)==count and count in (15,16),"AUDIENCE")
                if floor is None:
                    if not include_page and count==16:
                        # Check the very first accepted frame. Subsequent catch-up
                        # cannot rehabilitate a stale replacement baseline.
                        need(type(self.replacement_floor) is int and
                             min(sets[-1])>self.replacement_floor>=self.last,"STALE_BASELINE")
                    floor=max(self.last,*(max(rows) for rows in sets))
                common=set.intersection(*(set(rows) for rows in sets))
                fresh=[]
                for n in sorted(common):
                    need(all(rows[n][1]==sets[0][n][1] for rows in sets),"DIVERGED")
                    if n>floor and min(rows[n][0] for rows in sets)>after:
                        fresh.append(n)
                if len(fresh)>=2 and min(rows[fresh[-1]][0] for rows in sets)>=after+minimum:
                    need(fresh[-2]+1==fresh[-1] and now()<end and
                         now()-min(rows[fresh[-1]][0] for rows in sets)<2*S,"STALE")
                    self.last=fresh[-1]
                    return
            sleep(0.05)
        need(False,"NO_PROGRESS")

    def exercise(self):
        s = self.s
        s.phase="FILL"
        for _ in range(15):
            self.open()
        self.advance(True,16,now())
        s.phase="FULL"
        probe=self.open(True)
        probe.join(min(s.limit(),now()+5*S))
        self.joined.append(probe)
        self.advance(True,16,now())
        s.depart(self.last)
        closed=now()
        s.phase="REPLACE"
        # The queue can retain a canceled writer through its five-second write limit.
        # Observe the original controls progressing during that interval. Only one replacement GET.
        self.advance(False,15,closed,5*S)
        self.open()
        self.advance(False,16,now())
        s.verify_keeper()
        need(self.snapshot(False) is not None,"CONTROL_LOST")

    def settle(self):
        end=min(self.s.b.operation_end,now()+3*S)
        pending=[c for c in self.members+[self.probe] if c is not None and c not in self.joined]
        for c in pending:
            try:
                c.retire()
            except BaseException:
                c.bad=True
        for c in pending:
            try:
                c.join(end)
                self.joined.append(c)
            except BaseException:
                c.bad=True
        for c in pending:
            if c.thread.is_alive():
                # Emergency cleanup cannot earn normal closure.
                try:
                    c.sock.shutdown(SHUT_RDWR)
                except OSError:
                    pass
                c.thread.join(max(0,end-now())/S)
        return (self.probe is not None and len(self.members)==16 and
                set(self.joined)==set(self.members+[self.probe]) and len(self.joined)==17 and
                all(c.closed and not c.bad and not c.thread.is_alive() for c in self.joined))
