"""One retained Edge and one synthetic service console. No independent entry."""
import hashlib
import os
from threading import Lock
from time import monotonic_ns as now

import controller
import dashboard_observe as protocol
import trial_port as port
from contracts import need
from edge_view import EdgeView
from visual_checks import CLEAN, same_host
from empty_console import ConsoleDrain

SEC = 1_000_000_000


class Native:
    def __init__(self, host, edge, prepared, watch):
        self.lock, self.lifetime = Lock(), object()
        self.state, self.observed, self.outcome = "setup", {}, None
        self.host, self.edge, self.watch = host, edge, watch
        self.edge_end, self.cleanup_end = watch.start+75*SEC, watch.start+220*SEC
        self.operation_end = min(edge.channel.until, watch.start+60*SEC)
        self.view = EdgeView(host, edge, *prepared, self)
        self.handles = port.Resources(edge.info, (edge,edge.job), self.view.pipe, self.view,
                                      (edge.root_key,edge.key,edge.profile), host, watch)
        self.owner_thread = watch.thread

    def transition(self, before, after):
        with self.lock:
            need(self.state == before and self.watch.current() is self.owner_thread, "ONE_OWNER")
            self.state = after

    def bind_once(self, b):
        self.transition("setup","armed")
        self.b = b
        return self

    def claim(self, prior, channel):
        self.transition("armed","claimed")
        e, b, v = self.edge, self.b, self.view
        need(prior is port.QUALIFIED is self.watch.grant and channel is v and
             b.lifetime is self.lifetime and b.handles is self.handles and b.host is self.host.facts
             and b.owner == (*e.identity,*e.key) and e.dashboard is None, "CLAIM")
        e.rendered()  # retained root, loaded module, job and profile
        need(v.io is e.channel and not v.io.loss and not v.io.eof and not v.pipe.buf
             and v.io.produced == v.pipe.consumed == b.ingress and v.pipe.sent == b.last_id
             and self.host.guard(True) == b.host["host"] and now()<self.operation_end, "FENCE")
        e.dashboard = self.host
        return b

    def verify_current(self, view, until, closing):
        e, h = self.edge, self.handles
        need(self.state == "claimed" and view is self.view and h.process is e.info
             and h.job[0] is e and h.job[1] == e.job and e.job in e.live
             and h.profile == (e.root_key,e.key,e.profile) and e.profile in e.live
             and e.process_key() == e.identity and e.dashboard is self.host and
             self.watch.current() is self.owner_thread and now()<until, "CUSTODY")
        if not closing:
            e.check()

    def close_ack(self, cut, frame):
        need("close_ack" not in self.observed and cut is self.view.close_cut and
             frame.lifetime is cut.lifetime is self.lifetime and
             self.view.pipe.command.method == "Browser.close" and frame.first >= cut.watermark
             and cut.sent_ns <= frame.first_ns <= frame.complete_ns <= now() < self.operation_end
             and type(frame.message["id"]) is int and
             frame.message == {"id":cut.identifier,"result":{}}, "CLOSE_ACK")
        self.observed["close_ack"] = (now(),frame)

    def end_of_stream(self, end):
        io = self.edge.channel
        ack = self.observed["close_ack"][1]
        need("eof" not in self.observed and end.lifetime is self.lifetime and
             end.offset == io.taken == io.acquired and end.offset >= ack.end
             and ack.complete_ns <= end.ns <= now() < self.operation_end
             and io.eof and io.ended and io.idle() and not io.loss, "EOF")
        self.observed["eof"] = (now(),end)
        self.observed["io_joined"] = (now(),(io.worker,io.writer,io.seq,io.times[-1]))

    def settle(self, b, close_started, normal_eof):
        self.transition("claimed","settling")
        need(b is self.b, "LIFETIME")
        e, h = self.edge, self.host
        good = False
        try:
            need(close_started is True and normal_eof is True and
                 set(self.observed)=={"close_ack","eof","io_joined"}, "NORMAL")
            self.view.retire_edge(self.edge_end)
            good = True
        except Exception as error:
            self.watch.remember("SETTLE", error)
            self.watch.abandon(e)
        finally:
            try:
                self.watch.drained(good)
            finally:
                h.shutdown(self.cleanup_end, good)
        self.observed.update(e.facts)
        self.observed.update(h.records)
        forced = e.force or e.release_attempted or h.forced or controller._FORCED
        need(good and not forced and not h.misses and not e.failed_closes and
             not e.live and e.job_closed and len(h.commands)==5 and
             h.records["console_exit_zero"][1][:2]==b.host["host"], "SETTLEMENT")
        self.observed["handles_closed"] = (now(), (e.identity,e.key,h.born,tuple(h.commands)))
        need(set(self.observed)==set(CLEAN)-{"journal_closed"}, "MISSING")
        # The private journal is a sequence index. Originals stay in owner memory.
        path = h.root/"settled.index"
        data = "".join(f"{name} {t}\n" for name,(t,_) in sorted(
            self.observed.items(), key=lambda x:x[1][0])).encode("ascii")
        with path.open("xb") as stream:
            need(stream.write(data)==len(data), "INDEX")
            stream.flush()
            os.fsync(stream.fileno())
        with path.open("rb") as stream:
            need(stream.read(len(data)+1)==data, "READBACK")
        digest = hashlib.sha256(data).hexdigest()
        self.observed["journal_closed"] = (now(),(path,digest))
        self.outer = self.watch.confirm(digest)
        need(now()<self.cleanup_end, "CLEANUP_LIMIT")
        self.shutdown = tuple(h.records[k][1][0] for k in ("dashboard_stop","inactive"))
        witnesses = []
        for name in CLEAN:
            tick, record = self.observed[name]
            field = protocol._EVIDENCE[name]
            resource = self.handles if field is None else getattr(self.handles,field)
            witnesses.append(port.Witness(name,resource,tick,record))
        self.final = port.Settlement(self.lifetime,self.shutdown,tuple(witnesses),self.outer,forced)
        self.transition("settling","sealed")
        return self.final

    def verify_watchdog(self,b,s):
        need(self.state == "sealed" and b is self.b and s is self.final and
             self.watch.record is self.outer and s.forced is False and now()<self.cleanup_end, "OUTER")
        return self.outer

    def verify_witness(self,b,s,w):
        self.verify_watchdog(b,s)
        tick, original = self.observed[w.name]
        need(tick==w.observed_ns and w.record is original and s.shutdown is self.shutdown, "RECORD")
        if w.name=="console_drained":
            need(type(original) is ConsoleDrain and
                 original is self.host.records[w.name][1] and
                 same_host(original.owner,b.host["host"]) and
                 same_host(original.owner,self.observed["console_exit_zero"][1][:2]) and
                 original.registry==self.host.rid==b.host["registry"] and
                 type(original.transcript) is bytes and original.transcript.startswith(self.host.initial),
                 "DRAIN_BINDING")
        return original
