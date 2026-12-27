"""Dedicated synchronous worker. Only the controller consumes CDP input."""
import ctypes as c
from queue import Queue, Empty
from threading import Thread
import time
from pipe_proof import Hold, CHUNK, BUDGET, need

H, D, P = c.c_void_p, c.c_uint32, c.byref


class Endpoint:
    def __init__(self, r, w):
        self.r, self.w = r, w
        k = c.WinDLL("kernel32", use_last_error=True, winmode=0x800)
        self.peek, self.read, self.write = k.PeekNamedPipe, k.ReadFile, k.WriteFile
        self.peek.argtypes = (H, H, D, H, H, H)
        self.read.argtypes = self.write.argtypes = (H, H, D, H, H)
        self.cancel_io = k.CancelIoEx
        self.cancel_io.argtypes = (H, H)

    def available(self):
        n = D()
        need(self.peek(self.r, None, 0, None, P(n), None), "PEEK")
        return n.value

    def receive(self):
        data, n = c.create_string_buffer(CHUNK), D()
        if not self.read(self.r, data, CHUNK, P(n), None):
            need(c.get_last_error() == 109 and n.value == 0, "READ")
            return b""
        need(0 < n.value <= CHUNK, "READ_SIZE")
        return data.raw[:n.value]

    def send(self, packet):
        n = D()
        need(self.write(self.w, packet, len(packet), P(n), None), "WRITE")
        return n.value

    def cancel(self):
        for h in (self.r, self.w):
            if not self.cancel_io(h, None):
                need(c.get_last_error() == 1168, "CANCEL")


class Channel:
    clock = staticmethod(time.monotonic)

    def __init__(self, r, w, endpoint=None):
        self.io = Endpoint(r, w) if endpoint is None else endpoint
        self.seq = self.taken = 0
        self.eof = self.loss = False
        self.mark = None
        self.times = []
        self.requests, self.answers = Queue(1), Queue(1)
        self.worker = Thread(target=self._loop, daemon=True)
        self.worker.start()

    def _loop(self):
        while True:
            item = self.requests.get()
            if item is None:
                return
            op, arg, until = item
            try:
                need(self.clock() < until, "TIMEOUT")
                if op == "read":
                    value = self.io.receive()
                elif op == "peek":
                    value = self.io.available()
                else:
                    packet, expected = arg
                    # No other read can be in flight. Refuse new queued bytes during handoff.
                    need(self.io.available() == expected, "INGRESS_RACE")
                    need(self.clock() < until, "TIMEOUT")
                    value = self.io.send(packet)
                self.answers.put_nowait((True, value))
            except Exception as exc:
                self.answers.put_nowait((False, exc if isinstance(exc, Hold) else Hold("IO")))
                return

    def _one(self, op, arg, until):
        try:
            need(not self.eof and not self.loss and self.clock() < until, "TIMEOUT")
            self.requests.put_nowait((op, arg, until))
            success, value = self.answers.get(timeout=max(0, until-self.clock()))
            if not success:
                raise value
            need(self.clock() < until, "TIMEOUT")
            return value
        except Empty:
            self.loss = True
            raise Hold("TIMEOUT") from None
        except Exception:
            self.loss = True
            raise

    @property
    def produced(self):
        self.mark = self._one("peek", None, self.clock()+1)
        need(0 <= self.mark <= BUDGET-self.taken, "QUEUED_LIMIT")
        return self.taken + self.mark

    def write(self, packet, until):
        need(self.mark is not None and 0 < len(packet) <= CHUNK, "MISSING_MARK")
        mark, self.mark = self.mark, None
        return self._one("write", (packet, mark), until)

    def read(self, until):
        self.mark = None
        chunk = self._one("read", None, until)
        self.seq += 1
        self.taken += len(chunk)
        need(self.seq <= 65536 and self.taken <= BUDGET, "CHUNK_LIMIT")
        self.times.append((self.seq, self.taken, self.clock()))
        if not chunk:
            self.eof = True
            self.requests.put_nowait(None)
            self.worker.join(max(0, until-self.clock()))
            need(self.idle(), "JOIN")
        return self.seq, chunk

    def idle(self):
        return not self.worker.is_alive() and self.requests.empty() and self.answers.empty()

    def cancel(self, end):
        self.loss = True
        if self.worker.is_alive():
            # Bound the handoff race between an idle worker and a native call.
            from queue import Full
            try:
                self.requests.put_nowait(None)
            except Full:
                pass
            while self.worker.is_alive():
                need(self.clock() < end, "JOIN_TIMEOUT")
                self.io.cancel()
                self.worker.join(min(0.025, max(0, end-self.clock())))
                if self.worker.is_alive() and self.requests.empty():
                    self.requests.put_nowait(None)
