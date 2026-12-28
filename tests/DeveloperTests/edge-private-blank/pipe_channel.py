"""Continuous single-reader blank-only channel."""
import ctypes as c
from queue import Queue, Empty
from threading import Thread
import time
from edge_proof import Hold, CHUNK, BUDGET, need

H, D, P = c.c_void_p, c.c_uint32, c.byref


class Endpoint:
    def __init__(self, r, w):
        self.r, self.w = r, w
        k = c.WinDLL("kernel32", use_last_error=True, winmode=0x800)
        self.peek, self.read_file, self.write = k.PeekNamedPipe, k.ReadFile, k.WriteFile
        self.peek.argtypes = (H, H, D, H, H, H)
        self.read_file.argtypes = self.write.argtypes = (H, H, D, H, H)
        self.cancel_io = k.CancelIoEx
        self.cancel_io.argtypes = (H, H)

    def available(self):
        n = D()
        need(self.peek(self.r, None, 0, None, P(n), None), "PEEK")
        return n.value

    def read(self,limit,until):
        need(limit==CHUNK and time.monotonic_ns()<until,"READ_TIME")
        data, n = c.create_string_buffer(CHUNK), D()
        if not self.read_file(self.r, data, CHUNK, P(n), None):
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


from read_clock import SingleReaderClock
from threading import Event,Lock
import ctypes as ct

class Channel:
    def clock(self):return self.stamps()/1_000_000_000
    def __init__(self,r,w,until,endpoint=None):
        self.stamps=SingleReaderClock(error=Hold)
        self.until=int(until*1_000_000_000)
        self.io=Endpoint(r,w) if endpoint is None else endpoint
        self.queue=Queue(256)
        self.guard=Lock()
        self.stop=Event()
        self.acquired=self.taken=self.seq=0
        self.eof=self.loss=self.ended=False
        self.mark=None
        self.times=[]
        self.worker=Thread(target=self._reader,daemon=True)
        self.worker.start()

    def _reader(self):
        try:
            while not self.stop.is_set():
                # Only this thread reads. Never hold a blocking read while empty.
                with self.guard:
                    try:
                        n=self.io.available()
                    except Hold:
                        if ct.get_last_error()!=109:
                            raise
                        n=-1
                    if n:
                        chunk,ns=self.stamps.read(self.io,CHUNK,self.until)
                        need(bool(chunk)==(n>0),'EOF_RACE')
                        self.acquired+=len(chunk)
                        need(self.acquired<=BUDGET,'BUDGET')
                        self.queue.put_nowait((self.acquired,ns,chunk))
                        if not chunk:
                            self.ended=True
                            return
                if not n:
                    self.stop.wait(0.001)
        except BaseException:
            self.loss=True
            self.stop.set()

    def enter(self,until):
        need(self.guard.acquire(timeout=max(0,min(1,until-self.clock()))),'INGRESS')
    @property
    def produced(self):
        end=self.clock()+1
        self.enter(end)
        try:
            need(not self.loss and not self.ended and self.clock()<end,'LOSS')
            mark=self.acquired+self.io.available()
            need(mark<=BUDGET and self.clock()<end,'MARK')
            self.mark=mark
            return mark
        finally:
            self.guard.release()

    def write(self,packet,until):
        need(self.mark is not None and 0<len(packet)<=CHUNK,'MARK')
        mark,self.mark=self.mark,None
        # Dedicated synchronous write worker. The ingress lock spans the single write. A stalled write invalidates observation.
        result=Queue(1)
        def send():
            try:
                self.enter(until)
                try:
                    need(not self.loss and not self.ended and self.acquired+self.io.available()==mark
                         and self.clock()<until,'INGRESS_RACE')
                    result.put_nowait(self.io.send(packet))
                finally:
                    self.guard.release()
            except BaseException:
                self.loss=True
        self.writer=Thread(target=send,daemon=True)
        self.writer.start()
        self.writer.join(max(0,until-self.clock()))
        need(not self.writer.is_alive() and not self.loss and self.clock()<until,'WRITE')
        return result.get_nowait()

    def read(self,until):
        self.mark=None
        need(not self.eof and not self.loss,'LOSS')
        end,ns,data=self.queue.get(timeout=max(0,until-self.clock()))
        self.seq+=1
        self.taken+=len(data)
        need(self.clock()<until and end==self.taken and self.seq<=65536 and not self.loss,'LOSS')
        self.times.append((self.seq,end,ns))
        if not data:
            self.eof=True
            self.worker.join(max(0,until-self.clock()))
            need(self.idle(),'JOIN')
        return self.seq,data

    def idle(self):
        return (self.ended and not self.worker.is_alive() and self.queue.empty()
                and not getattr(self,'writer',self.worker).is_alive() and not self.loss)

    def cancel(self,end):
        self.loss=True
        self.stop.set()
        for thread in (self.worker,getattr(self,'writer',None)):
            while thread and thread.is_alive():
                need(self.clock()<end,'JOIN_TIMEOUT')
                self.io.cancel()
                thread.join(min(0.025,max(0,end-self.clock())))
