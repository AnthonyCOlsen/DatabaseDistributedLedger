"""Inactive, in-process raw Windows name feed. No entry point or path opener.
Future isolated collector owns one validated, overlapped directory HANDLE and
one manual-reset event HANDLE for this operation only. See HANDOFF.md.
"""
import ctypes as c
import os
from collections import deque
from hashlib import sha256
from io import BytesIO
import zlib
from time import monotonic

from observations import Incomplete, decode, need, EXPANDED

D = c.c_uint32
H = c.c_void_p
P = c.POINTER
SIZE = 65536
WAIT, TIMEOUT, ABORTED, NOT_FOUND = 0, 258, 995, 1168


class Overlapped(c.Structure):
    _fields_ = [("internal", c.c_size_t), ("high", c.c_size_t),
                ("offset", D), ("offset_hi", D), ("event", H)]


class Native:
    """Borrow verified, dedicated handles. Never reopen, duplicate or close them."""
    def __init__(self, directory, event):
        need(os.name == "nt" and c.sizeof(H) == 8 and c.sizeof(Overlapped) == 32, "Windows x64")
        need(type(directory) is int and type(event) is int and directory != event and
             0 < directory < 2**64-1 and 0 < event < 2**64-1, "unbound handles")
        self.directory, self.event = directory, event
        dll = c.WinDLL("kernel32", use_last_error=True)

        def fn(name, *args):
            api = getattr(dll, name)
            api.argtypes, api.restype = list(args), D
            return api
        self.reset = fn("ResetEvent", H)
        self.read = fn("ReadDirectoryChangesExW", H,H,D,D,D,P(D),P(Overlapped),H,D)
        self.wait = fn("WaitForSingleObject", H,D)
        self.get = fn("GetOverlappedResult", H,P(Overlapped),P(D),D)
        self.cancel = fn("CancelIoEx", H,P(Overlapped))
        self.buffer = (D * (SIZE//4))()

    def arm(self):
        need(self.reset(self.event), "directory event reset")
        self.ov = Overlapped(event=self.event)
        # DirectoryNotifyExtendedInformation = 2, subtree, FILE_NAME | DIR_NAME.
        need(self.read(self.directory, self.buffer, SIZE, 1, 3, None, c.byref(self.ov), None, 2),
             "cannot queue extended observation")

    def collect(self, ms, draining=False):
        result = self.wait(self.event, ms)
        if result == TIMEOUT:
            return None
        need(result == WAIT, "directory wait failed")
        count = D()
        if not self.get(self.directory, c.byref(self.ov), c.byref(count), 0):
            if draining and c.get_last_error() == ABORTED:
                return False
            raise Incomplete("directory operation failed")
        need(0 < count.value <= SIZE, "lost notifications")
        return c.string_at(self.buffer, count.value)

    def cancel_read(self):
        if not self.cancel(self.directory, c.byref(self.ov)):
            need(c.get_last_error() == NOT_FOUND, "cancel unresolved")


PHYSICAL = 32 * 1024**2
EVENTS = 200000
# Framed expansion limit, never an allocation. Allows four times the physical
# budget (about 671 framed bytes per event at the full event ceiling).



def frames(source):
    """Strict single zlib stream. No unbounded read, flush or expanded copy."""
    decoder = zlib.decompressobj()
    pending = bytearray()
    physical = expanded = count = 0
    while chunk := source.read(SIZE):
        physical += len(chunk)
        need(physical <= PHYSICAL and not decoder.eof, "oversized or trailing archive")
        while chunk:
            before = len(chunk)
            try:
                piece = decoder.decompress(chunk, SIZE)
            except zlib.error:
                raise Incomplete("corrupt archive") from None
            chunk = decoder.unconsumed_tail
            need(not decoder.unused_data and (piece or len(chunk) < before), "damaged stream")
            expanded += len(piece)
            need(expanded <= EXPANDED, "expansion cap")
            pending.extend(piece)
            offset = 0
            while len(pending) - offset >= 4:
                n = int.from_bytes(pending[offset:offset+4], "little")
                need(0 < n <= SIZE, "damaged stream")
                end = offset + 4 + n
                if end > len(pending):
                    break
                count += 1
                need(count <= EVENTS, "raw event budget")
                yield bytes(pending[offset+4:end])
                offset = end
            del pending[:offset]
    need(decoder.eof and not pending and count, "incomplete archive")


class Feed:
    """One serial pump in a dedicated collector, a single outstanding read.
    Keep the collector, buffers and handles alive until positively drained.
    No destructor, blind free or attempt to rescue a failed observation.
    """
    def __init__(self, api, deadline):
        self.api, self.deadline = api, deadline
        self.state = "new"
        # A bounded compressed spool. Persist unchanged outside work after drain.
        self.archive = BytesIO()
        self.encoder = zlib.compressobj(1)
        self.raw_hash = sha256()
        self.count = self.total = self.events = 0
        self.tail = deque(maxlen=16)

    def _limit(self, label, incoming):
        if not hasattr(self, "cap"):
            self.cap = (label, self.count, self.total, self.events, self.archive.tell(), incoming)
        raise Incomplete("observer cap")

    def _write(self, block):
        if self.archive.tell() + len(block) > PHYSICAL:
            self._limit("BYTES", len(block))
        need(self.archive.write(block) == len(block), "short archive write")

    def start(self):
        need(self.state == "new" and monotonic() < self.deadline, "observer start")
        self.state = "arming"
        self.api.arm()
        self.state = "armed"

    def _save(self, data):
        need(type(data) is bytes and 0 < len(data) <= SIZE, "invalid completion")
        # Every completion must contain at least one event. Never coalesce.
        if self.count >= EVENTS:
            self._limit("COUNT", len(data))
        if self.total + 4 + len(data) > EXPANDED:
            self._limit("EXPANDED", len(data))
        framed = len(data).to_bytes(4, "little") + data
        self._write(self.encoder.compress(framed))
        self.raw_hash.update(framed)
        self.count += 1
        self.total += len(framed)
        self.tail.append(data)
        markers = []
        for record in decode(data):
            if self.events == EVENTS:
                self._limit("EVENTS", len(data))
            self.events += 1
            if len(record[-1]) == 1:
                markers.append((record, self.events))
        return markers

    def service(self):
        need(self.state == "armed", "observer inactive")
        left = self.deadline - monotonic()
        need(left > 0, "observer deadline")
        self.state = "waiting"
        data = self.api.collect(min(50, int(1000*left)))
        markers = ()
        if data is not None:
            # Native.collect copied the completion before reuse of the OS buffer.
            self.state = "arming"
            self.api.arm()
            self.state = "armed"
            markers = self._save(data)
        self.state = "armed"
        need(monotonic() <= self.deadline, "late observation")
        return markers

    def finish(self, cleanup_deadline):
        # Call only after the owner fences all writers and obtains the final
        # observation marker, or to abandon an incomplete trace. No verdict here.
        need(self.state in ("armed","waiting"), "uncertain read state")
        self.state = "draining"
        self.api.cancel_read()
        while True:
            left = cleanup_deadline - monotonic()
            need(left > 0, "unresolved observer shutdown")
            data = self.api.collect(min(50, int(1000*left)), draining=True)
            if data is not None:
                self.state = "drained"
                if data is not False:
                    self._save(data)
                self._write(self.encoder.flush())
                self.encoder = None
                need(monotonic() <= cleanup_deadline, "late observer shutdown")
                return
