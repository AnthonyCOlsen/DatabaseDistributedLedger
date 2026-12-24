"""QAC09. Inactive test helper. Owner supplies already provisioned, exclusive
hosted workspace and absolute monotonic work and cleanup deadlines.
No SCM or cleanup authority. Retain originals even if a later check fails.
"""
import ctypes as c
from hashlib import sha256
import os
from pathlib import Path
from threading import Thread, Event, Condition
from time import monotonic
from uuid import uuid4

from windows_feed import Native, Feed, D, H, frames, EVENTS
from observations import Incomplete, need, decode, _HEADER
from paired_trace import check, distinct, CUTS, NAMES

ORDER = ("armed",) + CUTS
HELD = set()    # Prevent freeing unresolved OVERLAPPED or handles on error.


def replay(source, fences, work_id, volume, parent, roots, samples):
    """Stream original frames into both reducers. Only coordinates survive."""
    need(tuple(k for k, _, _ in fences) == ORDER and
         len(set(n for _, n, _ in fences)) == len(ORDER) and
         distinct([work_id, parent] + [i for _, _, i in fences] +
                  [i for v in roots.values() for i in v]), "fence identities")
    cuts, coords, markers = [], [], []
    original = sha256()
    count = 0
    interval = component = None

    def records():
        nonlocal count, interval, component
        index = start = 0
        phase = sha256()
        for b, buf in enumerate(frames(source)):
            original.update(len(buf).to_bytes(4, "little"))
            original.update(buf)
            for j, (action, fid, base, directory, path) in enumerate(decode(buf)):
                interval = ORDER[index] if index < len(ORDER) else None
                component = None
                count += 1
                need(count <= EVENTS, "raw event budget")
                if len(path) == 1:
                    need(index < len(ORDER) and action == 1 and not directory and
                         base == work_id and fences[index][1:] == (path[0], fid), "root or marker drift")
                    markers.append((b, j))
                    if index:
                        cuts.append((ORDER[index], start, len(coords), phase.hexdigest()))
                        yield None
                    start = len(coords)
                    phase = sha256()
                    index += 1
                elif path[0] == "data":
                    need(0 < index < len(ORDER), "data outside fences")
                    component = path[1]
                    need(fid not in {work_id, *(i for _, _, i in fences)}, "cross-linked marker")
                    name = "\\".join(path[1:]).encode("utf-16-le")
                    part = _HEADER.pack(0, action, 16 if directory else 0, fid, base, len(name)) + name
                    phase.update(len(part).to_bytes(4, "little"))
                    phase.update(part)
                    coords.append((b, j))
                    yield part
                else:
                    need(path[0] in ("state", "service", "checkpoints") and
                         not any(".dldb" in p.casefold() or p.casefold().startswith(".uddl-projection-")
                                 for p in path), "unexpected work sibling or misplaced image")
                interval = component = None
        need(index == len(ORDER), "missing marker")

    try:
        answer = check(records(), cuts, volume, parent, roots, samples)
    except Incomplete as error:
        # Context belongs to the suspended record or fence, never a previous record.
        try:
            target = ("ABC" if component in ("ABC", "ABC.DLDB") else
                      "DEF" if component in ("DEF", "DEF.DLDB") else None)
            error.grade = (interval, target)
        except BaseException:
            pass  # Diagnostics cannot replace a failed reduction.
        raise
    return dict(count=count, raw_digest=original.hexdigest(), fences=markers,
                cuts=cuts, sources=coords, checked=answer)


class FS:
    def __init__(self):
        need(os.name == "nt" and c.sizeof(H) == 8, "Windows x64")
        from owner_preflight import inspect
        self.inspect = inspect
        kernel = c.WinDLL("kernel32", use_last_error=True)
        def bind(key, restype, *args):
            fn = getattr(kernel, key)
            fn.restype, fn.argtypes = restype, list(args)
            return fn
        W = c.c_wchar_p
        self.create = bind("CreateFileW", H, W, D, D, H, D, D, H)
        self.info = bind("GetFileInformationByHandle", D, H, H)
        self.final = bind("GetFinalPathNameByHandleW", D, H, W, D, D)
        self.volume = bind("GetVolumeInformationByHandleW", D, H, W, D, H, H, H, W, D)
        self.event = bind("CreateEventW", H, H, D, D, W)
        self.close_api = bind("CloseHandle", D, H)

    def close(self, handle):
        need(self.close_api(handle), "handle close")

    def open(self, path, directory=False, watch=False):
        self.inspect(path, directory)
        h = self.create(str(path), 0x81 if watch else 0x80, 7, None, 3,
                        0x02200000 | (0x40000000 if watch else 0), None)
        if h in (None, H(-1).value):
            raise c.WinError(c.get_last_error())
        return h

    def identify(self, h, path, directory):
        fields = (D*13)()
        full = c.create_unicode_buffer(32768)
        fs = c.create_unicode_buffer(32)
        need(self.info(h, fields) and
             self.volume(h, None, 0, None, None, None, fs, len(fs)) and fs.value == "NTFS" and
             0 < self.final(h, full, len(full), 0) < len(full) and
             full.value == "\\\\?\\" + str(path), "unverified local NTFS path")
        need(not fields[0] & 0x400 and bool(fields[0] & 16) == directory and
             (directory or fields[10] == 1), "link or file type")
        key = fields[7], fields[11] << 32 | fields[12]
        need(all(key), "unbound file ID")
        return key

    def identity(self, path, directory=False):
        h = self.open(path, directory)
        try:
            return self.identify(h, path, directory)
        finally:
            self.close(h)

    def absent(self, path):
        try:
            path.lstat()
        except FileNotFoundError as e:
            need(e.winerror == 2, "missing ancestor")
        else:
            need(False, "unexpected file")


def sample(fs, work, active):
    """Independent handle samples, with exact sibling namespace and sidecar set."""
    volume, wid = fs.identity(work, True)
    ids = [wid]
    def file(path, directory=False):
        v, i = fs.identity(path, directory)
        need(v == volume, "volume drift")
        ids.append(i)
        return i
    data = work / "data"
    parent = file(data, True)
    wanted = set(NAMES)
    if active:
        wanted.update(t+".DLDB" for t in NAMES)
    need({p.name for p in data.iterdir()} == wanted, "database siblings")
    roots, seen, extra = {}, {}, {}
    for t in NAMES:
        root = data / t
        stage = root / ".uddl-wal-stages"
        roots[t] = file(root, True), file(stage, True)
        need(not any(stage.iterdir()), "stage unsettled")
        main = data / (t+".DLDB")
        sides = [root / (main.name+s) for s in ("-wal", "-shm")]
        need({p.name for p in root.iterdir() if ".dldb" in p.name.casefold()} ==
             ({s.name for s in sides} if active else set()), "support names")
        for suffix in ("-wal", "-shm", "-journal"):
            fs.absent(data / (main.name+suffix))
        fs.absent(root / (main.name+"-journal"))
        if active:
            extra[t] = tuple(file(root / d, True) for d in ("BLK", "STAT", "eventlog"))
            seen[t] = (volume, file(main), file(sides[0]), file(sides[1]))
        else:
            for path in (main, *sides):
                fs.absent(path)
    need(distinct(ids), "aliased image or root")
    return (wid, volume, parent, roots), seen, extra


class Watch:
    """One dedicated serial pump. Owner must always call finish, including abandonment."""
    def __init__(self, outer, deadline, cleanup):
        need(outer.name.startswith("UDDL-") and monotonic() < deadline < cleanup, "watch budget")
        self.work = outer / "work"
        self.deadline, self.cleanup = deadline, cleanup
        self.stop, self.cv = Event(), Condition()
        self.armed, self.failure, self.finished = False, None, False
        self.seen, self.fences, self.samples, self.probes = [], [], {}, {}
        self.marker_counts = []
        self.feed = self.event = self.directory = self.thread = None

    def _pump(self):
        def fail(error):
            with self.cv:
                if self.failure is None:
                    self.failure = error
                self.cv.notify_all()
        try:
            self.feed.start()
            with self.cv:
                self.armed = True
                self.cv.notify_all()
            while not self.stop.is_set():
                for (action, fid, base, directory, path), count in self.feed.service():
                    need(action == 1 and base == self.keys[0] and not directory, "root mutation")
                    with self.cv:
                        need(len(self.seen) < len(ORDER), "marker count")
                        self.marker_counts.append(count)
                        self.seen.append((path[0], fid))
                        self.cv.notify_all()
        except BaseException as e:
            fail(e)
        finally:
            try:
                if self.feed.state in ('armed','waiting'):
                    self.feed.finish(self.cleanup)
            except BaseException as e:
                fail(e)

    def wait(self, predicate):
        with self.cv:
            while not self.failure and not predicate():
                left = self.deadline - monotonic()
                need(left > 0, "watch wait expired")
                self.cv.wait(left)
            if self.failure:
                raise self.failure
            need(monotonic() < self.deadline, "late fence")

    def begin(self):
        need(self.directory is None and not self.finished, "watch reuse")
        self.fs = FS()
        self.keys, _, _ = sample(self.fs, self.work, False)
        HELD.add(self)
        self.directory = self.fs.open(self.work, True, True)
        wid, vol = self.keys[:2]
        need(self.fs.identify(self.directory, self.work, True) == (vol, wid), "watch drift")
        self.event = self.fs.event(None, 1, 0, None)
        need(self.event, "manual event")
        self.feed = Feed(Native(self.directory, self.event), self.deadline)
        self.thread = Thread(target=self._pump, daemon=True)
        self.thread.start()
        self.wait(lambda: self.armed)
        self.mark("armed")

    def mark(self, phase):
        n = len(self.fences)
        need(not self.finished and phase == ORDER[n], "marker order")
        self.wait(lambda: True)
        left = sample(self.fs, self.work, n != 0)
        need(left[0] == self.keys, "root drift")
        token = self.work / (".pair-" + uuid4().hex)
        with token.open("xb"):
            pass
        v, i = self.fs.identity(token)
        self.wait(lambda: len(self.seen) >= n + 1)
        need(self.seen == [(name, k) for _, name, k in self.fences] + [(token.name, i)]
             and v == self.keys[1] and token.stat().st_size == 0, "unverified marker")
        right = sample(self.fs, self.work, n != 0)
        need(right == left and self.fs.identity(token) == (v, i), "unstable marker")
        self.probes[phase] = (left, right, monotonic())
        try:
            print("WATCH_MARK", ORDER[n].upper(), "EVENTS", self.marker_counts[n], flush=True)
        except OSError:
            pass
        self.fences.append((phase, token.name, i))
        if n:
            self.samples[phase] = left[1]
        self.wait(lambda: True)

    def finish(self, clean, *, abort=False):
        need(not self.finished, "repeated watch close")
        self.finished = True
        self.stop.set()
        if self.thread and self.thread.ident is not None:
            self.thread.join(max(0, self.cleanup - monotonic()))
            need(not self.thread.is_alive(), "observer thread unresolved")
            need(self.feed.state in ("drained","new","arming","completed"), "observer I/O unresolved")
        try:
            if self.event:
                self.fs.close(self.event)
        finally:
            if self.directory:
                self.fs.close(self.directory)
        HELD.discard(self)
        if self.failure:
            raise self.failure
        if abort:
            need(clean is False and self.armed and self.feed.state == "drained" and
                 self.thread is not None and not self.thread.is_alive() and
                 monotonic() < self.cleanup, "unconfirmed abort")
            return None
        need(clean is True and len(self.fences) == len(ORDER), "abandoned observation")
        for _, name, i in self.fences:
            need(self.fs.identity(self.work / name) == (self.keys[1], i) and
                 (self.work / name).stat().st_size == 0, "changed fence")
        need(self.feed.state == "drained" and self.feed.encoder is None, "raw drain")
        self.feed.archive.seek(0)
        result = replay(self.feed.archive, self.fences, *self.keys, self.samples)
        need(result["raw_digest"] == self.feed.raw_hash.hexdigest() and
             result["count"] == self.feed.events, "capture mismatch")
        need(monotonic() < self.cleanup, "late drain")
        return result
