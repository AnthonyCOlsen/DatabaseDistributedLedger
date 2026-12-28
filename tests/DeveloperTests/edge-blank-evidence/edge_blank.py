"""Closed Edge blank proof. No dispatcher creation or operational entry."""
from dataclasses import dataclass
import threading, os
from win_owner import Owner
import base64
import struct
import zlib
from edge_proof import BlankProof, Hold, need, number


def pixels(encoded, width, height):
    need(type(encoded) is str and 0 < len(encoded) <= 4 << 20, "PNG_SIZE")
    png = base64.b64decode(encoded, validate=True)
    need(png[:8] == b"\x89PNG\r\n\x1a\n", "SIGNATURE")
    cursor, parts, channels, metadata = 8, [], None, set()
    # Decode an opaque all-white about:blank screenshot only. No image is written.
    for index in range(512):
        length, tag = struct.unpack_from(">I4s", png, cursor)
        cursor += 8
        end = cursor+length
        need(end+4 <= len(png), "CHUNK")
        body = png[cursor:end]
        crc, = struct.unpack_from(">I", png, end)
        need(crc == zlib.crc32(tag+body), "CRC")
        cursor = end+4
        if index == 0:
            need(tag == b"IHDR" and length == 13, "HEADER")
            w, h, depth, mode, compression, filt, interlace = struct.unpack(">IIBBBBB", body)
            need((w,h) == (width,height) and depth == 8 and mode in (2,6)
                 and compression == filt == interlace == 0, "DIMENSIONS")
            channels = 3 if mode == 2 else 4
        elif tag == b"IDAT":
            parts.append(body)
        elif tag == b"IEND":
            need(parts and not body and cursor == len(png), "END")
            break
        else:
            # Narrow blank-image subset. Unsupported color profiles fail closed.
            need(not parts and tag not in metadata, "ANCILLARY")
            if tag == b"sRGB":
                need(length == 1 and body[0] <= 3, "SRGB")
            elif tag == b"gAMA":
                need(body == struct.pack(">I", 45455), "GAMMA")
            elif tag == b"pHYs":
                need(length == 9, "PHYS")
                x, y, unit = struct.unpack(">IIB", body)
                need(0 < x <= 0x7fffffff and 0 < y <= 0x7fffffff and unit in (0, 1), "PHYS")
            else:
                raise Hold("ANCILLARY")
            metadata.add(tag)
    else:
        raise Hold("CHUNKS")
    stride = channels*width
    size = height*(1+stride)
    codec = zlib.decompressobj()
    raw = codec.decompress(b"".join(parts), size+1)
    need(len(raw) == size and codec.eof and not codec.unused_data and not codec.unconsumed_tail,
         "RASTER")
    # Forward filters for expected pixels. For first row, Up is zero. Otherwise
    # it is 255. Paeth on the white corners always selects a white neighbor if any.
    white, zero = b"\xff"*stride, bytes(stride)
    first = b"\xff"*channels + bytes(stride-channels)
    avg = b"\xff"*channels + b"\x80"*(stride-channels)
    later = b"\x80"*channels + bytes(stride-channels)
    for row in range(height):
        k = row*(stride+1)
        options = (white, first, zero, later, zero) if row else (white, first, white, avg, first)
        need(raw[k] < 5 and raw[k+1:k+stride+1] == options[raw[k]], "NOT_BLANK")


VIEW = "[innerWidth,innerHeight,devicePixelRatio,document.body.childElementCount]"


def viewport(pipe, sid):
    result = pipe.call("Runtime.evaluate", sid, expression=VIEW, returnByValue=True)
    need("exceptionDetails" not in result, "VIEW")
    w, h, ratio, elements = result["result"]["value"]
    need(type(w) is type(h) is type(elements) is int and elements == 0
         and 128 <= w <= 2048 and 128 <= h <= 1536 and number(ratio) and ratio == 1, "VIEWPORT")
    return w, h


class ObservedBlank(BlankProof):
    # Only annotate the existing synchronous operation. Never replay a command.
    def call(self, method, session=None, **params):
        if self.preparing:
            self.mark(method.replace(".", "_").upper())
        result = super().call(method, session, **params)
        if method == "Browser.close":
            self.mark("EOF")
        return result


def blank(owner, limit, mark):
    io = owner.channel
    pipe = ObservedBlank(io, limit)
    def local(label, check):
        def invoke():
            mark(label)
            check()
            mark("PREPARE")
        return invoke
    pipe.pre_discovery = local("PRE_DISCOVERY", owner.pre_discovery)
    pipe.rendered = local("RENDERED", owner.rendered)
    pipe.mark = mark
    pipe.preparing = True
    tid, sid, loader, stamp = pipe.prepare(owner.plan.version)
    pipe.preparing = False
    mark("RENDERED")
    owner.rendered()
    mark("FENCE")
    pipe.check(limit)
    need(io.produced == pipe.consumed and not io.eof, "BOUNDARY")
    mark("VIEWPORT")
    size = viewport(pipe, sid)
    mark("CAPTURE")
    data = pipe.call("Page.captureScreenshot", sid, format="png", fromSurface=True,
                     captureBeyondViewport=False)
    need(set(data) == {"data"}, "SCREENSHOT")
    mark("PNG")
    pixels(data["data"], *size)
    mark("RENDERED")
    owner.rendered()
    mark("RECHECK")
    need(viewport(pipe, sid) == size and pipe.blank(sid) == loader, "DRIFT")
    pipe.inventory({tid})
    need(pipe.ticks(sid) > stamp and not pipe.buf and io.produced == pipe.consumed, "FINAL")
    mark("RENDERED")
    owner.rendered()
    mark("FENCE")
    pipe.check(limit)
    mark("CLOSE")
    pipe.finish()
    mark("JOIN")
    need(io.eof and not io.loss and not pipe.buf and io.idle(), "UNCLOSED")


@dataclass(frozen=True)
class Result:
    primary: str
    cleanup: str
    reached: tuple
    containment_release: bool
    containment_attempted: bool
    job_close_attempted: bool
    job_closed: bool
    handle_close_failed: bool
    detail: str = ""

    @property
    def passed(self):
        return self.reached == ("BOUND", "RUNNING", "PNG_CLOSE_EOF", "SETTLED", "RETIRED") and (
            not self.primary and not self.cleanup and not self.containment_attempted
            and not self.containment_release and self.job_close_attempted
            and self.job_closed and not self.handle_close_failed)


def diagnostic(owner):
    start = owner.clock()
    limit, end = start + 60, start + 75
    reached, primary, cleanup = [], "", ""
    detail = ""
    def mark(stage):
        nonlocal detail
        detail = stage
    phase = "BIND"
    try:
        owner.bind()
        reached.append("BOUND")
        phase = "CREATE_VERIFY"
        need(owner.clock() < limit, "TIMEOUT")
        owner.spawn(limit)
        reached.append("RUNNING")
        phase = "BLANK"
        mark("PREPARE")
        blank(owner, limit, mark)
        mark("")
        reached.append("PNG_CLOSE_EOF")
        phase = "SETTLE"
        owner.settle(end)
        reached.append("SETTLED")
        phase = "RETIRE"
        owner.retire(end)
        need(owner.clock()<end and not owner.live and owner.channel.idle(),"SETTLEMENT")
        reached.append("RETIRED")
    except Exception as exc:
        # Only fixed local stages and adapter-defined Hold codes in the private result.
        # Never stringify unknown exceptions or allow conversion to mask cleanup.
        code = exc.args[0] if type(exc) is Hold and len(exc.args)==1 else None
        primary = phase + "_" + (code if type(code) is str and len(code)<=96 else "UNKNOWN")
        cleanup = "UNCONFIRMED"
        try:
            owner.abandon(end)
        except Exception:
            cleanup = "UNRESOLVED"
    return Result(primary, cleanup, tuple(reached), owner.force, owner.release_attempted,
                  owner.job_close_attempted, owner.job_closed, bool(owner.failed_closes), detail)


def dedicated_process():
    """Future dedicated process only. An outer hosted step deadline is still required."""
    outcomes = []
    thread = threading.Thread(target=lambda: outcomes.append(diagnostic(Owner())), daemon=True)
    thread.start()
    thread.join(80)
    if thread.is_alive() or not outcomes:
        # Do not wait for a hung CreateProcess or claim graceful settlement.
        os._exit(2)
    return outcomes[0]


if __name__ == "__main__":
    raise SystemExit("HOLD UNAPPROVED")
